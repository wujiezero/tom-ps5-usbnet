/* SPDX-License-Identifier: GPL-3.0-or-later */
/* See mgmt.h. The management API speaks JSON, keeps secrets out of URLs, and
 * never logs names, paths, addresses, PINs, account ids or content ids. */
#include "mgmt.h"
#include "apps.h"
#include "hw.h"
#include "log.h"
#include "pkg_install.h"
#include "profile.h"
#include "rp_pin.h"
#include "sony.h"

#include <sys/stat.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAXP 768
#define MAX_SAVES 2000

const char *mgmt_test_root;

const char *mgmt_real_path(const char *logical, char *out, size_t capacity)
{
#ifdef MGMT_TESTING
    if (mgmt_test_root && logical[0] == '/') snprintf(out, capacity, "%s%s", mgmt_test_root, logical);
    else snprintf(out, capacity, "%s", logical);
#else
    (void)mgmt_test_root;
    snprintf(out, capacity, "%s", logical);
#endif
    return out;
}

/* ---- growing JSON ------------------------------------------------------------ */

static void jb_put(struct jbuf *j, const char *data, size_t length)
{
    if (j->failed) return;
    if (j->used + length + 1 > j->capacity) {
        size_t capacity = j->capacity ? j->capacity : 1024;
        char *grown;

        while (j->used + length + 1 > capacity) capacity *= 2;
        grown = realloc(j->data, capacity);
        if (!grown) {
            j->failed = 1;
            return;
        }
        j->data = grown;
        j->capacity = capacity;
    }
    memcpy(j->data + j->used, data, length);
    j->used += length;
    j->data[j->used] = 0;
}

void jb_init(struct jbuf *j)
{
    memset(j, 0, sizeof *j);
}

void jb_add(struct jbuf *j, const char *text)
{
    jb_put(j, text, strlen(text));
}

void jb_addf(struct jbuf *j, const char *fmt, ...)
{
    char small[512], *heap = NULL, *use = small;
    va_list ap, copy;
    int n;

    va_start(ap, fmt);
    va_copy(copy, ap);
    n = vsnprintf(small, sizeof small, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(copy);
        j->failed = 1;
        return;
    }
    if ((size_t)n >= sizeof small) {
        heap = malloc((size_t)n + 1);
        if (!heap) {
            va_end(copy);
            j->failed = 1;
            return;
        }
        vsnprintf(heap, (size_t)n + 1, fmt, copy);
        use = heap;
    }
    va_end(copy);
    jb_put(j, use, (size_t)n);
    free(heap);
}

void jb_string(struct jbuf *j, const char *value)
{
    const unsigned char *p;

    jb_put(j, "\"", 1);
    for (p = (const unsigned char *)(value ? value : ""); *p; p++) {
        if (*p == '"' || *p == '\\') {
            char escaped[2] = {'\\', (char)*p};

            jb_put(j, escaped, 2);
        } else if (*p < 0x20) {
            char escaped[8];

            snprintf(escaped, sizeof escaped, "\\u%04x", *p);
            jb_add(j, escaped);
        } else {
            jb_put(j, (const char *)p, 1);
        }
    }
    jb_put(j, "\"", 1);
}

void jb_free(struct jbuf *j)
{
    free(j->data);
    memset(j, 0, sizeof *j);
}

int mgmt_error(struct http_stream *stream, int status, const char *code, const char *detail)
{
    struct jbuf j;
    int result;

    jb_init(&j);
    jb_add(&j, "{\"error\":");
    jb_string(&j, code);
    jb_add(&j, ",\"detail\":");
    jb_string(&j, detail ? detail : "");
    jb_add(&j, "}");
    result = http_respond(stream, status, "application/json", j.data ? j.data : "{\"error\":\"failed\",\"detail\":\"\"}");
    jb_free(&j);
    return result;
}

static int send_jbuf(struct http_stream *stream, struct jbuf *j)
{
    int result = j->failed ? mgmt_error(stream, 500, "failed", "no_memory") : http_respond(stream, 200, "application/json", j->data ? j->data : "{}");

    jb_free(j);
    return result;
}

/* ---- app.db ------------------------------------------------------------------- */

static int stream_file(struct http_stream *stream, const char *logical)
{
    char real[MAXP], head[192];
    struct stat st;
    int fd, result = -1;
    uint8_t buf[32768];

    mgmt_real_path(logical, real, sizeof real);
    fd = open(real, O_RDONLY);
    if (fd < 0) return mgmt_error(stream, 404, "not_found", "");
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return mgmt_error(stream, 404, "not_found", "");
    }
    snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %" PRIu64
        "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", (uint64_t)st.st_size);
    if (http_write_all(stream, head, strlen(head)) == 0) {
        uint64_t left = (uint64_t)st.st_size;

        result = 0;
        while (left > 0) {
            size_t want = left < sizeof buf ? (size_t)left : sizeof buf;
            ssize_t n = read(fd, buf, want);

            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                result = -1;
                break;
            }
            if (http_write_all(stream, buf, (size_t)n) != 0) {
                result = -1;
                break;
            }
            left -= (uint64_t)n;
        }
    }
    close(fd);
    return result;
}

static int appdb_route(const struct http_request *r, struct http_stream *stream)
{
    char part[8];

    if (http_query_text(r->query, "part", part, sizeof part) == 0) {
        if (!strcmp(part, "wal")) return stream_file(stream, "/system_data/priv/mms/app.db-wal");
        return mgmt_error(stream, 400, "bad_request", "");
    }
    return stream_file(stream, "/system_data/priv/mms/app.db");
}

/* ---- saves -------------------------------------------------------------------- */

static int hex8(const char *s)
{
    int i;

    for (i = 0; i < 8; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return 0;
    return s[8] == 0 || s[8] == '/';
}

static int save_path_valid(const char *path)
{
    const char *p = path, *kind, *id;

    if (strncmp(p, "/user/home/", 11)) return 0;
    p += 11;
    if (!hex8(p) || p[8] != '/') return 0;
    kind = p + 9;
    if (!strncmp(kind, "savedata_prospero/", 18)) id = kind + 18;
    else if (!strncmp(kind, "savedata/", 9)) id = kind + 9;
    else return 0;
    return apps_valid_title(id) && strlen(id) == 9;
}

static uint64_t save_size(const char *path, int depth)
{
    struct stat st;
    struct dirent *e;
    uint64_t total = 0;
    DIR *d;

    if (depth > 8 || lstat(path, &st) != 0) return 0;
    if (S_ISREG(st.st_mode)) return (uint64_t)st.st_size;
    if (!S_ISDIR(st.st_mode)) return 0;
    d = opendir(path);
    if (!d) return 0;
    while ((e = readdir(d)) != NULL) {
        char child[MAXP];

        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (snprintf(child, sizeof child, "%s/%s", path, e->d_name) < (int)sizeof child) total += save_size(child, depth + 1);
    }
    closedir(d);
    return total;
}

struct save_row {
    char logical[160];
    char id[10];
    char user[9];
    uint64_t size;
};

static void scan_save_root(struct save_row *rows, int *count, int *truncated, const char *user, const char *kind, const char *filter)
{
    char logical[160], real[MAXP];
    struct dirent *e;
    DIR *d;

    snprintf(logical, sizeof logical, "/user/home/%s/%s", user, kind);
    mgmt_real_path(logical, real, sizeof real);
    d = opendir(real);
    if (!d) return;
    while ((e = readdir(d)) != NULL) {
        struct save_row *r;
        char dir[MAXP];

        if (!apps_valid_title(e->d_name) || (filter && strcmp(filter, e->d_name))) continue;
        if (*count >= MAX_SAVES) {
            *truncated = 1;
            break;
        }
        r = rows + (*count)++;
        memset(r, 0, sizeof *r);
        snprintf(r->logical, sizeof r->logical, "%s/%s", logical, e->d_name);
        snprintf(r->id, sizeof r->id, "%s", e->d_name);
        snprintf(r->user, sizeof r->user, "%s", user);
        mgmt_real_path(r->logical, dir, sizeof dir);
        r->size = save_size(dir, 0);
    }
    closedir(d);
}

static int saves_list(const struct http_request *r, struct http_stream *stream)
{
    char filter[16] = "", home[MAXP];
    struct save_row *rows = calloc(MAX_SAVES, sizeof *rows);
    struct jbuf j;
    struct dirent *e;
    DIR *d;
    int count = 0, truncated = 0, i;

    if (!rows) return mgmt_error(stream, 500, "failed", "no_memory");
    if (http_query_text(r->query, "title_id", filter, sizeof filter) == 0 && !apps_valid_title(filter)) {
        free(rows);
        return mgmt_error(stream, 400, "bad_request", "");
    }
    mgmt_real_path("/user/home", home, sizeof home);
    d = opendir(home);
    if (d) {
        while ((e = readdir(d)) != NULL) {
            if (strlen(e->d_name) != 8 || !hex8(e->d_name)) continue;
            scan_save_root(rows, &count, &truncated, e->d_name, "savedata_prospero", filter[0] ? filter : NULL);
            scan_save_root(rows, &count, &truncated, e->d_name, "savedata", filter[0] ? filter : NULL);
            if (truncated) break;
        }
        closedir(d);
    }
    jb_init(&j);
    jb_add(&j, "{\"saves\":[");
    for (i = 0; i < count; i++) {
        if (i) jb_add(&j, ",");
        jb_add(&j, "{\"path\":");
        jb_string(&j, rows[i].logical);
        jb_add(&j, ",\"title_id\":");
        jb_string(&j, rows[i].id);
        jb_add(&j, ",\"user_id\":");
        jb_string(&j, rows[i].user);
        jb_addf(&j, ",\"size\":%" PRIu64 "}", rows[i].size);
    }
    jb_addf(&j, "],\"truncated\":%s}", truncated ? "true" : "false");
    free(rows);
    return send_jbuf(stream, &j);
}


static int save_components_no_links(const char *logical)
{
    char piece[256], real[MAXP];
    size_t i, n = strlen(logical);
    struct stat st;

    for (i = 1; i <= n; i++) {
        if (logical[i] != '/' && logical[i]) continue;
        if (i >= sizeof piece) return 0;
        memcpy(piece, logical, i);
        piece[i] = 0;
        mgmt_real_path(piece, real, sizeof real);
        if (lstat(real, &st) != 0 || S_ISLNK(st.st_mode)) return 0;
    }
    return 1;
}

static int saves_delete(const struct http_request *r, struct http_stream *stream)
{
    char logical[256], real[MAXP];
    struct stat st;

    if (http_query_text(r->query, "path", logical, sizeof logical) != 0 || !save_path_valid(logical))
        return mgmt_error(stream, 400, "bad_path", "");
    mgmt_real_path(logical, real, sizeof real);
    if (lstat(real, &st) != 0) return mgmt_error(stream, 404, "not_found", "");
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode) || !save_components_no_links(logical)) return mgmt_error(stream, 400, "bad_path", "");
    apps_remove_tree(real, 0);
    if (lstat(real, &st) == 0) return mgmt_error(stream, 500, "failed", "");
    return http_respond(stream, 200, "application/json", "{}");
}

/* ---- standby ------------------------------------------------------------------ */

typedef int (*standby_fn)(void);
static int g_standby_pending;

static void *standby_thread(void *arg)
{
    standby_fn enter = arg;
    int rc;

    usleep(1000000);
    sony_lock();
    say("standby: entering");
    checkpoint();
    rc = enter();
    say("standby: sceSystemStateMgrEnterStandby returned %#x", (unsigned)rc);
    sony_unlock();
    checkpoint();
    __atomic_store_n(&g_standby_pending, 0, __ATOMIC_RELEASE);
    return NULL;
}

static int standby(struct http_stream *stream)
{
    standby_fn enter = (standby_fn)sony_sym("libSceSystemService.sprx", "sceSystemStateMgrEnterStandby");
    pthread_attr_t attr;
    pthread_t thread;
    int result;

    if (!enter) return mgmt_error(stream, 501, "unavailable", "");
    if (__atomic_exchange_n(&g_standby_pending, 1, __ATOMIC_ACQ_REL)) return mgmt_error(stream, 409, "job_running", "");
    result = http_respond(stream, 200, "application/json", "{}");
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 1024 * 1024);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&thread, &attr, standby_thread, (void *)enter) != 0)
        __atomic_store_n(&g_standby_pending, 0, __ATOMIC_RELEASE);
    pthread_attr_destroy(&attr);
    return result;
}

int mgmt_route(const struct http_request *r, struct http_stream *stream)
{
    int result = apps_route(r, stream);

    if (result != HTTP_NOT_MINE) return result;
    if (!strcmp(r->path, "/mgmt/appdb") && !strcmp(r->method, "GET")) return appdb_route(r, stream);
    if (!strcmp(r->path, "/mgmt/saves") && !strcmp(r->method, "GET")) return saves_list(r, stream);
    if (!strcmp(r->path, "/mgmt/saves/delete") && !strcmp(r->method, "POST")) return saves_delete(r, stream);
    if (!strcmp(r->path, "/mgmt/power/standby") && !strcmp(r->method, "POST")) return standby(stream);
    result = hw_route(r, stream);
    if (result != HTTP_NOT_MINE) return result;
    result = rp_pin_route(r, stream);
    if (result != HTTP_NOT_MINE) return result;
    result = profile_route(r, stream);
    if (result != HTTP_NOT_MINE) return result;
    if (!strcmp(r->path, "/mgmt/pkg/install") && !strcmp(r->method, "POST")) return pkg_install_url_route(r, stream);
    if (!strcmp(r->path, "/mgmt/pkg/name") && !strcmp(r->method, "GET")) return pkg_install_url_name_route(r, stream);
    return HTTP_NOT_MINE;
}
