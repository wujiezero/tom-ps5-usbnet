/* SPDX-License-Identifier: GPL-3.0-or-later */
/* See pkg_install.h. Never logs filenames, IP addresses, MACs, or Content IDs. */
#include "pkg_install.h"
#include "http_fetch.h"
#include "pkg_name.h"
#include "files.h"
#include "pkg_appinst.h"
#include "pkg_stream.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#define PKG_HEADER_BYTES 128
#define PKG_CID_OFFSET 0x40
#define PKG_CID_MAX 36
#define PKG_MIN_BYTES 512
#define PKG_POLL_SLICE_US 50000
#define PKG_POLL_TICKS 5            /* 250 ms between status queries */
#define PKG_GRACE_MS 15000L
#define PKG_STALL_MS 60000L
#define PKG_SMB_ERR_WAIT_MS 5000L
#define PKG_NEED_TIMEOUT_MS 1000
#define PKG_MAX_BROWSER_CHUNK (8 * 1024 * 1024)
#define APPINST_ERR_NO_SPACE_1 0x80990005u
#define APPINST_ERR_NO_SPACE_2 0x8099000fu
#define APPINST_ERR_CANCELED 0x80900013u

struct pkg_job {
    struct smb_server server;
    char share[81];
    char path[1024];
    char label[256];
    struct pkg_rename rename;
};

struct browser_pkg_job {
    char label[256];
    char header_cid[48];
    uint64_t size;
    int64_t mtime;
    struct pkg_rename rename;
};

struct url_pkg_job {
    struct http_url url;
    char label[256];
    struct pkg_rename rename;
};

static void (*g_log)(const char *);
static pthread_mutex_t g_browser_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_browser_done = PTHREAD_COND_INITIALIZER;
static struct pkg_stream *g_browser_stream;
static char g_browser_label[256];
static uint64_t g_browser_size;
static int g_browser_starting;
static int g_browser_refs;

/* The name probe: while it runs, the tab serves the same pull slots an install uses, so the
 * page needs no second loop; the answer waits here until the page reads it. */
static int g_name_state;            /* 0 idle, 1 probing, 2 finished */
static char *g_name_json;

void pkg_install_set_log(void (*log)(const char *line))
{
    g_log = log;
}

static void wipe(void *p, size_t n)
{
    volatile unsigned char *q = p;

    while (n--) *q++ = 0;
}

static long mono_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static const char *base_of(const char *path)
{
    const char *slash = strrchr(path, '/');

    return slash ? slash + 1 : path;
}

int pkg_install_is_pkg_name(const char *path)
{
    const char *name;
    size_t len;

    if (!path || !path[0]) return 0;
    name = base_of(path);
    len = strlen(name);
    if (len > 4 && !strcasecmp(name + len - 4, ".pkg")) return 1;
    if (len > 5 && !strcasecmp(name + len - 5, ".fpkg")) return 1;
    return 0;
}

static void derive_content_name(const char *label, char *out, size_t cap)
{
    size_t len = strlen(label);

    if (len > 5 && !strcasecmp(label + len - 5, ".fpkg")) len -= 5;
    else if (len > 4 && !strcasecmp(label + len - 4, ".pkg")) len -= 4;
    if (len >= cap) len = cap - 1;
    memcpy(out, label, len);
    out[len] = 0;
    if (!out[0]) snprintf(out, cap, "Package");
}

static int is_valid_pkg_magic(const uint8_t hdr[PKG_HEADER_BYTES])
{
    if (hdr[0] != 0x7f) return 0;
    if (hdr[1] == 'C' && hdr[2] == 'N' && hdr[3] == 'T') return 1;
    if (hdr[1] == 'F' && hdr[2] == 'I' && hdr[3] == 'H') return 1;
    if (hdr[1] == 'L' && hdr[2] == 'I' && hdr[3] == 'H') return 1;
    return 0;
}

static void extract_header_cid(const uint8_t hdr[PKG_HEADER_BYTES], char out[48])
{
    size_t i;

    if (hdr[1] != 'C') {
        out[0] = 0;
        return;
    }
    for (i = 0; i < PKG_CID_MAX; i++) {
        uint8_t c = hdr[PKG_CID_OFFSET + i];

        if (c < 0x21 || c > 0x7e) break;
        out[i] = (char)c;
    }
    out[i] = 0;
}

static int read_pkg_header(struct smb_session *s, void *f, uint8_t hdr[PKG_HEADER_BYTES])
{
    size_t have = 0;

    while (have < PKG_HEADER_BYTES) {
        long long n = smb_read(s, f, hdr + have, PKG_HEADER_BYTES - have, have);

        if (n < 0) return (int)n;
        if (n == 0) return SMB_FAILED;
        have += (size_t)n;
    }
    return 0;
}


static const char *source_error_code(int error)
{
    if (error == HTTP_FETCH_CHANGED) return "source_changed";
    if (error == HTTP_FETCH_UNREACHABLE) return "source_unreachable";
    if (error == HTTP_FETCH_FAILED || error == HTTP_FETCH_BAD_URL) return "source_failed";
    return smb_error_code(error);
}

/* ---- the name the game will have --------------------------------------------- */

static void rename_init(struct pkg_rename *rn)
{
    memset(rn, 0, sizeof *rn);
}

static void rename_copy(struct pkg_rename *dst, const struct pkg_rename *src)
{
    int i;

    *dst = *src;
    for (i = 0; i < dst->count; i++) {
        dst->edits[i].key = dst->keys[i];
        dst->edits[i].name = dst->names[i];
    }
}

static int rename_add(struct pkg_rename *rn, const char *key, const char *name)
{
    if (rn->count >= PKG_NAME_MAX_ENTRIES || strlen(key) >= PKG_NAME_KEY_BYTES || strlen(name) >= PKG_NAME_TEXT_BYTES) return -1;
    snprintf(rn->keys[rn->count], sizeof rn->keys[0], "%s", key);
    snprintf(rn->names[rn->count], sizeof rn->names[0], "%s", name);
    rn->edits[rn->count].key = rn->keys[rn->count];
    rn->edits[rn->count].name = rn->names[rn->count];
    rn->count++;
    return 0;
}

/* `names` is the page's "lang\tname" lines (already URL-decoded): one name per language,
 * only the ones that change. */
static int rename_parse_names(const char *text, struct pkg_rename *rn)
{
    const char *at = text;

    while (at && *at) {
        const char *eol = strchr(at, '\n');
        size_t len = eol ? (size_t)(eol - at) : strlen(at);
        char line[PKG_NAME_KEY_BYTES + PKG_NAME_TEXT_BYTES + 2];
        char *tab;

        if (len == 0 || len >= sizeof line) return -1;
        memcpy(line, at, len);
        line[len] = 0;
        tab = strchr(line, '\t');
        if (!tab) return -1;
        *tab = 0;
        if (rename_add(rn, line, tab + 1) != 0) return -1;
        at = eol ? eol + 1 : NULL;
    }
    rn->by_language = rn->count > 0;
    return 0;
}

/* One of the two encodings the page sends: `names`, or `title` with `all`. */
static int rename_parse_text(const char *query, int (*get)(const char *, const char *, char *, size_t), struct pkg_rename *rn)
{
    char title[PKG_NAME_TEXT_BYTES], all[8], names[8192];

    rename_init(rn);
    if (get(query, "names", names, sizeof names) == 0 && names[0]) {
        if (rename_parse_names(names, rn) != 0) return -1;
        rn->active = 1;
        return 0;
    }
    if (get(query, "title", title, sizeof title) != 0 || !title[0]) return 0;
    snprintf(rn->title, sizeof rn->title, "%s", title);
    rn->all = get(query, "all", all, sizeof all) == 0 && all[0] == '1';
    rn->active = 1;
    return 0;
}

int pkg_install_rename_query(const char *query, struct pkg_rename *rename)
{
    return rename_parse_text(query, http_query_text, rename);
}

static int rename_parse_form(const char *body, struct pkg_rename *rn)
{
    return rename_parse_text(body, http_form_text, rn);
}

/* A refusal's code, as the page words it. */
static const char *rename_error_code(const char *why)
{
    if (!why) return "rename_failed";
    if (!strcmp(why, "retail")) return "rename_retail";
    if (!strcmp(why, "patch")) return "rename_patch";
    if (!strcmp(why, "no_name")) return "rename_no_name";
    if (!strcmp(why, "unsupported")) return "rename_unsupported";
    if (!strcmp(why, "damaged")) return "rename_damaged";
    if (!strcmp(why, "name_empty")) return "rename_empty";
    if (!strcmp(why, "name_control")) return "rename_control";
    if (!strcmp(why, "name_too_long")) return "rename_too_long";
    if (!strcmp(why, "name_no_room")) return "rename_no_room";
    if (!strcmp(why, "name_language")) return "rename_language";
    if (!strcmp(why, "io")) return "rename_io";
    if (!strcmp(why, "no_memory")) return "no_memory";
    return "rename_failed";
}

struct stream_reader {
    struct pkg_stream *stream;
};

static int stream_reader_at(void *context, uint64_t offset, void *buffer, size_t len)
{
    struct stream_reader *reader = context;

    return pkg_stream_read_at(reader->stream, offset, buffer, len);
}

/* Plans the rename over the stream's source before the installer starts, and puts the plan
 * over everything served. NULL on success (or when no name was given), else the error code;
 * `plan` is the caller's to free after the stream stops. */
static const char *rename_prepare(struct pkg_stream *stream, uint64_t size, const struct pkg_rename *rn,
                                  struct pkg_name_plan *plan)
{
    struct stream_reader context = {stream};
    struct pkg_name_reader reader = {&context, stream_reader_at};
    struct pkg_name_status why;
    int rc;

    memset(plan, 0, sizeof *plan);
    memset(&why, 0, sizeof why);
    if (!rn->active) return NULL;
    rc = rn->by_language ? pkg_name_plan(&reader, size, rn->edits, rn->count, plan, &why)
                         : pkg_name_plan_one(&reader, size, rn->title, rn->all, plan, &why);
    if (rc != 0) {
        if (g_log) {
            char line[320];

            snprintf(line, sizeof line, "pkg: name refused: %s %s", why.code ? why.code : "?", why.text);
            g_log(line);
        }
        files_job_detail(why.text);
        return rename_error_code(why.code);
    }
    pkg_stream_set_overlay(stream, plan);
    if (g_log) {
        char line[192];

        snprintf(line, sizeof line, "pkg: name planned, %d change(s) in %d patch(es)", plan->changed, plan->count);
        g_log(line);
    }
    return NULL;
}

/* Shared Sony installer invocation and status-polling loop for both SMB and Browser streams. */
static const char *run_appinst_loop(struct pkg_stream *stream, uint64_t size, const char *label, const char *header_cid)
{
    char cid[48] = "", url[256], content_name[128], detail[32];
    const char *code = NULL;
    uint32_t sony_err = 0;
    long started_ms, last_active_ms, smb_err_at = 0;
    uint64_t last_progress = 0;
    int tick;

    pkg_stream_url(stream, url, sizeof url);
    derive_content_name(label, content_name, sizeof content_name);
    code = pkg_appinst_start(url, content_name, cid, sizeof cid, &sony_err);
    if (code) {
        if (sony_err) {
            snprintf(detail, sizeof detail, "0x%08x", sony_err);
            files_job_detail(detail);
        }
        return code;
    }
    if (!cid[0] && header_cid) snprintf(cid, sizeof cid, "%s", header_cid);

    started_ms = mono_ms();
    last_active_ms = started_ms;
    while (!files_job_canceled()) {
        struct pkg_appinst_status st;
        uint64_t served = pkg_stream_served(stream);
        uint64_t capped_served = served > size ? size : served;
        uint64_t progress = capped_served;
        int poll_rc = pkg_appinst_poll(cid, &st);
        long now = mono_ms();
        int clients = pkg_stream_active_clients(stream);
        int smb_err = pkg_stream_last_smb_error(stream);
        int http_err = pkg_stream_last_http_error(stream);

        if (http_err) smb_err = http_err;
        if (http_err == HTTP_FETCH_CHANGED) {
            code = "source_changed";
            break;
        }

        if (poll_rc == 0 && st.downloaded > 0) progress = st.downloaded > size ? size : st.downloaded;
        if (progress > last_progress) {
            last_progress = progress;
            last_active_ms = now;
        }
        if (progress) files_job_set(progress);

        if (poll_rc == 0) {
            if (st.state == PKG_STATE_PLAYABLE) {
                files_job_set(size);
                files_job_detail("");
                code = NULL;
                break;
            }
            if (st.state == PKG_STATE_PROMOTING) {
                files_job_set(size);
                files_job_detail("promoting");
                last_active_ms = now;
            } else if (st.state == PKG_STATE_ERROR) {
                if (st.error_code) {
                    char line[64];

                    snprintf(detail, sizeof detail, "0x%08x", st.error_code);
                    files_job_detail(detail);
                    snprintf(line, sizeof line, "pkg: install error 0x%08x", st.error_code);
                    if (g_log) g_log(line);
                }
                if (st.error_code == APPINST_ERR_NO_SPACE_1 || st.error_code == APPINST_ERR_NO_SPACE_2) code = "no_space";
                else if (st.error_code == APPINST_ERR_CANCELED) code = "canceled";
                else if (smb_err) code = source_error_code(smb_err);
                else code = "install_failed";
                break;
            } else if (st.state == PKG_STATE_TRANSFERRING && clients > 0) {
                last_active_ms = now;
            }
        } else if (clients > 0) {
            last_active_ms = now;
        }

        if (smb_err && clients == 0) {
            if (!smb_err_at) smb_err_at = now;
            if (now - smb_err_at >= PKG_SMB_ERR_WAIT_MS) {
                code = source_error_code(smb_err);
                break;
            }
        } else {
            smb_err_at = 0;
        }

        if (now - started_ms >= PKG_GRACE_MS && now - last_active_ms >= PKG_STALL_MS) {
            code = smb_err ? source_error_code(smb_err) : "install_failed";
            break;
        }

        for (tick = 0; tick < PKG_POLL_TICKS && !files_job_canceled(); tick++) usleep(PKG_POLL_SLICE_US);
    }

    if (files_job_canceled()) {
        /* The installer may be blocked inside a range read, and the worker serving
         * it may be waiting for a browser pull that is never coming (up to
         * STREAM_PULL_WAIT_MS). Wake the stream first so cancelling cannot hang. */
        pkg_stream_signal_stop(stream);
        pkg_appinst_cancel(cid);
        code = "canceled";
    }
    if (g_log) {
        char msg[128];

        snprintf(msg, sizeof msg, "pkg: stream served=%" PRIu64 " code=%s", pkg_stream_served(stream), code ? code : "ok");
        g_log(msg);
    }
    return code;
}

static void *pkg_install_thread(void *arg)
{
    struct pkg_job *j = arg;
    struct smb_session *session = NULL;
    void *file = NULL;
    struct smb_entry entry;
    struct pkg_stream *stream = NULL;
    uint8_t hdr[PKG_HEADER_BYTES];
    char header_cid[48] = "";
    struct pkg_name_plan plan;
    const char *code = NULL;
    int err;

    err = smb_connect_share(&j->server, j->share, &session, NULL);
    if (err) {
        wipe(&j->server, sizeof j->server);
        files_job_end(smb_error_code(err));
        free(j);
        return NULL;
    }
    err = smb_stat(session, j->path, &entry);
    if (err) {
        wipe(&j->server, sizeof j->server);
        smb_disconnect(session);
        files_job_end(smb_error_code(err));
        free(j);
        return NULL;
    }
    if (entry.folder) {
        wipe(&j->server, sizeof j->server);
        smb_disconnect(session);
        files_job_end("is_folder");
        free(j);
        return NULL;
    }
    if (entry.size < PKG_MIN_BYTES) {
        wipe(&j->server, sizeof j->server);
        smb_disconnect(session);
        files_job_end("bad_pkg");
        free(j);
        return NULL;
    }
    err = smb_open_file(session, j->path, &file);
    if (err) {
        wipe(&j->server, sizeof j->server);
        smb_disconnect(session);
        files_job_end(smb_error_code(err));
        free(j);
        return NULL;
    }
    err = read_pkg_header(session, file, hdr);
    if (err || !is_valid_pkg_magic(hdr)) {
        wipe(&j->server, sizeof j->server);
        smb_close_file(session, file);
        smb_disconnect(session);
        files_job_end(err ? smb_error_code(err) : "bad_pkg");
        free(j);
        return NULL;
    }
    extract_header_cid(hdr, header_cid);
    if (g_log) {
        char msg[128];

        snprintf(msg, sizeof msg, "pkg: smb magic=%02x%02x%02x%02x size=%" PRIu64, hdr[0], hdr[1], hdr[2], hdr[3], entry.size);
        g_log(msg);
    }

    (void)files_job_size(entry.size);
    if (files_job_canceled()) {
        wipe(&j->server, sizeof j->server);
        smb_close_file(session, file);
        smb_disconnect(session);
        files_job_end("canceled");
        free(j);
        return NULL;
    }

    if (pkg_stream_start(&j->server, j->share, j->path, session, file, entry.size, entry.mtime, &stream) != 0) {
        wipe(&j->server, sizeof j->server);
        smb_close_file(session, file);
        smb_disconnect(session);
        files_job_end("failed");
        free(j);
        return NULL;
    }
    wipe(&j->server, sizeof j->server);

    code = rename_prepare(stream, entry.size, &j->rename, &plan);
    if (!code) code = run_appinst_loop(stream, entry.size, j->label, header_cid);
    pkg_stream_stop(stream);
    pkg_name_plan_free(&plan);
    files_job_end(code);
    free(j);
    return NULL;
}

int pkg_install_smb(const struct smb_server *server, const char *share, const char *path, const struct pkg_rename *rename,
                    const char *client, struct http_stream *stream)
{
    struct pkg_job *j = calloc(1, sizeof *j);
    int started = 0, result;

    if (!j) return http_respond(stream, 503, "application/json", "{\"error\":\"no_memory\"}");
    j->server = *server;
    snprintf(j->share, sizeof j->share, "%s", share);
    snprintf(j->path, sizeof j->path, "%s", path);
    snprintf(j->label, sizeof j->label, "%s", base_of(path));
    if (rename) rename_copy(&j->rename, rename);
    result = files_job_run(stream, "pkg", j->label, NULL, client ? client : "", pkg_install_thread, j, &started);
    if (!started) {
        wipe(j, sizeof *j);
        free(j);
    }
    return result;
}



static int url_error(struct http_stream *stream, int status, const char *code)
{
    char body[128];

    snprintf(body, sizeof body, "{\"error\":\"%s\",\"detail\":\"\"}", code);
    return http_respond(stream, status, "application/json", body);
}

/* ---- HTTP URL PKG streaming --------------------------------------------------- */

static void *pkg_url_thread(void *arg)
{
    struct url_pkg_job *j = arg;
    struct pkg_stream *stream = NULL;
    unsigned char hdr[PKG_HEADER_BYTES];
    char etag[128] = "", modified[128] = "", validator[160] = "", header_cid[48] = "";
    struct pkg_name_plan plan;
    const char *code = NULL;
    uint64_t size = 0;
    int err;

    err = http_fetch_probe(&j->url, &size, etag, sizeof etag, modified, sizeof modified, hdr);
    if (files_job_canceled()) {
        files_job_end("canceled");
        free(j);
        return NULL;
    }
    if (err) {
        files_job_end(err == HTTP_FETCH_UNREACHABLE ? "source_unreachable" : err == HTTP_FETCH_CHANGED ? "source_changed" : "source_failed");
        free(j);
        return NULL;
    }
    if (size < PKG_MIN_BYTES || !is_valid_pkg_magic(hdr)) {
        files_job_end("bad_pkg");
        free(j);
        return NULL;
    }
    extract_header_cid(hdr, header_cid);
    snprintf(validator, sizeof validator, "%s", etag[0] ? etag : modified);
    (void)files_job_size(size);
    if (files_job_canceled()) {
        files_job_end("canceled");
        free(j);
        return NULL;
    }
    if (pkg_stream_start_http(&j->url, size, validator, &stream) != 0) {
        files_job_end("failed");
        free(j);
        return NULL;
    }
    code = rename_prepare(stream, size, &j->rename, &plan);
    if (!code) code = run_appinst_loop(stream, size, j->label, header_cid);
    pkg_stream_stop(stream);
    pkg_name_plan_free(&plan);
    files_job_end(code);
    free(j);
    return NULL;
}

static int read_form_body(const struct http_request *r, struct http_stream *stream, char *out, size_t cap)
{
    size_t have = r->body_length;

    if (!r->has_length || r->length >= cap || have > r->length) return -1;
    memcpy(out, r->body, have);
    while (have < r->length) {
        ssize_t n = stream->read(stream->context, out + have, (size_t)r->length - have);

        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        have += (size_t)n;
    }
    out[have] = 0;
    return 0;
}

int pkg_install_url_route(const struct http_request *r, struct http_stream *stream)
{
    char *body = malloc(4096), url_text[1024], name[256] = "";
    struct url_pkg_job *j;
    int started = 0, result;

    if (!body) return url_error(stream, 500, "failed");
    if (files_job_is_running()) {
        free(body);
        return url_error(stream, 409, "busy");
    }
    if (read_form_body(r, stream, body, 4096) != 0 || http_form_text(body, "url", url_text, sizeof url_text) != 0 ||
        http_form_text(body, "name", name, sizeof name) < 0) {
        free(body);
        return url_error(stream, 400, "bad_request");
    }
    j = calloc(1, sizeof *j);
    if (!j) {
        free(body);
        return url_error(stream, 500, "failed");
    }
    if (rename_parse_form(body, &j->rename) != 0) {
        free(body);
        free(j);
        return url_error(stream, 400, "bad_request");
    }
    free(body);
    if (http_url_parse(url_text, &j->url) != 0) {
        free(j);
        return url_error(stream, 400, "bad_url");
    }
    if (!name[0]) {
        const char *base = strrchr(j->url.path, '/');

        snprintf(name, sizeof name, "%s", base ? base + 1 : "package.pkg");
    }
    if (!pkg_install_is_pkg_name(name)) snprintf(j->label, sizeof j->label, "%s.pkg", name);
    else snprintf(j->label, sizeof j->label, "%s", name);
    result = files_job_run(stream, "pkg", j->label, NULL, "", pkg_url_thread, j, &started);
    if (!started) free(j);
    return result;
}

/* ---- reading a package's name ------------------------------------------------ */

/* Defined with the browser routes below; the name handlers respond the same way. */
static int error_json(struct http_stream *stream, int status, const char *code);
static void json_escape(char *dst, size_t cap, const char *s);

/* A growing JSON string: names come from the package, so their size is not this host's to
 * guess. */
struct sbuf {
    char *bytes;
    size_t len, cap;
};

static int sbuf_addf(struct sbuf *b, const char *format, ...)
{
    va_list args;
    int needed;

    for (;;) {
        size_t room = b->cap > b->len ? b->cap - b->len : 0;

        va_start(args, format);
        needed = vsnprintf(b->bytes ? b->bytes + b->len : NULL, room, format, args);
        va_end(args);
        if (needed < 0) return -1;
        if ((size_t)needed < room) {
            b->len += (size_t)needed;
            return 0;
        }
        {
            size_t next = b->cap ? b->cap : 256;
            char *grown;

            while (next <= b->len + (size_t)needed) next *= 2;
            grown = realloc(b->bytes, next);
            if (!grown) return -1;
            b->bytes = grown;
            b->cap = next;
        }
    }
}

static int sbuf_add_json_text(struct sbuf *b, const char *text)
{
    const unsigned char *p = (const unsigned char *)text;

    if (sbuf_addf(b, "\"") != 0) return -1;
    for (; *p; p++) {
        if (*p == '"' || *p == '\\') {
            if (sbuf_addf(b, "\\%c", *p) != 0) return -1;
        } else if (*p < 0x20) {
            if (sbuf_addf(b, "\\u%04x", *p) != 0) return -1;
        } else if (sbuf_addf(b, "%c", *p) != 0) {
            return -1;
        }
    }
    return sbuf_addf(b, "\"");
}

/* The page's answer for a package it can rename, as one JSON object. Caller frees. */
static char *names_json(const struct pkg_name *names)
{
    struct sbuf b = {0};
    int i;

    if (!names->renamable) {
        if (sbuf_addf(&b, "{\"renamable\":false,\"refusal\":") != 0 || sbuf_add_json_text(&b, names->refusal ? names->refusal : "unsupported") != 0 ||
            sbuf_addf(&b, ",\"reason\":") != 0 || sbuf_add_json_text(&b, names->reason) != 0 ||
            sbuf_addf(&b, ",\"max_bytes\":%d}", PKG_NAME_MAX_BYTES) != 0) {
            free(b.bytes);
            return NULL;
        }
        return b.bytes;
    }
    if (sbuf_addf(&b, "{\"renamable\":true,\"content_id\":") != 0 || sbuf_add_json_text(&b, names->content_id) != 0 ||
        sbuf_addf(&b, ",\"name\":") != 0 || sbuf_add_json_text(&b, names->name) != 0 || sbuf_addf(&b, ",\"default_language\":") != 0 ||
        sbuf_add_json_text(&b, names->default_language) != 0 ||
        sbuf_addf(&b, ",\"other_names\":%d,\"max_bytes\":%d,\"entries\":[", names->other_names, PKG_NAME_MAX_BYTES) != 0) {
        free(b.bytes);
        return NULL;
    }
    for (i = 0; i < names->count; i++) {
        if (sbuf_addf(&b, "%s{\"key\":", i ? "," : "") != 0 || sbuf_add_json_text(&b, names->entry[i].key) != 0 ||
            sbuf_addf(&b, ",\"name\":") != 0 || sbuf_add_json_text(&b, names->entry[i].name) != 0 || sbuf_addf(&b, "}") != 0) {
            free(b.bytes);
            return NULL;
        }
    }
    if (sbuf_addf(&b, "],\"room\":{\"default_name\":%d,\"all_languages\":%d,\"shared\":%d,\"languages\":[", names->room_default,
                  names->room_all, names->room_shared) != 0) {
        free(b.bytes);
        return NULL;
    }
    for (i = 0; i < names->count; i++) {
        if (sbuf_addf(&b, "%s{\"key\":", i ? "," : "") != 0 || sbuf_add_json_text(&b, names->room_entry[i].key) != 0 ||
            sbuf_addf(&b, ",\"used\":%d,\"max\":%d}", names->room_entry[i].used, names->room_entry[i].max) != 0) {
            free(b.bytes);
            return NULL;
        }
    }
    if (sbuf_addf(&b, "]}}") != 0) {
        free(b.bytes);
        return NULL;
    }
    return b.bytes;
}

static int name_reply(struct http_stream *stream, const struct pkg_name *names)
{
    char *json = names_json(names);
    int rc;

    if (!json) return error_json(stream, 503, "no_memory");
    rc = http_respond(stream, 200, "application/json", json);
    free(json);
    return rc;
}

static char *name_error_json(const char *code, const char *detail)
{
    char escaped[PKG_NAME_STATUS_BYTES * 6];
    char *json = malloc(PKG_NAME_STATUS_BYTES * 6 + 128);

    if (!json) return NULL;
    json_escape(escaped, sizeof escaped, detail ? detail : "");
    snprintf(json, PKG_NAME_STATUS_BYTES * 6 + 128, "{\"error\":\"%s\",\"detail\":\"%s\"}", code, escaped);
    return json;
}

static int name_error(struct http_stream *stream, const char *code, const char *detail)
{
    char *json = name_error_json(code, detail);
    int rc;

    if (!json) return error_json(stream, 503, "no_memory");
    rc = http_respond(stream, 200, "application/json", json);
    free(json);
    return rc;
}

struct smb_reader {
    struct smb_session *session;
    void *file;
};

static int smb_reader_at(void *context, uint64_t offset, void *buffer, size_t len)
{
    struct smb_reader *reader = context;
    uint8_t *out = buffer;

    while (len) {
        long long n = smb_read(reader->session, reader->file, out, len, offset);

        if (n <= 0) return -1;
        out += (size_t)n;
        offset += (uint64_t)n;
        len -= (size_t)n;
    }
    return 0;
}

int pkg_install_smb_name(const struct smb_server *server, const char *share, const char *path, struct http_stream *stream)
{
    struct smb_session *session = NULL;
    void *file = NULL;
    struct smb_entry entry;
    struct pkg_name names;
    struct pkg_name_status why;
    struct smb_reader context;
    struct pkg_name_reader reader;
    int err;

    err = smb_connect_share(server, share, &session, NULL);
    if (err) return error_json(stream, 200, smb_error_code(err));
    err = smb_stat(session, path, &entry);
    if (err || entry.folder) {
        smb_disconnect(session);
        return error_json(stream, 200, err ? smb_error_code(err) : "bad_pkg");
    }
    err = smb_open_file(session, path, &file);
    if (err) {
        smb_disconnect(session);
        return error_json(stream, 200, smb_error_code(err));
    }
    context.session = session;
    context.file = file;
    reader.context = &context;
    reader.read_at = smb_reader_at;
    memset(&why, 0, sizeof why);
    if (pkg_name_read(&reader, entry.size, &names, &why) != 0) {
        smb_close_file(session, file);
        smb_disconnect(session);
        return name_error(stream, rename_error_code(why.code), why.text);
    }
    smb_close_file(session, file);
    smb_disconnect(session);
    return name_reply(stream, &names);
}

struct http_reader {
    const struct http_url *url;
    const char *validator;
};

static int http_reader_at(void *context, uint64_t offset, void *buffer, size_t len)
{
    struct http_reader *reader = context;

    return http_fetch_range(reader->url, offset, offset + len - 1, reader->validator, buffer, len) == 0 ? 0 : -1;
}

int pkg_install_url_name_route(const struct http_request *r, struct http_stream *stream)
{
    char url_text[1024], etag[128] = "", modified[128] = "", validator[160] = "";
    unsigned char header[PKG_HEADER_BYTES];
    struct http_url url;
    struct http_reader context;
    struct pkg_name_reader reader;
    struct pkg_name names;
    struct pkg_name_status why;
    uint64_t size = 0;
    int err;

    if (http_query_text(r->query, "url", url_text, sizeof url_text) != 0 || http_url_parse(url_text, &url) != 0)
        return url_error(stream, 400, "bad_url");
    err = http_fetch_probe(&url, &size, etag, sizeof etag, modified, sizeof modified, header);
    if (err != 0)
        return url_error(stream, 200, err == HTTP_FETCH_UNREACHABLE ? "source_unreachable"
                                        : err == HTTP_FETCH_CHANGED      ? "source_changed"
                                                                         : "source_failed");
    snprintf(validator, sizeof validator, "%s", etag[0] ? etag : modified);
    context.url = &url;
    context.validator = validator;
    reader.context = &context;
    reader.read_at = http_reader_at;
    memset(&why, 0, sizeof why);
    if (pkg_name_read(&reader, size, &names, &why) != 0) return name_error(stream, rename_error_code(why.code), why.text);
    return name_reply(stream, &names);
}

/* ---- Browser local PKG streaming ------------------------------------------- */

static void *pkg_browser_thread(void *arg)
{
    struct browser_pkg_job *j = arg;
    struct pkg_stream *stream = NULL;
    struct pkg_name_plan plan;
    const char *code = NULL;

    (void)files_job_size(j->size);
    if (files_job_canceled()) {
        pthread_mutex_lock(&g_browser_lock);
        g_browser_starting = 0;
        pthread_mutex_unlock(&g_browser_lock);
        files_job_end("canceled");
        free(j);
        return NULL;
    }
    if (pkg_stream_start_browser(j->size, j->mtime, &stream) != 0) {
        pthread_mutex_lock(&g_browser_lock);
        g_browser_starting = 0;
        pthread_mutex_unlock(&g_browser_lock);
        files_job_end("failed");
        free(j);
        return NULL;
    }

    pthread_mutex_lock(&g_browser_lock);
    g_browser_stream = stream;
    snprintf(g_browser_label, sizeof g_browser_label, "%s", j->label);
    g_browser_size = j->size;
    g_browser_starting = 0;
    pthread_mutex_unlock(&g_browser_lock);

    code = rename_prepare(stream, j->size, &j->rename, &plan);
    if (!code) code = run_appinst_loop(stream, j->size, j->label, j->header_cid);

    pthread_mutex_lock(&g_browser_lock);
    g_browser_stream = NULL;
    g_browser_label[0] = 0;
    g_browser_size = 0;
    pkg_stream_signal_stop(stream);
    while (g_browser_refs > 0) pthread_cond_wait(&g_browser_done, &g_browser_lock);
    pthread_mutex_unlock(&g_browser_lock);

    pkg_stream_stop(stream);
    pkg_name_plan_free(&plan);
    files_job_end(code);
    free(j);
    return NULL;
}

static struct pkg_stream *browser_stream_acquire(void)
{
    struct pkg_stream *st;

    pthread_mutex_lock(&g_browser_lock);
    st = g_browser_stream;
    if (st) g_browser_refs++;
    pthread_mutex_unlock(&g_browser_lock);
    return st;
}

static void browser_stream_release(void)
{
    pthread_mutex_lock(&g_browser_lock);
    if (--g_browser_refs == 0) pthread_cond_broadcast(&g_browser_done);
    pthread_mutex_unlock(&g_browser_lock);
}

static int read_stream_exact(const struct http_request *r, struct http_stream *stream, uint8_t *buf, size_t len)
{
    size_t have = r->body_length;

    if (have > len) return -1;
    if (have) memcpy(buf, r->body, have);
    while (have < len) {
        ssize_t n = stream->read(stream->context, buf + have, len - have);

        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        have += (size_t)n;
    }
    return 0;
}

static int error_json(struct http_stream *stream, int status, const char *code)
{
    char json[64];

    snprintf(json, sizeof json, "{\"error\":\"%s\"}", code);
    return http_respond(stream, status, "application/json", json);
}

static int valid_browser_name(const char *name)
{
    const char *p;

    if (!name[0]) return 0;
    for (p = name; *p; p++)
        if ((unsigned char)*p < 0x20 || *p == 0x7f || *p == '/' || *p == '\\') return 0;
    return 1;
}

static void parse_client_q(const struct http_request *r, char client[17])
{
    size_t i;

    client[0] = 0;
    if (http_query_text(r->query, "client", client, 17) != 0) client[0] = 0;
    for (i = 0; client[i]; i++)
        if (!((client[i] >= '0' && client[i] <= '9') || (client[i] >= 'a' && client[i] <= 'z'))) {
            client[0] = 0;
            break;
        }
}

static int browser_start(const struct http_request *r, struct http_stream *stream)
{
    char name[256], client[17];
    uint64_t size = http_query_number(r->query, "size");
    int64_t mtime = (int64_t)http_query_number(r->query, "mtime");
    uint8_t hdr[PKG_HEADER_BYTES];
    struct browser_pkg_job *j;
    int started = 0, result;

    if (http_query_text(r->query, "name", name, sizeof name) != 0 || !valid_browser_name(name))
        return error_json(stream, 400, "bad_path");
    if (!pkg_install_is_pkg_name(name)) return error_json(stream, 400, "not_pkg");
    if (size < PKG_MIN_BYTES || !r->has_length || r->length != PKG_HEADER_BYTES) return error_json(stream, 400, "bad_pkg");
    if (read_stream_exact(r, stream, hdr, sizeof hdr) != 0) return error_json(stream, 400, "bad_request");
    if (!is_valid_pkg_magic(hdr)) return error_json(stream, 400, "bad_pkg");

    j = calloc(1, sizeof *j);
    if (!j) return error_json(stream, 503, "no_memory");
    if (pkg_install_rename_query(r->query, &j->rename) != 0) {
        free(j);
        return error_json(stream, 400, "bad_request");
    }
    if (g_log) {
        char msg[128];

        snprintf(msg, sizeof msg, "pkg: browser magic=%02x%02x%02x%02x size=%" PRIu64, hdr[0], hdr[1], hdr[2], hdr[3], size);
        g_log(msg);
    }
    snprintf(j->label, sizeof j->label, "%s", name);
    extract_header_cid(hdr, j->header_cid);
    j->size = size;
    j->mtime = mtime;
    parse_client_q(r, client);
    pthread_mutex_lock(&g_browser_lock);
    if (g_browser_starting || g_browser_stream || g_name_state == 1) {
        pthread_mutex_unlock(&g_browser_lock);
        free(j);
        return error_json(stream, 409, "job_running");
    }
    g_browser_starting = 1;
    pthread_mutex_unlock(&g_browser_lock);
    result = files_job_run(stream, "pkg", j->label, NULL, client, pkg_browser_thread, j, &started);
    if (!started) {
        pthread_mutex_lock(&g_browser_lock);
        g_browser_starting = 0;
        pthread_mutex_unlock(&g_browser_lock);
        free(j);
    }
    return result;
}

static int browser_need(struct http_stream *stream)
{
    struct pkg_stream *st;
    uint64_t req_id = 0, offset = 0;
    size_t len = 0;
    int rc, starting = 0;
    char json[128];

    pthread_mutex_lock(&g_browser_lock);
    st = g_browser_stream;
    if (st) g_browser_refs++;
    else starting = g_browser_starting;
    pthread_mutex_unlock(&g_browser_lock);
    if (!st) {
        if (starting) {
            usleep(50000);
            return http_respond(stream, 200, "application/json", "{\"idle\":true}");
        }
        return http_respond(stream, 200, "application/json", "{\"done\":true}");
    }
    rc = pkg_stream_pull_need(st, &req_id, &offset, &len, PKG_NEED_TIMEOUT_MS);
    browser_stream_release();
    if (rc < 0) return http_respond(stream, 200, "application/json", "{\"done\":true}");
    if (rc == 0) return http_respond(stream, 200, "application/json", "{\"idle\":true}");
    snprintf(json, sizeof json, "{\"req\":%" PRIu64 ",\"offset\":%" PRIu64 ",\"len\":%zu}", req_id, offset, len);
    return http_respond(stream, 200, "application/json", json);
}

static int browser_chunk(const struct http_request *r, struct http_stream *stream)
{
    uint64_t req_id = http_query_number(r->query, "req");
    uint8_t *buf;
    struct pkg_stream *st;
    int rc;

    if (!req_id || !r->has_length || r->length == 0 || r->length > PKG_MAX_BROWSER_CHUNK)
        return error_json(stream, 400, "bad_request");
    buf = malloc((size_t)r->length);
    if (!buf) return error_json(stream, 503, "no_memory");
    if (read_stream_exact(r, stream, buf, (size_t)r->length) != 0) {
        free(buf);
        return error_json(stream, 400, "bad_request");
    }
    st = browser_stream_acquire();
    if (!st) {
        free(buf);
        return error_json(stream, 409, "canceled");
    }
    rc = pkg_stream_pull_give(st, req_id, buf, (size_t)r->length);
    browser_stream_release();
    if (rc != 0) {
        free(buf);
        return error_json(stream, 409, "canceled");
    }
    return http_respond(stream, 200, "application/json", "{}");
}

static void json_escape(char *dst, size_t cap, const char *s)
{
    size_t used = 0;
    const unsigned char *p = (const unsigned char *)s;

    if (!cap) return;
    while (*p && used + 1 < cap) {
        if (*p == '"' || *p == '\\') {
            if (used + 2 >= cap) break;
            dst[used++] = '\\';
            dst[used++] = (char)*p++;
        } else if (*p < 0x20) {
            if (used + 6 >= cap) break;
            snprintf(dst + used, cap - used, "\\u%04x", *p++);
            used += 6;
        } else {
            dst[used++] = (char)*p++;
        }
    }
    dst[used] = 0;
}

static int browser_status(struct http_stream *stream)
{
    char label[256], esc[600], json[700];
    uint64_t size = 0, done = 0;
    int active = 0;

    pthread_mutex_lock(&g_browser_lock);
    if (g_browser_stream && g_name_state != 1) {
        active = 1;
        snprintf(label, sizeof label, "%s", g_browser_label);
        size = g_browser_size;
        done = pkg_stream_served(g_browser_stream);
    }
    pthread_mutex_unlock(&g_browser_lock);
    if (!active) return http_respond(stream, 200, "application/json", "{\"active\":false}");
    json_escape(esc, sizeof esc, label);
    snprintf(json, sizeof json, "{\"active\":true,\"name\":\"%s\",\"size\":%" PRIu64 ",\"done\":%" PRIu64 "}", esc, size, done);
    return http_respond(stream, 200, "application/json", json);
}

static int browser_resume(struct http_stream *stream)
{
    struct pkg_stream *st = browser_stream_acquire();

    if (!st) return error_json(stream, 409, "canceled");
    pkg_stream_pull_requeue(st);
    browser_stream_release();
    return http_respond(stream, 200, "application/json", "{}");
}

struct browser_name_job {
    uint64_t size;
    int64_t mtime;
};

/* The probe's thread: the tab feeds the pull slots as it would an install, the name is read
 * from those bytes, and the stream stops when the answer is in. */
static void *browser_name_thread(void *arg)
{
    struct browser_name_job *j = arg;
    struct pkg_stream *st = NULL;
    struct pkg_name names;
    struct pkg_name_status why;
    struct stream_reader context;
    struct pkg_name_reader reader;
    char *json = NULL;

    if (pkg_stream_start_browser(j->size, j->mtime, &st) != 0) {
        pthread_mutex_lock(&g_browser_lock);
        free(g_name_json);
        g_name_json = strdup("{\"error\":\"failed\",\"detail\":\"\"}");
        g_name_state = 2;
        g_browser_starting = 0;
        pthread_mutex_unlock(&g_browser_lock);
        free(j);
        return NULL;
    }
    pthread_mutex_lock(&g_browser_lock);
    g_browser_stream = st;
    g_browser_starting = 0;
    pthread_mutex_unlock(&g_browser_lock);

    context.stream = st;
    reader.context = &context;
    reader.read_at = stream_reader_at;
    memset(&why, 0, sizeof why);
    if (pkg_name_read(&reader, j->size, &names, &why) != 0) json = name_error_json(rename_error_code(why.code), why.text);
    else json = names_json(&names);

    pthread_mutex_lock(&g_browser_lock);
    free(g_name_json);
    g_name_json = json ? json : strdup("{\"error\":\"no_memory\"}");
    json = NULL;
    g_name_state = 2;
    g_browser_stream = NULL;
    while (g_browser_refs > 0) pthread_cond_wait(&g_browser_done, &g_browser_lock);
    pthread_mutex_unlock(&g_browser_lock);
    free(json);
    pkg_stream_stop(st);
    free(j);
    return NULL;
}

static int browser_name_start(const struct http_request *r, struct http_stream *stream)
{
    uint64_t size = http_query_number(r->query, "size");
    int64_t mtime = (int64_t)http_query_number(r->query, "mtime");
    struct browser_name_job *j;
    pthread_attr_t attr;
    pthread_t thread;

    if (size < PKG_MIN_BYTES) return error_json(stream, 400, "bad_pkg");
    pthread_mutex_lock(&g_browser_lock);
    if (g_browser_starting || g_browser_stream || g_name_state == 1) {
        pthread_mutex_unlock(&g_browser_lock);
        return error_json(stream, 409, "job_running");
    }
    g_browser_starting = 1;
    g_name_state = 1;
    free(g_name_json);
    g_name_json = NULL;
    pthread_mutex_unlock(&g_browser_lock);
    j = calloc(1, sizeof *j);
    if (!j) {
        pthread_mutex_lock(&g_browser_lock);
        g_browser_starting = 0;
        g_name_state = 0;
        pthread_mutex_unlock(&g_browser_lock);
        return error_json(stream, 503, "no_memory");
    }
    j->size = size;
    j->mtime = mtime;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 512 * 1024);
    if (pthread_create(&thread, &attr, browser_name_thread, j) != 0) {
        pthread_attr_destroy(&attr);
        free(j);
        pthread_mutex_lock(&g_browser_lock);
        g_browser_starting = 0;
        g_name_state = 0;
        pthread_mutex_unlock(&g_browser_lock);
        return error_json(stream, 503, "no_thread");
    }
    pthread_attr_destroy(&attr);
    pthread_detach(thread);
    return http_respond(stream, 200, "application/json", "{\"probing\":true}");
}

static int browser_name_result(struct http_stream *stream)
{
    char *json = NULL;
    int state, rc;

    pthread_mutex_lock(&g_browser_lock);
    state = g_name_state;
    if (state == 2 && g_name_json) json = strdup(g_name_json);
    pthread_mutex_unlock(&g_browser_lock);
    if (state == 0) return http_respond(stream, 200, "application/json", "{\"idle\":true}");
    if (state == 1) return http_respond(stream, 200, "application/json", "{\"probing\":true}");
    if (!json) return error_json(stream, 503, "no_memory");
    rc = http_respond(stream, 200, "application/json", json);
    free(json);
    return rc;
}

int pkg_install_route(const struct http_request *r, struct http_stream *stream)
{
    const char *path = r->path;
    int post = !strcmp(r->method, "POST");

    if (strncmp(path, "/pkg/browser/", 13)) return HTTP_NOT_MINE;
    path += 13;
    if (post && !strcmp(path, "start")) return browser_start(r, stream);
    if (post && !strcmp(path, "name")) return browser_name_start(r, stream);
    if (!post && !strcmp(path, "name")) return browser_name_result(stream);
    if (post && !strcmp(path, "resume")) return browser_resume(stream);
    if (!post && !strcmp(path, "status")) return browser_status(stream);
    if (!post && !strcmp(path, "need")) return browser_need(stream);
    if (post && !strcmp(path, "chunk")) return browser_chunk(r, stream);
    return HTTP_NOT_MINE;
}
