/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Follows ps5upload's payload/src/register.c: the staging layout, the appmeta
 * copy list, the nullfs rules, mount.lnk, InstallTitleDir with FW 13.x's
 * InstallAll fallback, 0x80990002 as success, UnInstall spelling and rollback. */
#include "apps.h"
#include "files.h"
#include "install_guard.h"
#include "log.h"
#include "mgmt.h"
#include "sony.h"

#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>

#ifndef MGMT_TESTING
#include <ps5/kernel.h>
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#define MAXP 768
#define MAX_TITLES 2000
#define APPINST_ALREADY 0x80990002u
#define SHELLCORE_AUTHID 0x3800000000000010ULL
#define APPS_STORE APP_DIR "/apps.txt"

typedef int (*init_fn)(void);
typedef int (*install_dir_fn)(const char *, const char *, int);
typedef int (*install_all_fn)(void *);
typedef int (*uninstall_fn)(const char *, void *, void *);

struct title_row {
    char id[10];
    char name[256];
    char source[512];
    int registered, system, image;
};

static pthread_mutex_t g_apps_lock = PTHREAD_MUTEX_INITIALIZER;

#ifdef MGMT_TESTING
int sony_test_mount_nullfs(const char *target, const char *source);
int sony_test_unmount(const char *target);
int sony_test_mount_type(const char *target, char *type, size_t capacity);
int sony_test_install(const char *id, int all, uint32_t *rc);
int sony_test_uninstall(const char *id, uint32_t *rc);
#endif

int apps_valid_title(const char *id)
{
    int i;

    if (!id || strlen(id) != 9) return 0;
    for (i = 0; i < 4; i++) if (id[i] < 'A' || id[i] > 'Z') return 0;
    for (i = 4; i < 9; i++) if (id[i] < '0' || id[i] > '9') return 0;
    return 1;
}

int apps_system_title(const char *id)
{
    return !strncmp(id, "NPXS", 4) || !strcmp(id, APPS_TITLE_ID_TILE);
}

static void xpath(char *out, size_t cap, const char *fmt, const char *id)
{
    char logical[MAXP];

    snprintf(logical, sizeof logical, fmt, id);
    mgmt_real_path(logical, out, cap);
}

static int make_parents_real(const char *dir)
{
    char path[MAXP];
    size_t i, length = strlen(dir);

    if (length >= sizeof path) return -1;
    memcpy(path, dir, length + 1);
    for (i = 1; i <= length; i++) {
        if (path[i] != '/' && path[i]) continue;
        path[i] = 0;
        if (mkdir(path, 0777) != 0 && errno != EEXIST) return -1;
        path[i] = i < length ? '/' : 0;
    }
    return 0;
}

static int make_console_parents(const char *logical)
{
    char real[MAXP];

    return make_parents_real(mgmt_real_path(logical, real, sizeof real));
}

static int copy_file_bytes(const char *src, const char *dst)
{
    char tmp[MAXP + 16], buf[16384];
    struct stat st;
    int in, out, ok = 0;
    ssize_t n;

    in = open(src, O_RDONLY);
    if (in < 0) return -1;
    if (fstat(in, &st) != 0) {
        close(in);
        return -1;
    }
    snprintf(tmp, sizeof tmp, "%s.tmp~", dst);
    out = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, st.st_mode & 0777);
    if (out < 0) {
        close(in);
        return -1;
    }
    while ((n = read(in, buf, sizeof buf)) > 0 || (n < 0 && errno == EINTR)) {
        ssize_t at = 0;

        if (n < 0) continue;
        while (at < n) {
            ssize_t w = write(out, buf + at, (size_t)(n - at));

            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) {
                ok = -1;
                break;
            }
            at += w;
        }
        if (ok) break;
    }
    if (n < 0) ok = -1;
    close(in);
    if (close(out) != 0) ok = -1;
    if (!ok && rename(tmp, dst) != 0) ok = -1;
    if (ok) unlink(tmp);
    return ok;
}

static int copy_dir(const char *src, const char *dst, int depth)
{
    struct dirent *e;
    DIR *d;
    int rc = 0;

    if (depth > 8) return -1;
    d = opendir(src);
    if (!d) return -1;
    if (make_parents_real(dst) != 0) {
        closedir(d);
        return -1;
    }
    while (!rc && (e = readdir(d)) != NULL) {
        char sp[MAXP], dp[MAXP];
        struct stat st;

        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (snprintf(sp, sizeof sp, "%s/%s", src, e->d_name) >= (int)sizeof sp ||
            snprintf(dp, sizeof dp, "%s/%s", dst, e->d_name) >= (int)sizeof dp) {
            rc = -1;
            break;
        }
        if (lstat(sp, &st) != 0) {
            rc = -1;
            break;
        }
        if (S_ISDIR(st.st_mode)) rc = copy_dir(sp, dp, depth + 1);
        else if (S_ISREG(st.st_mode)) rc = copy_file_bytes(sp, dp);
    }
    closedir(d);
    return rc;
}

void apps_remove_tree(const char *path, int depth)
{
    struct stat st;
    struct dirent *e;
    DIR *d;

    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        unlink(path);
        return;
    }
    if (depth > 8) return;
    d = opendir(path);
    if (!d) return;
    while ((e = readdir(d)) != NULL) {
        char child[MAXP];
        int n;

        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        n = snprintf(child, sizeof child, "%s/%s", path, e->d_name);
        if (n < 0 || (size_t)n >= sizeof child) continue;
        apps_remove_tree(child, depth + 1);
    }
    closedir(d);
    rmdir(path);
}

static int appmeta_file(const char *name)
{
    const char *ext = strrchr(name, '.');

    if (!strcasecmp(name, "param.json") || !strcasecmp(name, "param.sfo")) return 1;
    if (!ext) return 0;
    return !strcasecmp(ext, ".png") || !strcasecmp(ext, ".dds") || !strcasecmp(ext, ".at9");
}

int apps_stage(const char *source_real, const char *id)
{
    char user_app[MAXP], user_sce[MAXP], meta[MAXP], src_sce[MAXP], icon_src[MAXP], icon_dst[MAXP];
    struct dirent *e;
    DIR *d;
    int rc = 0;

    xpath(user_app, sizeof user_app, "/user/app/%s", id);
    snprintf(user_sce, sizeof user_sce, "%s/sce_sys", user_app);
    xpath(meta, sizeof meta, "/user/appmeta/%s", id);
    snprintf(src_sce, sizeof src_sce, "%s/sce_sys", source_real);
    if (make_parents_real(user_app) != 0 || copy_dir(src_sce, user_sce, 0) != 0 || make_parents_real(meta) != 0) return -1;
    snprintf(icon_src, sizeof icon_src, "%s/icon0.png", src_sce);
    snprintf(icon_dst, sizeof icon_dst, "%s/icon0.png", user_app);
    if (access(icon_src, F_OK) == 0) (void)copy_file_bytes(icon_src, icon_dst);
    d = opendir(src_sce);
    if (!d) return -1;
    while (!rc && (e = readdir(d)) != NULL) {
        char sp[MAXP], dp[MAXP];
        struct stat st;

        if (!appmeta_file(e->d_name)) continue;
        snprintf(sp, sizeof sp, "%s/%s", src_sce, e->d_name);
        snprintf(dp, sizeof dp, "%s/%s", meta, e->d_name);
        if (lstat(sp, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        rc = copy_file_bytes(sp, dp);
    }
    closedir(d);
    return rc;
}

#ifndef MGMT_TESTING
static int mount_type(const char *target, char *type, size_t capacity)
{
    struct statfs fs;

    if (statfs(target, &fs) != 0) return errno == ENOENT ? 0 : -1;
    if (strcmp(fs.f_mntonname, target)) return 0;
    snprintf(type, capacity, "%s", fs.f_fstypename);
    return 1;
}

static int remount_system_ex(void)
{
    struct statfs fs;
    char fstype[] = "fstype", fspath[] = "fspath", from[] = "from", at[] = "/system_ex";
    struct iovec iov[6];

    if (statfs(at, &fs) != 0 || strcmp(fs.f_mntonname, at)) return -1;
    iov[0] = (struct iovec){fstype, sizeof fstype};
    iov[1] = (struct iovec){fs.f_fstypename, strlen(fs.f_fstypename) + 1};
    iov[2] = (struct iovec){fspath, sizeof fspath};
    iov[3] = (struct iovec){at, sizeof at};
    iov[4] = (struct iovec){from, sizeof from};
    iov[5] = (struct iovec){fs.f_mntfromname, strlen(fs.f_mntfromname) + 1};
    return nmount(iov, 6, MNT_UPDATE);
}

static int do_mount_nullfs(const char *target, const char *source)
{
    char fstype_key[] = "fstype", nullfs[] = "nullfs", from_key[] = "from", fspath_key[] = "fspath";
    struct iovec iov[6];

    iov[0] = (struct iovec){fstype_key, sizeof fstype_key};
    iov[1] = (struct iovec){nullfs, sizeof nullfs};
    iov[2] = (struct iovec){from_key, sizeof from_key};
    iov[3] = (struct iovec){(void *)source, strlen(source) + 1};
    iov[4] = (struct iovec){fspath_key, sizeof fspath_key};
    iov[5] = (struct iovec){(void *)target, strlen(target) + 1};
    return nmount(iov, 6, 0);
}

static int do_unmount(const char *target)
{
    return unmount(target, 0) == 0 || unmount(target, MNT_FORCE) == 0 ? 0 : -1;
}
#else
static int mount_type(const char *target, char *type, size_t capacity)
{
    return sony_test_mount_type(target, type, capacity);
}
static int remount_system_ex(void)
{
    return 0;
}
static int do_mount_nullfs(const char *target, const char *source)
{
    return sony_test_mount_nullfs(target, source);
}
static int do_unmount(const char *target)
{
    return sony_test_unmount(target);
}
#endif

int apps_bind(const char *id, const char *source_real, const char **err)
{
    char target[MAXP], type[64] = "";
    int mounted, made;

    xpath(target, sizeof target, "/system_ex/app/%s", id);
    if (make_console_parents("/system_ex/app") != 0 && errno != EROFS) {
        *err = "mkdir_app";
        return -1;
    }
    made = mkdir(target, 0755);
    if (made != 0 && errno == EROFS && remount_system_ex() == 0) made = mkdir(target, 0755);
    if (made != 0 && errno != EEXIST) {
        *err = "mkdir_target";
        return -1;
    }
    mounted = mount_type(target, type, sizeof type);
    if (mounted < 0) {
        *err = "mount_state";
        return -1;
    }
    if (mounted > 0) {
        if (strcmp(type, "nullfs")) {
            *err = "mounted";
            return -2;
        }
        if (do_unmount(target) != 0) {
            *err = "unbind";
            return -1;
        }
    }
    if (do_mount_nullfs(target, source_real) != 0) {
        *err = "nmount";
        return -1;
    }
    if (err) *err = NULL;
    return 0;
}

int apps_unbind(const char *id)
{
    char target[MAXP], type[64] = "";
    int mounted;

    xpath(target, sizeof target, "/system_ex/app/%s", id);
    mounted = mount_type(target, type, sizeof type);
    if (mounted <= 0) return 0;
    if (strcmp(type, "nullfs")) return 0;
    return do_unmount(target);
}

int apps_install(const char *id, uint32_t *rc)
{
#ifndef MGMT_TESTING
    init_fn initialize = (init_fn)sony_sym(NULL, "sceAppInstUtilInitialize");
#endif
    install_dir_fn install_dir = (install_dir_fn)sony_sym(NULL, "sceAppInstUtilAppInstallTitleDir");
    install_all_fn install_all = (install_all_fn)sony_sym(NULL, "sceAppInstUtilAppInstallAll");
    int result;

#ifdef MGMT_TESTING
    if (!install_dir && install_all) result = sony_test_install(id, 1, rc);
    else if (install_dir) result = sony_test_install(id, 0, rc);
    else {
        *rc = 0;
        return -1;
    }
    return result;
#else
    if (!install_dir && !install_all) {
        *rc = 0;
        return -1;
    }
    sony_lock();
    if (initialize) (void)initialize();
    result = install_dir ? install_dir(id, "/user/app/", 0) : install_all(NULL);
    usleep(SONY_POST_SLEEP_US);
    sony_unlock();
    *rc = (uint32_t)result;
    return result == 0 || (uint32_t)result == APPINST_ALREADY ? 0 : -1;
#endif
}

int apps_uninstall(const char *id, uint32_t *rc)
{
#ifndef MGMT_TESTING
    init_fn initialize = (init_fn)sony_sym(NULL, "sceAppInstUtilInitialize");
    uninstall_fn remove_title = (uninstall_fn)sony_sym(NULL, "sceAppInstUtilAppUnInstall");
    pid_t pid = getpid();
    uint64_t saved;
    int result, attempt;

    if (!remove_title) {
        *rc = 0;
        return -2;
    }
    /* Sony's uninstall requires the ShellCore authid for the call only; keeping
     * it afterwards can black-screen the console. */
    sony_lock();
    if (initialize) (void)initialize();
    saved = kernel_get_ucred_authid(pid);
    if (saved) kernel_set_ucred_authid(pid, SHELLCORE_AUTHID);
    result = remove_title(id, NULL, NULL);
    if (saved)
        for (attempt = 0; attempt < 3 && kernel_get_ucred_authid(pid) != saved; attempt++)
            kernel_set_ucred_authid(pid, saved);
    usleep(SONY_POST_SLEEP_US);
    sony_unlock();
    *rc = (uint32_t)result;
    return result == 0 ? 0 : -1;
#else
    return sony_test_uninstall(id, rc);
#endif
}

/* ---- title metadata -------------------------------------------------------- */

static int parse_hex4(const char *p, uint32_t *out)
{
    uint32_t v = 0;
    int i;

    for (i = 0; i < 4; i++) {
        unsigned char h = (unsigned char)p[i];

        if (!isxdigit(h)) return -1;
        v = (v << 4) | (uint32_t)(h <= '9' ? h - '0' : (h & 0x5f) - 'A' + 10);
    }
    *out = v;
    return 0;
}

static int utf8_append(char *out, size_t cap, size_t *used, uint32_t cp)
{
    unsigned char seq[4];
    size_t len;

    if (cp < 0x80u) {
        seq[0] = (unsigned char)cp;
        len = 1;
    } else if (cp < 0x800u) {
        seq[0] = (unsigned char)(0xC0u | (cp >> 6));
        seq[1] = (unsigned char)(0x80u | (cp & 0x3Fu));
        len = 2;
    } else if (cp < 0x10000u) {
        seq[0] = (unsigned char)(0xE0u | (cp >> 12));
        seq[1] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
        seq[2] = (unsigned char)(0x80u | (cp & 0x3Fu));
        len = 3;
    } else if (cp <= 0x10FFFFu) {
        seq[0] = (unsigned char)(0xF0u | (cp >> 18));
        seq[1] = (unsigned char)(0x80u | ((cp >> 12) & 0x3Fu));
        seq[2] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
        seq[3] = (unsigned char)(0x80u | (cp & 0x3Fu));
        len = 4;
    } else {
        seq[0] = '?';
        len = 1;
    }
    if (*used + len >= cap) return -1;
    memcpy(out + *used, seq, len);
    *used += len;
    return 0;
}

static int json_string_at(const char *p, char *out, size_t cap)
{
    size_t used = 0;

    while (*p && isspace((unsigned char)*p)) p++;
    if (*p != '"') return -1;
    p++;
    while (*p && *p != '"') {
        unsigned char c = (unsigned char)*p++;

        if (c == '\\') {
            c = (unsigned char)*p++;
            if (!c) return -1;
            if (c == 'u') {
                uint32_t cp = 0;

                if (parse_hex4(p, &cp) != 0) return -1;
                p += 4;
                if (cp >= 0xD800u && cp <= 0xDBFFu && p[0] == '\\' && p[1] == 'u') {
                    uint32_t low = 0;

                    if (parse_hex4(p + 2, &low) == 0 && low >= 0xDC00u && low <= 0xDFFFu) {
                        cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                        p += 6;
                    }
                }
                if (utf8_append(out, cap, &used, cp) != 0) return -1;
                continue;
            }
            if (c == 'n') c = '\n';
            else if (c == 'r') c = '\r';
            else if (c == 't') c = '\t';
            else if (c == 'b') c = '\b';
            else if (c == 'f') c = '\f';
        }
        if (used + 1 >= cap) return -1;
        out[used++] = (char)c;
    }
    if (*p != '"') return -1;
    out[used] = 0;
    return 0;
}

static const char *json_find_key_in_obj(const char *p, const char *key, int any_depth)
{
    size_t klen = strlen(key);
    int depth = 0, started = 0;

    if (!p) return NULL;
    if (!any_depth) {
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '{') {
            depth = 1;
            started = 1;
            p++;
        }
    }
    while (*p) {
        if (*p == '"') {
            const char *start = ++p;
            size_t slen;

            while (*p && *p != '"') {
                if (*p == '\\' && p[1]) p += 2;
                else p++;
            }
            if (*p != '"') return NULL;
            slen = (size_t)(p - start);
            p++;
            if (any_depth || !started || depth == 1) {
                const char *q = p;

                while (*q && isspace((unsigned char)*q)) q++;
                if (*q == ':' && slen == klen && memcmp(start, key, klen) == 0) return q + 1;
            }
            continue;
        }
        if (started) {
            if (*p == '{') depth++;
            else if (*p == '}' && --depth <= 0) return NULL;
        }
        p++;
    }
    return NULL;
}

static int json_field_from(const char *json, const char *key, char *out, size_t cap)
{
    const char *p = json_find_key_in_obj(json, key, 0);

    if (!p) return -1;
    return json_string_at(p, out, cap);
}

static char *read_text_file(const char *path, size_t max)
{
    struct stat st;
    FILE *f;
    char *buf;
    size_t n;

    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || (uint64_t)st.st_size > max) return NULL;
    f = fopen(path, "rb");
    if (!f) return NULL;
    buf = malloc((size_t)st.st_size + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    n = fread(buf, 1, (size_t)st.st_size, f);
    fclose(f);
    if (n != (size_t)st.st_size) {
        free(buf);
        return NULL;
    }
    buf[n] = 0;
    return buf;
}

static int parse_param_json(const char *path, char *id, size_t idcap, char *name, size_t namecap)
{
    char *buf = read_text_file(path, 1024 * 1024);
    const char *localized, *section;
    char lang[32] = "";

    if (!buf) return -1;
    if (json_field_from(buf, "titleId", id, idcap) != 0 && json_field_from(buf, "title_id", id, idcap) != 0) {
        free(buf);
        return -1;
    }
    name[0] = 0;
    localized = json_find_key_in_obj(buf, "localizedParameters", 0);
    (void)json_field_from(localized ? localized : buf, "defaultLanguage", lang, sizeof lang);
    if (localized && lang[0]) {
        section = json_find_key_in_obj(localized, lang, 0);
        if (section) (void)json_field_from(section, "titleName", name, namecap);
    }
    if (!name[0] && localized) {
        section = json_find_key_in_obj(localized, "en-US", 0);
        if (section) (void)json_field_from(section, "titleName", name, namecap);
    }
    if (!name[0]) {
        section = json_find_key_in_obj(localized ? localized : buf, "titleName", 1);
        if (section) (void)json_string_at(section, name, namecap);
    }
    free(buf);
    if (!name[0]) snprintf(name, namecap, "%s", id);
    return 0;
}

static uint32_t le32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int parse_param_sfo(const char *path, char *id, size_t idcap, char *name, size_t namecap)
{
    struct stat st;
    FILE *f;
    unsigned char *buf;
    uint32_t keys, data, entries, i;

    if (stat(path, &st) != 0 || st.st_size < 20 || st.st_size > 1024 * 1024) return -1;
    f = fopen(path, "rb");
    if (!f) return -1;
    buf = malloc((size_t)st.st_size + 1);
    if (!buf || fread(buf, 1, (size_t)st.st_size, f) != (size_t)st.st_size) {
        free(buf);
        fclose(f);
        return -1;
    }
    buf[st.st_size] = 0;
    fclose(f);
    if (memcmp(buf, "\0PSF", 4)) {
        free(buf);
        return -1;
    }
    keys = le32(buf + 8);
    data = le32(buf + 12);
    entries = le32(buf + 16);
    id[0] = name[0] = 0;
    if (keys >= (uint32_t)st.st_size || data >= (uint32_t)st.st_size || !entries || entries > 1000) {
        free(buf);
        return -1;
    }
    for (i = 0; i < entries; i++) {
        uint32_t eo = 20 + i * 16, ko, len, off;
        const char *key, *val;

        if ((uint64_t)eo + 16 > (uint64_t)st.st_size) break;
        ko = (uint32_t)buf[eo] | ((uint32_t)buf[eo + 1] << 8);
        len = le32(buf + eo + 4);
        off = le32(buf + eo + 12);
        if ((uint64_t)keys + ko >= (uint64_t)st.st_size || (uint64_t)data + off + len > (uint64_t)st.st_size) continue;
        key = (const char *)buf + keys + ko;
        val = (const char *)buf + data + off;
        if (!strcmp(key, "TITLE_ID") || !strcmp(key, "TITLE")) {
            char *dst = !strcmp(key, "TITLE_ID") ? id : name;
            size_t cap = !strcmp(key, "TITLE_ID") ? idcap : namecap, n = len;

            if (n >= cap) n = cap - 1;
            memcpy(dst, val, n);
            dst[n] = 0;
            while (n && !dst[n - 1]) dst[--n] = 0;
        }
    }
    free(buf);
    if (!id[0]) return -1;
    if (!name[0]) snprintf(name, namecap, "%s", id);
    return 0;
}

static int read_metadata_dir(const char *dir, char *id, size_t idcap, char *name, size_t namecap)
{
    char path[MAXP];

    snprintf(path, sizeof path, "%s/param.json", dir);
    if (parse_param_json(path, id, idcap, name, namecap) == 0) return 0;
    snprintf(path, sizeof path, "%s/param.sfo", dir);
    return parse_param_sfo(path, id, idcap, name, namecap);
}

int apps_title_name(const char *id, const char *source, char *out, size_t capacity)
{
    char meta[MAXP], dir[MAXP], tid[16], name[256];

    xpath(meta, sizeof meta, "/user/appmeta/%s", id);
    if (read_metadata_dir(meta, tid, sizeof tid, name, sizeof name) == 0) {
        snprintf(out, capacity, "%s", name);
        return 0;
    }
    if (source && source[0]) {
        mgmt_real_path(source, dir, sizeof dir);
        snprintf(dir + strlen(dir), sizeof dir - strlen(dir), "/sce_sys");
        if (read_metadata_dir(dir, tid, sizeof tid, name, sizeof name) == 0) {
            snprintf(out, capacity, "%s", name);
            return 0;
        }
    }
    snprintf(out, capacity, "%s", id);
    return 0;
}

/* ---- listing --------------------------------------------------------------- */

static int row_find(struct title_row *rows, int count, const char *id)
{
    int i;

    for (i = 0; i < count; i++)
        if (!strcmp(rows[i].id, id)) return i;
    return -1;
}

static void read_link(const char *path, char *out, size_t cap)
{
    int fd = open(path, O_RDONLY);
    ssize_t n;

    out[0] = 0;
    if (fd < 0) return;
    n = read(fd, out, cap - 1);
    close(fd);
    if (n < 0) n = 0;
    out[n] = 0;
    out[strcspn(out, "\r\n")] = 0;
    n = (ssize_t)strlen(out);
    while (n > 0 && (out[n - 1] == ' ' || out[n - 1] == '\t')) out[--n] = 0;
    if (out[0] != '/') out[0] = 0;
}

static int scan_titles(struct title_row *rows, int *incomplete)
{
    char root[MAXP];
    struct dirent *e;
    DIR *d;
    int count = 0;

    mgmt_real_path("/user/appmeta", root, sizeof root);
    d = opendir(root);
    if (!d && errno != ENOENT) *incomplete = 1;
    if (d) {
        while ((e = readdir(d)) != NULL) {
            struct title_row *r;
            char link[MAXP];

            if (!apps_valid_title(e->d_name) || !strcmp(e->d_name, APPS_TITLE_ID_TILE)) continue;
            if (count >= MAX_TITLES) {
                *incomplete = 1;
                break;
            }
            r = rows + count++;
            memset(r, 0, sizeof *r);
            snprintf(r->id, sizeof r->id, "%s", e->d_name);
            r->system = !strncmp(r->id, "NPXS", 4);
            snprintf(link, sizeof link, "/user/app/%s/mount.lnk", r->id);
            {
                char real[MAXP];

                read_link(mgmt_real_path(link, real, sizeof real), r->source, sizeof r->source);
            }
            r->registered = r->source[0] != 0;
            r->image = !strncmp(r->source, "/mnt/shadowmnt/", 15);
            apps_title_name(r->id, r->source, r->name, sizeof r->name);
        }
        closedir(d);
    }
    mgmt_real_path("/user/app", root, sizeof root);
    d = opendir(root);
    if (!d && errno != ENOENT) *incomplete = 1;
    if (d) {
        while ((e = readdir(d)) != NULL) {
            char link[MAXP], real[MAXP], source[512];

            if (!apps_valid_title(e->d_name) || !strcmp(e->d_name, APPS_TITLE_ID_TILE) || row_find(rows, count, e->d_name) >= 0) continue;
            snprintf(link, sizeof link, "%s/%s/mount.lnk", root, e->d_name);
            read_link(link, source, sizeof source);
            if (!source[0]) continue;
            if (count >= MAX_TITLES) {
                *incomplete = 1;
                break;
            }
            memset(rows + count, 0, sizeof rows[count]);
            snprintf(rows[count].id, sizeof rows[count].id, "%s", e->d_name);
            snprintf(rows[count].source, sizeof rows[count].source, "%s", source);
            rows[count].registered = 1;
            rows[count].system = !strncmp(rows[count].id, "NPXS", 4);
            rows[count].image = !strncmp(source, "/mnt/shadowmnt/", 15);
            apps_title_name(rows[count].id, source, rows[count].name, sizeof rows[count].name);
            (void)real;
            count++;
        }
        closedir(d);
    }
    return count;
}

static void add_app_dirs(struct jbuf *j)
{
    static const char *const roots[] = {"/user/app", "/mnt/ext0/user/app", "/mnt/ext1/user/app"};
    char seen[MAX_TITLES][10];
    int used = 0, first = 1;
    size_t q;

    jb_add(j, "\"app_dirs\":[");
    for (q = 0; q < sizeof roots / sizeof roots[0]; q++) {
        char root[MAXP];
        struct dirent *e;
        DIR *d;

        mgmt_real_path(roots[q], root, sizeof root);
        d = opendir(root);
        if (!d) continue;
        while ((e = readdir(d)) != NULL) {
            int i, duplicate = 0;

            if (!apps_valid_title(e->d_name) || !strcmp(e->d_name, APPS_TITLE_ID_TILE)) continue;
            for (i = 0; i < used; i++) duplicate |= !strcmp(seen[i], e->d_name);
            if (duplicate || used >= MAX_TITLES) continue;
            snprintf(seen[used++], sizeof seen[0], "%s", e->d_name);
            jb_add(j, first ? "" : ",");
            jb_string(j, e->d_name);
            first = 0;
        }
        closedir(d);
    }
    jb_add(j, "]");
}

static int list_apps(struct http_stream *stream)
{
    struct title_row *rows = calloc(MAX_TITLES, sizeof *rows);
    struct jbuf j;
    int i, count, incomplete = 0;

    if (!rows) return mgmt_error(stream, 500, "failed", "no_memory");
    count = scan_titles(rows, &incomplete);
    jb_init(&j);
    jb_add(&j, "{\"titles\":[");
    for (i = 0; i < count; i++) {
        if (i) jb_add(&j, ",");
        jb_add(&j, "{\"title_id\":");
        jb_string(&j, rows[i].id);
        jb_add(&j, ",\"title_name\":");
        jb_string(&j, rows[i].name);
        jb_add(&j, ",\"origin\":");
        jb_string(&j, rows[i].registered ? "registered" : "pkg");
        jb_add(&j, ",\"source\":");
        jb_string(&j, rows[i].source);
        jb_addf(&j, ",\"image_backed\":%s,\"system\":%s}", rows[i].image ? "true" : "false", rows[i].system ? "true" : "false");
    }
    jb_add(&j, "],");
    add_app_dirs(&j);
    jb_addf(&j, ",\"incomplete\":%s}", incomplete ? "true" : "false");
    free(rows);
    if (j.failed) {
        jb_free(&j);
        return mgmt_error(stream, 500, "failed", "no_memory");
    }
    i = http_respond(stream, 200, "application/json", j.data ? j.data : "{}");
    jb_free(&j);
    return i;
}

/* ---- install guard (ps5upload #884) ------------------------------------------ */

#define GUARD_MAX_VOLUMES 16

/* Whether the console's own installer has `id` installed on any storage: an app.pkg
 * on the internal drive, M.2, USB extended storage or another /mnt/ext<N> from the
 * mount table. Checked before anything is written; a guarded title is never staged,
 * unbound or tree-removed (see install_guard.h). */
int apps_install_guard(const char *id, install_guard_hit_t *hit)
{
    install_guard_hit_t local;
    char vols[GUARD_MAX_VOLUMES][32];
    const char *extra[GUARD_MAX_VOLUMES];
    struct statfs *mnts = NULL;
    const char *prefix = "";
    int nextra = 0, count, i;

    if (!hit) hit = &local;
#ifdef MGMT_TESTING
    if (mgmt_test_root) prefix = mgmt_test_root;
#endif
    count = getmntinfo(&mnts, MNT_NOWAIT);
    for (i = 0; i < count && nextra < GUARD_MAX_VOLUMES; i++) {
        if (!install_guard_is_ext_volume(mnts[i].f_mntonname) || strlen(mnts[i].f_mntonname) >= sizeof vols[0]) continue;
        snprintf(vols[nextra], sizeof vols[nextra], "%s", mnts[i].f_mntonname);
        extra[nextra] = vols[nextra];
        nextra++;
    }
    return install_guard_find_pkg(prefix, id, extra, nextra, hit);
}

/* ---- apps.txt ----------------------------------------------------------------- */

/* The whole apps.txt, dynamically sized (a long file must not be truncated: the
 * rewrite would silently drop the entries past the cut). NULL when missing. */
static char *store_read_all(const char *store)
{
    char *buf = NULL;
    size_t used = 0, cap = 0;
    FILE *f = fopen(store, "rb");

    if (!f) return NULL;
    for (;;) {
        size_t n;

        if (used + 4096 + 1 > cap) {
            char *grown;

            cap = cap ? cap * 2 : 8192;
            grown = realloc(buf, cap);
            if (!grown) {
                free(buf);
                fclose(f);
                return NULL;
            }
            buf = grown;
        }
        n = fread(buf + used, 1, cap - used - 1, f);
        if (!n) break;
        used += n;
    }
    fclose(f);
    if (!buf) buf = calloc(1, 1);
    else buf[used] = 0;
    return buf;
}

/* Rewrite apps.txt without the lines for `drop_id` (NULL drops nothing), appending
 * `append` when given. Written to a temp file and renamed, so a crash mid-write
 * cannot leave half a store. */
static int store_update(const char *store, const char *drop_id, const char *append)
{
    char tmp[MAXP + 16];
    char *old = store_read_all(store), *p;
    FILE *f;
    int bad = 0;

    snprintf(tmp, sizeof tmp, "%s.tmp~", store);
    make_console_parents(APP_DIR);
    f = fopen(tmp, "wb");
    if (!f) {
        free(old);
        return -1;
    }
    p = old;
    while (p && *p) {
        char *end = strchr(p, '\n');
        size_t len = end ? (size_t)(end - p) : strlen(p);

        if (!(drop_id && len >= 9 && !strncmp(p, drop_id, 9) && p[9] == '\t') && len) {
            if (fwrite(p, 1, len, f) != len || fputc('\n', f) == EOF) bad = 1;
        }
        p += len + (end ? 1 : 0);
    }
    if (!bad && append && fwrite(append, 1, strlen(append), f) != strlen(append)) bad = 1;
    if (fclose(f) != 0) bad = 1;
    free(old);
    if (bad || rename(tmp, store) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* ---- register / unregister -------------------------------------------------- */

static int no_symlinks(const char *path)
{
    char part[MAXP];
    size_t i, n = strlen(path);
    struct stat st;

    if (n >= sizeof part) return 0;
    memcpy(part, path, n + 1);
    for (i = 1; i <= n; i++) {
        if (part[i] != '/' && part[i]) continue;
        part[i] = 0;
        if (lstat(part, &st) != 0 || S_ISLNK(st.st_mode)) return 0;
        part[i] = i < n ? '/' : 0;
    }
    return 1;
}

struct reg_result {
    char id[10];
    char name[256];
    int used_nullfs;
};

static const char *register_folder(const char *logical, struct reg_result *out, uint32_t *sony_rc, char *guard_word)
{
    char source_real[MAXP], id[16], name[256], user_app[MAXP], meta[MAXP], store[MAXP], line[768], link[MAXP];
    const char *base, *err = NULL;
    struct stat st;
    int rc;

    *sony_rc = 0;
    guard_word[0] = 0;
    if (!files_path_allowed(logical) || logical[0] != '/') return "bad_path";
    mgmt_real_path(logical, source_real, sizeof source_real);
    if (!no_symlinks(source_real) || lstat(source_real, &st) != 0 || !S_ISDIR(st.st_mode)) return "bad_path";
    base = strrchr(logical, '/');
    base = base ? base + 1 : logical;
    if (!apps_valid_title(base)) return "not_game";
    if (apps_system_title(base)) return "system_title";
    snprintf(user_app, sizeof user_app, "%s/eboot.bin", source_real);
    if (access(user_app, F_OK) != 0) return "not_game";
    {
        char sce[MAXP];

        snprintf(sce, sizeof sce, "%s/sce_sys", source_real);
        if (read_metadata_dir(sce, id, sizeof id, name, sizeof name) != 0) return "not_game";
    }
    if (strcmp(id, base)) return "title_mismatch";
    if (apps_system_title(id)) return "system_title";
    {
        install_guard_hit_t hit;

        if (apps_install_guard(id, &hit)) {
            snprintf(guard_word, 16, "%s", install_guard_word(hit.where));
            return "installed";
        }
    }

    xpath(user_app, sizeof user_app, "/user/app/%s", id);
    xpath(meta, sizeof meta, "/user/appmeta/%s", id);
    (void)apps_unbind(id);
    apps_remove_tree(user_app, 0);
    apps_remove_tree(meta, 0);
    if (apps_stage(source_real, id) != 0) {
        apps_remove_tree(user_app, 0);
        apps_remove_tree(meta, 0);
        return "stage_failed";
    }
    rc = apps_bind(id, source_real, &err);
    if (rc != 0) {
        apps_remove_tree(user_app, 0);
        apps_remove_tree(meta, 0);
        return rc == -2 ? "mounted" : "nullfs_failed";
    }
    snprintf(link, sizeof link, "%s/mount.lnk", user_app);
    {
        int fd = open(link, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        char text[MAXP + 2];
        int len = snprintf(text, sizeof text, "%s\n", logical);

        int bad = fd < 0 || write(fd, text, (size_t)len) != len;
        if (fd >= 0 && close(fd) != 0) bad = 1;
        if (bad) {
            (void)apps_unbind(id);
            apps_remove_tree(user_app, 0);
            apps_remove_tree(meta, 0);
            return "stage_failed";
        }
    }
    if (apps_install(id, sony_rc) != 0) {
        char mount_dir[MAXP];

        (void)apps_unbind(id);
        xpath(mount_dir, sizeof mount_dir, "/system_ex/app/%s", id);
        rmdir(mount_dir);
        apps_remove_tree(user_app, 0);
        apps_remove_tree(meta, 0);
        return *sony_rc ? "install_refused" : "unavailable";
    }

    mgmt_real_path(APPS_STORE, store, sizeof store);
    snprintf(line, sizeof line, "%s\t%s\n", id, logical);
    if (store_update(store, id, line) != 0) return "stage_failed";
    snprintf(out->id, sizeof out->id, "%s", id);
    snprintf(out->name, sizeof out->name, "%s", name);
    out->used_nullfs = 1;
    return NULL;
}

static int register_route(const struct http_request *r, struct http_stream *stream)
{
    char path[512], detail[24], guard[16] = "";
    struct reg_result out;
    const char *err;
    uint32_t rc = 0;
    int result;

    memset(&out, 0, sizeof out);
    if (http_query_text(r->query, "path", path, sizeof path) != 0) return mgmt_error(stream, 400, "bad_path", "");
    pthread_mutex_lock(&g_apps_lock);
    err = register_folder(path, &out, &rc, guard);
    pthread_mutex_unlock(&g_apps_lock);
    if (!err) {
        struct jbuf j;

        jb_init(&j);
        jb_add(&j, "{\"title_id\":");
        jb_string(&j, out.id);
        jb_add(&j, ",\"title_name\":");
        jb_string(&j, out.name);
        jb_addf(&j, ",\"used_nullfs\":%s}", out.used_nullfs ? "true" : "false");
        result = (j.failed || !j.data) ? mgmt_error(stream, 500, "failed", "no_memory") : http_respond(stream, 200, "application/json", j.data);
        jb_free(&j);
        return result;
    }
    if (!strcmp(err, "installed")) return mgmt_error(stream, 409, "installed", guard);
    if (!strcmp(err, "mounted")) return mgmt_error(stream, 409, "mounted", "");
    if (!strcmp(err, "unavailable")) return mgmt_error(stream, 501, "unavailable", "");
    if (!strcmp(err, "install_refused")) {
        snprintf(detail, sizeof detail, "0x%08x", rc);
        return mgmt_error(stream, 502, "install_refused", detail);
    }
    if (!strcmp(err, "nullfs_failed") || !strcmp(err, "stage_failed")) return mgmt_error(stream, 502, err, "");
    return mgmt_error(stream, 400, err, "");
}

struct unreg_out {
    int refused;
    uint32_t rc;
    int present;
};

static const char *unregister_title(const char *id, int registration_only, struct unreg_out *out, char *guard_word)
{
    char user_app[MAXP], meta[MAXP], link[MAXP], store[MAXP];
    install_guard_hit_t hit;
    struct stat st;
    int registered, guarded, tries;
    uint32_t rc = 0;

    memset(out, 0, sizeof *out);
    guard_word[0] = 0;
    if (!apps_valid_title(id)) return "bad_request";
    if (apps_system_title(id)) return "system_title";
    xpath(user_app, sizeof user_app, "/user/app/%s", id);
    xpath(meta, sizeof meta, "/user/appmeta/%s", id);
    snprintf(link, sizeof link, "%s/mount.lnk", user_app);
    /* A title the console's own installer owns is always handled as a PKG title:
     * never unbound, never any tree removed, even when a mount.lnk is there. */
    guarded = apps_install_guard(id, &hit);
    if (guarded) snprintf(guard_word, 16, "%s", install_guard_word(hit.where));
    registered = !guarded && lstat(link, &st) == 0;
    if (guarded && registration_only) return "installed";
    if (registration_only && !registered) return "not_registered";
    if (registered) (void)apps_unbind(id);
    if (apps_uninstall(id, &rc) == -2) return "unavailable";
    if (rc != 0) {
        out->refused = 1;
        out->rc = rc;
        if (!registered) return "uninstall_refused";
    }
    if (registered) {
        apps_remove_tree(user_app, 0);
        apps_remove_tree(meta, 0);
        mgmt_real_path(APPS_STORE, store, sizeof store);
        (void)store_update(store, id, NULL);
    }
    for (tries = 0; tries < 20; tries++) {
        if (lstat(user_app, &st) != 0 && lstat(meta, &st) != 0) break;
        usleep(500000);
    }
    out->present = lstat(user_app, &st) == 0 || lstat(meta, &st) == 0;
    return NULL;
}

static int unregister_route(const struct http_request *r, struct http_stream *stream)
{
    char id[16], detail[24], guard[16] = "";
    struct unreg_out out;
    const char *err;

    if (http_query_text(r->query, "title_id", id, sizeof id) != 0) return mgmt_error(stream, 400, "bad_request", "");
    pthread_mutex_lock(&g_apps_lock);
    err = unregister_title(id, http_query_flag(r->query, "registration_only"), &out, guard);
    pthread_mutex_unlock(&g_apps_lock);
    if (!err) {
        struct jbuf j;
        int result;

        jb_init(&j);
        snprintf(detail, sizeof detail, "0x%08x", out.rc);
        jb_addf(&j, "{\"sony_uninstall_refused\":%s,\"sony_uninstall_rc\":", out.refused ? "true" : "false");
        jb_string(&j, out.refused ? detail : "");
        jb_addf(&j, ",\"still_present\":%s}", out.present ? "true" : "false");
        result = (j.failed || !j.data) ? mgmt_error(stream, 500, "failed", "no_memory") : http_respond(stream, 200, "application/json", j.data);
        jb_free(&j);
        return result;
    }
    if (!strcmp(err, "installed")) return mgmt_error(stream, 409, err, guard);
    if (!strcmp(err, "not_registered")) return mgmt_error(stream, 409, err, "");
    if (!strcmp(err, "unavailable")) return mgmt_error(stream, 501, err, "");
    if (!strcmp(err, "uninstall_refused")) {
        snprintf(detail, sizeof detail, "0x%08x", out.rc);
        return mgmt_error(stream, 502, err, detail);
    }
    return mgmt_error(stream, 400, err, "");
}

/* ---- startup remount --------------------------------------------------------- */

int apps_remount_once(void)
{
    char store[MAXP], *buf, *p;
    int lines = 0, mounted = 0, skipped = 0;

    /* The whole pass under the apps lock: it nullfs-binds and reads the mount
     * table (getmntinfo is not thread-safe) while register/unregister requests
     * may be doing the same. */
    pthread_mutex_lock(&g_apps_lock);
    mgmt_real_path(APPS_STORE, store, sizeof store);
    buf = store_read_all(store);
    if (!buf) {
        pthread_mutex_unlock(&g_apps_lock);
        return 0;
    }
    p = buf;
    while (*p) {
        char *end = strchr(p, '\n'), *tab;
        char id[10], source[512], real[MAXP], link[MAXP], target[MAXP], type[64] = "";
        size_t line_len = end ? (size_t)(end - p) : strlen(p);
        size_t copy_len = line_len < sizeof source ? line_len : sizeof source - 1;

        memcpy(source, p, copy_len);
        source[copy_len] = 0;
        tab = strchr(source, '\t');
        if (tab && (size_t)(tab - source) == 9) {
            memcpy(id, source, 9);
            id[9] = 0;
        } else id[0] = 0;
        if (id[0] && apps_valid_title(id) && !apps_system_title(id)) {
            lines++;
            memmove(source, tab + 1, strlen(tab + 1) + 1);
            xpath(link, sizeof link, "/user/app/%s/mount.lnk", id);
            mgmt_real_path(source, real, sizeof real);
            {
                char eboot[MAXP];

                snprintf(eboot, sizeof eboot, "%s/eboot.bin", real);
                xpath(target, sizeof target, "/system_ex/app/%s", id);
                if (access(link, F_OK) == 0 && access(eboot, F_OK) == 0 && !apps_install_guard(id, NULL) &&
                    mount_type(target, type, sizeof type) == 0) {
                    const char *err = NULL;

                    if (apps_bind(id, real, &err) == 0) mounted++;
                    else skipped++;
                } else skipped++;
            }
        }
        p += line_len + (end ? 1 : 0);
    }
    free(buf);
    pthread_mutex_unlock(&g_apps_lock);
    say("apps: startup remount %d of %d, %d skipped", mounted, lines, skipped);
    return mounted;
}

static void *remount_thread(void *unused)
{
    (void)unused;
    apps_remount_once();
    return NULL;
}

void apps_remount_start(void)
{
    pthread_attr_t attr;
    pthread_t thread;

    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 1024 * 1024);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&thread, &attr, remount_thread, NULL) == 0) say("apps: startup remount started");
    pthread_attr_destroy(&attr);
}

int apps_route(const struct http_request *r, struct http_stream *stream)
{
    if (!strcmp(r->path, "/mgmt/apps") && !strcmp(r->method, "GET")) return list_apps(stream);
    if (!strcmp(r->path, "/mgmt/apps/register") && !strcmp(r->method, "POST")) return register_route(r, stream);
    if (!strcmp(r->path, "/mgmt/apps/unregister") && !strcmp(r->method, "POST")) return unregister_route(r, stream);
    return HTTP_NOT_MINE;
}
