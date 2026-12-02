/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Offline account activation (ps5-payload-dev/offact, GPL-3.0) and NP sign-in
 * state inspection / backup / restore (following phantomptr/ps5upload's
 * payload/src/profile.c). All Sony calls serialize under sony_lock(). */
#include "profile.h"
#include "log.h"
#include "mgmt.h"
#include "sony.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PROFILE_SLOT_COUNT 16
#define PROFILE_NAME_FIELD 17
#define PROFILE_TYPE_FIELD 17
#define PROFILE_DEFAULT_FLAGS 0x1002
#define NP_STR_MAX 65
#define NP_FILE_MAX (64u * 1024u)
#define NP_AUTH_DAT_LEN 1200u
#define NP_CONFIG_DAT_MIN 8192u
#define NP_CONFIG_DAT_LEN 16384u
#define NP_TEMPLATE_DOB "1983-04-12"
#define NP_TEMPLATE_M_ACCT "c671869772769bf7c63617e7c1110e6acc48b4ff06af1eddcebf7372e6ffb7ed"
#define NP_BACKUP_DIR APP_DIR "/np-backup"

typedef int (*user_init_fn)(void *);
typedef int (*foreground_fn)(int *);
typedef int (*login_list_fn)(int *);
typedef int (*user_name_fn)(int32_t, char *, size_t);
typedef int (*sys_param_int_fn)(int32_t, int32_t *);
typedef int (*reg_get_int_fn)(uint32_t, int *);
typedef int (*reg_set_int_fn)(uint32_t, int);
typedef int (*reg_get_str_fn)(uint32_t, char *, int);
typedef int (*reg_set_str_fn)(uint32_t, const char *, size_t);
typedef int (*reg_get_bin_fn)(uint32_t, void *, size_t);
typedef int (*reg_set_bin_fn)(uint32_t, const void *, size_t);

struct prof_syms {
    user_init_fn user_init;
    foreground_fn foreground;
    login_list_fn login_list;
    user_name_fn user_name;
    sys_param_int_fn sys_param_int;
    reg_get_int_fn reg_get_int;
    reg_set_int_fn reg_set_int;
    reg_get_str_fn reg_get_str;
    reg_set_str_fn reg_set_str;
    reg_get_bin_fn reg_get_bin;
    reg_set_bin_fn reg_set_bin;
};

static uint32_t slot_key(int slot, uint32_t base, uint32_t fallback)
{
    if (slot < 1 || slot > PROFILE_SLOT_COUNT) return fallback;
    return (uint32_t)(slot - 1) * 65536u + base;
}

#define KEY_UID(s)   slot_key((s), 125829376u, 127140096u)
#define KEY_NAME(s)  slot_key((s), 125829632u, 127140352u)
#define KEY_ID(s)    slot_key((s), 125830400u, 127141120u)
#define KEY_FLAGS(s) slot_key((s), 125831168u, 127141888u)
#define KEY_TYPE(s)  slot_key((s), 125874183u, 127184903u)

/* Exact registry key set written by earthonion's np-fake-signin v1.4. */
struct np_key {
    uint32_t base;
    uint16_t width; /* 0 = int, else fixed string field size */
};

static const struct np_key NP_KEYS[] = {
    {125830656u, 65}, /* signin_id (e-mail) */
    {125874188u, 17}, /* NP_online_id */
    {125874183u, 17}, /* NP_env */
    {125874190u, 3},  /* NP_country_code */
    {125874191u, 6},  /* NP_language_code */
    {125874192u, 36}, /* NP_language_code_2 */
    {125874189u, 65}, /* NP_np_id */
    {125874193u, 11}, /* NP_date_of_birth */
    {125874195u, 65}, /* NP_m_account_id */
    {125830144u, 0},  /* auto_login */
    {125831424u, 0},  /* last_login_order */
    {125831168u, 0},  /* login_flag */
    {125832960u, 0},  /* user_status */
    {125874194u, 0},  /* NP_age */
    {125874185u, 0},  /* NP_sub_account */
    {125874186u, 0},  /* NP_offl_acct_adult */
    {125830912u, 0},  /* notification */
    {125831936u, 0},  /* friend_flag */
    {125832704u, 0},  /* created_version */
    {125882625u, 0},  /* config.dat 0xD4 */
    {125854723u, 0},  /* TOPMENU_notificatn_flag */
    {125833216u, 0},  /* notifi_behavior */
};
#define NP_KEY_COUNT (sizeof(NP_KEYS) / sizeof(NP_KEYS[0]))

static pthread_mutex_t g_profile_lock = PTHREAD_MUTEX_INITIALIZER;

static void resolve(struct prof_syms *s)
{
    memset(s, 0, sizeof *s);
    s->user_init = (user_init_fn)sony_sym("libSceUserService.sprx", "sceUserServiceInitialize");
    s->foreground = (foreground_fn)sony_sym("libSceUserService.sprx", "sceUserServiceGetForegroundUser");
    s->login_list = (login_list_fn)sony_sym("libSceUserService.sprx", "sceUserServiceGetLoginUserIdList");
    s->user_name = (user_name_fn)sony_sym("libSceUserService.sprx", "sceUserServiceGetUserName");
    s->sys_param_int = (sys_param_int_fn)sony_sym("libSceSystemService.sprx", "sceSystemServiceParamGetInt");
    s->reg_get_int = (reg_get_int_fn)sony_sym("libSceRegMgr.sprx", "sceRegMgrGetInt");
    s->reg_set_int = (reg_set_int_fn)sony_sym("libSceRegMgr.sprx", "sceRegMgrSetInt");
    s->reg_get_str = (reg_get_str_fn)sony_sym("libSceRegMgr.sprx", "sceRegMgrGetStr");
    s->reg_set_str = (reg_set_str_fn)sony_sym("libSceRegMgr.sprx", "sceRegMgrSetStr");
    s->reg_get_bin = (reg_get_bin_fn)sony_sym("libSceRegMgr.sprx", "sceRegMgrGetBin");
    s->reg_set_bin = (reg_set_bin_fn)sony_sym("libSceRegMgr.sprx", "sceRegMgrSetBin");
}

static void user_service_init_locked(const struct prof_syms *s)
{
    if (!s->user_init) return;
    {
        struct { uint32_t priority; } params = {0x2BCu};
        if (s->user_init(&params) != 0) (void)s->user_init(NULL);
    }
}

static void base64_8(const uint8_t in[8], char out[13])
{
    static const char tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, j = 0;

    while (i < 8) {
        size_t rem = 8 - i;
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)(rem > 1 ? in[i + 1] : 0) << 8) | (rem > 2 ? in[i + 2] : 0);

        out[j++] = tab[(v >> 18) & 63];
        out[j++] = tab[(v >> 12) & 63];
        out[j++] = rem > 1 ? tab[(v >> 6) & 63] : '=';
        out[j++] = rem > 2 ? tab[v & 63] : '=';
        i += 3;
    }
    out[j] = 0;
}

static void account_id_to_b64(uint64_t id, char out[13])
{
    uint8_t bytes[8];
    int i;

    if (!id) {
        out[0] = 0;
        return;
    }
    for (i = 0; i < 8; i++) bytes[i] = (uint8_t)((id >> (i * 8)) & 0xffu);
    base64_8(bytes, out);
}

/* Verbatim FNV-1a derivation from ps5-payload-dev/offact. */
static uint64_t profile_gen_id(const char *name)
{
    uint64_t h = 0x5EAF00D / 0xCA7F00D;

    if (name && *name) {
        while (*name) {
            h = 0x100000001B3ULL * (h ^ (uint8_t)*name);
            name++;
        }
    }
    return h ? h : 0x1122334455667788ULL;
}

static uint32_t np_slot_off(int slot)
{
    return (slot >= 1 && slot <= PROFILE_SLOT_COUNT) ? (uint32_t)(slot - 1) * 65536u : 0u;
}

static int parse_u32_query(const char *query, const char *key, uint32_t *out)
{
    char text[32];
    char *end = NULL;
    unsigned long v;

    if (http_query_text(query, key, text, sizeof text) != 0 || !text[0]) return 1;
    errno = 0;
    v = (text[0] == '0' && (text[1] == 'x' || text[1] == 'X'))
            ? strtoul(text + 2, &end, 16)
            : strtoul(text, &end, 10);
    if (errno || !end || *end || v > 0xffffffffUL) return -1;
    *out = (uint32_t)v;
    return 0;
}

static int parse_u64_query(const char *query, const char *key, uint64_t *out)
{
    char text[32];
    char *end = NULL;
    unsigned long long v;

    if (http_query_text(query, key, text, sizeof text) != 0 || !text[0]) return 1;
    errno = 0;
    v = (text[0] == '0' && (text[1] == 'x' || text[1] == 'X'))
            ? strtoull(text + 2, &end, 16)
            : strtoull(text, &end, 0);
    if (errno || !end || *end) return -1;
    *out = (uint64_t)v;
    return 0;
}

static int is_hex8(const char *name)
{
    int i;

    for (i = 0; i < 8; i++) {
        char c = name[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return 0;
    }
    return name[8] == 0;
}

static void read_username_dat(uint32_t uid, char *out, size_t cap)
{
    char logical[96], real[768];
    int fd;
    ssize_t n;

    out[0] = 0;
    snprintf(logical, sizeof logical, "/user/home/%08x/username.dat", uid);
    mgmt_real_path(logical, real, sizeof real);
    fd = open(real, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return;
    n = read(fd, out, cap - 1);
    close(fd);
    if (n > 0) out[n] = 0;
    else out[0] = 0;
}

/* Caller holds sony_lock(). */
static uint32_t resolve_uid_locked(const struct prof_syms *s, uint32_t requested)
{
    int fg = -1, ids[16], i;

    if (requested != 0) return requested;
    user_service_init_locked(s);
    if (s->foreground && s->foreground(&fg) == 0 && fg > 0) return (uint32_t)fg;
    if (s->login_list) {
        for (i = 0; i < 16; i++) ids[i] = -1;
        if (s->login_list(ids) == 0) {
            for (i = 0; i < 16; i++)
                if (ids[i] > 0) return (uint32_t)ids[i];
        }
    }
    /* Fallback: sole 8-hex directory under /user/home. */
    {
        char real[768];
        DIR *d;
        struct dirent *e;
        uint32_t sole = 0;
        int count = 0;

        mgmt_real_path("/user/home", real, sizeof real);
        d = opendir(real);
        if (d) {
            while ((e = readdir(d)) != NULL) {
                if (!is_hex8(e->d_name)) continue;
                sole = (uint32_t)strtoul(e->d_name, NULL, 16);
                count++;
            }
            closedir(d);
        }
        if (count == 1) return sole;
    }
    return 0;
}

static void np_file_real(uint32_t uid, int which, char *real, size_t cap)
{
    char logical[128];

    if (which == 0) snprintf(logical, sizeof logical, "/system_data/priv/home/%x/np/auth.dat", uid);
    else snprintf(logical, sizeof logical, "/system_data/priv/home/%x/config.dat", uid);
    mgmt_real_path(logical, real, cap);
}

static void np_backup_real(uint32_t uid, char *real, size_t cap)
{
    char logical[128];

    snprintf(logical, sizeof logical, "%s/0x%08X.txt", NP_BACKUP_DIR, uid);
    mgmt_real_path(logical, real, cap);
}

static void ensure_dir_real(const char *logical)
{
    char real[768];

    mgmt_real_path(logical, real, sizeof real);
    (void)mkdir(real, 0755);
}

static void hex_into(FILE *f, const uint8_t *p, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) fprintf(f, "%02x", p[i]);
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static long hex_decode(const char *s, uint8_t *out, size_t cap)
{
    size_t n = 0;

    while (s[0] && s[0] != '\n' && s[0] != '\r') {
        int hi = hex_nibble(s[0]);
        int lo = s[1] ? hex_nibble(s[1]) : -1;

        if (hi < 0 || lo < 0 || n >= cap) return -1;
        out[n++] = (uint8_t)((hi << 4) | lo);
        s += 2;
    }
    return (long)n;
}

static long read_whole_file(const char *real, uint8_t *buf, size_t cap)
{
    int fd = open(real, O_RDONLY | O_NOFOLLOW);
    long total = 0;

    if (fd < 0) return errno == ENOENT ? -1 : -2;
    for (;;) {
        ssize_t n = read(fd, buf + total, cap - (size_t)total);

        if (n < 0) {
            close(fd);
            return -2;
        }
        if (n == 0) break;
        total += n;
        if ((size_t)total == cap) {
            char extra;
            if (read(fd, &extra, 1) > 0) {
                close(fd);
                return -2;
            }
            break;
        }
    }
    close(fd);
    return total;
}

static int write_atomic(const char *real, const uint8_t *data, size_t len)
{
    char tmp[800];
    int fd;
    size_t off = 0;

    snprintf(tmp, sizeof tmp, "%s.tmp", real);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
    if (fd < 0) return -1;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            close(fd);
            unlink(tmp);
            return -1;
        }
        off += (size_t)w;
    }
    (void)fsync(fd);
    if (close(fd) != 0 || rename(tmp, real) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static int close_sync(FILE *f)
{
    int rc = 0;

    if (fflush(f) != 0) rc = -1;
    (void)fsync(fileno(f));
    if (fclose(f) != 0) rc = -1;
    return rc;
}

static int np_backup_exists(uint32_t uid, int *out_slot)
{
    char real[768], line[64];
    FILE *f;
    int slot = 0;

    if (out_slot) *out_slot = 0;
    np_backup_real(uid, real, sizeof real);
    f = fopen(real, "r");
    if (!f) return 0;
    while (fgets(line, (int)sizeof line, f)) {
        if (sscanf(line, "slot %d", &slot) == 1) break;
    }
    fclose(f);
    if (out_slot) *out_slot = slot;
    return 1;
}

/* Caller holds sony_lock(). */
static void np_write_rows(const struct prof_syms *s, FILE *f, uint32_t off)
{
    size_t k;

    for (k = 0; k < NP_KEY_COUNT; k++) {
        uint32_t key = NP_KEYS[k].base + off;

        if (NP_KEYS[k].width == 0) {
            int v = 0;
            int ok = s->reg_get_int && s->reg_get_int(key, &v) == 0;
            fprintf(f, "i %u %d %d\n", key, ok, ok ? v : 0);
        } else {
            char buf[NP_STR_MAX + 1];
            int ok;

            memset(buf, 0, sizeof buf);
            ok = s->reg_get_str && s->reg_get_str(key, buf, (int)NP_KEYS[k].width) == 0;
            fprintf(f, "s %u %d ", key, ok);
            hex_into(f, (const uint8_t *)buf, NP_KEYS[k].width);
            fputc('\n', f);
        }
    }
}

static const struct np_key *np_key_for(uint32_t key, int slot)
{
    size_t k;

    for (k = 0; k < NP_KEY_COUNT; k++) {
        if (key == NP_KEYS[k].base || (slot > 1 && key == NP_KEYS[k].base + np_slot_off(slot)))
            return &NP_KEYS[k];
    }
    return NULL;
}

/* ---- routes ------------------------------------------------------------------ */

static int info_route(struct http_stream *stream)
{
    struct prof_syms s;
    struct jbuf j;
    int fg = -1, login_ids[16], seen[32], seen_count = 0, i, slot, first = 1, ufirst = 1, res;
    uint32_t uid = 0;
    char username[64] = "";

    pthread_mutex_lock(&g_profile_lock);
    resolve(&s);
    if (!s.reg_get_str || !s.reg_get_bin || !s.reg_get_int) {
        pthread_mutex_unlock(&g_profile_lock);
        return mgmt_error(stream, 502, "registry_error", "");
    }

    jb_init(&j);
    sony_lock();
    user_service_init_locked(&s);
    if (s.foreground && s.foreground(&fg) == 0 && fg > 0) {
        uid = (uint32_t)fg;
        if (s.user_name) (void)s.user_name(fg, username, sizeof username);
        username[sizeof username - 1] = 0;
        if (!username[0]) read_username_dat(uid, username, sizeof username);
    }

    jb_addf(&j, "{\"ok\":true,\"uid\":%u,\"uid_hex\":\"0x%08X\",\"username\":", uid, uid);
    jb_string(&j, username);
    jb_add(&j, ",\"slots\":[");

    for (slot = 1; slot <= PROFILE_SLOT_COUNT; slot++) {
        char name[32] = "", type[32] = "", id_hex[20], id_b64[13];
        uint64_t id = 0;
        int flags = 0, slot_uid = 0, activated, offline_act;

        if (s.reg_get_str(KEY_NAME(slot), name, (int)sizeof name) != 0 || !name[0]) continue;
        name[sizeof name - 1] = 0;
        (void)s.reg_get_int(KEY_UID(slot), &slot_uid);
        (void)s.reg_get_bin(KEY_ID(slot), &id, sizeof id);
        (void)s.reg_get_str(KEY_TYPE(slot), type, (int)sizeof type);
        type[sizeof type - 1] = 0;
        (void)s.reg_get_int(KEY_FLAGS(slot), &flags);
        activated = (id != 0 && !strcmp(type, "np"));
        offline_act = (id != 0 && flags == PROFILE_DEFAULT_FLAGS);
        snprintf(id_hex, sizeof id_hex, "0x%016" PRIx64, id);
        account_id_to_b64(id, id_b64);
        jb_addf(&j, "%s{\"slot\":%d,\"user_id\":%u,\"name\":", first ? "" : ",", slot, (unsigned)slot_uid);
        jb_string(&j, name);
        jb_add(&j, ",\"type\":");
        jb_string(&j, type);
        jb_addf(&j, ",\"flags\":%d,\"id\":", flags);
        jb_string(&j, id_hex);
        jb_add(&j, ",\"id_b64\":");
        jb_string(&j, id_b64);
        jb_addf(&j, ",\"activated\":%s,\"offline_activated\":%s}",
                activated ? "true" : "false", offline_act ? "true" : "false");
        first = 0;
    }

    jb_add(&j, "],\"users\":[");
    for (i = 0; i < 16; i++) login_ids[i] = -1;
    if (s.login_list && s.login_list(login_ids) == 0) {
        for (i = 0; i < 16; i++) {
            char uname[64] = "";
            uint32_t u;

            if (login_ids[i] <= 0) continue;
            u = (uint32_t)login_ids[i];
            if (s.user_name) (void)s.user_name(login_ids[i], uname, sizeof uname);
            uname[sizeof uname - 1] = 0;
            if (!uname[0]) read_username_dat(u, uname, sizeof uname);
            jb_addf(&j, "%s{\"uid\":%u,\"uid_hex\":\"0x%08X\",\"username\":", ufirst ? "" : ",", u, u);
            jb_string(&j, uname);
            jb_add(&j, "}");
            ufirst = 0;
            if (seen_count < 32) seen[seen_count++] = login_ids[i];
        }
    }
    /* Supplement with /user/home/<8-hex> on-disk users not currently logged in. */
    {
        char real[768];
        DIR *d;
        struct dirent *e;

        mgmt_real_path("/user/home", real, sizeof real);
        d = opendir(real);
        if (d) {
            while ((e = readdir(d)) != NULL) {
                uint32_t u;
                int k, already = 0;
                char uname[64] = "";

                if (!is_hex8(e->d_name)) continue;
                u = (uint32_t)strtoul(e->d_name, NULL, 16);
                for (k = 0; k < seen_count; k++)
                    if ((uint32_t)seen[k] == u) { already = 1; break; }
                if (already) continue;
                if (s.user_name) (void)s.user_name((int32_t)u, uname, sizeof uname);
                uname[sizeof uname - 1] = 0;
                if (!uname[0]) read_username_dat(u, uname, sizeof uname);
                jb_addf(&j, "%s{\"uid\":%u,\"uid_hex\":\"0x%08X\",\"username\":", ufirst ? "" : ",", u, u);
                jb_string(&j, uname);
                jb_add(&j, "}");
                ufirst = 0;
                if (seen_count < 32) seen[seen_count++] = (int)u;
            }
            closedir(d);
        }
    }
    jb_add(&j, "]}");
    usleep(SONY_POST_SLEEP_US);
    sony_unlock();
    pthread_mutex_unlock(&g_profile_lock);

    res = (j.failed || !j.data)
              ? mgmt_error(stream, 500, "failed", "no_memory")
              : http_respond(stream, 200, "application/json", j.data);
    jb_free(&j);
    return res;
}

static int activate_route(const struct http_request *r, struct http_stream *stream)
{
    struct prof_syms s;
    uint32_t slot_u = 0;
    uint64_t req_id = 0, before = 0, actual = 0;
    int slot, rc_id, rc_type, rc_flags, id_parse;
    char name[32] = "", type_field[PROFILE_TYPE_FIELD], id_hex[20], old_hex[20], id_b64[13];
    char body[256];

    if (parse_u32_query(r->query, "slot", &slot_u) != 0 || slot_u < 1 || slot_u > PROFILE_SLOT_COUNT)
        return mgmt_error(stream, 400, "bad_request", "slot");
    id_parse = parse_u64_query(r->query, "id", &req_id);
    if (id_parse < 0) return mgmt_error(stream, 400, "bad_request", "id");
    slot = (int)slot_u;

    pthread_mutex_lock(&g_profile_lock);
    resolve(&s);
    if (!s.reg_get_str || !s.reg_set_str || !s.reg_get_bin || !s.reg_set_bin || !s.reg_set_int) {
        pthread_mutex_unlock(&g_profile_lock);
        return mgmt_error(stream, 502, "registry_error", "");
    }

    sony_lock();
    if (s.reg_get_str(KEY_NAME(slot), name, (int)sizeof name) != 0 || !name[0]) {
        sony_unlock();
        pthread_mutex_unlock(&g_profile_lock);
        return mgmt_error(stream, 404, "not_found", "slot");
    }
    name[sizeof name - 1] = 0;
    (void)s.reg_get_bin(KEY_ID(slot), &before, sizeof before);
    if (!req_id) req_id = profile_gen_id(name);
    memset(type_field, 0, sizeof type_field);
    snprintf(type_field, sizeof type_field, "np");
    rc_id = s.reg_set_bin(KEY_ID(slot), &req_id, sizeof req_id);
    rc_type = (rc_id == 0) ? s.reg_set_str(KEY_TYPE(slot), type_field, PROFILE_TYPE_FIELD) : -1;
    rc_flags = (rc_type == 0) ? s.reg_set_int(KEY_FLAGS(slot), PROFILE_DEFAULT_FLAGS) : -1;
    (void)s.reg_get_bin(KEY_ID(slot), &actual, sizeof actual);
    usleep(SONY_POST_SLEEP_US);
    sony_unlock();
    pthread_mutex_unlock(&g_profile_lock);

    if (rc_id != 0 || rc_type != 0 || rc_flags != 0)
        return mgmt_error(stream, 502, "registry_error", "activate");

    snprintf(id_hex, sizeof id_hex, "0x%016" PRIx64, actual);
    snprintf(old_hex, sizeof old_hex, "0x%016" PRIx64, before);
    account_id_to_b64(actual, id_b64);
    snprintf(body, sizeof body,
             "{\"ok\":true,\"slot\":%d,\"id\":\"%s\",\"id_b64\":\"%s\",\"old_id\":\"%s\"}",
             slot, id_hex, id_b64, old_hex);
    return http_respond(stream, 200, "application/json", body);
}

static int clear_route(const struct http_request *r, struct http_stream *stream)
{
    struct prof_syms s;
    uint32_t slot_u = 0;
    uint64_t zero = 0;
    int slot, rc1, rc2;
    char body[64];

    if (parse_u32_query(r->query, "slot", &slot_u) != 0 || slot_u < 1 || slot_u > PROFILE_SLOT_COUNT)
        return mgmt_error(stream, 400, "bad_request", "slot");
    slot = (int)slot_u;

    pthread_mutex_lock(&g_profile_lock);
    resolve(&s);
    if (!s.reg_set_bin || !s.reg_set_int) {
        pthread_mutex_unlock(&g_profile_lock);
        return mgmt_error(stream, 502, "registry_error", "");
    }
    sony_lock();
    rc1 = s.reg_set_bin(KEY_ID(slot), &zero, sizeof zero);
    rc2 = (rc1 == 0) ? s.reg_set_int(KEY_FLAGS(slot), 0) : -1;
    usleep(SONY_POST_SLEEP_US);
    sony_unlock();
    pthread_mutex_unlock(&g_profile_lock);

    if (rc1 != 0 || rc2 != 0) return mgmt_error(stream, 502, "registry_error", "clear");
    snprintf(body, sizeof body, "{\"ok\":true,\"slot\":%d}", slot);
    return http_respond(stream, 200, "application/json", body);
}

static int np_state_route(const struct http_request *r, struct http_stream *stream)
{
    struct prof_syms s;
    struct jbuf j;
    uint32_t slot_u = 0, uid_req = 0, uid = 0, off;
    int slot, bslot = 0, have_bak = 0, sub = 0, adult = 0, age = 0, flags = 0;
    int sub_ok = 0, adult_ok = 0, age_ok = 0, flags_ok = 0, auth = 0, cfg = 0, res;
    char online[20] = "", dob[16] = "", fp[768];
    struct stat st;
    size_t i;

    if (parse_u32_query(r->query, "slot", &slot_u) != 0 || slot_u < 1 || slot_u > PROFILE_SLOT_COUNT)
        return mgmt_error(stream, 400, "bad_request", "slot");
    if (parse_u32_query(r->query, "uid", &uid_req) < 0)
        return mgmt_error(stream, 400, "bad_request", "uid");
    slot = (int)slot_u;
    off = np_slot_off(slot);

    pthread_mutex_lock(&g_profile_lock);
    resolve(&s);
    if (!s.reg_get_int || !s.reg_get_str) {
        pthread_mutex_unlock(&g_profile_lock);
        return mgmt_error(stream, 502, "registry_error", "");
    }
    sony_lock();
    uid = resolve_uid_locked(&s, uid_req);
    if (uid != 0) {
        sub_ok = s.reg_get_int(125874185u + off, &sub) == 0;
        adult_ok = s.reg_get_int(125874186u + off, &adult) == 0;
        age_ok = s.reg_get_int(125874194u + off, &age) == 0;
        flags_ok = s.reg_get_int(125831168u + off, &flags) == 0;
        (void)s.reg_get_str(125874188u + off, online, 17);
        online[17] = 0;
        (void)s.reg_get_str(125874193u + off, dob, 11);
        dob[11] = 0;
        for (i = 0; dob[i]; i++) {
            if (!((dob[i] >= '0' && dob[i] <= '9') || dob[i] == '-')) {
                dob[0] = 0;
                break;
            }
        }
    }
    usleep(SONY_POST_SLEEP_US);
    sony_unlock();
    pthread_mutex_unlock(&g_profile_lock);

    if (uid == 0) return mgmt_error(stream, 409, "no_user", "");

    have_bak = np_backup_exists(uid, &bslot);
    np_file_real(uid, 0, fp, sizeof fp);
    auth = stat(fp, &st) == 0;
    np_file_real(uid, 1, fp, sizeof fp);
    cfg = stat(fp, &st) == 0;

    jb_init(&j);
    jb_addf(&j, "{\"ok\":true,\"slot\":%d,\"uid\":%u,\"uid_hex\":\"0x%08X\",\"backup\":%s,\"backup_slot\":%d,\"online_id\":",
            slot, uid, uid, have_bak ? "true" : "false", bslot);
    jb_string(&j, online);
    jb_add(&j, ",\"dob\":");
    jb_string(&j, dob);
    jb_addf(&j, ",\"auth_dat\":%s,\"config_dat\":%s,\"signed_in\":%s",
            auth ? "true" : "false", cfg ? "true" : "false", (online[0] && auth) ? "true" : "false");
    if (sub_ok) jb_addf(&j, ",\"sub_account\":%d", sub); else jb_add(&j, ",\"sub_account\":null");
    if (adult_ok) jb_addf(&j, ",\"offline_adult\":%d", adult); else jb_add(&j, ",\"offline_adult\":null");
    if (age_ok) jb_addf(&j, ",\"age\":%d", age); else jb_add(&j, ",\"age\":null");
    if (flags_ok) jb_addf(&j, ",\"login_flag\":%d", flags); else jb_add(&j, ",\"login_flag\":null");
    jb_add(&j, "}");

    res = (j.failed || !j.data)
              ? mgmt_error(stream, 500, "failed", "no_memory")
              : http_respond(stream, 200, "application/json", j.data);
    jb_free(&j);
    return res;
}

/* Append slot > 1 rows to an existing backup unless already saved (caller holds locks). */
static int np_backup_add_slot(const struct prof_syms *s, const char *real, int slot)
{
    FILE *in, *out;
    char tmp[800];
    size_t cap = NP_FILE_MAX * 2 + 64;
    char *line;
    int has = 0, rc = 0;

    if (slot <= 1) return 0;
    in = fopen(real, "r");
    if (!in) return -1;
    snprintf(tmp, sizeof tmp, "%s.tmp", real);
    out = fopen(tmp, "w");
    if (!out) {
        fclose(in);
        return -1;
    }
    line = malloc(cap);
    if (!line) rc = -1;
    while (rc == 0 && fgets(line, (int)cap, in)) {
        int found_slot = 0;
        if (sscanf(line, "slot %d", &found_slot) == 1 && found_slot == slot) has = 1;
        if (fputs(line, out) == EOF) rc = -1;
    }
    free(line);
    fclose(in);
    if (rc == 0 && !has) {
        fprintf(out, "slot %d\n", slot);
        np_write_rows(s, out, np_slot_off(slot));
    }
    if (close_sync(out) != 0) rc = -1;
    if (rc == 0 && !has && rename(tmp, real) != 0) rc = -1;
    if (rc != 0 || has) unlink(tmp);
    return rc;
}

/* Caller holds g_profile_lock and sony_lock(). */
static int np_backup_locked(const struct prof_syms *s, uint32_t uid, int slot, int *created_out)
{
    char real[768], tmp[800];
    struct stat st;
    int rc = 0, which;

    if (created_out) *created_out = 0;
    np_backup_real(uid, real, sizeof real);
    if (stat(real, &st) == 0) return np_backup_add_slot(s, real, slot);
    {
        FILE *f;
        uint8_t *buf;

        ensure_dir_real("/data");
        ensure_dir_real(APP_DIR);
        ensure_dir_real(NP_BACKUP_DIR);
        snprintf(tmp, sizeof tmp, "%s.tmp", real);
        f = fopen(tmp, "w");
        buf = malloc(NP_FILE_MAX);
        if (!f || !buf) {
            if (f) fclose(f);
            free(buf);
            unlink(tmp);
            return -1;
        }
        fprintf(f, "ps5upload-np-backup 1\nslot %d\nuid %u\n", slot, uid);
        np_write_rows(s, f, 0);
        if (slot > 1) np_write_rows(s, f, np_slot_off(slot));
        for (which = 0; rc == 0 && which < 2; which++) {
            char fp[768];
            long n;

            np_file_real(uid, which, fp, sizeof fp);
            n = read_whole_file(fp, buf, NP_FILE_MAX);
            if (n == -2) {
                rc = -1;
                break;
            }
            fprintf(f, "f %d %d ", which, n >= 0 ? 1 : 0);
            if (n > 0) hex_into(f, buf, (size_t)n);
            fputc('\n', f);
        }
        free(buf);
        if (close_sync(f) != 0) rc = -1;
        if (rc == 0 && rename(tmp, real) != 0) rc = -1;
        if (rc != 0) unlink(tmp);
        else if (created_out) *created_out = 1;
    }
    return rc;
}

static int np_backup_route(const struct http_request *r, struct http_stream *stream)
{
    struct prof_syms s;
    uint32_t slot_u = 0, uid_req = 0, uid = 0;
    int slot, created = 0, rc = 0;
    char body[160];

    if (parse_u32_query(r->query, "slot", &slot_u) != 0 || slot_u < 1 || slot_u > PROFILE_SLOT_COUNT)
        return mgmt_error(stream, 400, "bad_request", "slot");
    if (parse_u32_query(r->query, "uid", &uid_req) < 0)
        return mgmt_error(stream, 400, "bad_request", "uid");
    slot = (int)slot_u;

    pthread_mutex_lock(&g_profile_lock);
    resolve(&s);
    if (!s.reg_get_int || !s.reg_get_str) {
        pthread_mutex_unlock(&g_profile_lock);
        return mgmt_error(stream, 502, "registry_error", "");
    }
    sony_lock();
    uid = resolve_uid_locked(&s, uid_req);
    if (uid == 0) {
        sony_unlock();
        pthread_mutex_unlock(&g_profile_lock);
        return mgmt_error(stream, 409, "no_user", "");
    }
    rc = np_backup_locked(&s, uid, slot, &created);
    usleep(SONY_POST_SLEEP_US);
    sony_unlock();
    pthread_mutex_unlock(&g_profile_lock);

    if (rc != 0) return mgmt_error(stream, 500, "failed", "np_backup_failed");
    snprintf(body, sizeof body, "{\"ok\":true,\"uid\":%u,\"slot\":%d,\"created\":%s}",
             uid, slot, created ? "true" : "false");
    return http_respond(stream, 200, "application/json", body);
}

struct np_region {
    const char *country;
    const char *lang;
    const char *locale;
};

static const struct np_region NP_REGIONS[30] = {
    {"jp", "ja", "ja-JP"}, {"us", "en", "en-US"}, {"fr", "fr", "fr-FR"}, {"es", "es", "es-ES"},
    {"de", "de", "de-DE"}, {"it", "it", "it-IT"}, {"nl", "nl", "nl-NL"}, {"pt", "pt", "pt-PT"},
    {"ru", "ru", "ru-RU"}, {"kr", "ko", "ko-KR"}, {"tw", "zh", "zh-TW"}, {"cn", "zh", "zh-CN"},
    {"fi", "fi", "fi-FI"}, {"se", "sv", "sv-SE"}, {"dk", "da", "da-DK"}, {"no", "no", "no-NO"},
    {"pl", "pl", "pl-PL"}, {"br", "pt", "pt-BR"}, {"gb", "en", "en-GB"}, {"tr", "tr", "tr-TR"},
    {"mx", "es", "es-MX"}, {"sa", "ar", "ar-SA"}, {"ca", "fr", "fr-CA"}, {"cz", "cs", "cs-CZ"},
    {"hu", "hu", "hu-HU"}, {"gr", "el", "el-GR"}, {"ro", "ro", "ro-RO"}, {"th", "th", "th-TH"},
    {"vn", "vi", "vi-VN"}, {"id", "id", "id-ID"},
};

static struct np_region np_region_for_lang(int32_t sys_lang)
{
    if (sys_lang >= 0 && sys_lang < 30) return NP_REGIONS[sys_lang];
    return NP_REGIONS[1];
}

static int np_region_by_country(const char *code, struct np_region *out)
{
    size_t i;
    char lc[3];

    if (!code || !code[0] || !code[1] || code[2]) return -1;
    lc[0] = (code[0] >= 'A' && code[0] <= 'Z') ? (char)(code[0] + 32) : code[0];
    lc[1] = (code[1] >= 'A' && code[1] <= 'Z') ? (char)(code[1] + 32) : code[1];
    lc[2] = 0;
    for (i = 0; i < 30; i++) {
        if (!strcmp(NP_REGIONS[i].country, lc)) {
            *out = NP_REGIONS[i];
            return 0;
        }
    }
    return -1;
}

static void patch_cfg_str(uint8_t *cfg, size_t off, const char *val, size_t field_len)
{
    size_t n = strlen(val);

    memset(cfg + off, 0, field_len);
    if (n >= field_len) n = field_len - 1;
    memcpy(cfg + off, val, n);
}

static void patch_cfg_i32(uint8_t *cfg, size_t off, int32_t val)
{
    uint32_t u = (uint32_t)val;

    cfg[off] = (uint8_t)(u & 0xffu);
    cfg[off + 1] = (uint8_t)((u >> 8) & 0xffu);
    cfg[off + 2] = (uint8_t)((u >> 16) & 0xffu);
    cfg[off + 3] = (uint8_t)((u >> 24) & 0xffu);
}

static int32_t read_cfg_i32(const uint8_t *cfg, size_t off)
{
    uint32_t u = (uint32_t)cfg[off]
               | ((uint32_t)cfg[off + 1] << 8)
               | ((uint32_t)cfg[off + 2] << 16)
               | ((uint32_t)cfg[off + 3] << 24);
    return (int32_t)u;
}

static int set_reg_str_fixed(const struct prof_syms *s, uint32_t key, const char *val, size_t field_len)
{
    char buf[NP_STR_MAX + 1];
    size_t n = strlen(val);

    if (field_len > NP_STR_MAX) return -1;
    memset(buf, 0, field_len);
    if (n >= field_len) n = field_len - 1;
    memcpy(buf, val, n);
    return s->reg_set_str(key, buf, field_len);
}

/* Write the exact 22 NP sign-in registry keys from patched config.dat (caller holds locks).
 * Returns the number of critical key write failures; optional keys that a firmware omits
 * (such as auto_login on FW 12.x) are attempted best-effort and counted in *opt_failed. */
static int np_apply_registry_locked(const struct prof_syms *s, const uint8_t *cfg, uint32_t off, int *opt_failed)
{
    int crit = 0, opt = 0;

    if (cfg[0x108] && set_reg_str_fixed(s, 125830656u + off, (const char *)(cfg + 0x108), 65) != 0) opt++;
    if (set_reg_str_fixed(s, 125874188u + off, (const char *)(cfg + 0x1AD), 17) != 0) crit++;
    if (set_reg_str_fixed(s, 125874183u + off, (const char *)(cfg + 0x177), 17) != 0) crit++;
    if (set_reg_str_fixed(s, 125874190u + off, (const char *)(cfg + 0x1BE), 3) != 0) opt++;
    if (set_reg_str_fixed(s, 125874191u + off, (const char *)(cfg + 0x1C1), 6) != 0) opt++;
    if (set_reg_str_fixed(s, 125874192u + off, (const char *)(cfg + 0x1C7), 36) != 0) opt++;

    if (s->reg_set_int(125830144u + off, read_cfg_i32(cfg, 0x48)) != 0) opt++;
    if (s->reg_set_int(125831424u + off, read_cfg_i32(cfg, 0x4C)) != 0) opt++;
    if (s->reg_set_int(125831168u + off, read_cfg_i32(cfg, 0x50)) != 0) crit++;
    if (s->reg_set_int(125832960u + off, read_cfg_i32(cfg, 0x5C)) != 0) opt++;
    if (s->reg_set_int(125874194u + off, read_cfg_i32(cfg, 0x1F4)) != 0) opt++;
    if (s->reg_set_int(125874185u + off, read_cfg_i32(cfg, 0x1F8)) != 0) crit++;
    if (s->reg_set_int(125874186u + off, read_cfg_i32(cfg, 0x1FC)) != 0) opt++;
    if (s->reg_set_int(125830912u + off, read_cfg_i32(cfg, 0xA4)) != 0) opt++;
    if (s->reg_set_int(125831936u + off, read_cfg_i32(cfg, 0xB4)) != 0) opt++;
    if (s->reg_set_int(125832704u + off, read_cfg_i32(cfg, 0xD0)) != 0) opt++;
    if (s->reg_set_int(125882625u + off, read_cfg_i32(cfg, 0xD4)) != 0) opt++;
    if (s->reg_set_int(125854723u + off, read_cfg_i32(cfg, 0xDC)) != 0) opt++;
    if (s->reg_set_int(125833216u + off, read_cfg_i32(cfg, 0xF4)) != 0) opt++;

    if (cfg[0x1100] && set_reg_str_fixed(s, 125874189u + off, (const char *)(cfg + 0x1100), 65) != 0) opt++;
    if (cfg[0x1141] && set_reg_str_fixed(s, 125874193u + off, (const char *)(cfg + 0x1141), 11) != 0) crit++;
    if (cfg[0x114C] && set_reg_str_fixed(s, 125874195u + off, (const char *)(cfg + 0x114C), 65) != 0) opt++;
    if (opt_failed) *opt_failed += opt;
    return crit;
}

static int read_body_exact(const struct http_request *r, struct http_stream *stream, uint8_t *buf, size_t len)
{
    size_t got = r->body_length < len ? r->body_length : len;

    if (got > 0) memcpy(buf, r->body, got);
    while (got < len) {
        ssize_t n = stream->read(stream->context, buf + got, len - got);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static int np_signin_route(const struct http_request *r, struct http_stream *stream)
{
    struct prof_syms s;
    struct jbuf j;
    uint32_t slot_u = 0, uid_req = 0, uid = 0;
    uint64_t acct_id = 0;
    int32_t sys_lang = 1;
    struct np_region reg;
    int slot, slot_uid = 0, backup_created = 0, auth_written = 0, cfg_written = 0, reg_failed = 0, opt_failed = 0, res;
    int have_auth_body = 0, have_region_req = 0;
    char name[32] = "", np_email[65] = "", region_req[16] = "", dir_logical[128], fp[768];
    uint8_t *auth_buf = NULL, *cfg = NULL;
    size_t cfg_len = NP_CONFIG_DAT_LEN;
    uint8_t id_le[8];
    int i;

    if (parse_u32_query(r->query, "slot", &slot_u) != 0 || slot_u < 1 || slot_u > PROFILE_SLOT_COUNT)
        return mgmt_error(stream, 400, "bad_request", "slot");
    if (parse_u32_query(r->query, "uid", &uid_req) < 0)
        return mgmt_error(stream, 400, "bad_request", "uid");
    if (http_query_text(r->query, "region", region_req, sizeof region_req) == 0 && region_req[0]) {
        if (np_region_by_country(region_req, &reg) != 0)
            return mgmt_error(stream, 400, "bad_request", "region");
        have_region_req = 1;
    }
    slot = (int)slot_u;

    if (r->has_length && r->length > 0) {
        if (r->length != NP_AUTH_DAT_LEN)
            return mgmt_error(stream, 400, "bad_request", "auth_dat_size");
        auth_buf = malloc(NP_AUTH_DAT_LEN);
        if (!auth_buf) return mgmt_error(stream, 500, "failed", "no_memory");
        if (read_body_exact(r, stream, auth_buf, NP_AUTH_DAT_LEN) != 0 || auth_buf[0] != 0x01) {
            free(auth_buf);
            return mgmt_error(stream, 400, "bad_request", "auth_dat_invalid");
        }
        have_auth_body = 1;
    }

    cfg = calloc(1, NP_CONFIG_DAT_LEN);
    if (!cfg) {
        free(auth_buf);
        return mgmt_error(stream, 500, "failed", "no_memory");
    }

    pthread_mutex_lock(&g_profile_lock);
    resolve(&s);
    if (!s.reg_get_int || !s.reg_set_int || !s.reg_get_str || !s.reg_set_str || !s.reg_get_bin) {
        pthread_mutex_unlock(&g_profile_lock);
        free(auth_buf);
        free(cfg);
        return mgmt_error(stream, 502, "registry_error", "");
    }

    sony_lock();
    if (s.reg_get_str(KEY_NAME(slot), name, (int)sizeof name) != 0 || !name[0]) {
        sony_unlock();
        pthread_mutex_unlock(&g_profile_lock);
        free(auth_buf);
        free(cfg);
        return mgmt_error(stream, 404, "not_found", "slot");
    }
    name[sizeof name - 1] = 0;
    (void)s.reg_get_bin(KEY_ID(slot), &acct_id, sizeof acct_id);
    if (acct_id == 0) {
        sony_unlock();
        pthread_mutex_unlock(&g_profile_lock);
        free(auth_buf);
        free(cfg);
        return mgmt_error(stream, 409, "not_activated", "");
    }
    if (uid_req != 0) {
        uid = uid_req;
    } else if (s.reg_get_int(KEY_UID(slot), &slot_uid) == 0 && slot_uid > 0) {
        uid = (uint32_t)slot_uid;
    } else {
        uid = resolve_uid_locked(&s, 0);
    }
    if (uid == 0) {
        sony_unlock();
        pthread_mutex_unlock(&g_profile_lock);
        free(auth_buf);
        free(cfg);
        return mgmt_error(stream, 409, "no_user", "");
    }

    /* Always snapshot the original state before mutating files or registry. */
    if (np_backup_locked(&s, uid, slot, &backup_created) != 0) {
        sony_unlock();
        pthread_mutex_unlock(&g_profile_lock);
        free(auth_buf);
        free(cfg);
        return mgmt_error(stream, 500, "failed", "np_backup_failed");
    }

    if (!have_region_req) {
        if (s.sys_param_int) (void)s.sys_param_int(1, &sys_lang);
        reg = np_region_for_lang(sys_lang);
    }
    snprintf(np_email, sizeof np_email, "%.16s@a8.%.2s.np.playstation.net", name, reg.country);
    for (i = 0; i < 8; i++) id_le[i] = (uint8_t)((acct_id >> (i * 8)) & 0xffu);

    /* Preserve the console's own 16 KiB PS5 config.dat layout if already present. */
    np_file_real(uid, 1, fp, sizeof fp);
    {
        long existing = read_whole_file(fp, cfg, NP_CONFIG_DAT_LEN);
        if (existing >= (long)NP_CONFIG_DAT_MIN && existing <= (long)NP_CONFIG_DAT_LEN) {
            cfg_len = (size_t)existing;
        } else {
            memset(cfg, 0, NP_CONFIG_DAT_LEN);
            cfg_len = NP_CONFIG_DAT_LEN;
            patch_cfg_i32(cfg, 0x00, (int32_t)uid);
        }
    }
    patch_cfg_str(cfg, 0x04, name, 17);
    patch_cfg_i32(cfg, 0x48, 0);
    patch_cfg_i32(cfg, 0x4C, 943);
    patch_cfg_i32(cfg, 0x50, 6);
    patch_cfg_i32(cfg, 0x5C, 2);
    patch_cfg_i32(cfg, 0xA4, -1537);
    patch_cfg_i32(cfg, 0xB4, 136);
    patch_cfg_i32(cfg, 0xD0, -1);
    patch_cfg_i32(cfg, 0xD4, 2);
    patch_cfg_i32(cfg, 0xDC, 51);
    patch_cfg_i32(cfg, 0xF4, -1);
    memcpy(cfg + 0x100, id_le, 8);
    patch_cfg_str(cfg, 0x108, np_email, 65);
    patch_cfg_str(cfg, 0x177, "np", 17);
    patch_cfg_str(cfg, 0x1AD, name, 17);
    patch_cfg_str(cfg, 0x1BE, reg.country, 3);
    patch_cfg_str(cfg, 0x1C1, reg.lang, 6);
    patch_cfg_str(cfg, 0x1C7, reg.locale, 36);
    patch_cfg_i32(cfg, 0x1F4, 38);
    patch_cfg_i32(cfg, 0x1F8, 2);
    patch_cfg_i32(cfg, 0x1FC, 0);
    patch_cfg_str(cfg, 0x1100, np_email, 65);
    patch_cfg_str(cfg, 0x1141, NP_TEMPLATE_DOB, 11);
    patch_cfg_str(cfg, 0x114C, NP_TEMPLATE_M_ACCT, 65);

    ensure_dir_real("/system_data");
    ensure_dir_real("/system_data/priv");
    ensure_dir_real("/system_data/priv/home");
    snprintf(dir_logical, sizeof dir_logical, "/system_data/priv/home/%x", uid);
    ensure_dir_real(dir_logical);
    snprintf(dir_logical, sizeof dir_logical, "/system_data/priv/home/%x/np", uid);
    ensure_dir_real(dir_logical);

    if (write_atomic(fp, cfg, cfg_len) == 0) cfg_written = 1;
    if (have_auth_body) {
        np_file_real(uid, 0, fp, sizeof fp);
        if (write_atomic(fp, auth_buf, NP_AUTH_DAT_LEN) == 0) auth_written = 1;
    }

    reg_failed = np_apply_registry_locked(&s, cfg, 0, &opt_failed);
    if (slot > 1) reg_failed += np_apply_registry_locked(&s, cfg, np_slot_off(slot), &opt_failed);
    if (reg_failed || opt_failed)
        say("profile: np/signin slot %d reg_crit_fail=%d reg_opt_fail=%d", slot, reg_failed, opt_failed);

    usleep(SONY_POST_SLEEP_US);
    sony_unlock();
    pthread_mutex_unlock(&g_profile_lock);

    free(auth_buf);
    free(cfg);

    if (!cfg_written || (have_auth_body && !auth_written))
        return mgmt_error(stream, 500, "failed", "np_file_write_failed");
    if (reg_failed != 0)
        return mgmt_error(stream, 502, "registry_error", "np_signin_partial");

    jb_init(&j);
    jb_addf(&j, "{\"ok\":true,\"slot\":%d,\"uid\":%u,\"uid_hex\":\"0x%08X\",\"username\":", slot, uid, uid);
    jb_string(&j, name);
    jb_add(&j, ",\"online_id\":");
    jb_string(&j, name);
    jb_add(&j, ",\"dob\":\"" NP_TEMPLATE_DOB "\",\"country\":");
    jb_string(&j, reg.country);
    jb_add(&j, ",\"lang\":");
    jb_string(&j, reg.lang);
    jb_add(&j, ",\"locale\":");
    jb_string(&j, reg.locale);
    jb_addf(&j, ",\"backup_created\":%s,\"auth_written\":%s,\"config_written\":true,\"signed_in\":true}",
            backup_created ? "true" : "false", auth_written ? "true" : "false");

    res = (j.failed || !j.data)
              ? mgmt_error(stream, 500, "failed", "no_memory")
              : http_respond(stream, 200, "application/json", j.data);
    jb_free(&j);
    return res;
}

static int np_restore_route(const struct http_request *r, struct http_stream *stream)
{
    struct prof_syms s;
    uint32_t uid_req = 0, uid = 0, file_uid = 0;
    char real[768], done[800], body[192];
    FILE *f;
    char *line;
    uint8_t *bin;
    size_t cap = NP_FILE_MAX * 2 + 64;
    int slot = 0, written = 0, failed = 0, header = 0, files_seen = 0;

    if (parse_u32_query(r->query, "uid", &uid_req) < 0)
        return mgmt_error(stream, 400, "bad_request", "uid");

    pthread_mutex_lock(&g_profile_lock);
    resolve(&s);
    if (!s.reg_set_int || !s.reg_set_str) {
        pthread_mutex_unlock(&g_profile_lock);
        return mgmt_error(stream, 502, "registry_error", "");
    }
    sony_lock();
    uid = resolve_uid_locked(&s, uid_req);
    if (uid == 0) {
        sony_unlock();
        pthread_mutex_unlock(&g_profile_lock);
        return mgmt_error(stream, 409, "no_user", "");
    }
    np_backup_real(uid, real, sizeof real);
    f = fopen(real, "r");
    if (!f) {
        sony_unlock();
        pthread_mutex_unlock(&g_profile_lock);
        return mgmt_error(stream, 404, "np_no_backup", "");
    }
    line = malloc(cap);
    bin = malloc(NP_FILE_MAX);
    if (!line || !bin) {
        free(line);
        free(bin);
        fclose(f);
        sony_unlock();
        pthread_mutex_unlock(&g_profile_lock);
        return mgmt_error(stream, 500, "failed", "no_memory");
    }

    while (fgets(line, (int)cap, f)) {
        size_t line_len = strlen(line);
        if (line_len == 0 || line[line_len - 1] != '\n') {
            failed++;
            break;
        }
        if (!strncmp(line, "ps5upload-np-backup 1", 21)) {
            header = 1;
        } else if (sscanf(line, "slot %d", &slot) == 1) {
            /* updated active slot for subsequent rows */
        } else if (sscanf(line, "uid %u", &file_uid) == 1) {
            if (file_uid != uid) break;
        } else if (header && slot >= 1 && file_uid == uid && (line[0] == 'i' || line[0] == 's')) {
            unsigned key = 0;
            int ok = 0, used = 0, rc = -1;
            const struct np_key *nk;

            if (sscanf(line + 2, "%u %d %n", &key, &ok, &used) < 2) continue;
            nk = np_key_for((uint32_t)key, slot);
            if (!nk || (line[0] == 'i') != (nk->width == 0)) {
                failed++;
                continue;
            }
            if (!ok) continue;
            if (line[0] == 'i') {
                int v = 0;
                if (sscanf(line + 2 + used, "%d", &v) != 1) { failed++; continue; }
                rc = s.reg_set_int((uint32_t)key, v);
            } else {
                char strbuf[NP_STR_MAX + 1];
                long n;

                memset(strbuf, 0, sizeof strbuf);
                n = hex_decode(line + 2 + used, (uint8_t *)strbuf, nk->width);
                if (n != (long)nk->width) { failed++; continue; }
                rc = s.reg_set_str((uint32_t)key, strbuf, nk->width);
            }
            if (rc == 0) written++;
            else failed++;
        } else if (header && slot >= 1 && file_uid == uid && line[0] == 'f') {
            int which = -1, present = 0, used = 0;
            char fp[768];

            if (sscanf(line + 2, "%d %d %n", &which, &present, &used) < 2 || which < 0 || which > 1)
                continue;
            files_seen |= 1 << which;
            np_file_real(uid, which, fp, sizeof fp);
            if (!present) {
                if (unlink(fp) != 0 && errno != ENOENT) failed++;
                else written++;
                continue;
            }
            {
                long n = hex_decode(line + 2 + used, bin, NP_FILE_MAX);
                if (n < 0 || write_atomic(fp, bin, (size_t)n) != 0) failed++;
                else written++;
            }
        }
    }
    fclose(f);
    free(line);
    free(bin);
    if (!header || slot < 1 || file_uid != uid || files_seen != 3) failed++;
    if (failed == 0) {
        snprintf(done, sizeof done, "%s.restored", real);
        (void)rename(real, done);
    }
    usleep(SONY_POST_SLEEP_US);
    sony_unlock();
    pthread_mutex_unlock(&g_profile_lock);

    if (failed != 0) return mgmt_error(stream, 500, "failed", "np_restore_incomplete");
    snprintf(body, sizeof body, "{\"ok\":true,\"uid\":%u,\"written\":%d,\"failed\":0}", uid, written);
    return http_respond(stream, 200, "application/json", body);
}

int profile_route(const struct http_request *r, struct http_stream *stream)
{
    if (!strcmp(r->path, "/mgmt/profile/info") && !strcmp(r->method, "GET")) return info_route(stream);
    if (!strcmp(r->path, "/mgmt/profile/activate") && !strcmp(r->method, "POST")) return activate_route(r, stream);
    if (!strcmp(r->path, "/mgmt/profile/clear") && !strcmp(r->method, "POST")) return clear_route(r, stream);
    if (!strcmp(r->path, "/mgmt/profile/np/state") && !strcmp(r->method, "GET")) return np_state_route(r, stream);
    if (!strcmp(r->path, "/mgmt/profile/np/backup") && !strcmp(r->method, "POST")) return np_backup_route(r, stream);
    if (!strcmp(r->path, "/mgmt/profile/np/signin") && !strcmp(r->method, "POST")) return np_signin_route(r, stream);
    if (!strcmp(r->path, "/mgmt/profile/np/restore") && !strcmp(r->method, "POST")) return np_restore_route(r, stream);
    return HTTP_NOT_MINE;
}
