/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Follows ps5upload's remoteplay.c / sys_registry.c / rp_pair.c and
 * rp_keys.h. The account-id lookup itself descends from elf-arsenal's
 * GPL-3.0 remoteplay.c, with ps5upload's corrected base64 padding. */
#include "rp_pin.h"
#include "mgmt.h"
#include "sony.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define KEY_SERVICE_ENABLE 1098973184u
#define RP_ALREADY_INITIALIZED ((int)0x80FC0003)

typedef int (*user_init_fn)(void *);
typedef int (*foreground_fn)(int *);
typedef int (*login_list_fn)(int *);
typedef int (*rp_init_fn)(void *, size_t);
typedef int (*rp_pin_fn)(uint32_t *);
typedef int (*rp_notify_fn)(int);
typedef int (*reg_get_int_fn)(uint32_t, int *);
typedef int (*reg_set_int_fn)(uint32_t, int);
typedef int (*reg_get_str_fn)(uint32_t, char *, int);
typedef int (*reg_get_bin_fn)(uint32_t, void *, size_t);
typedef int (*user_name_fn)(int32_t, char *, size_t);

static uint32_t slot_key(uint32_t slot, uint32_t max, uint32_t stride, uint32_t base, uint32_t fallback)
{
    if (slot < 1 || slot > max) return fallback;
    return (slot - 1) * stride + base;
}

static uint32_t key_user_id(uint32_t slot) { return slot_key(slot, 16, 65536, 125829376u, 127140096u); }
static uint32_t key_user_name(uint32_t slot) { return slot_key(slot, 16, 65536, 125829632u, 127140352u); }
static uint32_t key_account_id(uint32_t slot) { return slot_key(slot, 16, 65536, 125830400u, 127141120u); }
static uint32_t key_account_type(uint32_t slot) { return slot_key(slot, 16, 65536, 125874183u, 127184903u); }
static uint32_t key_user_enable(uint32_t slot) { return slot_key(slot, 16, 65536, 125859841u, 127170561u); }

struct rp_syms {
    user_init_fn user_init;
    foreground_fn foreground;
    login_list_fn login_list;
    rp_init_fn init;
    rp_pin_fn pin;
    rp_notify_fn notify;
    reg_get_int_fn reg_get_int;
    reg_set_int_fn reg_set_int;
    reg_get_str_fn reg_get_str;
    reg_get_bin_fn reg_get_bin;
    user_name_fn user_name;
};

static void resolve(struct rp_syms *s)
{
    memset(s, 0, sizeof *s);
    s->user_init = (user_init_fn)sony_sym("libSceUserService.sprx", "sceUserServiceInitialize");
    s->foreground = (foreground_fn)sony_sym("libSceUserService.sprx", "sceUserServiceGetForegroundUser");
    s->login_list = (login_list_fn)sony_sym("libSceUserService.sprx", "sceUserServiceGetLoginUserIdList");
    s->init = (rp_init_fn)sony_sym("libSceRemoteplay.sprx", "sceRemoteplayInitialize");
    s->pin = (rp_pin_fn)sony_sym("libSceRemoteplay.sprx", "sceRemoteplayGeneratePinCode");
    s->notify = (rp_notify_fn)sony_sym("libSceRemoteplay.sprx", "sceRemoteplayNotifyPinCodeError");
    s->reg_get_int = (reg_get_int_fn)sony_sym("libSceRegMgr.sprx", "sceRegMgrGetInt");
    s->reg_set_int = (reg_set_int_fn)sony_sym("libSceRegMgr.sprx", "sceRegMgrSetInt");
    s->reg_get_str = (reg_get_str_fn)sony_sym("libSceRegMgr.sprx", "sceRegMgrGetStr");
    s->reg_get_bin = (reg_get_bin_fn)sony_sym("libSceRegMgr.sprx", "sceRegMgrGetBin");
    s->user_name = (user_name_fn)sony_sym("libSceUserService.sprx", "sceUserServiceGetUserName");
}

static int slot_for_user(struct rp_syms *s, int uid)
{
    uint32_t i;

    if (!s->reg_get_int || uid <= 0) return -1;
    for (i = 1; i <= 16; i++) {
        int value = 0;

        if (s->reg_get_int(key_user_id(i), &value) == 0 && value == uid) return (int)i;
    }
    /* Fallback: match by username against registry slot name (as ps5upload & np-fake-signin do). */
    if (s->user_name && s->reg_get_str) {
        char uname[32] = "";

        if (s->user_name((int32_t)uid, uname, sizeof uname) == 0 && uname[0]) {
            uname[sizeof uname - 1] = 0;
            for (i = 1; i <= 16; i++) {
                char sname[32] = "";

                if (s->reg_get_str(key_user_name(i), sname, (int)sizeof sname) == 0 && !strcmp(sname, uname))
                    return (int)i;
            }
        }
    }
    return -1;
}

static int slot_account(struct rp_syms *s, int slot, unsigned char account[8])
{
    int i;

    memset(account, 0, 8);
    if (!s->reg_get_bin || slot < 1) return -1;
    if (s->reg_get_bin(key_account_id((uint32_t)slot), account, 8) != 0) return -1;
    for (i = 0; i < 8; i++)
        if (account[i]) return 1;
    return 0;
}

static void base64_8(const unsigned char in[8], char out[13])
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

static int pick_user(struct rp_syms *s, int *uid, int *slot, const char **via, unsigned char account[8])
{
    int id = -1, ids[16], i, rc;

    if (!s->foreground || !s->login_list) return -1;
    if (s->user_init) {
        struct { uint32_t priority; } params = {0x2BCu};
        if (s->user_init(&params) != 0) (void)s->user_init(NULL);
    }
    if (s->foreground(&id) == 0 && id > 0) {
        int sl = slot_for_user(s, id);

        rc = slot_account(s, sl, account);
        if (rc == 1) {
            *uid = id;
            *slot = sl;
            *via = "foreground";
            return 0;
        }
        if (sl > 0 && rc == 0) return -2;
    }
    for (i = 0; i < 16; i++) ids[i] = -1;
    if (s->login_list(ids) != 0) return -1;
    for (i = 0; i < 16; i++) {
        int sl;

        if (ids[i] <= 0) continue;
        sl = slot_for_user(s, ids[i]);
        rc = slot_account(s, sl, account);
        if (rc == 1) {
            *uid = ids[i];
            *slot = sl;
            *via = "login_list";
            return 0;
        }
        if (sl > 0 && rc == 0) return -2;
    }
    /* FW 12.x/13.x sometimes reports no foreground/login user when only one
     * activated account slot exists in the registry: pick it if unambiguous. */
    if (s->reg_get_str) {
        int found_slot = -1, active_count = 0, unact_count = 0;
        unsigned char found_acct[8];

        for (i = 1; i <= 16; i++) {
            char sname[32] = "", stype[20] = "";
            unsigned char cand[8];

            if (s->reg_get_str(key_user_name((uint32_t)i), sname, (int)sizeof sname) != 0 || !sname[0]) continue;
            rc = slot_account(s, i, cand);
            (void)s->reg_get_str(key_account_type((uint32_t)i), stype, (int)sizeof stype);
            if (rc == 1 && !strcmp(stype, "np")) {
                found_slot = i;
                memcpy(found_acct, cand, 8);
                active_count++;
            } else if (rc == 0) {
                unact_count++;
            }
        }
        if (active_count == 1) {
            int suid = 0;
            (void)s->reg_get_int(key_user_id((uint32_t)found_slot), &suid);
            *uid = suid;
            *slot = found_slot;
            *via = "registry";
            memcpy(account, found_acct, 8);
            return 0;
        }
        if (active_count == 0 && unact_count > 0) return -2;
    }
    return -1;
}

static int cancel_pin(struct rp_syms *s)
{
    int rc = 0;

    if (!s->notify) return 0;
    sony_lock();
    rc = s->notify(1);
    usleep(SONY_POST_SLEEP_US);
    sony_unlock();
    return rc;
}

static pthread_mutex_t g_rp_lock = PTHREAD_MUTEX_INITIALIZER;

static int pin_route(struct http_stream *stream)
{
    struct rp_syms s;
    unsigned char account[8];
    char account64[13] = "", name[32] = "", pin_text[9], detail[16];
    const char *via = "";
    uint32_t pin = 0;
    int uid = 0, slot = 0, rc = 0, pick = 0;

    pthread_mutex_lock(&g_rp_lock);
    resolve(&s);
    if (!s.init || !s.pin) {
        pthread_mutex_unlock(&g_rp_lock);
        return mgmt_error(stream, 501, "unavailable", "");
    }
    if (!s.reg_get_int || !s.reg_set_int || !s.reg_get_bin) {
        pthread_mutex_unlock(&g_rp_lock);
        return mgmt_error(stream, 502, "registry_error", "");
    }

    sony_lock();
    pick = pick_user(&s, &uid, &slot, &via, account);
    sony_unlock();
    if (pick == -1) {
        pthread_mutex_unlock(&g_rp_lock);
        return mgmt_error(stream, 409, "no_user", "");
    }
    if (pick == -2) {
        pthread_mutex_unlock(&g_rp_lock);
        return mgmt_error(stream, 409, "not_activated", "");
    }
    if (pick != 0) {
        pthread_mutex_unlock(&g_rp_lock);
        return mgmt_error(stream, 502, "registry_error", "");
    }

    sony_lock();
    {
        int enabled = 0;

        if (s.reg_get_int(KEY_SERVICE_ENABLE, &enabled) != 0) pick = -3;
        else if (enabled != 1 && s.reg_set_int(KEY_SERVICE_ENABLE, 1) != 0) pick = -3;
        if (pick != -3 && slot > 0) {
            int user_enabled = 0;

            if (s.reg_get_int(key_user_enable((uint32_t)slot), &user_enabled) == 0 && user_enabled != 1 &&
                s.reg_set_int(key_user_enable((uint32_t)slot), 1) != 0)
                pick = -3;
        }
    }
    sony_unlock();
    if (pick == -3) {
        pthread_mutex_unlock(&g_rp_lock);
        return mgmt_error(stream, 409, "rp_off", "");
    }

    (void)cancel_pin(&s);
    sony_lock();
    rc = s.init(NULL, 0);
    if (rc == RP_ALREADY_INITIALIZED) rc = 0;
    if (rc == 0) rc = s.pin(&pin);
    usleep(SONY_POST_SLEEP_US);
    sony_unlock();
    if (rc != 0) {
        pthread_mutex_unlock(&g_rp_lock);
        snprintf(detail, sizeof detail, "0x%08x", (unsigned)rc);
        return mgmt_error(stream, 502, "pin_failed", detail);
    }
    base64_8(account, account64);
    if (s.user_name) {
        sony_lock();
        (void)s.user_name(uid, name, sizeof name);
        sony_unlock();
        name[sizeof name - 1] = 0;
    }
    if (!name[0] && s.reg_get_str) {
        uint32_t key = slot_key((uint32_t)slot, 16, 65536, 125829632u, 127140352u);

        sony_lock();
        (void)s.reg_get_str(key, name, sizeof name);
        sony_unlock();
        name[sizeof name - 1] = 0;
    }
    pthread_mutex_unlock(&g_rp_lock);
    snprintf(pin_text, sizeof pin_text, "%08u", (unsigned)(pin % 100000000u));
    {
        struct jbuf j;
        int result;

        jb_init(&j);
        jb_add(&j, "{\"pin\":");
        jb_string(&j, pin_text);
        jb_add(&j, ",\"account_id\":");
        jb_string(&j, account64);
        jb_add(&j, ",\"user_name\":");
        jb_string(&j, name);
        jb_add(&j, ",\"account_via\":");
        jb_string(&j, via);
        jb_add(&j, "}");
        result = (j.failed || !j.data) ? mgmt_error(stream, 500, "failed", "no_memory") : http_respond(stream, 200, "application/json", j.data);
        jb_free(&j);
        return result;
    }
}

int rp_pin_route(const struct http_request *r, struct http_stream *stream)
{
    struct rp_syms s;

    if (!strcmp(r->path, "/mgmt/rp/pin") && !strcmp(r->method, "POST")) return pin_route(stream);
    if (!strcmp(r->path, "/mgmt/rp/cancel") && !strcmp(r->method, "POST")) {
        pthread_mutex_lock(&g_rp_lock);
        resolve(&s);
        (void)cancel_pin(&s);
        pthread_mutex_unlock(&g_rp_lock);
        return http_respond(stream, 200, "application/json", "{}");
    }
    return HTTP_NOT_MINE;
}
