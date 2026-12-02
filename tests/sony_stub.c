/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Host test double for the Sony surface used by the management API. */
#include "sony.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_MOUNTS 32
#define MAX_REG 256

struct mount_row {
    char target[768];
    char source[768];
};

struct reg_row {
    uint32_t key;
    int integer;
    char text[80];
    unsigned char binary[8];
    int has_int, has_text, has_bin;
};

static struct mount_row g_mounts[MAX_MOUNTS];
static struct reg_row g_regs[MAX_REG];
static int g_pin_rc, g_install_rc, g_uninstall_rc, g_standby_calls, g_cancel_calls;
static uint32_t g_pin = 12345678;
static int g_foreground = 10000001, g_big_pid;
static int g_cpu_load = 33, g_cpu_cores = 16, g_fan_q10 = 512, g_cpu_temp = 55, g_soc_temp = 61;
static long g_cpu_freq = 3500000000L;
static size_t g_direct_mem = (size_t)4 * 1024 * 1024 * 1024;
static int g_page_total_mb = 16384, g_page_free_mb = 12000;
static char g_app_title[16] = "PPSA01234";

int sony_test_pin_rc(int rc) { int old = g_pin_rc; g_pin_rc = rc; return old; }
int sony_test_install_rc(int rc) { int old = g_install_rc; g_install_rc = rc; return old; }
int sony_test_uninstall_rc(int rc) { int old = g_uninstall_rc; g_uninstall_rc = rc; return old; }
int sony_test_standby_calls(void) { return __atomic_load_n(&g_standby_calls, __ATOMIC_ACQUIRE); }
int sony_test_cancel_calls(void) { return __atomic_load_n(&g_cancel_calls, __ATOMIC_ACQUIRE); }
const char *sony_test_mount_source(const char *target)
{
    int i;

    for (i = 0; i < MAX_MOUNTS; i++)
        if (g_mounts[i].target[0] && !strcmp(g_mounts[i].target, target)) return g_mounts[i].source;
    return NULL;
}
void sony_test_reset(void)
{
    memset(g_mounts, 0, sizeof g_mounts);
    memset(g_regs, 0, sizeof g_regs);
    g_pin_rc = g_install_rc = g_uninstall_rc = 0;
    __atomic_store_n(&g_standby_calls, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_cancel_calls, 0, __ATOMIC_RELEASE);
    g_pin = 12345678;
    g_foreground = 10000001;
    g_big_pid = 0;
}

static struct reg_row *reg_row(uint32_t key, int create)
{
    int i, empty = -1;

    for (i = 0; i < MAX_REG; i++) {
        if (g_regs[i].key == key) return g_regs + i;
        if (!g_regs[i].key && empty < 0) empty = i;
    }
    if (!create || empty < 0) return NULL;
    g_regs[empty].key = key;
    return g_regs + empty;
}

int sony_test_mount_nullfs(const char *target, const char *source)
{
    int i;

    if (sony_test_mount_source(target)) return -1;
    for (i = 0; i < MAX_MOUNTS; i++)
        if (!g_mounts[i].target[0]) {
            snprintf(g_mounts[i].target, sizeof g_mounts[i].target, "%s", target);
            snprintf(g_mounts[i].source, sizeof g_mounts[i].source, "%s", source);
            return 0;
        }
    return -1;
}

int sony_test_unmount(const char *target)
{
    int i;

    for (i = 0; i < MAX_MOUNTS; i++)
        if (g_mounts[i].target[0] && !strcmp(g_mounts[i].target, target)) {
            g_mounts[i].target[0] = 0;
            g_mounts[i].source[0] = 0;
            return 0;
        }
    return -1;
}

int sony_test_mount_type(const char *target, char *type, size_t capacity)
{
    if (!sony_test_mount_source(target)) return 0;
    snprintf(type, capacity, "nullfs");
    return 1;
}

int sony_test_install(const char *id, int all, uint32_t *rc)
{
    (void)id;
    (void)all;
    *rc = (uint32_t)g_install_rc;
    return g_install_rc == 0 || (uint32_t)g_install_rc == 0x80990002u ? 0 : -1;
}

int sony_test_uninstall(const char *id, uint32_t *rc)
{
    (void)id;
    *rc = (uint32_t)g_uninstall_rc;
    return g_uninstall_rc ? -1 : 0;
}

static int reg_get_int(uint32_t key, int *out)
{
    struct reg_row *r = reg_row(key, 0);

    if (!r || !r->has_int) return -1;
    *out = r->integer;
    return 0;
}

static int reg_set_int(uint32_t key, int value)
{
    struct reg_row *r = reg_row(key, 1);

    if (!r) return -1;
    r->integer = value;
    r->has_int = 1;
    return 0;
}

static int reg_get_str(uint32_t key, char *out, int cap)
{
    struct reg_row *r = reg_row(key, 0);

    if (!r || !r->has_text) return -1;
    snprintf(out, (size_t)cap, "%s", r->text);
    return 0;
}

static int reg_set_str(uint32_t key, const char *value, size_t size)
{
    struct reg_row *r = reg_row(key, 1);

    if (!r || !value || size == 0) return -1;
    if (size >= sizeof r->text) size = sizeof r->text - 1;
    memset(r->text, 0, sizeof r->text);
    memcpy(r->text, value, size);
    r->text[sizeof r->text - 1] = 0;
    r->has_text = 1;
    return 0;
}

static int reg_get_bin(uint32_t key, void *out, size_t cap)
{
    struct reg_row *r = reg_row(key, 0);

    if (!r || !r->has_bin || cap < 8) return -1;
    memcpy(out, r->binary, 8);
    return 0;
}

static int reg_set_bin(uint32_t key, const void *value, size_t size)
{
    struct reg_row *r = reg_row(key, 1);

    if (!r || !value || size < 8) return -1;
    memcpy(r->binary, value, 8);
    r->has_bin = 1;
    return 0;
}

void sony_test_reg_int(uint32_t key, int value)
{
    struct reg_row *r = reg_row(key, 1);

    r->integer = value;
    r->has_int = 1;
}

void sony_test_reg_text(uint32_t key, const char *value)
{
    struct reg_row *r = reg_row(key, 1);

    snprintf(r->text, sizeof r->text, "%s", value);
    r->has_text = 1;
}

void sony_test_reg_bin(uint32_t key, const unsigned char value[8])
{
    struct reg_row *r = reg_row(key, 1);

    memcpy(r->binary, value, 8);
    r->has_bin = 1;
}

static int user_init(void *unused) { (void)unused; return 0; }
static int user_foreground(int *out) { *out = g_foreground; return 0; }
static int user_list(int *out) { int i; for (i = 0; i < 16; i++) out[i] = -1; out[0] = g_foreground; return 0; }
static int user_name(int32_t uid, char *out, size_t cap) { (void)uid; snprintf(out, cap, "tester"); return 0; }
static int rp_init(void *a, size_t b) { (void)a; (void)b; return 0; }
static int rp_pin(uint32_t *out) { *out = g_pin; return g_pin_rc; }
static int rp_notify(int code) { (void)code; __atomic_fetch_add(&g_cancel_calls, 1, __ATOMIC_RELEASE); return 0; }
static int standby_enter(void) { __atomic_fetch_add(&g_standby_calls, 1, __ATOMIC_RELEASE); return 0; }
static int hw_model(char *out) { snprintf(out, 256, "CFI-2000"); return 0; }
static int hw_temp(int *out) { *out = g_cpu_temp; return 0; }
static int hw_soc(int sensor, int *out) { (void)sensor; *out = g_soc_temp; return 0; }
static long hw_freq(void) { return g_cpu_freq; }
static int hw_core_clock(int *out) { int i; for (i = 0; i < 16; i++) out[i] = 0; for (i = 0; i < 8; i++) out[i] = 3200; return 0; }
static int hw_page_table(int vm, int type, int *total, int *free_mb) { (void)vm; (void)type; *total = g_page_total_mb; *free_mb = g_page_free_mb; return 0; }
static size_t hw_mem(void) { return g_direct_mem; }
static int hw_power(void *out) { uint32_t *v = out; int i; memset(out, 0, 0x70); for (i = 0; i < 8; i++) v[i * 3] = 20000 + i * 1000; return 0; }
static int hw_usage(int *per, void *count_out) { int i; for (i = 0; i < 16; i++) per[i] = g_cpu_load; memcpy(count_out, &g_cpu_cores, sizeof g_cpu_cores); return 0; }
static int hw_fan(void *out, void *scratch) { uint16_t v = (uint16_t)g_fan_q10; (void)scratch; memcpy(out, &v, sizeof v); return 0; }
/* sceSystemServiceGetAppIdOfRunningBigApp returns an app id, not a pid; the one
 * fake process (g_big_pid) carries that app id in its app_info. */
static int big_app(void) { return g_big_pid ? g_big_pid + 1000 : 0; }
struct app_info_local { uint32_t app_id; uint64_t x1; char title_id[14]; char x2[0x3c]; };
static int app_info(int pid, void *out) { struct app_info_local *a = out; if (pid != g_big_pid || !pid) return -1; memset(a, 0, sizeof *a); a->app_id = (uint32_t)(pid + 1000); snprintf(a->title_id, sizeof a->title_id, "%.9s", g_app_title); return 0; }
void sony_test_big_app(int pid, const char *title) { g_big_pid = pid; snprintf(g_app_title, sizeof g_app_title, "%s", title); }

static void *resolver(const char *library, const char *symbol)
{
    (void)library;
    if (!strcmp(symbol, "sceAppInstUtilInitialize")) return (void *)user_init;
    if (!strcmp(symbol, "sceAppInstUtilAppInstallTitleDir")) return (void *)user_init;
    if (!strcmp(symbol, "sceAppInstUtilAppInstallAll")) return (void *)user_init;
    if (!strcmp(symbol, "sceAppInstUtilAppUnInstall")) return (void *)user_init;
    if (!strcmp(symbol, "sceRegMgrGetInt")) return (void *)reg_get_int;
    if (!strcmp(symbol, "sceRegMgrSetInt")) return (void *)reg_set_int;
    if (!strcmp(symbol, "sceRegMgrGetStr")) return (void *)reg_get_str;
    if (!strcmp(symbol, "sceRegMgrSetStr")) return (void *)reg_set_str;
    if (!strcmp(symbol, "sceRegMgrGetBin")) return (void *)reg_get_bin;
    if (!strcmp(symbol, "sceRegMgrSetBin")) return (void *)reg_set_bin;
    if (!strcmp(symbol, "sceUserServiceInitialize")) return (void *)user_init;
    if (!strcmp(symbol, "sceUserServiceGetForegroundUser")) return (void *)user_foreground;
    if (!strcmp(symbol, "sceUserServiceGetLoginUserIdList")) return (void *)user_list;
    if (!strcmp(symbol, "sceUserServiceGetUserName")) return (void *)user_name;
    if (!strcmp(symbol, "sceRemoteplayInitialize")) return (void *)rp_init;
    if (!strcmp(symbol, "sceRemoteplayGeneratePinCode")) return (void *)rp_pin;
    if (!strcmp(symbol, "sceRemoteplayNotifyPinCodeError")) return (void *)rp_notify;
    if (!strcmp(symbol, "sceSystemStateMgrEnterStandby")) return (void *)standby_enter;
    if (!strcmp(symbol, "sceKernelGetHwModelName")) return (void *)hw_model;
    if (!strcmp(symbol, "sceKernelGetCpuTemperature")) return (void *)hw_temp;
    if (!strcmp(symbol, "sceKernelGetSocSensorTemperature")) return (void *)hw_soc;
    if (!strcmp(symbol, "sceKernelGetCpuFrequency")) return (void *)hw_freq;
    if (!strcmp(symbol, "sceKernelGetCpuCoreClock")) return (void *)hw_core_clock;
    if (!strcmp(symbol, "get_page_table_stats")) return (void *)hw_page_table;
    if (!strcmp(symbol, "sceKernelGetDirectMemorySize")) return (void *)hw_mem;
    if (!strcmp(symbol, "sceKernelGetSocPowerConsumption")) return (void *)hw_power;
    if (!strcmp(symbol, "sceKernelGetCpuUsageAll")) return (void *)hw_usage;
    if (!strcmp(symbol, "sceKernelGetCurrentFanDuty")) return (void *)hw_fan;
    if (!strcmp(symbol, "sceSystemServiceGetAppIdOfRunningBigApp")) return (void *)big_app;
    if (!strcmp(symbol, "sceKernelGetAppInfo")) return (void *)app_info;
    return NULL;
}

void sony_test_install_resolver(void)
{
    sony_test_set_resolver(resolver);
}
