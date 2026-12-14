/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Telemetry reads the kernel getters, Q10 fan duty, the 0x70-byte power sample,
 * vm.stats page-count memory, the KERN_PROC walk for the running game, and uses
 * HW_GUARD fault recovery. fps comes from the /dev/dce flip counter with a guard
 * page and marker fill, as the difference between client calls. */
#include "hw.h"
#include "apps.h"
#include "crash.h"
#include "mgmt.h"
#include "sony.h"
#include "mp1_clock.h"

#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sysctl.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define FPS_IOCTL 0x80308217UL
#define FPS_IOCTL_SIGNED ((unsigned long)0xFFFFFFFF80308217ULL)
#define FPS_SELECTOR 0x10000000AULL
#define FPS_MASK 0x8000000000ULL
#define FPS_BLOCK_BYTES 0x4000
#define FPS_MARKER 0xA5

/* The KERN_PROC records on the console are walked by raw offsets because the
 * SDK's kinfo_proc does not match the kernel's. */
#define KINFO_STRUCT_MINSIZE 448
#define KINFO_PID_OFFSET 72

struct fps_arg {
    uint64_t selector, mask, output, reserved[3];
} __attribute__((aligned(64)));

typedef int (*int_out_fn)(void *);
typedef int (*temp_fn)(int *);
typedef int (*soc_temp_fn)(int, int *);
typedef size_t (*mem_fn)(void);
typedef int (*power_fn)(void *);
typedef int (*cpu_usage_fn)(int *, void *);
typedef int (*core_clock_fn)(int *);
typedef int (*page_table_fn)(int, int, int *, int *);
typedef int (*big_app_fn)(void);
typedef int (*app_info_fn)(int, void *);

/* The app_info layout: app_id at 0, title_id at offset 16 (measured on hardware;
 * offset 20 returns only the last five characters). The struct is 0x60 bytes,
 * the size every reference passes, so the kernel's write cannot overflow. */
struct hw_app_info {
    uint32_t app_id;
    uint64_t unknown1;
    char title_id[14];
    char unknown2[0x3c];
};

struct sample {
    uint64_t us;
    uint64_t flips;
    int has_flips;
};

static pthread_mutex_t g_hw_lock = PTHREAD_MUTEX_INITIALIZER;
static struct sample g_prev;
static unsigned char *g_fps_block;
static int g_fps_fd = -1;

/* /dev/mp1 for mp1_clock.c: read-only open, two GET ioctls, close. The clock
 * helper refuses every other request, so this path cannot change SMU state. */
static int mp1_open_ro(void *ctx)
{
    (void)ctx;
    return open("/dev/mp1", O_RDONLY);
}

static int mp1_get(void *ctx, int fd, unsigned long req, void *buf)
{
    (void)ctx;
    return ioctl(fd, req, buf);
}

static void mp1_close_fd(void *ctx, int fd)
{
    (void)ctx;
    close(fd);
}

static int64_t mp1_now_ms(void *ctx)
{
    struct timespec ts;

    (void)ctx;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static const mp1_ops_t k_mp1_ops = {mp1_open_ro, mp1_get, mp1_close_fd, mp1_now_ms, NULL};

#ifdef MGMT_TESTING
/* Host tests cannot walk a console process list; the test seeds the pids. */
int hw_test_pid_list[64];
int hw_test_pid_count;
#endif

/* ---- fault guard for the Sony kernel getters ----------------------------------
 * HW_GUARD: the sceKernel* telemetry getters can fault in some loader contexts.
 * Each call runs with a per-thread sigjmp_buf armed;
 * src/crash.c's fatal() sees the arm for SIGSEGV/SIGBUS, re-installs its handler
 * (it is SA_RESETHAND) and siglongjmps back here, so a faulting getter degrades to
 * a null field instead of dropping the plugin. Results go through volatile locals. */
static __thread sigjmp_buf g_hwg_jmp;
static __thread volatile sig_atomic_t g_hwg_armed;
static __thread const char *g_hwg_call;
static __thread size_t g_hwg_call_len;
/* Plain atomic count of threads currently inside HW_GUARD. Checked first in
 * hw_guard_try_recover() so faults on unrelated threads never touch __thread
 * (which under -femulated-tls calls pthread_mutex_lock / malloc). */
static volatile sig_atomic_t g_hwg_active;

int hw_guard_try_recover(int signo, void (*reinstall)(int))
{
    static const char pfx[] = "hw: fault in Sony getter: ";
    static const char sfx[] = " (skipped, reported unavailable)\n";

    if (signo != SIGSEGV && signo != SIGBUS) return 0;
    if (__atomic_load_n(&g_hwg_active, __ATOMIC_ACQUIRE) <= 0) return 0;
    if (!g_hwg_armed) return 0;
    g_hwg_armed = 0;
    __atomic_sub_fetch(&g_hwg_active, 1, __ATOMIC_ACQ_REL);
    if (reinstall) reinstall(signo);
    (void)write(2, pfx, sizeof pfx - 1);
    if (g_hwg_call && g_hwg_call_len) (void)write(2, g_hwg_call, g_hwg_call_len);
    (void)write(2, sfx, sizeof sfx - 1);
    siglongjmp(g_hwg_jmp, signo);
    return 1;
}

#define HW_GUARD(label, stmt)                                            \
    do {                                                                 \
        g_hwg_call = (label);                                            \
        g_hwg_call_len = sizeof(label) - 1;                              \
        if (sigsetjmp(g_hwg_jmp, 1) == 0) {                              \
            g_hwg_armed = 1;                                             \
            __atomic_add_fetch(&g_hwg_active, 1, __ATOMIC_RELEASE);      \
            stmt;                                                        \
            __atomic_sub_fetch(&g_hwg_active, 1, __ATOMIC_ACQ_REL);      \
            g_hwg_armed = 0;                                             \
        } else {                                                         \
            g_hwg_armed = 0;                                             \
        }                                                                \
    } while (0)

static uint64_t now_us(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static void number_or_null(struct jbuf *j, const char *key, double value, int valid, int decimals)
{
    jb_addf(j, "\"%s\":", key);
    if (!valid) jb_add(j, "null");
    else if (decimals == 0) jb_addf(j, "%.0f", value);
    else jb_addf(j, "%.1f", value);
}

static int sysctl_u64(const char *name, uint64_t *out)
{
    unsigned char raw[8];
    size_t size = sizeof raw;

    *out = 0;
    if (sysctlbyname(name, raw, &size, NULL, 0) != 0) return -1;
    if (size == sizeof(uint32_t)) {
        uint32_t value = 0;

        memcpy(&value, raw, sizeof value);
        *out = value;
        return 0;
    }
    if (size == sizeof(uint64_t)) {
        memcpy(out, raw, sizeof *out);
        return 0;
    }
    return -1;
}

static int sysctl_int(const char *name, int *out)
{
    size_t size = sizeof *out;

    if (sysctlbyname(name, out, &size, NULL, 0) != 0) return -1;
    return 0;
}

static int read_flips(uint64_t *flips)
{
    struct fps_arg arg;
    size_t n = FPS_BLOCK_BYTES;
    int rc;

    if (!g_fps_block) {
        unsigned char *m = mmap(NULL, FPS_BLOCK_BYTES * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);

        if (m == MAP_FAILED) return -1;
        if (mprotect(m + FPS_BLOCK_BYTES, FPS_BLOCK_BYTES, PROT_NONE) != 0) {
            munmap(m, FPS_BLOCK_BYTES * 2);
            return -1;
        }
        g_fps_block = m;
    }
    if (g_fps_fd < 0) g_fps_fd = open("/dev/dce", O_RDWR);
    if (g_fps_fd < 0) return -1;
    memset(&arg, 0, sizeof arg);
    memset(g_fps_block, FPS_MARKER, FPS_BLOCK_BYTES);
    arg.selector = FPS_SELECTOR;
    arg.mask = FPS_MASK;
    arg.output = (uint64_t)(uintptr_t)g_fps_block;
    rc = ioctl(g_fps_fd, FPS_IOCTL, &arg);
    if (rc != 0 && errno == EINVAL) {
        memset(g_fps_block, FPS_MARKER, FPS_BLOCK_BYTES);
        rc = ioctl(g_fps_fd, FPS_IOCTL_SIGNED, &arg);
    }
    if (rc != 0) {
        close(g_fps_fd);
        g_fps_fd = -1;
        return -1;
    }
    while (n > 0 && g_fps_block[n - 1] == FPS_MARKER) n--;
    if (n < 16) {
        close(g_fps_fd);
        g_fps_fd = -1;
        return -1;
    }
    memcpy(flips, g_fps_block + 8, sizeof *flips);
    return 0;
}

/* Every pid now, for the running-game lookup. KERN_PROC_PROC, walked by the raw
 * record size at the start of each record. */
static int list_pids(int *out, int cap)
{
#ifdef MGMT_TESTING
    int i, n = hw_test_pid_count < cap ? hw_test_pid_count : cap;

    for (i = 0; i < n; i++) out[i] = hw_test_pid_list[i];
    return n;
#else
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    size_t size = 0;
    unsigned char *buf, *ptr;
    int n = 0;

    if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0 || !size) return -1;
    size += size / 4;
    buf = malloc(size);
    if (!buf) return -1;
    if (sysctl(mib, 4, buf, &size, NULL, 0) != 0) {
        free(buf);
        return -1;
    }
    for (ptr = buf; (size_t)(ptr - buf) + sizeof(int) <= size && n < cap;) {
        int record = 0, pid = 0;

        memcpy(&record, ptr, sizeof record);
        if (record < KINFO_STRUCT_MINSIZE || (size_t)(ptr - buf) + (size_t)record > size) break;
        memcpy(&pid, ptr + KINFO_PID_OFFSET, sizeof pid);
        out[n++] = pid;
        ptr += record;
    }
    free(buf);
    return n;
#endif
}

/* The running game's title id. sceSystemServiceGetAppIdOfRunningBigApp returns an
 * app id, not a pid, so the pids are walked and sceKernelGetAppInfo(pid) answers
 * both the process's app id and its title id; the process whose app id is the
 * running big app's wins, else the first non-NPXS valid title. The SystemService
 * call keeps the Sony lock; the sceKernel* getter must not hold it (a wedged
 * getter would block every AppInstUtil call), so each is fault-guarded instead. */
static int running_game(char id[10])
{
    big_app_fn big = (big_app_fn)sony_sym("libSceSystemService.sprx", "sceSystemServiceGetAppIdOfRunningBigApp");
    app_info_fn info = (app_info_fn)sony_sym(NULL, "sceKernelGetAppInfo");
    int pids[256], count, i, big_id = 0;
    char fallback[10] = "";

    id[0] = 0;
    if (!info) return 0;
    if (big) {
        volatile int got = 0;

        sony_lock();
        got = big();
        usleep(SONY_POST_SLEEP_US);
        sony_unlock();
        big_id = got;
    }
    count = list_pids(pids, 256);
    if (count <= 0) return 0;
    for (i = 0; i < count; i++) {
        struct hw_app_info app;
        char tid[10];
        volatile int rc = -1;
        int k;

        memset(&app, 0, sizeof app);
        HW_GUARD("sceKernelGetAppInfo", rc = info(pids[i], &app));
        if (rc != 0) continue;
        for (k = 0; k < 9; k++) tid[k] = app.title_id[k];
        tid[9] = 0;
        if (!apps_valid_title(tid)) continue;
        if (big_id > 0 && (int)app.app_id == big_id) {
            snprintf(id, 10, "%s", tid);
            return 1;
        }
        if (!fallback[0] && strncmp(tid, "NPXS", 4)) snprintf(fallback, sizeof fallback, "%s", tid);
    }
    if (fallback[0]) {
        snprintf(id, 10, "%s", fallback);
        return 1;
    }
    return 0;
}

static int route_hw(struct http_stream *stream)
{
    int_out_fn model_fn = (int_out_fn)sony_sym(NULL, "sceKernelGetHwModelName");
    temp_fn cpu_temp_fn = (temp_fn)sony_sym(NULL, "sceKernelGetCpuTemperature");
    soc_temp_fn soc_temp_get = (soc_temp_fn)sony_sym(NULL, "sceKernelGetSocSensorTemperature");
    mem_fn mem_fn_p = (mem_fn)sony_sym(NULL, "sceKernelGetDirectMemorySize");
    power_fn power_fn_p = (power_fn)sony_sym(NULL, "sceKernelGetSocPowerConsumption");
    cpu_usage_fn usage_fn = (cpu_usage_fn)sony_sym(NULL, "sceKernelGetCpuUsageAll");
    typedef int (*fan2_fn)(void *, void *);
    fan2_fn fan_fn = (fan2_fn)sony_sym(NULL, "sceKernelGetCurrentFanDuty");
    char model[1024] = "", game_id[10] = "", game_name[256] = "";
    int cores = 0, clock_cores = 0, load = -1, fan_q10 = -1, freq_mhz = 0;
    uint64_t total = 0, used = 0, direct = 0, swap = 0, wired = 0, flips = 0, now = 0, elapsed;
    double temp = 0, soc = 0, watts = -1, fps = -1;
    int has_temp = 0, has_soc = 0, has_power = 0, has_fan = 0, has_direct = 0, has_total = 0, has_used = 0;
    int has_load = 0, has_freq = 0, has_fps = 0, has_swap = 0, has_wired = 0, game;
    const char *mem_source = "";
    struct jbuf j;
    struct sample current;

    /* Serialize telemetry sampling under g_hw_lock so g_fps_block, g_fps_fd,
     * g_prev, and HW_GUARD never race across concurrent /mgmt/hw polls. */
    pthread_mutex_lock(&g_hw_lock);

    /* No sony_lock around the sceKernel* getters: a wedged one would otherwise
     * block every AppInstUtil call. Each is fault-guarded instead. */
    if (model_fn) {
        volatile int ok = 0;

        HW_GUARD("sceKernelGetHwModelName", ok = model_fn(model) == 0);
        if (!ok) model[0] = 0;
        model[sizeof model - 1] = 0;
    }
    if (cpu_temp_fn) {
        volatile int rc = -1;
        int value = 0;

        HW_GUARD("sceKernelGetCpuTemperature", rc = cpu_temp_fn(&value));
        if (rc == 0 && value > -100 && value < 200) {
            temp = value;
            has_temp = 1;
        }
    }
    if (soc_temp_get) {
        volatile int rc = -1;
        int value = 0;

        HW_GUARD("sceKernelGetSocSensorTemperature", rc = soc_temp_get(0, &value));
        if (rc == 0 && value > -100 && value < 200) {
            soc = value;
            has_soc = 1;
        }
    }
    /* CPU clocks: sceKernelGetCpuCoreClock is the cheap Sony getter; if it is
     * unavailable, read the SMU's per-core target clocks from /dev/mp1.
     * No reference-clock fallback: 800 MHz is the fixed TSC rate, not what
     * the cores run at. */
    {
        core_clock_fn core_clock = (core_clock_fn)sony_sym(NULL, "sceKernelGetCpuCoreClock");
        int clocks[16], count = 0, i, maximum = 0;

        memset(clocks, 0, sizeof clocks);
        if (core_clock) {
            volatile int rc = -1;

            HW_GUARD("sceKernelGetCpuCoreClock", rc = core_clock(clocks));
            if (rc == 0) {
                for (i = 0; i < 16; i++) {
                    if (clocks[i] >= 400 && clocks[i] <= 4000) {
                        count++;
                        if (clocks[i] > maximum) maximum = clocks[i];
                    }
                }
            }
        }
        if (count == 0) {
            mp1_clocks_t mp1;

            if (mp1_clocks_read(&k_mp1_ops, &mp1) == MP1_OK) {
                for (i = 0; i < MP1_CORES; i++) {
                    if (mp1.core_mhz[i] > 0) {
                        count++;
                        if ((int)mp1.core_mhz[i] > maximum) maximum = (int)mp1.core_mhz[i];
                    }
                }
            }
        }
        if (count > 0) {
            clock_cores = count;
            freq_mhz = maximum;
            has_freq = 1;
        }
    }
    if (mem_fn_p) {
        volatile uint64_t value = 0;

        HW_GUARD("sceKernelGetDirectMemorySize", value = (uint64_t)mem_fn_p());
        if (value) {
            direct = value;
            has_direct = 1;
        }
    }
    if (power_fn_p) {
        /* The getter writes into a zeroed 256-byte aligned buffer; the 0x70-byte
         * sample is copied out. A rail over 200 W is noise and skipped; the total
         * must be plausible. */
        _Alignas(16) unsigned char power_out[256];
        union {
            unsigned char bytes[0x70];
            uint32_t u32[0x70 / 4];
        } power;
        volatile int rc = -1;
        uint64_t mw = 0;
        int i;

        memset(power_out, 0, sizeof power_out);
        memset(&power, 0, sizeof power);
        HW_GUARD("sceKernelGetSocPowerConsumption", rc = power_fn_p(power_out));
        if (rc == 0) {
            memcpy(&power, power_out, sizeof power);
            for (i = 0; i < 8; i++) {
                uint32_t rail = power.u32[i * 3];

                if (rail <= 200000) mw += rail;
            }
            if (mw && mw <= 500000) {
                watts = mw / 1000.0;
                has_power = 1;
            }
        }
    }
    if (usage_fn) {
        int per_core[256];
        _Alignas(16) unsigned char count_out[256];
        volatile int rc = -1;
        int count = 0, i, valid = 0;
        long sum = 0;

        memset(per_core, 0, sizeof per_core);
        memset(count_out, 0, sizeof count_out);
        HW_GUARD("sceKernelGetCpuUsageAll", rc = usage_fn(per_core, count_out));
        memcpy(&count, count_out, sizeof count);
        if (rc == 0 && count > 0 && count <= 16) {
            for (i = 0; i < count; i++) {
                cores++;
                if (per_core[i] >= 0 && per_core[i] <= 100) {
                    sum += per_core[i];
                    valid++;
                }
            }
            if (valid) {
                load = (int)(sum / valid);
                has_load = 1;
            }
        }
    }
    if (fan_fn) {
        _Alignas(16) unsigned char duty_out[256], scratch[256];
        volatile int rc = -1;
        uint16_t duty = 0;

        memset(duty_out, 0, sizeof duty_out);
        memset(scratch, 0, sizeof scratch);
        HW_GUARD("sceKernelGetCurrentFanDuty", rc = fan_fn(duty_out, scratch));
        memcpy(&duty, duty_out, sizeof duty);
        if (rc == 0 && duty <= 1024) {
            fan_q10 = duty;
            has_fan = 1;
        }
    }

    /* Memory first through the approved page-table helper, then the page-count
     * sysctls, then a 16 GiB fallback. Never hw.physmem (unapproved on PS5:
     * every call writes an error to the kernel log). */
    {
        page_table_fn page_table = (page_table_fn)sony_sym(NULL, "get_page_table_stats");
        int pt_total = 0, pt_free = 0;

        if (page_table) {
            volatile int rc = -1;

            HW_GUARD("get_page_table_stats", rc = page_table(1, 1, &pt_total, &pt_free));
            if (rc == 0 && pt_total > 0 && pt_free >= 0 && pt_free <= pt_total) {
                total = (uint64_t)pt_total * (1 << 20);
                used = (uint64_t)(pt_total - pt_free) * (1 << 20);
                has_total = 1;
                has_used = 1;
                mem_source = "page_table";
            }
            if (!has_total) {
                int cpu_total = 0, cpu_free = 0, gpu_total = 0, gpu_free = 0;
                volatile int cpu_rc = -1, gpu_rc = -1;

                HW_GUARD("get_page_table_stats cpu", cpu_rc = page_table(0, 1, &cpu_total, &cpu_free));
                HW_GUARD("get_page_table_stats gpu", gpu_rc = page_table(0, 2, &gpu_total, &gpu_free));
                if (cpu_rc == 0 && gpu_rc == 0
                        && cpu_total > 0 && gpu_total > 0
                        && cpu_free >= 0 && cpu_free <= cpu_total
                        && gpu_free >= 0 && gpu_free <= gpu_total) {
                    total = (uint64_t)(cpu_total + gpu_total) * (1 << 20);
                    used = (uint64_t)((cpu_total - cpu_free) + (gpu_total - gpu_free)) * (1 << 20);
                    has_total = 1;
                    has_used = 1;
                    mem_source = "page_table";
                }
            }
        }
        if (!has_total) {
            uint64_t pages = 0, free_pages = 0;
            int pagesize = 0;

            sysctl_int("hw.pagesize", &pagesize);
            if (pagesize > 0 && sysctl_u64("vm.stats.vm.v_page_count", &pages) == 0 && pages) {
                total = pages * (uint64_t)pagesize;
                has_total = 1;
                mem_source = "sysctl";
                if (sysctl_u64("vm.stats.vm.v_free_count", &free_pages) == 0 && free_pages <= pages) {
                    used = (pages - free_pages) * (uint64_t)pagesize;
                    has_used = 1;
                }
            }
        }
        if (!has_total) {
            total = 16ULL * 1024 * 1024 * 1024;
            has_total = 1;
            mem_source = "fallback";
        }
    }
    /* Swap and wired pages are optional extras; both sysctls are approved on
     * the firmware measured so far. If either refuses, the field stays
     * null and the page shows a dash. */
    {
        uint64_t swap_total = 0, swap_avail_pages = 0, pages = 0;
        int pagesize = 0;

        sysctl_int("hw.pagesize", &pagesize);
        if (pagesize > 0) {
            if (sysctl_u64("vm.swap_total", &swap_total) == 0 && swap_total > 0
                    && sysctl_u64("vm.swap_avail", &swap_avail_pages) == 0) {
                uint64_t available = swap_avail_pages * (uint64_t)pagesize;
                swap = available < swap_total ? swap_total - available : 0;
                has_swap = 1;
            }
            if (sysctl_u64("vm.stats.vm.v_wire_count", &pages) == 0 && pages > 0) {
                wired = pages * (uint64_t)pagesize;
                has_wired = 1;
            } else if (sysctl_u64("vm.stats.vm0.v_wire_count", &pages) == 0 && pages > 0) {
                wired = pages * (uint64_t)pagesize;
                has_wired = 1;
            }
        }
    }
    /* hw.ncpu is logical CPUs (16 on a PS5, 8 cores × SMT2); the SMU
     * reports the eight physical cores. The page labels this "logical
     * cores", so prefer the sysctl and keep the clock count as fallback. */
    if (!cores) {
        int ncpu = 0;

        cores = clock_cores;
        if (sysctl_int("hw.ncpu", &ncpu) == 0 && ncpu > 0 && ncpu <= 256) cores = ncpu;
    }

    game = running_game(game_id);
    if (game && read_flips(&flips) == 0) has_fps = 1;
    now = now_us();

    memset(&current, 0, sizeof current);
    current.us = now;
    current.has_flips = has_fps;
    current.flips = flips;
    elapsed = now > g_prev.us ? now - g_prev.us : 0;
    if (g_prev.us && elapsed >= 500000 && elapsed <= 30000000) {
        if (has_fps && g_prev.has_flips && flips >= g_prev.flips) fps = (double)(flips - g_prev.flips) * 1000000.0 / elapsed;
    }
    g_prev = current;
    pthread_mutex_unlock(&g_hw_lock);

    if (game) apps_title_name(game_id, NULL, game_name, sizeof game_name);
    jb_init(&j);
    jb_add(&j, "{\"model\":");
    if (model[0]) jb_string(&j, model);
    else jb_add(&j, "null");
    jb_add(&j, ",\"cpu\":{");
    number_or_null(&j, "freq_mhz", freq_mhz, has_freq, 0);
    jb_add(&j, ",");
    number_or_null(&j, "temp_c", temp, has_temp, 1);
    jb_add(&j, ",");
    number_or_null(&j, "soc_temp_c", soc, has_soc, 1);
    jb_add(&j, ",");
    number_or_null(&j, "power_w", watts, has_power, 1);
    jb_add(&j, ",");
    number_or_null(&j, "load_pct", load, has_load, 1);
    jb_add(&j, ",");
    number_or_null(&j, "fan_pct", fan_q10 * 100.0 / 1024.0, has_fan, 1);
    jb_addf(&j, ",\"cores\":%d", cores);
    jb_add(&j, ",\"load_checked\":true}");
    jb_add(&j, ",\"memory\":{");
    if (has_total) jb_addf(&j, "\"total_bytes\":%" PRIu64 ",", total);
    else jb_add(&j, "\"total_bytes\":null,");
    if (has_used) jb_addf(&j, "\"used_bytes\":%" PRIu64 ",", used);
    else jb_add(&j, "\"used_bytes\":null,");
    if (has_direct) jb_addf(&j, "\"direct_bytes\":%" PRIu64, direct);
    else jb_add(&j, "\"direct_bytes\":null");
    jb_add(&j, ",");
    if (has_swap) jb_addf(&j, "\"swap_bytes\":%" PRIu64, swap);
    else jb_add(&j, "\"swap_bytes\":null");
    jb_add(&j, ",");
    if (has_wired) jb_addf(&j, "\"wired_bytes\":%" PRIu64, wired);
    else jb_add(&j, "\"wired_bytes\":null");
    if (mem_source[0]) {
        jb_add(&j, ",\"source\":");
        jb_string(&j, mem_source);
    }
    jb_add(&j, ",\"checked\":true}");
    jb_add(&j, ",\"game\":");
    if (!game) jb_add(&j, "null");
    else {
        jb_add(&j, "{\"title_id\":");
        jb_string(&j, game_id);
        jb_add(&j, ",\"title_name\":");
        jb_string(&j, game_name);
        jb_add(&j, ",\"fps\":");
        if (fps >= 0) jb_addf(&j, "%.1f", fps);
        else jb_add(&j, "null");
        jb_add(&j, "}");
    }
    jb_add(&j, "}");
    {
        int result = j.failed ? mgmt_error(stream, 500, "failed", "no_memory") : http_respond(stream, 200, "application/json", j.data);

        jb_free(&j);
        return result;
    }
}

int hw_route(const struct http_request *r, struct http_stream *stream)
{
    if (!strcmp(r->path, "/mgmt/hw") && !strcmp(r->method, "GET")) return route_hw(stream);
    return HTTP_NOT_MINE;
}
