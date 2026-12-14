/* SPDX-License-Identifier: GPL-3.0-or-later */
/* A fatal signal ends the log with the instruction, the address and the last step.
 * SIGKILL and a console reset leave nothing, which tells those two apart.
 *
 * Everything in fatal() and handle_stop() is strictly async-signal-safe: no __thread
 * (which under -femulated-tls calls pthread_mutex_lock / malloc), no stdio/vsnprintf,
 * and no log mutex. Output goes straight to log_emergency() (write + fsync). */
#include "crash.h"
#include "log.h"

#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>

#ifdef CRASH_TESTING
#define FAULT_INSTRUCTION(state) ((void)(state), 0UL)   /* the field's name differs off FreeBSD */
#else
#define FAULT_INSTRUCTION(state) ((state) ? (unsigned long)(state)->uc_mcontext.mc_rip : 0UL)
#endif

static const char *volatile g_stage = "start";
static void (*volatile g_on_stop)(void);
static volatile sig_atomic_t g_stop_count;
static volatile sig_atomic_t g_in_fatal;
static unsigned char g_altstack[32768];

struct em_buf {
    char data[256];
    size_t used;
};

static void em_str(struct em_buf *b, const char *s)
{
    if (!s) s = "(null)";
    while (*s && b->used < sizeof b->data) b->data[b->used++] = *s++;
}

static void em_dec(struct em_buf *b, int v)
{
    char tmp[16];
    size_t n = 0;
    unsigned u;

    if (v < 0) {
        em_str(b, "-");
        u = (unsigned)(-(v + 1)) + 1u;
    } else {
        u = (unsigned)v;
    }
    do {
        tmp[n++] = (char)('0' + (u % 10u));
        u /= 10u;
    } while (u && n < sizeof tmp);
    while (n && b->used < sizeof b->data) b->data[b->used++] = tmp[--n];
}

static void em_hex(struct em_buf *b, uintptr_t v)
{
    static const char hex[] = "0123456789abcdef";
    char tmp[20];
    size_t n = 0;

    em_str(b, "0x");
    do {
        tmp[n++] = hex[v & 0xfu];
        v >>= 4;
    } while (v && n < sizeof tmp);
    while (n && b->used < sizeof b->data) b->data[b->used++] = tmp[--n];
}

void crash_stage(const char *what)
{
    g_stage = what;
}

void crash_set_stop(void (*on_stop)(void))
{
    g_on_stop = on_stop;
}

/* src/hw.c's strong override arms a per-thread recovery point around the Sony
 * telemetry getters, which can fault in some contexts; this weak no-op is what
 * every binary without hw.c gets. */
__attribute__((weak)) int hw_guard_try_recover(int signo, void (*reinstall)(int))
{
    (void)signo;
    (void)reinstall;
    return 0;
}

static void fatal(int signo, siginfo_t *info, void *context)
{
    const ucontext_t *state = context;
    struct em_buf b;

    /* An armed hardware getter faulted: jump back without disarming the handler
     * (no SA_RESETHAND window), so concurrent callers stay protected. */
    (void)hw_guard_try_recover(signo, NULL);
    if (__atomic_exchange_n(&g_in_fatal, 1, __ATOMIC_ACQ_REL)) _exit(3);
    signal(signo, SIG_DFL);
    b.used = 0;
    em_str(&b, "fatal signal ");
    em_dec(&b, signo);
    em_str(&b, ": instruction ");
    em_hex(&b, (uintptr_t)FAULT_INSTRUCTION(state));
    em_str(&b, ", address ");
    em_hex(&b, (uintptr_t)(info ? info->si_addr : NULL));
    em_str(&b, ", this ELF's handler at ");
    em_hex(&b, (uintptr_t)(void *)fatal);
    em_str(&b, ", last step: ");
    em_str(&b, g_stage);
    em_str(&b, "\n");
    log_emergency(b.data, b.used);
    _exit(3);
}

static void handle_stop(int signo)
{
    void (*fn)(void) = g_on_stop;
    struct em_buf b;

    b.used = 0;
    if (fn && __atomic_add_fetch(&g_stop_count, 1, __ATOMIC_ACQ_REL) == 1) {
        em_str(&b, "signal ");
        em_dec(&b, signo);
        em_str(&b, ": stop requested, last step: ");
        em_str(&b, g_stage);
        em_str(&b, "\n");
        log_emergency(b.data, b.used);
        fn();
        return;
    }
    signal(signo, SIG_DFL);
    em_str(&b, "signal ");
    em_dec(&b, signo);
    em_str(&b, ": stopping immediately, last step: ");
    em_str(&b, g_stage);
    em_str(&b, "\n");
    log_emergency(b.data, b.used);
    _exit(3);
}

static void catch_signal(int signo)
{
    struct sigaction action;

    memset(&action, 0, sizeof action);
    action.sa_sigaction = fatal;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&action.sa_mask);
    sigaction(signo, &action, NULL);
}

static void catch_stop(int signo)
{
    struct sigaction action;

    memset(&action, 0, sizeof action);
    action.sa_handler = handle_stop;
    sigemptyset(&action.sa_mask);
    sigaction(signo, &action, NULL);
}

void crash_log_start(void)
{
    static const int fatal_signals[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGSYS, SIGXCPU, SIGXFSZ};
    static const int stop_signals[] = {SIGTERM, SIGHUP, SIGINT, SIGQUIT, SIGUSR1, SIGUSR2};
    stack_t alt;
    size_t i;

    memset(&alt, 0, sizeof alt);
    alt.ss_sp = g_altstack;
    alt.ss_size = sizeof g_altstack;
    (void)sigaltstack(&alt, NULL);
    for (i = 0; i < sizeof fatal_signals / sizeof fatal_signals[0]; i++) catch_signal(fatal_signals[i]);
    for (i = 0; i < sizeof stop_signals / sizeof stop_signals[0]; i++) catch_stop(stop_signals[i]);
    /* A browser that goes away must end a write, not the process. */
    signal(SIGPIPE, SIG_IGN);
}
