/* SPDX-License-Identifier: GPL-3.0-or-later */
/* A fatal signal ends the log with the instruction, the address and the last step.
 * SIGKILL and a console reset leave nothing, which tells those two apart.
 *
 * The handler calls what a signal handler should not, because the process is going
 * anyway. SA_RESETHAND means a fault in here ends it at once. */
#include "crash.h"
#include "log.h"

#include <signal.h>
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
static __thread volatile sig_atomic_t g_in_fatal;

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

    /* An armed hardware getter faulted: jump back without disarming the handler
     * (no SA_RESETHAND window), so concurrent callers stay protected. */
    (void)hw_guard_try_recover(signo, NULL);
    if (g_in_fatal) _exit(3);
    g_in_fatal = 1;
    signal(signo, SIG_DFL);
    say("fatal signal %d: instruction %#lx, address %p, this ELF's handler at %p, last step: %s", signo,
        FAULT_INSTRUCTION(state), info ? info->si_addr : NULL, (void *)fatal, g_stage);
    checkpoint();
    _exit(3);
}

static void handle_stop(int signo)
{
    void (*fn)(void) = g_on_stop;

    if (fn && ++g_stop_count == 1) {
        fn();
        return;
    }
    signal(signo, SIG_DFL);
    say("signal %d: stopping immediately, last step: %s", signo, g_stage);
    checkpoint();
    _exit(3);
}

static void catch_signal(int signo)
{
    struct sigaction action;

    memset(&action, 0, sizeof action);
    action.sa_sigaction = fatal;
    action.sa_flags = SA_SIGINFO;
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
    static const int fatal_signals[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGSYS};
    static const int stop_signals[] = {SIGTERM, SIGHUP, SIGINT, SIGQUIT, SIGUSR1, SIGUSR2};
    size_t i;

    for (i = 0; i < sizeof fatal_signals / sizeof fatal_signals[0]; i++) catch_signal(fatal_signals[i]);
    for (i = 0; i < sizeof stop_signals / sizeof stop_signals[0]; i++) catch_stop(stop_signals[i]);
    /* A browser that goes away must end a write, not the process. */
    signal(SIGPIPE, SIG_IGN);
}
