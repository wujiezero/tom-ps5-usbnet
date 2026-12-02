/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CRASH_H
#define CRASH_H

/* Writes a fatal signal to the log before the process goes. See crash.c. */
void crash_log_start(void);
/* What the log should name as the last step. The text must stay valid for good. */
void crash_stage(const char *what);
/* Optional async-signal-safe callback invoked on the first SIGTERM/SIGHUP so
 * the main loop can shut down cleanly instead of calling _exit(3). */
void crash_set_stop(void (*on_stop)(void));
/* Per-thread fault recovery hook overridden by src/hw.c. */
int hw_guard_try_recover(int signo, void (*reinstall)(int));
#endif
