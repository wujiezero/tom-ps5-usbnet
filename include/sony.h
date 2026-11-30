/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef SONY_H
#define SONY_H
/* The one process-wide lock every Sony API call is taken under, and the lazy
 * resolver for libraries that must not enter DT_NEEDED. Follows ps5upload's
 * sony_api_lock.h / register.c loader split. */
#include <pthread.h>
#include <unistd.h>

extern pthread_mutex_t sony_api_lock;
#define SONY_POST_SLEEP_US 200000u

void sony_lock(void);
void sony_unlock(void);
/* `library` is a leaf or absolute name; NULL searches what is already loaded. */
void *sony_sym(const char *library, const char *symbol);

/* tests/sony_stub.c installs its answers here; production leaves it NULL. */
typedef void *(*sony_test_resolver)(const char *library, const char *symbol);
void sony_test_set_resolver(sony_test_resolver resolver);
#endif
