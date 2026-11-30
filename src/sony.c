/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Follows ps5upload's sony_api_lock.c and lazy SPRX resolution: one lock for
 * every Sony call, no optional library in DT_NEEDED. */
#include "sony.h"

#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

pthread_mutex_t sony_api_lock = PTHREAD_MUTEX_INITIALIZER;
static sony_test_resolver g_test_resolver;

void sony_lock(void)
{
    pthread_mutex_lock(&sony_api_lock);
}

void sony_unlock(void)
{
    pthread_mutex_unlock(&sony_api_lock);
}

void sony_test_set_resolver(sony_test_resolver resolver)
{
    g_test_resolver = resolver;
}

static void *open_library(const char *library)
{
    char path[160];
    static const char *const roots[] = {"/system/common/lib/", "/system_ex/common/lib/", "/system/priv/lib/"};
    size_t i;

    if (!library) return RTLD_DEFAULT;
    if (strchr(library, '/')) {
        void *h = dlopen(library, RTLD_NOW | RTLD_GLOBAL);

        if (h) return h;
    }
    for (i = 0; i < sizeof roots / sizeof roots[0]; i++) {
        int n = snprintf(path, sizeof path, "%s%s", roots[i], library);

        if (n > 0 && (size_t)n < sizeof path) {
            void *h = dlopen(path, RTLD_NOW | RTLD_GLOBAL);

            if (h) return h;
        }
    }
    return NULL;
}

void *sony_sym(const char *library, const char *symbol)
{
    void *h, *p = NULL;

    if (g_test_resolver) {
        p = g_test_resolver(library, symbol);
        if (p) return p;
    }
    h = open_library(library);
    if (!h) h = RTLD_DEFAULT;
    dlerror();
    p = dlsym(h, symbol);
    (void)dlerror();
    return p;
}
