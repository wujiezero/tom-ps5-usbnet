/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Follows ps5upload's sony_api_lock.c and lazy SPRX resolution: one lock for
 * every Sony call, no optional library in DT_NEEDED. */
#include "sony.h"

#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#define MAX_CACHED_LIBS 32
#define MAX_CACHED_SYMS 64

struct lib_entry {
    char name[128];
    void *handle;
};

struct sym_entry {
    char library[64];
    char symbol[96];
    void *ptr;
};

pthread_mutex_t sony_api_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_sym_lock = PTHREAD_MUTEX_INITIALIZER;
static sony_test_resolver g_test_resolver;
static struct lib_entry g_libs[MAX_CACHED_LIBS];
static size_t g_lib_count;
static struct sym_entry g_syms[MAX_CACHED_SYMS];
static size_t g_sym_count;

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
    pthread_mutex_lock(&g_sym_lock);
    g_test_resolver = resolver;
    g_lib_count = 0;
    g_sym_count = 0;
    pthread_mutex_unlock(&g_sym_lock);
}

/* Caller holds g_sym_lock. */
static void *open_library(const char *library)
{
    char path[160];
    static const char *const roots[] = {"/system/common/lib/", "/system_ex/common/lib/", "/system/priv/lib/"};
    void *h;
    size_t i;

    if (!library) return RTLD_DEFAULT;
    for (i = 0; i < g_lib_count; i++) {
        if (!strcmp(g_libs[i].name, library)) return g_libs[i].handle;
    }
    /* Try the bare name first so PS5's rtld_sprx sysmodtab and randomized
     * firmware paths match before falling back to static root prefixes. */
    h = dlopen(library, RTLD_NOW | RTLD_GLOBAL);
    if (!h && !strchr(library, '/')) {
        for (i = 0; i < sizeof roots / sizeof roots[0]; i++) {
            int n = snprintf(path, sizeof path, "%s%s", roots[i], library);

            if (n > 0 && (size_t)n < sizeof path) {
                h = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
                if (h) break;
            }
        }
    }
    if (g_lib_count < MAX_CACHED_LIBS && strlen(library) < sizeof g_libs[0].name) {
        snprintf(g_libs[g_lib_count].name, sizeof g_libs[0].name, "%s", library);
        g_libs[g_lib_count].handle = h;
        g_lib_count++;
    }
    return h;
}

void *sony_sym(const char *library, const char *symbol)
{
    sony_test_resolver resolver;
    const char *lib_key = library ? library : "";
    void *h, *p = NULL;
    size_t i;

    if (!symbol) return NULL;
    pthread_mutex_lock(&g_sym_lock);
    resolver = g_test_resolver;
    if (!resolver) {
        for (i = 0; i < g_sym_count; i++) {
            if (!strcmp(g_syms[i].library, lib_key) && !strcmp(g_syms[i].symbol, symbol)) {
                p = g_syms[i].ptr;
                pthread_mutex_unlock(&g_sym_lock);
                return p;
            }
        }
    }
    pthread_mutex_unlock(&g_sym_lock);

    if (resolver) {
        p = resolver(library, symbol);
        if (p) return p;
    }

    pthread_mutex_lock(&g_sym_lock);
    if (!g_test_resolver) {
        for (i = 0; i < g_sym_count; i++) {
            if (!strcmp(g_syms[i].library, lib_key) && !strcmp(g_syms[i].symbol, symbol)) {
                p = g_syms[i].ptr;
                pthread_mutex_unlock(&g_sym_lock);
                return p;
            }
        }
    }
    h = open_library(library);
    if (!h) h = RTLD_DEFAULT;
    dlerror();
    p = dlsym(h, symbol);
    if (!p && h != RTLD_DEFAULT) p = dlsym(RTLD_DEFAULT, symbol);
    (void)dlerror();
    if (p && !g_test_resolver && g_sym_count < MAX_CACHED_SYMS &&
        strlen(lib_key) < sizeof g_syms[0].library && strlen(symbol) < sizeof g_syms[0].symbol) {
        snprintf(g_syms[g_sym_count].library, sizeof g_syms[0].library, "%s", lib_key);
        snprintf(g_syms[g_sym_count].symbol, sizeof g_syms[0].symbol, "%s", symbol);
        g_syms[g_sym_count].ptr = p;
        g_sym_count++;
    }
    pthread_mutex_unlock(&g_sym_lock);
    return p;
}
