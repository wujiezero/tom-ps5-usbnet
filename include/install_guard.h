/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef INSTALL_GUARD_H
#define INSTALL_GUARD_H
/* Follows ps5upload's payload/include/install_guard.h (GitHub #884): whether a
 * title id is installed by the console's own installer on any storage. The
 * console's installer is told to install what register stages under
 * /user/app/<id>; for a title the console already has installed from a package
 * that rewrites the title's install record, and the old staging cleanup would
 * delete the game. Checked before anything is written. Read-only: stat() only.
 *
 * What counts here: <volume>/user/app/<id>/app.pkg on the internal drive (""
 * volume), /mnt/ext0 (USB extended storage), /mnt/ext1 (the M.2 SSD) or any
 * other /mnt/ext<N> the mount table shows. Our registrations never write an
 * app.pkg. ps5upload additionally reads appinfo.db's `_org_path` for packages
 * on unplugged storage; the management API carries no SQLite, so only mounted
 * storage counts here. */

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

typedef enum {
    INSTALL_GUARD_NONE = 0,
    INSTALL_GUARD_INTERNAL = 1, /* /user/app/<id>/app.pkg */
    INSTALL_GUARD_M2 = 2,       /* /mnt/ext1/user/app/<id>/app.pkg */
    INSTALL_GUARD_USB = 3,      /* /mnt/ext0/user/app/<id>/app.pkg */
    INSTALL_GUARD_EXTENDED = 4, /* another /mnt/ext<N> */
} install_guard_where_t;

typedef struct {
    install_guard_where_t where;
    char path[512];
} install_guard_hit_t;

static const char *const INSTALL_GUARD_FIXED_VOLUMES[] = {"", "/mnt/ext0", "/mnt/ext1"};

static inline int install_guard_valid_id(const char *id)
{
    int i;

    if (!id || strlen(id) != 9) return 0;
    for (i = 0; i < 4; i++)
        if (!((id[i] >= 'A' && id[i] <= 'Z') || (id[i] >= 'a' && id[i] <= 'z'))) return 0;
    for (i = 4; i < 9; i++)
        if (id[i] < '0' || id[i] > '9') return 0;
    return 1;
}

/* An extended-storage mount root: exactly /mnt/ext<digits>. */
static inline int install_guard_is_ext_volume(const char *mnt)
{
    const char *d;

    if (!mnt || strncmp(mnt, "/mnt/ext", 8) != 0) return 0;
    d = mnt + 8;
    if (!*d) return 0;
    for (; *d; d++)
        if (*d < '0' || *d > '9') return 0;
    return 1;
}

static inline install_guard_where_t install_guard_where_of(const char *volume)
{
    if (!volume || !volume[0]) return INSTALL_GUARD_INTERNAL;
    if (!strcmp(volume, "/mnt/ext1")) return INSTALL_GUARD_M2;
    if (!strcmp(volume, "/mnt/ext0")) return INSTALL_GUARD_USB;
    return INSTALL_GUARD_EXTENDED;
}

/* The word the API's 409 `installed` detail carries. */
static inline const char *install_guard_word(install_guard_where_t w)
{
    switch (w) {
    case INSTALL_GUARD_INTERNAL: return "internal";
    case INSTALL_GUARD_M2: return "m2";
    case INSTALL_GUARD_USB: return "usb";
    case INSTALL_GUARD_EXTENDED: return "extended";
    default: return "none";
    }
}

/* Look for <prefix><volume>/user/app/<id>/app.pkg on the fixed volumes, then on `extra`
 * (mount points from the mount table; anything not /mnt/ext<N> is skipped). `prefix` is ""
 * on the console and a scratch folder in the host test. First hit wins; 1 found, 0 not. */
static inline int install_guard_find_pkg(const char *prefix, const char *title_id,
    const char *const *extra, int nextra, install_guard_hit_t *out)
{
    char p[640];
    struct stat st;
    int nfixed = (int)(sizeof INSTALL_GUARD_FIXED_VOLUMES / sizeof INSTALL_GUARD_FIXED_VOLUMES[0]);
    int i, n;

    if (out) {
        out->where = INSTALL_GUARD_NONE;
        out->path[0] = '\0';
    }
    if (!install_guard_valid_id(title_id)) return 0;
    if (!prefix) prefix = "";
    for (i = 0; i < nfixed + (extra ? nextra : 0); i++) {
        const char *vol = i < nfixed ? INSTALL_GUARD_FIXED_VOLUMES[i] : extra[i - nfixed];

        if (i >= nfixed) {
            int dup = 0, k;

            if (!install_guard_is_ext_volume(vol)) continue;
            for (k = 1; k < nfixed; k++)
                if (!strcmp(vol, INSTALL_GUARD_FIXED_VOLUMES[k])) dup = 1;
            if (dup) continue;
        }
        n = snprintf(p, sizeof p, "%s%s/user/app/%s/app.pkg", prefix, vol, title_id);
        if (n <= 0 || (size_t)n >= sizeof p) continue;
        /* Any kind of entry: a package is a file, but nothing else of that name belongs there. */
        if (stat(p, &st) != 0) continue;
        if (out) {
            out->where = install_guard_where_of(vol);
            snprintf(out->path, sizeof out->path, "%s/user/app/%s/app.pkg", vol, title_id);
        }
        return 1;
    }
    return 0;
}

#endif
