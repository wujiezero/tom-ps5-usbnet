/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef PKG_NAME_H
#define PKG_NAME_H
/* The name a fake package gives its game: read, and changed inside the package itself.
 *
 * A PS5 package (\x7FFIH) carries its `param.json` as entry 0x2000 of the \x7FCNT container.
 * The console's installer copies that entry to /user/appmeta/<title>/ when it installs, and
 * that is where the home screen reads a game's name from, so the name has to be changed in
 * the package before the install starts. Nothing here writes the package: `pkg_name_plan`
 * returns the few small byte ranges that differ, and `pkg_name_overlay` puts them over the
 * bytes as they are streamed to the installer (src/pkg_stream.c), so a package on a NAS, in
 * a browser or on an HTTP server is renamed without being copied or written.
 *
 * Everything the package checks itself with is recomputed, because the installer checks the
 * package as it downloads it: the param.json entry's digest, the general digests' param
 * slot, the header's two rollups, the digest table's digest, the body and package digests,
 * the header "signature" (an RSA encryption of the header digest under a public modulus, so
 * no private key is involved), the per-64 KiB block CRCs in the trailing ZIP
 * (playgo-chunk.crc), the pfsimage.xml that repeats the digests and the name, and each of
 * those ZIP members' own CRC-32. A rename never moves anything: the new name is written into
 * the room the package's own text has, and the file keeps its length, so no offset changes.
 *
 * A package whose digests do not hold as they are is refused rather than guessed at: it was
 * made some other way (or is damaged), and its bytes are left alone. Official packages are
 * refused (their name is under the publisher's signature) and so are delta updates (a LIH
 * patch holds no name of its own).
 *
 * The rules are ported from ps5upload's engine/crates/ps5upload-fpkg/src/pkg_name.rs, and
 * the host test (tests/test_pkg_name.c) replays fixtures that implementation produced. */
#include <stddef.h>
#include <stdint.h>

/* The longest name a package can be given, in UTF-8 bytes: what a Sony title name holds. */
#define PKG_NAME_MAX_BYTES 127
/* Names a package is read for (one per language); real packages carry a few dozen. */
#define PKG_NAME_MAX_ENTRIES 64
/* A language key ("en-US", "TITLE_03"; "" for a PS5 package's top-level name). */
#define PKG_NAME_KEY_BYTES 24
/* A name as text, NUL-terminated. */
#define PKG_NAME_TEXT_BYTES 256
/* A refusal's explanation. */
#define PKG_NAME_STATUS_BYTES 200

/* Bytes of a package, by offset. `read_at` fills exactly len bytes and returns 0, or returns
 * negative; it is called with offsets inside the package as its size was given. */
struct pkg_name_reader {
    void *context;
    int (*read_at)(void *context, uint64_t offset, void *buffer, size_t len);
};

/* Why something was refused. `code` is a static string the page words:
 *   "io"             the package could not be read (the source failed)
 *   "format"         not a package this reads (short, or its container does not parse)
 *   "retail"         an official package: its name is under the publisher's signature
 *   "patch"          a delta update (LIH): the name comes from the game it updates
 *   "no_name"        the package holds no name (no param.json, or no titleName in it)
 *   "unsupported"    recognised, but renamed by rules this does not know
 *   "damaged"        its digests do not hold, so changing it would break it
 *   "name_empty"     the new name is empty after trimming
 *   "name_control"   it holds a control character (a line break or a tab)
 *   "name_too_long"  over PKG_NAME_MAX_BYTES of UTF-8
 *   "name_no_room"   it does not fit this package's own room (see struct pkg_name's room)
 *   "name_language"  a name was given for a language this package has no name for
 *   "no_memory"      the host could not allocate what it needed */
struct pkg_name_status {
    const char *code;
    char text[PKG_NAME_STATUS_BYTES];   /* why, in English, for logs and the page's detail */
};

/* One name a package holds: `key` is the language ("en-US") or "" for a PS5 package's
 * top-level `titleName` (PS4 packages would use "TITLE", "TITLE_03"; not renamed here). */
struct pkg_name_entry {
    char key[PKG_NAME_KEY_BYTES];
    char name[PKG_NAME_TEXT_BYTES];
};

/* One name's share of the room, in stored bytes (`pkg_name_stored_len`). */
struct pkg_name_language_room {
    char key[PKG_NAME_KEY_BYTES];
    int used;   /* what the name takes now */
    int max;    /* the most it may take on its own */
};

/* What a package's name is, and how long a new one may be. */
struct pkg_name {
    int renamable;                      /* 1 when the name can be changed */
    const char *refusal;                /* NULL when renamable, else a code above */
    char reason[PKG_NAME_STATUS_BYTES];
    char content_id[64];
    char name[PKG_NAME_TEXT_BYTES];      /* the name the console shows by default */
    char default_language[PKG_NAME_KEY_BYTES];
    int count;                           /* entries */
    struct pkg_name_entry entry[PKG_NAME_MAX_ENTRIES];
    int other_names;                     /* entries holding a name other than `name` */
    /* How long a new name may be, in UTF-8 bytes of plain text (PKG_NAME_MAX_BYTES at most):
     * changing only the entries that hold `name`; giving every entry the new name; and, when
     * names are changed one by one, what all of them may take together. */
    int room_default;
    int room_all;
    int room_shared;
    struct pkg_name_language_room room_entry[PKG_NAME_MAX_ENTRIES];
};

/* Bytes `name` takes where the package stores it: a `"` or a backslash costs one more. */
int pkg_name_stored_len(const char *name);

/* One name to change: `key` is one of the keys `pkg_name_read` lists ("" for the top-level
 * name). Only the names given change; every other name keeps its bytes. */
struct pkg_name_edit {
    const char *key;
    const char *name;
};

/* Bytes to write at an offset of the package. */
struct pkg_name_patch {
    uint64_t offset;
    size_t len;
    uint8_t *data;
};

/* A name change, planned: nothing written yet. */
struct pkg_name_plan {
    int changed;                    /* how many of the package's names change */
    char previous[PKG_NAME_TEXT_BYTES];
    char name[PKG_NAME_TEXT_BYTES]; /* the default name afterwards */
    int count;                      /* patches, in offset order, never overlapping */
    struct pkg_name_patch *patch;
    uint64_t len;                   /* the package's length, which a rename keeps */
};

/* Reads what `size` bytes of the package say its name is, and how much room a new name has.
 * Returns 0 with `out` filled (renamable or refused) for any package this recognises, and -1
 * (with `why` filled) for a source failure or a package it does not read at all. */
int pkg_name_read(const struct pkg_name_reader *reader, uint64_t size, struct pkg_name *out,
                  struct pkg_name_status *why);

/* Plans giving the languages of `edits` new names. Nothing is written; the package's digests
 * are recomputed in memory to prove the result checks out before anything is returned (a
 * package whose digests do not hold is refused rather than changed). Returns 0 with a plan
 * (`plan->count` may be 0 when it already has these names), or -1 with `why`. */
int pkg_name_plan(const struct pkg_name_reader *reader, uint64_t size, const struct pkg_name_edit *edits,
                  int edit_count, struct pkg_name_plan *out, struct pkg_name_status *why);

/* pkg_name_plan for one name: the entries that hold the package's current default name
 * change, or every entry with `all_languages`. */
int pkg_name_plan_one(const struct pkg_name_reader *reader, uint64_t size, const char *name, int all_languages,
                      struct pkg_name_plan *out, struct pkg_name_status *why);

/* Frees a plan's patches (the plan itself is the caller's). */
void pkg_name_plan_free(struct pkg_name_plan *plan);

/* Writes the plan's patches over `buffer`, which holds the package's bytes from `offset` on:
 * what is streamed to the installer goes through this. */
void pkg_name_overlay(const struct pkg_name_plan *plan, uint64_t offset, void *buffer, size_t len);

/* `name` as it would be stored: trimmed, not empty, no control characters, valid UTF-8, at
 * most PKG_NAME_MAX_BYTES bytes. 0 and the trimmed name in `out`, or -1 with `why`. */
int pkg_name_clean(const char *name, char *out, size_t out_cap, struct pkg_name_status *why);
#endif /* PKG_NAME_H */
