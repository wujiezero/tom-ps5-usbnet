/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Replays what ps5upload's pkg_name.rs (the reference implementation) made of the packages in
 * tests/fixtures/pkg_name: the names it reads, the exact byte ranges it plans for a rename, and
 * the SHA3-256 of the package those patches produce. Our plan must match it byte for byte; a
 * differing digest chain, ZIP field or same-length param.json edit shows up here rather than on
 * a console. The packages themselves were built by the reference's own builder. */
#include "pkg_crypto.h"
#include "pkg_name.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "test-pkg-name failed at line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

#ifndef FIXTURE_DIR
#define FIXTURE_DIR "tests/fixtures/pkg_name"
#endif
#define CASES 3

static const char *const g_cases[CASES] = {"pretty", "compact", "topname"};

/* ---- reading a file as a package ------------------------------------------- */

struct file_source {
    int fd;
};

static int file_read_at(void *context, uint64_t offset, void *buffer, size_t len)
{
    struct file_source *src = context;

    while (len) {
        ssize_t n = pread(src->fd, buffer, len, (off_t)offset);

        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        buffer = (uint8_t *)buffer + n;
        offset += (uint64_t)n;
        len -= (size_t)n;
    }
    return 0;
}

struct memory_source {
    const uint8_t *bytes;
    size_t len;
};

static int memory_read_at(void *context, uint64_t offset, void *buffer, size_t len)
{
    struct memory_source *src = context;

    if (offset > src->len || len > src->len - (size_t)offset) return -1;
    memcpy(buffer, src->bytes + offset, len);
    return 0;
}

static uint8_t *read_file(const char *path, size_t *out_len)
{
    int fd = open(path, O_RDONLY);
    uint8_t *buffer = NULL;
    size_t len = 0, cap = 0;

    CHECK(fd >= 0);
    for (;;) {
        ssize_t n;

        if (len == cap) {
            cap = cap ? cap * 2 : 1 << 16;
            buffer = realloc(buffer, cap);
            CHECK(buffer != NULL);
        }
        n = read(fd, buffer + len, cap - len);
        CHECK(n >= 0);
        if (n == 0) break;
        len += (size_t)n;
    }
    close(fd);
    *out_len = len;
    return buffer;
}

static char *read_text(const char *path)
{
    size_t len = 0;
    uint8_t *bytes = read_file(path, &len);
    char *text = malloc(len + 1);

    CHECK(text != NULL);
    memcpy(text, bytes, len);
    text[len] = 0;
    free(bytes);
    return text;
}

static void join_path(char *out, size_t cap, const char *dir, const char *name)
{
    snprintf(out, cap, "%s/%s", dir, name);
}

/* ---- the reference's description of a package ------------------------------- */

struct expect_language {
    char key[PKG_NAME_KEY_BYTES];
    int used, max;
};

struct expect_names {
    char platform[16];
    char content_id[64];
    char name[PKG_NAME_TEXT_BYTES];
    char default_language[PKG_NAME_KEY_BYTES];
    int other_names;
    char refusal[32];
    int room_default, room_all, room_shared;
    struct expect_language language[PKG_NAME_MAX_ENTRIES];
    int language_count;
    struct pkg_name_entry entry[PKG_NAME_MAX_ENTRIES];
    int entry_count;
};

/* The value of the first `key=value` line, or "" (and NULL). */
static const char *line_of(const char *text, const char *key, char *out, size_t cap)
{
    size_t key_len = strlen(key);
    const char *at = text;

    if (cap) out[0] = 0;
    while (at && *at) {
        if (!strncmp(at, key, key_len) && at[key_len] == '=') {
            const char *start = at + key_len + 1, *end = strchr(start, '\n');
            size_t len = end ? (size_t)(end - start) : strlen(start);

            if (len >= cap) len = cap - 1;
            memcpy(out, start, len);
            out[len] = 0;
            return start;
        }
        at = strchr(at, '\n');
        if (at) at++;
    }
    return NULL;
}

static int line_int(const char *text, const char *key, int fallback)
{
    char value[64];

    if (!line_of(text, key, value, sizeof value) || !value[0]) return fallback;
    return atoi(value);
}

/* Splits one `prefix=key|a|b` line in place; returns the part after `prefix=`. */
static char *split_line(char *line, const char *prefix)
{
    size_t n = strlen(prefix);

    if (strncmp(line, prefix, n)) return NULL;
    return line + n;
}

static void parse_names(const char *text, struct expect_names *out)
{
    const char *at = text;

    memset(out, 0, sizeof *out);
    line_of(text, "platform", out->platform, sizeof out->platform);
    line_of(text, "content_id", out->content_id, sizeof out->content_id);
    line_of(text, "name", out->name, sizeof out->name);
    line_of(text, "default_language", out->default_language, sizeof out->default_language);
    out->other_names = line_int(text, "other_names", 0);
    line_of(text, "refusal", out->refusal, sizeof out->refusal);
    out->room_default = line_int(text, "room.default_name", -2);
    out->room_all = line_int(text, "room.all_languages", -2);
    out->room_shared = line_int(text, "room.shared", -2);
    while (at && *at) {
        const char *eol = strchr(at, '\n');
        size_t len = eol ? (size_t)(eol - at) : strlen(at);
        char line[1024], *rest, *bar;

        if (len >= sizeof line) len = sizeof line - 1;
        memcpy(line, at, len);
        line[len] = 0;
        at = eol ? eol + 1 : NULL;
        if ((rest = split_line(line, "room.language=")) != NULL) {
            bar = strchr(rest, '|');
            CHECK(bar != NULL);
            *bar = 0;
            snprintf(out->language[out->language_count].key, PKG_NAME_KEY_BYTES, "%s", rest);
            out->language[out->language_count].used = atoi(bar + 1);
            bar = strchr(bar + 1, '|');
            CHECK(bar != NULL);
            out->language[out->language_count].max = atoi(bar + 1);
            out->language_count++;
        } else if ((rest = split_line(line, "entry=")) != NULL) {
            bar = strchr(rest, '|');
            CHECK(bar != NULL);
            *bar = 0;
            snprintf(out->entry[out->entry_count].key, PKG_NAME_KEY_BYTES, "%s", rest);
            snprintf(out->entry[out->entry_count].name, PKG_NAME_TEXT_BYTES, "%s", bar + 1);
            out->entry_count++;
        }
    }
}

static void check_names(const char *dir, const struct pkg_name *names)
{
    char path[512];
    char *text;
    struct expect_names expect;
    int i;

    join_path(path, sizeof path, dir, "names.txt");
    text = read_text(path);
    parse_names(text, &expect);
    free(text);

    CHECK(!strcmp(expect.platform, "Ps5"));
    CHECK(!strcmp(names->content_id, expect.content_id));
    CHECK(!strcmp(names->name, expect.name));
    CHECK(!strcmp(names->default_language, expect.default_language));
    CHECK(names->other_names == expect.other_names);
    CHECK(!strcmp(names->refusal ? names->refusal : "", expect.refusal));
    CHECK(names->count == expect.entry_count);
    for (i = 0; i < names->count && i < expect.entry_count; i++) {
        CHECK(!strcmp(names->entry[i].key, expect.entry[i].key));
        CHECK(!strcmp(names->entry[i].name, expect.entry[i].name));
    }
    if (expect.refusal[0]) {
        CHECK(names->renamable == 0);
        return;
    }
    CHECK(names->renamable == 1);
    CHECK(names->room_default == expect.room_default);
    CHECK(names->room_all == expect.room_all);
    CHECK(names->room_shared == expect.room_shared);
    CHECK(names->count == expect.language_count);
    for (i = 0; i < expect.language_count; i++) {
        CHECK(!strcmp(names->room_entry[i].key, expect.language[i].key));
        CHECK(names->room_entry[i].used == expect.language[i].used);
        CHECK(names->room_entry[i].max == expect.language[i].max);
    }
}

/* ---- replaying a planned rename -------------------------------------------- */

struct patch_list {
    int count;
    struct {
        uint64_t offset;
        uint32_t len;
        const uint8_t *data;
    } *patch;
};

static void read_patches(const char *path, struct patch_list *list, uint8_t **keep)
{
    size_t len = 0;
    uint8_t *bytes = read_file(path, &len), *at = bytes;
    int i;

    memset(list, 0, sizeof *list);
    CHECK(len >= 4);
    list->count = (int)((uint32_t)at[0] | ((uint32_t)at[1] << 8) | ((uint32_t)at[2] << 16) | ((uint32_t)at[3] << 24));
    at += 4;
    list->patch = calloc((size_t)list->count + 1, sizeof *list->patch);
    CHECK(list->patch != NULL);
    for (i = 0; i < list->count; i++) {
        CHECK((size_t)(at - bytes) + 12 <= len);
        list->patch[i].offset = (uint64_t)at[0] | ((uint64_t)at[1] << 8) | ((uint64_t)at[2] << 16) | ((uint64_t)at[3] << 24) |
                                ((uint64_t)at[4] << 32) | ((uint64_t)at[5] << 40) | ((uint64_t)at[6] << 48) |
                                ((uint64_t)at[7] << 56);
        list->patch[i].len = (uint32_t)at[8] | ((uint32_t)at[9] << 8) | ((uint32_t)at[10] << 16) | ((uint32_t)at[11] << 24);
        at += 12;
        CHECK((size_t)(at - bytes) + list->patch[i].len <= len);
        list->patch[i].data = at;
        at += list->patch[i].len;
    }
    *keep = bytes;
}

static uint8_t *apply_patches(const uint8_t *original, size_t len, const struct pkg_name_plan *plan)
{
    uint8_t *out = malloc(len ? len : 1);
    int i;

    CHECK(out != NULL);
    memcpy(out, original, len);
    for (i = 0; i < plan->count; i++) {
        CHECK(plan->patch[i].offset + plan->patch[i].len <= len);
        memcpy(out + plan->patch[i].offset, plan->patch[i].data, plan->patch[i].len);
    }
    return out;
}

static void hex_of(const uint8_t *bytes, size_t len, char *out)
{
    size_t i;

    for (i = 0; i < len; i++) sprintf(out + i * 2, "%02x", bytes[i]);
    out[len * 2] = 0;
}

static void check_plan_text(const char *dir, const char *key, const struct pkg_name_plan *plan)
{
    char path[512], value[PKG_NAME_TEXT_BYTES];
    char *text;
    uint64_t written = 0;
    int i;

    snprintf(path, sizeof path, "%s/%s.plan.txt", dir, key);
    text = read_text(path);
    line_of(text, "previous", value, sizeof value);
    CHECK(!strcmp(value, plan->previous));
    line_of(text, "name", value, sizeof value);
    CHECK(!strcmp(value, plan->name));
    CHECK(line_int(text, "changed", -1) == plan->changed);
    for (i = 0; i < plan->count; i++) written += plan->patch[i].len;
    CHECK((uint64_t)line_int(text, "write_bytes", -1) == written);
    CHECK((uint64_t)line_int(text, "len", -1) == plan->len);
    free(text);
}

/* The fixture's own call, made the way the page would. */
static int call_plan(const char *dir, const char *key, const struct pkg_name_reader *reader, uint64_t size,
                     struct pkg_name_plan *plan, struct pkg_name_status *why)
{
    char path[512], *text;
    struct pkg_name_edit edits[PKG_NAME_MAX_ENTRIES];
    char how[16], name[PKG_NAME_TEXT_BYTES];
    int all, count = 0, rc;
    const char *at;

    snprintf(path, sizeof path, "%s/%s.call.txt", dir, key);
    text = read_text(path);
    line_of(text, "how", how, sizeof how);
    all = line_int(text, "all", 0);
    line_of(text, "name", name, sizeof name);
    at = text;
    while ((at = strstr(at, "key=")) != NULL) {
        const char *eol = strchr(at, '\n');
        size_t len = eol ? (size_t)(eol - at) : strlen(at);
        char line[512], *bar;

        if (len >= sizeof line) len = sizeof line - 1;
        memcpy(line, at, len);
        line[len] = 0;
        bar = strchr(line, '|');
        CHECK(bar != NULL);
        *bar = 0;
        edits[count].key = strdup(line + 4);
        edits[count].name = strdup(bar + 1);
        CHECK(edits[count].key && edits[count].name);
        count++;
        at = eol ? eol + 1 : at + len;
    }
    rc = !strcmp(how, "one") ? pkg_name_plan_one(reader, size, name, all, plan, why)
                             : pkg_name_plan(reader, size, edits, count, plan, why);
    while (count-- > 0) {
        free((void *)edits[count].key);
        free((void *)edits[count].name);
    }
    free(text);
    return rc;
}

static void run_case(const char *name)
{
    char dir[512], path[512], want_hex[PKG_SHA3_BYTES * 2 + 1], got_hex[PKG_SHA3_BYTES * 2 + 1];
    size_t len = 0;
    uint8_t *original;
    struct file_source source;
    struct pkg_name_reader reader;
    struct pkg_name names;
    struct pkg_name_status why;
    DIR *dp;
    struct dirent *entry;
    int plans = 0;

    snprintf(dir, sizeof dir, "%s/%s", FIXTURE_DIR, name);
    join_path(path, sizeof path, dir, "original.pkg");
    original = read_file(path, &len);
    CHECK(len > 0x2000);
    source.fd = open(path, O_RDONLY);
    CHECK(source.fd >= 0);
    reader.context = &source;
    reader.read_at = file_read_at;

    CHECK(pkg_name_read(&reader, len, &names, &why) == 0);
    check_names(dir, &names);

    dp = opendir(dir);
    CHECK(dp != NULL);
    while ((entry = readdir(dp)) != NULL) {
        size_t name_len = strlen(entry->d_name);
        char key[256];
        struct pkg_name_plan plan;
        struct patch_list expect;
        uint8_t *renamed, *keep = NULL, digest[PKG_SHA3_BYTES];
        int i;

        if (name_len < 10 || strcmp(entry->d_name + name_len - 9, ".call.txt")) continue;
        snprintf(key, sizeof key, "%.*s", (int)(name_len - 9), entry->d_name);
        { int rc = call_plan(dir, key, &reader, len, &plan, &why); if (rc != 0) fprintf(stderr, "plan %s/%s: %s: %s\n", name, key, why.code ? why.code : "(none)", why.text); CHECK(rc == 0); }

        snprintf(path, sizeof path, "%s/%s.patches", dir, key);
        read_patches(path, &expect, &keep);
        if (plan.count != expect.count) {
            fprintf(stderr, "%s/%s: planned %d patches, the reference %d\n", name, key, plan.count, expect.count);
            exit(1);
        }
        for (i = 0; i < plan.count; i++) {
            if (plan.patch[i].offset != expect.patch[i].offset || plan.patch[i].len != expect.patch[i].len) {
                fprintf(stderr, "%s/%s: patch %d is at %" PRIu64 "+%zu, the reference's at %" PRIu64 "+%u\n", name, key, i,
                        plan.patch[i].offset, plan.patch[i].len, expect.patch[i].offset, expect.patch[i].len);
                exit(1);
            }
            if (memcmp(plan.patch[i].data, expect.patch[i].data, expect.patch[i].len)) {
                size_t k;

                fprintf(stderr, "%s/%s: patch %d (offset %" PRIu64 ", %zu bytes) differs from the reference's\n", name, key, i,
                        plan.patch[i].offset, plan.patch[i].len);
                for (k = 0; k < plan.patch[i].len; k++)
                    if (plan.patch[i].data[k] != expect.patch[i].data[k])
                        fprintf(stderr, "  byte %zu: ours %02x, reference %02x\n", k, plan.patch[i].data[k], expect.patch[i].data[k]);
                exit(1);
            }
        }
        check_plan_text(dir, key, &plan);

        renamed = apply_patches(original, len, &plan);
        pkg_sha3_256(renamed, len, digest);
        hex_of(digest, sizeof digest, got_hex);
        snprintf(path, sizeof path, "%s/%s.renamed.sha3", dir, key);
        {
            char *text = read_text(path);

            snprintf(want_hex, sizeof want_hex, "%s", text);
            free(text);
        }
        if (strcmp(want_hex, got_hex)) {
            fprintf(stderr, "%s/%s: the renamed package hashes to\n  %s\nthe reference's to\n  %s\n", name, key, got_hex,
                    want_hex);
            exit(1);
        }
        /* And it reads back with the planned names. */
        {
            struct memory_source memory = {renamed, len};
            struct pkg_name_reader mem_reader = {&memory, memory_read_at};
            struct pkg_name after;

            CHECK(pkg_name_read(&mem_reader, len, &after, &why) == 0);
            CHECK(after.renamable == 1);
            CHECK(!strcmp(after.name, plan.name));
        }
        free(renamed);
        free(keep);
        free(expect.patch);
        pkg_name_plan_free(&plan);
        plans++;
    }
    closedir(dp);
    CHECK(plans >= 4);
    close(source.fd);
    free(original);
    printf("test-pkg-name: %s: %d plans match the reference\n", name, plans);
}

/* ---- refusals --------------------------------------------------------------- */

static void refusal_case(void)
{
    char path[512], dir[512];
    size_t len = 0;
    uint8_t *bytes, *original;
    struct memory_source memory;
    struct pkg_name_reader reader;
    struct pkg_name names;
    struct pkg_name_status why;
    struct pkg_name_plan plan;
    char *text;
    char long_name[401];
    int room, i;

    snprintf(dir, sizeof dir, "%s/pretty", FIXTURE_DIR);
    join_path(path, sizeof path, dir, "original.pkg");
    original = read_file(path, &len);
    bytes = malloc(len);
    CHECK(bytes != NULL);
    memcpy(bytes, original, len);
    memory.bytes = bytes;
    memory.len = len;
    reader.context = &memory;
    reader.read_at = memory_read_at;

    /* An official (retail-signed) package. */
    bytes[5] = 0x80;
    CHECK(pkg_name_read(&reader, len, &names, &why) == 0);
    CHECK(names.renamable == 0);
    CHECK(!strcmp(names.refusal, "retail"));
    CHECK(pkg_name_plan_one(&reader, len, "A Name", 0, &plan, &why) != 0);
    CHECK(!strcmp(why.code, "retail"));
    bytes[5] = 0;

    /* A delta update. */
    bytes[0] = 0x7f;
    bytes[1] = 'L';
    bytes[2] = 'I';
    bytes[3] = 'H';
    CHECK(pkg_name_read(&reader, len, &names, &why) == 0);
    CHECK(names.renamable == 0);
    CHECK(!strcmp(names.refusal, "patch"));
    /* A PS4 package. */
    bytes[1] = 'C';
    bytes[2] = 'N';
    bytes[3] = 'T';
    CHECK(pkg_name_read(&reader, len, &names, &why) == 0);
    CHECK(names.renamable == 0);
    CHECK(!strcmp(names.refusal, "unsupported"));
    CHECK(pkg_name_plan_one(&reader, len, "A Name", 0, &plan, &why) != 0);
    memcpy(bytes, original, len);

    /* Not a package at all, and a header that does not hold the container. */
    memory.len = 8;
    CHECK(pkg_name_read(&reader, 8, &names, &why) != 0);
    CHECK(!strcmp(why.code, "format"));
    memory.len = len;

    /* Names the reference refuses: over the byte limit, over the package's room, empty, with a
     * control character. */
    join_path(path, sizeof path, dir, "names.txt");
    text = read_text(path);
    room = line_int(text, "room.default_name", 0);
    free(text);
    CHECK(room > 0);
    memset(long_name, 'x', 400);
    long_name[400] = 0;
    CHECK(pkg_name_plan_one(&reader, len, long_name, 0, &plan, &why) != 0);
    CHECK(!strcmp(why.code, "name_too_long"));
    for (i = 0; i <= room; i++) long_name[i] = 'y';
    long_name[room + 1] = 0;
    CHECK(pkg_name_plan_one(&reader, len, long_name, 0, &plan, &why) != 0);
    CHECK(!strcmp(why.code, "name_no_room"));
    CHECK(pkg_name_plan_one(&reader, len, "   ", 0, &plan, &why) != 0);
    CHECK(!strcmp(why.code, "name_empty"));
    CHECK(pkg_name_plan_one(&reader, len, "two\nlines", 0, &plan, &why) != 0);
    CHECK(!strcmp(why.code, "name_control"));
    /* A name the package does not have a language for. */
    {
        struct pkg_name_edit edit = {"xx-XX", "Name"};

        CHECK(pkg_name_plan(&reader, len, &edit, 1, &plan, &why) != 0);
        CHECK(!strcmp(why.code, "name_language"));
    }

    /* A name that is already there plans nothing. */
    CHECK(pkg_name_read(&reader, len, &names, &why) == 0);
    CHECK(pkg_name_plan_one(&reader, len, names.name, 0, &plan, &why) == 0);
    CHECK(plan.count == 0);
    CHECK(plan.changed == 0);
    pkg_name_plan_free(&plan);

    /* Every planned byte goes through the overlay and nothing else does. */
    CHECK(pkg_name_plan_one(&reader, len, "Overlaid Name", 0, &plan, &why) == 0);
    CHECK(plan.count > 0);
    {
        uint64_t at = plan.patch[0].offset;
        size_t chunk_len = 64;
        uint8_t *chunk = malloc(chunk_len), *want = malloc(chunk_len);

        CHECK(chunk && want);
        memcpy(chunk, bytes + at, chunk_len);
        memcpy(want, chunk, chunk_len);
        pkg_name_overlay(&plan, at, want, chunk_len);
        CHECK(memcmp(chunk, want, chunk_len) != 0);
        /* A range before every patch is left alone. */
        memcpy(chunk, bytes, 16);
        memcpy(want, chunk, 16);
        pkg_name_overlay(&plan, 0, want, 16);
        CHECK(memcmp(chunk, want, 16) == 0);
        free(chunk);
        free(want);
    }
    pkg_name_plan_free(&plan);
    free(bytes);
    free(original);
    printf("test-pkg-name: refusals and the overlay behave\n");
}

int main(void)
{
    int i;

    for (i = 0; i < CASES; i++) run_case(g_cases[i]);
    refusal_case();
    printf("test-pkg-name: ok\n");
    return 0;
}
