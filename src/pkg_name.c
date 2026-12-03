/* SPDX-License-Identifier: GPL-3.0-or-later */
/* See pkg_name.h. The rules are ps5upload's pkg_name.rs, ported value for value: the same
 * container fields, the same digest inputs in the same order, the same same-length editing of
 * param.json and pfsimage.xml. Nothing here writes a package; a plan is a list of small byte
 * ranges that pkg_name_overlay puts over the bytes as they are streamed. */
#include "pkg_name.h"
#include "pkg_crypto.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The CNT container's own header: magic, entry table, digests, and the header "signature". */
#define CNT_HEADER_BYTES 0x1000u
#define CNT_MAGIC 0x7f434e54u        /* \x7FCNT */
#define FIH_MAGIC 0x7f464948u        /* \x7FFIH */
#define LIH_MAGIC 0x7f4c4948u        /* \x7FLIH: an update that holds only what changed */
#define CNT_ENTRY_BYTES 32u
#define CNT_MAX_ENTRIES 4096
#define CNT_SIGNATURE_AT 0x1000u
#define CNT_SIGNATURE_BYTES 384u
#define CNT_ENCRYPTED 0x80000000u
#define FIH_HEAD_BYTES 0x100u
#define FIH_CNT_OFFSET 0x58u
#define FIH_SIGNED_AT 5u

/* The container entry ids a rename reads and rewrites. */
#define ID_DIGESTS 0x0001u
#define ID_ENTRY_KEYS 0x0010u
#define ID_IMAGE_KEY 0x0020u
#define ID_GENERAL_DIGESTS 0x0080u
#define ID_METAS 0x0100u
#define ID_PARAM_JSON 0x2000u

/* One outer-image block: the unit playgo-chunk.crc holds a CRC-32C per. */
#define OUTER_BLOCK 0x10000u

/* Bounds on what is read or held, so a corrupt header can never ask for gigabytes. */
#define MAX_CONTAINER_BYTES (512u << 20)
#define MAX_MANIFEST_BYTES (16u << 20)
#define MAX_CD_BYTES (64u << 20)
#define MAX_PATCHES 4096
#define MAX_JSON_DEPTH 64

/* ---- small helpers ---------------------------------------------------------- */

static uint16_t be16(const uint8_t *b) { return (uint16_t)((b[0] << 8) | b[1]); }

static uint32_t be32(const uint8_t *b)
{
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
}

static uint64_t be64(const uint8_t *b) { return ((uint64_t)be32(b) << 32) | be32(b + 4); }

static uint16_t le16(const uint8_t *b) { return (uint16_t)(b[0] | (b[1] << 8)); }

static uint32_t le32(const uint8_t *b)
{
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

static uint64_t le64(const uint8_t *b) { return (uint64_t)le32(b) | ((uint64_t)le32(b + 4) << 32); }

static int read_exact(const struct pkg_name_reader *reader, uint64_t offset, void *buffer, size_t len)
{
    if (!reader || !reader->read_at) return -1;
    if (len == 0) return 0;
    if (offset > UINT64_MAX - len) return -1;
    return reader->read_at(reader->context, offset, buffer, len) == 0 ? 0 : -1;
}

static int fail(struct pkg_name_status *why, const char *code, const char *format, ...)
{
    va_list args;

    if (why) {
        why->code = code;
        va_start(args, format);
        vsnprintf(why->text, sizeof why->text, format, args);
        va_end(args);
    }
    return -1;
}

/* A growable array of fixed-size items: 0 on success, -1 when memory runs out. */
static int grow(void **array, int *capacity, int needed, size_t item)
{
    int cap = *capacity;
    void *next;

    if (needed <= cap) return 0;
    while (cap < needed) cap = cap ? cap * 2 : 16;
    next = realloc(*array, (size_t)cap * item);
    if (!next) return -1;
    *array = next;
    *capacity = cap;
    return 0;
}

/* ---- names as text ---------------------------------------------------------- */

/* Length in bytes of the valid UTF-8 sequence at `p`, or 0 when it is not one. */
static size_t utf8_seq(const uint8_t *p, size_t avail)
{
    size_t need, k;

    if (avail == 0) return 0;
    if (p[0] < 0x80) return p[0] == 0 ? 0 : 1;
    if (p[0] >= 0xc2 && p[0] <= 0xdf) need = 2;
    else if (p[0] >= 0xe0 && p[0] <= 0xef) need = 3;
    else if (p[0] >= 0xf0 && p[0] <= 0xf4) need = 4;
    else return 0;
    if (avail < need) return 0;
    for (k = 1; k < need; k++)
        if ((p[k] & 0xc0) != 0x80) return 0;
    /* Overlongs, surrogates and values past U+10FFFF are not text. */
    if (need == 3) {
        if (p[0] == 0xe0 && p[1] < 0xa0) return 0;
        if (p[0] == 0xed && p[1] >= 0xa0) return 0;
    } else if (need == 4) {
        if (p[0] == 0xf0 && p[1] < 0x90) return 0;
        if (p[0] == 0xf4 && p[1] >= 0x90) return 0;
    }
    return need;
}

static int utf8_valid(const char *text, size_t len)
{
    size_t at = 0, n;

    while (at < len) {
        n = utf8_seq((const uint8_t *)text + at, len - at);
        if (!n) return 0;
        at += n;
    }
    return 1;
}

int pkg_name_stored_len(const char *name)
{
    const uint8_t *p = (const uint8_t *)name;
    int len = 0;

    if (!name) return 0;
    for (; *p; p++) {
        len++;
        if (*p == '"' || *p == '\\') len++;
    }
    return len;
}

/* A control character in the sense the reference's `char::is_control` sees it: C0, DEL, and
 * the C1 range U+0080..U+009F (which UTF-8 writes as C2 80..C2 9F). */
static int has_control(const uint8_t *text, size_t len)
{
    size_t at = 0, n;

    while (at < len) {
        n = utf8_seq(text + at, len - at);
        if (!n) return 1;
        if (n == 1 && (text[at] < 0x20 || text[at] == 0x7f)) return 1;
        if (n == 2 && text[at] == 0xc2 && text[at + 1] >= 0x80 && text[at + 1] <= 0x9f) return 1;
        at += n;
    }
    return 0;
}

static int is_space(uint8_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; }

int pkg_name_clean(const char *name, char *out, size_t out_cap, struct pkg_name_status *why)
{
    const char *start = name;
    size_t len;

    if (!name) return fail(why, "name_empty", "no name was given");
    while (is_space((uint8_t)*start)) start++;
    len = strlen(start);
    while (len && is_space((uint8_t)start[len - 1])) len--;
    if (!len) return fail(why, "name_empty", "the name is empty");
    if (!utf8_valid(start, len)) return fail(why, "name_control", "the name is not valid UTF-8 text");
    if (has_control((const uint8_t *)start, len))
        return fail(why, "name_control", "the name holds a control character (a line break or a tab)");
    if (len > PKG_NAME_MAX_BYTES)
        return fail(why, "name_too_long",
                    "the name is %zu bytes long; at most %d fit (about %d letters, fewer in scripts that take more "
                    "bytes each)",
                    len, PKG_NAME_MAX_BYTES, PKG_NAME_MAX_BYTES);
    if (len + 1 > out_cap) return fail(why, "name_too_long", "the name is longer than this host passes on");
    memcpy(out, start, len);
    out[len] = 0;
    return 0;
}

/* ---- param.json ------------------------------------------------------------- */

struct json_name {
    char key[PKG_NAME_KEY_BYTES];
    size_t span;        /* the string literal, quotes included */
    size_t span_len;
    char value[PKG_NAME_TEXT_BYTES];
};

struct ws_run {
    size_t start, len;
};

struct param_doc {
    struct json_name *name;
    int name_count, name_cap;
    struct ws_run *ws;
    int ws_count, ws_cap;
    char default_language[PKG_NAME_KEY_BYTES];
    int has_default;
    size_t close;       /* where the outermost object's closing brace is */
};

static void param_doc_free(struct param_doc *doc)
{
    free(doc->name);
    free(doc->ws);
    memset(doc, 0, sizeof *doc);
}

enum place { PLACE_ROOT, PLACE_LOCALIZED, PLACE_LANGUAGE, PLACE_OTHER };

struct scanner {
    const uint8_t *b;
    size_t len, i;
    struct param_doc *doc;
    struct pkg_name_status *why;
};

static int scan_bad(struct scanner *s, const char *what)
{
    return fail(s->why, "unsupported", "the package's param.json does not read: %s at byte %zu", what, s->i);
}

/* Decodes one JSON string literal (quotes included) into `out`. 0 on success. */
static int json_unescape(const uint8_t *src, size_t len, char *out, size_t out_cap)
{
    size_t at = 1, used = 0;

    if (len < 2 || src[0] != '"' || src[len - 1] != '"') return -1;
    while (at + 1 < len) {
        uint8_t c = src[at];

        if (c == '"') break;
        if (c == '\\') {
            at++;
            if (at >= len) return -1;
            switch (src[at]) {
            case '"': c = '"'; at++; break;
            case '\\': c = '\\'; at++; break;
            case '/': c = '/'; at++; break;
            case 'b': c = '\b'; at++; break;
            case 'f': c = '\f'; at++; break;
            case 'n': c = '\n'; at++; break;
            case 'r': c = '\r'; at++; break;
            case 't': c = '\t'; at++; break;
            case 'u': {
                unsigned cp = 0, k;

                at++;
                if (at + 4 > len) return -1;
                for (k = 0; k < 4; k++) {
                    uint8_t h = src[at + k];

                    cp <<= 4;
                    if (h >= '0' && h <= '9') cp |= (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') cp |= (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') cp |= (unsigned)(h - 'A' + 10);
                    else return -1;
                }
                at += 4;
                if (cp >= 0xd800 && cp <= 0xdbff) {
                    unsigned low = 0;

                    if (at + 6 > len || src[at] != '\\' || src[at + 1] != 'u') return -1;
                    for (k = 0; k < 4; k++) {
                        uint8_t h = src[at + 2 + k];

                        low <<= 4;
                        if (h >= '0' && h <= '9') low |= (unsigned)(h - '0');
                        else if (h >= 'a' && h <= 'f') low |= (unsigned)(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') low |= (unsigned)(h - 'A' + 10);
                        else return -1;
                    }
                    if (low < 0xdc00 || low > 0xdfff) return -1;
                    cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                    at += 6;
                } else if (cp >= 0xdc00 && cp <= 0xdfff) {
                    return -1;
                }
                if (cp == 0) return -1; /* a NUL can't travel in a C string */
                if (cp < 0x80) {
                    if (used + 1 >= out_cap) return -1;
                    out[used++] = (char)cp;
                } else if (cp < 0x800) {
                    if (used + 2 >= out_cap) return -1;
                    out[used++] = (char)(0xc0 | (cp >> 6));
                    out[used++] = (char)(0x80 | (cp & 0x3f));
                } else if (cp < 0x10000) {
                    if (used + 3 >= out_cap) return -1;
                    out[used++] = (char)(0xe0 | (cp >> 12));
                    out[used++] = (char)(0x80 | ((cp >> 6) & 0x3f));
                    out[used++] = (char)(0x80 | (cp & 0x3f));
                } else {
                    if (used + 4 >= out_cap) return -1;
                    out[used++] = (char)(0xf0 | (cp >> 18));
                    out[used++] = (char)(0x80 | ((cp >> 12) & 0x3f));
                    out[used++] = (char)(0x80 | ((cp >> 6) & 0x3f));
                    out[used++] = (char)(0x80 | (cp & 0x3f));
                }
                continue;
            }
            default:
                return -1;
            }
        } else {
            at++;
        }
        if (used + 1 >= out_cap) return -1;
        out[used++] = (char)c;
    }
    out[used] = 0;
    return 0;
}

/* The index of the end quote of the string literal at the cursor (exclusive), or -1. */
static long string_end(const struct scanner *s)
{
    size_t at = s->i + 1;

    while (at < s->len) {
        if (s->b[at] == '"') return (long)(at + 1);
        if (s->b[at] == '\\') at++;
        at++;
    }
    return -1;
}

static void skip_ws(struct scanner *s)
{
    size_t start = s->i;

    while (s->i < s->len && (s->b[s->i] == ' ' || s->b[s->i] == '\t' || s->b[s->i] == '\n' || s->b[s->i] == '\r')) s->i++;
    if (s->i > start) {
        if (grow((void **)&s->doc->ws, &s->doc->ws_cap, s->doc->ws_count + 1, sizeof *s->doc->ws) != 0) return;
        s->doc->ws[s->doc->ws_count].start = start;
        s->doc->ws[s->doc->ws_count].len = s->i - start;
        s->doc->ws_count++;
    }
}

/* Reads a string literal at the cursor: its span, and its text decoded when `out` is given. */
static int scan_string(struct scanner *s, size_t *span, size_t *span_len, char *out, size_t out_cap)
{
    long end;

    if (s->i >= s->len || s->b[s->i] != '"') return scan_bad(s, "a string was expected");
    end = string_end(s);
    if (end < 0) return scan_bad(s, "a string does not end");
    if (out && json_unescape(s->b + s->i, (size_t)end - s->i, out, out_cap) != 0) return scan_bad(s, "a string does not read");
    if (span) *span = s->i;
    if (span_len) *span_len = (size_t)end - s->i;
    s->i = (size_t)end;
    return 0;
}

static int scan_value(struct scanner *s, enum place place, const char *language, int depth);

static int add_name(struct scanner *s, const char *key, size_t span, size_t span_len)
{
    struct json_name *slot;
    char text[PKG_NAME_TEXT_BYTES];

    if (s->doc->name_count >= PKG_NAME_MAX_ENTRIES)
        return fail(s->why, "unsupported", "the package's param.json holds more than %d names", PKG_NAME_MAX_ENTRIES);
    if (grow((void **)&s->doc->name, &s->doc->name_cap, s->doc->name_count + 1, sizeof *s->doc->name) != 0)
        return fail(s->why, "no_memory", "no memory for the package's names");
    if (json_unescape(s->b + span, span_len, text, sizeof text) != 0)
        return fail(s->why, "unsupported", "a name in the package's param.json does not read");
    slot = &s->doc->name[s->doc->name_count];
    memset(slot, 0, sizeof *slot);
    snprintf(slot->key, sizeof slot->key, "%s", key);
    snprintf(slot->value, sizeof slot->value, "%s", text);
    slot->span = span;
    slot->span_len = span_len;
    s->doc->name_count++;
    return 0;
}

static int scan_object(struct scanner *s, enum place place, const char *language, int depth)
{
    char key[PKG_NAME_TEXT_BYTES];
    int key_fits;

    s->i++;
    skip_ws(s);
    if (s->i < s->len && s->b[s->i] == '}') {
        if (depth == 0) s->doc->close = s->i;
        s->i++;
        return 0;
    }
    for (;;) {
        size_t key_span = 0, key_len = 0;
        int is_string;
        size_t value_span = 0, value_len = 0;

        skip_ws(s);
        if (s->i >= s->len) return scan_bad(s, "the text ends early");
        if (scan_string(s, &key_span, &key_len, NULL, 0) != 0) return -1;
        key_fits = json_unescape(s->b + key_span, key_len, key, sizeof key) == 0;
        skip_ws(s);
        if (s->i >= s->len || s->b[s->i] != ':') return scan_bad(s, "a colon was expected");
        s->i++;
        skip_ws(s);
        if (s->i >= s->len) return scan_bad(s, "the text ends early");
        is_string = s->b[s->i] == '"';
        if (is_string) {
            long end = string_end(s);

            if (end < 0) return scan_bad(s, "a string does not end");
            value_span = s->i;
            value_len = (size_t)end - s->i;
            s->i = (size_t)end;
        }
        if (place == PLACE_ROOT && key_fits && !strcmp(key, "titleName") && is_string) {
            if (add_name(s, "", value_span, value_len) != 0) return -1;
        } else if (place == PLACE_LANGUAGE && key_fits && !strcmp(key, "titleName") && is_string) {
            if (add_name(s, language ? language : "", value_span, value_len) != 0) return -1;
        } else if (place == PLACE_LOCALIZED && key_fits && !strcmp(key, "defaultLanguage") && is_string) {
            char text[PKG_NAME_TEXT_BYTES];

            if (json_unescape(s->b + value_span, value_len, text, sizeof text) != 0)
                return scan_bad(s, "a string does not read");
            snprintf(s->doc->default_language, sizeof s->doc->default_language, "%s", text);
            s->doc->has_default = 1;
        } else {
            enum place inner = PLACE_OTHER;

            if (place == PLACE_ROOT && key_fits && !strcmp(key, "localizedParameters")) inner = PLACE_LOCALIZED;
            else if (place == PLACE_LOCALIZED) inner = PLACE_LANGUAGE;
            if (!is_string && scan_value(s, inner, key, depth + 1) != 0) return -1;
        }
        if (s->i >= s->len) return scan_bad(s, "the text ends early");
        skip_ws(s);
        if (s->i >= s->len) return scan_bad(s, "an object does not end");
        if (s->b[s->i] == ',') {
            s->i++;
            continue;
        }
        if (s->b[s->i] == '}') {
            if (depth == 0) s->doc->close = s->i;
            s->i++;
            return 0;
        }
        return scan_bad(s, "an object does not end");
    }
}

static int scan_value(struct scanner *s, enum place place, const char *language, int depth)
{
    if (depth > MAX_JSON_DEPTH) return scan_bad(s, "nested too deep");
    if (s->i >= s->len) return scan_bad(s, "the text ends early");
    if (s->b[s->i] == '{') return scan_object(s, place, language, depth);
    if (s->b[s->i] == '[') {
        s->i++;
        skip_ws(s);
        if (s->i < s->len && s->b[s->i] == ']') {
            s->i++;
            return 0;
        }
        for (;;) {
            skip_ws(s);
            if (scan_value(s, PLACE_OTHER, NULL, depth + 1) != 0) return -1;
            skip_ws(s);
            if (s->i >= s->len) return scan_bad(s, "a list does not end");
            if (s->b[s->i] == ',') {
                s->i++;
                continue;
            }
            if (s->b[s->i] == ']') {
                s->i++;
                return 0;
            }
            return scan_bad(s, "a list does not end");
        }
    }
    if (s->b[s->i] == '"') return scan_string(s, NULL, NULL, NULL, 0);
    {
        size_t start = s->i;

        while (s->i < s->len && s->b[s->i] != ',' && s->b[s->i] != '}' && s->b[s->i] != ']' && s->b[s->i] != ' ' &&
               s->b[s->i] != '\t' && s->b[s->i] != '\n' && s->b[s->i] != '\r')
            s->i++;
        if (s->i == start) return scan_bad(s, "a value was expected");
        return 0;
    }
}

/* Reads a stored `param.json`: one object, perhaps after a byte-order mark and before zero
 * padding. 0 on success; `doc` is the caller's to free. */
static int scan_param(const uint8_t *bytes, size_t len, struct param_doc *doc, struct pkg_name_status *why)
{
    struct scanner s;

    memset(doc, 0, sizeof *doc);
    memset(&s, 0, sizeof s);
    s.b = bytes;
    s.len = len;
    s.doc = doc;
    s.why = why;
    if (len >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf) s.i = 3;
    skip_ws(&s);
    if (s.i >= s.len || bytes[s.i] != '{')
        return fail(why, "unsupported", "the package's param.json does not hold an object");
    if (scan_value(&s, PLACE_ROOT, NULL, 0) != 0) return -1;
    skip_ws(&s);
    for (; s.i < s.len; s.i++)
        if (bytes[s.i] != 0) return fail(why, "unsupported", "something follows the package's param.json");
    return 0;
}

/* The index of the entry holding the name to show: the default language's, else the
 * top-level one, else the first. -1 when there is no name at all. */
static int param_default_index(const struct param_doc *doc)
{
    int i;

    if (doc->has_default)
        for (i = 0; i < doc->name_count; i++)
            if (!strcmp(doc->name[i].key, doc->default_language)) return i;
    for (i = 0; i < doc->name_count; i++)
        if (!doc->name[i].key[0]) return i;
    return doc->name_count ? 0 : -1;
}

/* The longest plain name an edit of the names `which` can put in: each takes the name and its
 * two quotes, out of the old literals' bytes and all the whitespace between tokens. */
static int param_room(const struct param_doc *doc, const int *which, int count)
{
    long long old = 0, spare = 0, value;
    int i;

    if (count == 0) return PKG_NAME_MAX_BYTES;
    for (i = 0; i < count; i++) old += (long long)doc->name[which[i]].span_len;
    for (i = 0; i < doc->ws_count; i++) spare += (long long)doc->ws[i].len;
    value = (old + spare) / count - 2;
    if (value < 0) value = 0;
    return value > PKG_NAME_MAX_BYTES ? PKG_NAME_MAX_BYTES : (int)value;
}

/* A name as the JSON literal to store: quotes and backslashes escaped (control characters
 * were refused before this). */
static void json_literal(const char *name, char *out, size_t cap)
{
    size_t used = 0;

    out[used++] = '"';
    for (; *name && used + 2 < cap; name++) {
        if (*name == '"' || *name == '\\') out[used++] = '\\';
        out[used++] = *name;
    }
    out[used++] = '"';
    out[used] = 0;
}

/* One replacement step of the edit below: `put` NULL with `put_len` set means spaces. */
struct seq_step {
    size_t start;
    size_t len;
    const uint8_t *put;
    size_t put_len;
};

static int cmp_step(const void *a, const void *b)
{
    const struct seq_step *x = a, *y = b;

    return x->start < y->start ? -1 : x->start > y->start ? 1 : 0;
}

/* Appends one replacement step; 0 on success, -1 when memory runs out. */
static int push_step(struct seq_step **steps, int *count, int *cap, size_t start, size_t len, const uint8_t *put,
                     size_t put_len)
{
    if (grow((void **)steps, cap, *count + 1, sizeof **steps) != 0) return -1;
    (*steps)[*count].start = start;
    (*steps)[*count].len = len;
    (*steps)[*count].put = put;
    (*steps)[*count].put_len = put_len;
    (*count)++;
    return 0;
}

/* `bytes` (a stored param.json, read as `doc`) with each name in `index` set to `names`, at
 * the same length: spaces go in before the closing brace when it gets shorter, whitespace
 * between tokens comes out (from the end backwards) when it gets longer. Returns the new
 * bytes (caller frees) or NULL with `why`. */
static uint8_t *edit_param(const uint8_t *bytes, size_t len, const struct param_doc *doc, const int *index,
                           const char *const *names, int edit_count, struct pkg_name_status *why)
{
    struct seq_step *steps = NULL;
    int cap = 0;
    char **literals = NULL;
    size_t old_total = 0, new_total = 0, at = 0, used = 0, need;
    uint8_t *out = NULL;
    int count = 0, i, k;

    literals = calloc((size_t)edit_count + 1, sizeof *literals);
    if (!literals) {
        fail(why, "no_memory", "no memory to change the package's name");
        goto done;
    }
    for (i = 0; i < edit_count; i++) {
        size_t stored = (size_t)pkg_name_stored_len(names[i]) + 3;
        size_t span = doc->name[index[i]].span, span_len = doc->name[index[i]].span_len;

        literals[i] = malloc(stored);
        if (!literals[i]) {
            fail(why, "no_memory", "no memory to change the package's name");
            goto done;
        }
        json_literal(names[i], literals[i], stored);
        if (push_step(&steps, &count, &cap, span, span_len, (const uint8_t *)literals[i], strlen(literals[i])) != 0) {
            fail(why, "no_memory", "no memory to change the package's name");
            goto done;
        }
        old_total += span_len;
        new_total += strlen(literals[i]);
    }
    if (new_total < old_total) {
        if (push_step(&steps, &count, &cap, doc->close, 0, NULL, old_total - new_total) != 0) {
            fail(why, "no_memory", "no memory to change the package's name");
            goto done;
        }
    } else if (new_total > old_total) {
        need = new_total - old_total;
        for (i = doc->ws_count - 1; i >= 0 && need > 0; i--) {
            size_t take = need < doc->ws[i].len ? need : doc->ws[i].len;

            if (push_step(&steps, &count, &cap, doc->ws[i].start + doc->ws[i].len - take, take, NULL, 0) != 0) {
                fail(why, "no_memory", "no memory to change the package's name");
                goto done;
            }
            need -= take;
        }
        if (need > 0) {
            fail(why, "name_no_room",
                 "the new name is %zu byte(s) too long for this package: its param.json has no more room, and the "
                 "package is changed without moving anything in it",
                 need);
            goto done;
        }
    }
    qsort(steps, (size_t)count, sizeof *steps, cmp_step);
    out = malloc(len ? len : 1);
    if (!out) {
        fail(why, "no_memory", "no memory to change the package's name");
        goto done;
    }
    for (i = 0; i < count; i++) {
        if (steps[i].start < at || steps[i].start > len) {
            free(out);
            out = NULL;
            fail(why, "unsupported", "the package's param.json names overlap");
            goto done;
        }
        memcpy(out + used, bytes + at, steps[i].start - at);
        used += steps[i].start - at;
        if (steps[i].put_len) {
            if (steps[i].put)
                memcpy(out + used, steps[i].put, steps[i].put_len);
            else
                memset(out + used, ' ', steps[i].put_len);
            used += steps[i].put_len;
        }
        at = steps[i].start + steps[i].len;
    }
    memcpy(out + used, bytes + at, len - at);
    used += len - at;
    if (used != len) {
        free(out);
        out = NULL;
        fail(why, "unsupported", "the renamed param.json did not come out right; nothing was changed");
        goto done;
    }
    /* It must read back as the same JSON but for these names. */
    {
        struct param_doc check;
        int ok = 1;

        if (scan_param(out, len, &check, NULL) != 0) {
            ok = 0;
        } else {
            if (check.name_count != doc->name_count) ok = 0;
            for (k = 0; k < edit_count && ok; k++) {
                int doc_index = index[k];

                if (doc_index >= check.name_count || strcmp(check.name[doc_index].key, doc->name[doc_index].key) ||
                    strcmp(check.name[doc_index].value, names[k]))
                    ok = 0;
            }
            if (doc->has_default && (!check.has_default || strcmp(check.default_language, doc->default_language))) ok = 0;
            param_doc_free(&check);
        }
        if (!ok) {
            free(out);
            out = NULL;
            fail(why, "unsupported", "the renamed param.json did not come out right; nothing was changed");
            goto done;
        }
    }
done:
    if (literals) {
        for (i = 0; i < edit_count; i++) free(literals[i]);
        free(literals);
    }
    free(steps);
    return out;
}

/* ---- pfsimage.xml, in the ZIP that ends a package --------------------------- */

static long find_bytes(const uint8_t *hay, size_t hay_len, const char *needle, size_t needle_len, size_t from)
{
    size_t i;

    if (needle_len == 0 || from > hay_len || hay_len - from < needle_len) return -1;
    for (i = from; i + needle_len <= hay_len; i++)
        if (!memcmp(hay + i, needle, needle_len)) return (long)i;
    return -1;
}

struct span {
    uint64_t start, len;
};

static int span_ok(uint64_t at, uint64_t len, size_t total) { return at <= total && len <= (uint64_t)total - at; }

/* The text between `<tag>` and `</tag>`, the first of them. */
static int xml_element(const uint8_t *xml, size_t len, const char *tag, struct span *out)
{
    char open[64], close[64];
    long a, b;

    snprintf(open, sizeof open, "<%s>", tag);
    snprintf(close, sizeof close, "</%s>", tag);
    a = find_bytes(xml, len, open, strlen(open), 0);
    if (a < 0) return -1;
    b = find_bytes(xml, len, close, strlen(close), (size_t)a + strlen(open));
    if (b < 0) return -1;
    out->start = (uint64_t)a + strlen(open);
    out->len = (uint64_t)b - out->start;
    return 0;
}

struct entity {
    const char *text;
    char value;
};

/* `text` with the XML entities a name can hold decoded (`&`, `<`, `>` are what escaping
 * writes). */
static size_t xml_unescape_into(const uint8_t *text, size_t len, char *out, size_t cap)
{
    static const struct entity table[] = {
        {"&lt;", '<'}, {"&gt;", '>'}, {"&quot;", '"'}, {"&apos;", '\''}, {"&amp;", '&'}};
    size_t at = 0, used = 0;

    while (at < len && used + 1 < cap) {
        size_t t;
        int matched = 0;

        if (text[at] == '&') {
            for (t = 0; t < sizeof table / sizeof table[0]; t++) {
                size_t n = strlen(table[t].text);

                if (at + n <= len && !memcmp(text + at, table[t].text, n)) {
                    out[used++] = table[t].value;
                    at += n;
                    matched = 1;
                    break;
                }
            }
        }
        if (!matched) out[used++] = (char)text[at++];
    }
    out[used] = 0;
    return used;
}

/* A name as the manifest writes it; `(size_t)-1` when it does not fit `cap`. */
static size_t xml_escape_into(const char *text, uint8_t *out, size_t cap)
{
    size_t used = 0;

    for (; *text; text++) {
        const char *put = NULL;
        size_t n;

        if (*text == '&') put = "&amp;";
        else if (*text == '<') put = "&lt;";
        else if (*text == '>') put = "&gt;";
        else if (*text == '"') put = "&quot;";
        if (put) {
            n = strlen(put);
            if (used + n > cap) return (size_t)-1;
            memcpy(out + used, put, n);
            used += n;
        } else {
            if (used + 1 > cap) return (size_t)-1;
            out[used++] = (uint8_t)*text;
        }
    }
    return used;
}

/* Runs of indentation that mean nothing: spaces or tabs at the start of a line that begins
 * with a tag, after a line that ended with one, and not between an element's own opening and
 * closing tags (where they would be its text). */
static int manifest_indentation(const uint8_t *xml, size_t len, struct ws_run **out, int *out_count)
{
    struct ws_run *runs = NULL;
    int count = 0, cap = 0;
    size_t at = 0;

    while (at < len) {
        size_t nl, start, end, before, tag_end, previous;
        int closing_next, self_closing, opening_before;
        const uint8_t *p = memchr(xml + at, '\n', len - at);

        if (!p) break;
        nl = (size_t)(p - xml);
        start = nl + 1;
        end = start;
        while (end < len && (xml[end] == ' ' || xml[end] == '\t')) end++;
        at = start;
        if (end == start || end >= len || xml[end] != '<') continue;
        before = (nl > 0 && xml[nl - 1] == '\r') ? nl - 1 : nl;
        if (before == 0 || xml[before - 1] != '>') continue;
        closing_next = end + 1 < len && xml[end + 1] == '/';
        tag_end = before - 1;
        self_closing = tag_end >= 1 && xml[tag_end - 1] == '/';
        previous = (size_t)-1;
        {
            size_t i = tag_end;

            while (i > 0) {
                if (xml[i - 1] == '<') {
                    previous = i - 1;
                    break;
                }
                i--;
            }
        }
        opening_before = !self_closing && previous != (size_t)-1 &&
                         !(previous + 1 < len && (xml[previous + 1] == '/' || xml[previous + 1] == '?' ||
                                                  xml[previous + 1] == '!'));
        if (closing_next && opening_before) continue;
        if (grow((void **)&runs, &cap, count + 1, sizeof *runs) != 0) {
            free(runs);
            return -1;
        }
        runs[count].start = start;
        runs[count].len = end - start;
        count++;
    }
    *out = runs;
    *out_count = count;
    return 0;
}

/* The longest plain name the manifest can hold in place of `old`: the old name's bytes and all
 * the indentation it can give up. -1 when the manifest's name is not changed with the
 * package's (it has none, or holds another). */
static long manifest_room(const uint8_t *xml, size_t len, const char *old)
{
    struct span inner;
    struct ws_run *runs = NULL;
    int count = 0, i;
    char text[PKG_NAME_TEXT_BYTES];
    long spare = 0;

    if (xml_element(xml, len, "titleName", &inner) != 0) return -1;
    if (inner.len >= sizeof text) return -1;
    xml_unescape_into(xml + inner.start, (size_t)inner.len, text, sizeof text);
    if (strcmp(text, old)) return -1;
    if (manifest_indentation(xml, len, &runs, &count) != 0) return -1;
    for (i = 0; i < count; i++) spare += (long)runs[i].len;
    free(runs);
    return (long)inner.len + spare;
}

struct run_pick {
    size_t start, len;
    int later;   /* 1: at or after the name (picked first, nearest first) */
};

static int cmp_run_pick(const void *a, const void *b)
{
    const struct run_pick *x = a, *y = b;

    if (x->later != y->later) return x->later > y->later ? -1 : 1;
    if (x->later) return x->start < y->start ? -1 : x->start > y->start ? 1 : 0;
    return x->start > y->start ? -1 : x->start < y->start ? 1 : 0;
}

/* `xml` with `<titleName>` changed from `old` to `new_name`, at the same length: spaces after
 * the element when it gets shorter, indentation given up when it gets longer. Returns a
 * malloc'd buffer (caller frees) and its length, NULL with *changed 0 when the manifest has no
 * such element or holds another name, or NULL with *changed -1 on failure. */
static uint8_t *set_manifest_name(const uint8_t *xml, size_t len, const char *old, const char *new_name, size_t *out_len,
                                  int *changed, struct pkg_name_status *why)
{
    static const char close_tag[] = "</titleName>";
    struct span inner;
    struct ws_run *runs = NULL;
    int run_count = 0, i;
    char held[PKG_NAME_TEXT_BYTES];
    uint8_t *escaped = NULL, *out = NULL;
    size_t escaped_len, after, used = 0, at = 0;

    *changed = 0;
    *out_len = 0;
    if (xml_element(xml, len, "titleName", &inner) != 0) return NULL;
    if (inner.len >= sizeof held) return NULL;
    xml_unescape_into(xml + inner.start, (size_t)inner.len, held, sizeof held);
    if (strcmp(held, old)) return NULL;
    escaped = malloc(6 * strlen(new_name) + 1);
    if (!escaped) {
        fail(why, "no_memory", "no memory to change the package's manifest");
        *changed = -1;
        return NULL;
    }
    escaped_len = xml_escape_into(new_name, escaped, 6 * strlen(new_name) + 1);
    if (escaped_len == (size_t)-1) {
        free(escaped);
        *changed = -1;
        fail(why, "unsupported", "the name can't be written into the package's manifest");
        return NULL;
    }
    after = inner.start + inner.len + strlen(close_tag);
    out = malloc(len ? len : 1);
    if (!out) {
        free(escaped);
        *changed = -1;
        fail(why, "no_memory", "no memory to change the package's manifest");
        return NULL;
    }
    if (escaped_len <= inner.len) {
        memcpy(out + used, xml, (size_t)inner.start);
        used += (size_t)inner.start;
        memcpy(out + used, escaped, escaped_len);
        used += escaped_len;
        memcpy(out + used, close_tag, strlen(close_tag));
        used += strlen(close_tag);
        memset(out + used, ' ', (size_t)(inner.len - escaped_len));
        used += (size_t)(inner.len - escaped_len);
        memcpy(out + used, xml + after, len - after);
        used += len - after;
    } else {
        size_t need = escaped_len - (size_t)inner.len;
        struct seq_step *steps = NULL;
        struct run_pick *picks = NULL;
        int step_count = 0, pick_count = 0, pick_cap = 0;

        if (manifest_indentation(xml, len, &runs, &run_count) != 0) {
            fail(why, "no_memory", "no memory to change the package's manifest");
            goto failed;
        }
        for (i = 0; i < run_count; i++) {
            if (grow((void **)&picks, &pick_cap, pick_count + 1, sizeof *picks) != 0) {
                fail(why, "no_memory", "no memory to change the package's manifest");
                goto failed;
            }
            picks[pick_count].start = runs[i].start;
            picks[pick_count].len = runs[i].len;
            picks[pick_count].later = runs[i].start >= after;
            pick_count++;
        }
        qsort(picks, (size_t)pick_count, sizeof *picks, cmp_run_pick);
        steps = calloc((size_t)pick_count + 1, sizeof *steps);
        if (!steps) {
            fail(why, "no_memory", "no memory to change the package's manifest");
            goto failed;
        }
        for (i = 0; i < pick_count && need > 0; i++) {
            size_t take = need < picks[i].len ? need : picks[i].len;

            steps[step_count].start = picks[i].start + picks[i].len - take;
            steps[step_count].len = take;
            steps[step_count].put = NULL;
            steps[step_count].put_len = 0;
            step_count++;
            need -= take;
        }
        if (need > 0) {
            free(steps);
            fail(why, "name_no_room",
                 "the new name is %zu byte(s) too long for this package: its manifest (pfsimage.xml) has no more "
                 "room",
                 need);
            goto failed;
        }
        steps[step_count].start = (size_t)inner.start;
        steps[step_count].len = (size_t)inner.len;
        steps[step_count].put = escaped;
        steps[step_count].put_len = escaped_len;
        step_count++;
        qsort(steps, (size_t)step_count, sizeof *steps, cmp_step);
        for (i = 0; i < step_count; i++) {
            if (steps[i].start < at) {
                free(steps);
                fail(why, "unsupported", "the manifest's name sits where its indentation is");
                goto failed;
            }
            memcpy(out + used, xml + at, steps[i].start - at);
            used += steps[i].start - at;
            if (steps[i].put_len) {
                memcpy(out + used, steps[i].put, steps[i].put_len);
                used += steps[i].put_len;
            }
            at = steps[i].start + steps[i].len;
        }
        memcpy(out + used, xml + at, len - at);
        used += len - at;
        free(steps);
    }
    if (used != len) {
        fail(why, "unsupported", "the renamed manifest did not come out right; nothing was changed");
        goto failed;
    }
    free(escaped);
    free(runs);
    *out_len = len;
    *changed = 1;
    return out;
failed:
    free(out);
    free(escaped);
    free(runs);
    *changed = -1;
    return NULL;
}

static int hex_value(uint8_t c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Sets the digest `<tag>` holds (32 `0xNN` bytes) to `new_digest`, in place. Left alone when
 * the manifest has no such element; a failure when it holds anything but `old`. */
static int set_manifest_digest(uint8_t *xml, size_t len, const char *tag, const uint8_t old[32], const uint8_t new_digest[32],
                               int *changed, struct pkg_name_status *why)
{
    struct span inner;
    size_t *at = NULL;
    int count = 0, cap = 0, i, upper = 0;
    uint8_t held[32];

    *changed = 0;
    if (xml_element(xml, len, tag, &inner) != 0) return 0;
    memset(held, 0, sizeof held);
    for (i = 0; (uint64_t)i + 4 <= inner.len; i++) {
        size_t k = (size_t)inner.start + (size_t)i;

        if (xml[k] == '0' && xml[k + 1] == 'x' && hex_value(xml[k + 2]) >= 0 && hex_value(xml[k + 3]) >= 0) {
            if (grow((void **)&at, &cap, count + 1, sizeof *at) != 0) {
                free(at);
                return fail(why, "no_memory", "no memory to check the package's manifest");
            }
            at[count++] = k + 2;
            i += 3;
        }
    }
    if (count != 32) {
        free(at);
        return fail(why, "unsupported", "the %s in the package's manifest (pfsimage.xml) is not a digest", tag);
    }
    for (i = 0; i < 32; i++) {
        int hi = hex_value(xml[at[i]]), lo = hex_value(xml[at[i] + 1]);

        if (hi < 0 || lo < 0) {
            free(at);
            return fail(why, "unsupported", "the %s in the package's manifest (pfsimage.xml) is not a digest", tag);
        }
        held[i] = (uint8_t)((hi << 4) | lo);
        if (xml[at[i]] >= 'A' && xml[at[i]] <= 'F') upper = 1;
        if (xml[at[i] + 1] >= 'A' && xml[at[i] + 1] <= 'F') upper = 1;
    }
    if (memcmp(held, old, 32)) {
        free(at);
        return fail(why, "unsupported", "the %s in the package's manifest (pfsimage.xml) is not the container's", tag);
    }
    {
        static const char lower[] = "0123456789abcdef";
        static const char upper_digits[] = "0123456789ABCDEF";
        const char *digits = upper ? upper_digits : lower;

        for (i = 0; i < 32; i++) {
            xml[at[i]] = (uint8_t)digits[new_digest[i] >> 4];
            xml[at[i] + 1] = (uint8_t)digits[new_digest[i] & 0x0f];
        }
    }
    free(at);
    *changed = 1;
    return 0;
}

/* ---- the ZIP that ends a package (SI segment) ------------------------------- */

struct si_member {
    char name[256];
    uint64_t offset;    /* the member's bytes */
    uint64_t size;
    uint64_t local;     /* its local file header */
    uint64_t central;   /* its central directory record */
    uint32_t crc;
    uint16_t flags;
};

struct si {
    uint64_t zip_start;
    struct si_member *member;
    int count, cap;
};

static void si_free(struct si *si)
{
    free(si->member);
    memset(si, 0, sizeof *si);
}

/* Reads the ZIP that ends the package. 0 with no members when there is none. */
static int si_read(const struct pkg_name_reader *reader, uint64_t size, struct si *out, struct pkg_name_status *why)
{
    uint8_t *tail = NULL, *cd = NULL;
    size_t tail_len;
    long rel;
    uint64_t eocd, cd_size, cd_off, cd_abs;
    int entries, i, pos = 0, rc = -1;

    memset(out, 0, sizeof *out);
    if (size < 22) return 0;
    tail_len = size < 22u + 0xffffu ? (size_t)size : 22u + 0xffffu;
    tail = malloc(tail_len);
    if (!tail) return fail(why, "no_memory", "no memory to read the package's ZIP");
    if (read_exact(reader, size - tail_len, tail, tail_len) != 0) {
        fail(why, "io", "the package could not be read");
        goto done;
    }
    rel = (long)tail_len - 22;
    while (rel >= 0 && le32(tail + rel) != 0x06054b50u) rel--;
    if (rel < 0) {
        rc = 0;
        goto done;
    }
    entries = le16(tail + rel + 10);
    cd_size = le32(tail + rel + 12);
    cd_off = le32(tail + rel + 16);
    eocd = size - tail_len + (uint64_t)rel;
    if (cd_size == 0 || cd_size > eocd || cd_off > eocd - cd_size) {
        rc = 0;
        goto done;
    }
    cd_abs = eocd - cd_size;
    out->zip_start = cd_abs - cd_off;
    if (cd_size > MAX_CD_BYTES) {
        fail(why, "unsupported", "the package's ZIP central directory is too large");
        goto done;
    }
    cd = malloc((size_t)cd_size);
    if (!cd) {
        fail(why, "no_memory", "no memory to read the package's ZIP");
        goto done;
    }
    if (read_exact(reader, cd_abs, cd, (size_t)cd_size) != 0) {
        fail(why, "io", "the package could not be read");
        goto done;
    }
    for (i = 0; i < entries; i++) {
        struct si_member m;
        uint16_t name_len, extra, comment, method;
        uint8_t lh[30];
        size_t need;

        if (pos < 0 || (size_t)pos + 46 > (size_t)cd_size || le32(cd + pos) != 0x02014b50u) {
            fail(why, "unsupported", "the package's ZIP central directory is malformed");
            goto done;
        }
        memset(&m, 0, sizeof m);
        m.flags = le16(cd + pos + 8);
        method = le16(cd + pos + 10);
        m.crc = le32(cd + pos + 16);
        m.size = le32(cd + pos + 24);
        name_len = le16(cd + pos + 28);
        extra = le16(cd + pos + 30);
        comment = le16(cd + pos + 32);
        m.central = cd_abs + (uint64_t)pos;
        if ((size_t)pos + 46 + name_len > (size_t)cd_size) {
            fail(why, "unsupported", "the package's ZIP central directory is malformed");
            goto done;
        }
        need = name_len < sizeof m.name - 1 ? name_len : sizeof m.name - 1;
        memcpy(m.name, cd + pos + 46, need);
        m.name[need] = 0;
        m.local = out->zip_start + le32(cd + pos + 42);
        pos += 46 + name_len + extra + comment;
        if (method != 0) {
            fail(why, "unsupported", "the package's %s in its ZIP is not STORED", m.name);
            goto done;
        }
        if (read_exact(reader, m.local, lh, sizeof lh) != 0) {
            fail(why, "io", "the package could not be read");
            goto done;
        }
        if (le32(lh) != 0x04034b50u) {
            fail(why, "unsupported", "the package's %s in its ZIP has no local header", m.name);
            goto done;
        }
        m.offset = m.local + 30 + le16(lh + 26) + le16(lh + 28);
        if (grow((void **)&out->member, &out->cap, out->count + 1, sizeof *out->member) != 0) {
            fail(why, "no_memory", "no memory for the package's ZIP");
            goto done;
        }
        out->member[out->count++] = m;
    }
    rc = 0;
done:
    free(tail);
    free(cd);
    if (rc != 0) si_free(out);
    return rc;
}

static const struct si_member *si_find(const struct si *si, const char *suffix)
{
    size_t n = strlen(suffix);
    int i;

    for (i = 0; i < si->count; i++) {
        size_t len = strlen(si->member[i].name);

        if (len >= n && !strcmp(si->member[i].name + len - n, suffix)) return &si->member[i];
    }
    return NULL;
}

/* ---- the \x7FCNT container -------------------------------------------------- */

struct cnt_entry {
    uint32_t id;
    uint32_t flags1;
    uint32_t offset;
    uint32_t size;
};

struct cnt {
    uint64_t offset;        /* where the container starts in the package */
    uint64_t body_offset;
    uint64_t body_size;
    uint32_t header_size;   /* the header's size field at 0x1C */
    uint16_t sc_entries;
    int count;
    struct cnt_entry *entry;
    char content_id[64];
    uint8_t head[CNT_HEADER_BYTES];
};

static void cnt_free(struct cnt *cnt)
{
    free(cnt->entry);
    memset(cnt, 0, sizeof *cnt);
}

static const struct cnt_entry *cnt_entry_of(const struct cnt *cnt, uint32_t id)
{
    int i;

    for (i = 0; i < cnt->count; i++)
        if (cnt->entry[i].id == id) return &cnt->entry[i];
    return NULL;
}

static int cnt_entry_index(const struct cnt *cnt, uint32_t id)
{
    int i;

    for (i = 0; i < cnt->count; i++)
        if (cnt->entry[i].id == id) return i;
    return -1;
}

/* The container's header and entry table, read at `offset` of the package. */
static int cnt_head(const struct pkg_name_reader *reader, uint64_t size, uint64_t offset, struct cnt *cnt,
                    struct pkg_name_status *why)
{
    uint8_t *table = NULL;
    uint64_t table_at;
    int i, rc = -1;

    memset(cnt, 0, sizeof *cnt);
    cnt->offset = offset;
    if (offset > size || size - offset < CNT_HEADER_BYTES)
        return fail(why, "format", "the package's container is too short to hold its header");
    if (read_exact(reader, offset, cnt->head, sizeof cnt->head) != 0) return fail(why, "io", "the package could not be read");
    if (be32(cnt->head) != CNT_MAGIC) return fail(why, "format", "the package's container magic is not \\x7FCNT");
    cnt->count = (int)be32(cnt->head + 0x10);
    cnt->sc_entries = be16(cnt->head + 0x14);
    cnt->header_size = be32(cnt->head + 0x1C);
    cnt->body_offset = be64(cnt->head + 0x20);
    cnt->body_size = be64(cnt->head + 0x28);
    {
        size_t n = 0;

        while (n < 0x24 && cnt->head[0x40 + n] >= 0x20 && cnt->head[0x40 + n] < 0x7f) n++;
        if (n >= sizeof cnt->content_id) n = sizeof cnt->content_id - 1;
        memcpy(cnt->content_id, cnt->head + 0x40, n);
        cnt->content_id[n] = 0;
    }
    if (cnt->count <= 0 || cnt->count > CNT_MAX_ENTRIES)
        return fail(why, "unsupported", "the package's container claims %d entries", cnt->count);
    table_at = offset + be32(cnt->head + 0x18);
    if (table_at < offset || table_at > size || (uint64_t)cnt->count * CNT_ENTRY_BYTES > size - table_at)
        return fail(why, "format", "the package's container entry table is out of range");
    table = malloc((size_t)cnt->count * CNT_ENTRY_BYTES);
    cnt->entry = calloc((size_t)cnt->count, sizeof *cnt->entry);
    if (!table || !cnt->entry) {
        fail(why, "no_memory", "no memory to read the package's container");
        goto done;
    }
    if (read_exact(reader, table_at, table, (size_t)cnt->count * CNT_ENTRY_BYTES) != 0) {
        fail(why, "io", "the package could not be read");
        goto done;
    }
    for (i = 0; i < cnt->count; i++) {
        const uint8_t *e = table + (size_t)i * CNT_ENTRY_BYTES;

        cnt->entry[i].id = be32(e);
        cnt->entry[i].flags1 = be32(e + 8);
        cnt->entry[i].offset = be32(e + 16);
        cnt->entry[i].size = be32(e + 20);
        if ((uint64_t)cnt->entry[i].offset + cnt->entry[i].size > size - offset ||
            cnt->entry[i].offset + cnt->entry[i].size < cnt->entry[i].offset) {
            fail(why, "format", "the package's container entry %#06x is out of range", cnt->entry[i].id);
            goto done;
        }
    }
    rc = 0;
done:
    free(table);
    if (rc != 0) cnt_free(cnt);
    return rc;
}

/* The whole container, from its start through the end of its body region: exactly the bytes
 * the reference implementation reads (cnt.rs). Caller frees *bytes. */
static int cnt_read_all(const struct pkg_name_reader *reader, uint64_t size, struct cnt *cnt, uint8_t **bytes,
                        size_t *bytes_len, struct pkg_name_status *why)
{
    uint64_t end = CNT_HEADER_BYTES, body_end, table_end;
    int i;

    *bytes = NULL;
    *bytes_len = 0;
    if (cnt->body_offset > UINT64_MAX - cnt->body_size)
        return fail(why, "unsupported", "the package's container body region overflows");
    body_end = cnt->body_offset + cnt->body_size;
    if (body_end > end) end = body_end;
    table_end = be32(cnt->head + 0x18) + (uint64_t)cnt->count * CNT_ENTRY_BYTES;
    if (table_end > end) end = table_end;
    for (i = 0; i < cnt->count; i++) {
        uint64_t entry_end = (uint64_t)cnt->entry[i].offset + cnt->entry[i].size;

        if (entry_end > end) end = entry_end;
    }
    if (end > MAX_CONTAINER_BYTES)
        return fail(why, "unsupported", "the package's container claims %llu bytes, more than this host reads",
                    (unsigned long long)end);
    if (cnt->offset > size || end > size - cnt->offset)
        return fail(why, "format", "the package's container reaches past its end");
    *bytes = malloc((size_t)end);
    if (!*bytes) return fail(why, "no_memory", "no memory to read the package's container");
    if (end > CNT_HEADER_BYTES) {
        if (read_exact(reader, cnt->offset + CNT_HEADER_BYTES, *bytes + CNT_HEADER_BYTES, (size_t)end - CNT_HEADER_BYTES) != 0) {
            free(*bytes);
            *bytes = NULL;
            return fail(why, "io", "the package could not be read");
        }
    }
    memcpy(*bytes, cnt->head, CNT_HEADER_BYTES < end ? CNT_HEADER_BYTES : (size_t)end);
    *bytes_len = (size_t)end;
    return 0;
}

/* ---- the digests a rename recomputes ---------------------------------------- */

/* An entry's payload in the container's bytes. */
static int cnt_payload(size_t len, const struct cnt_entry *e, struct span *out)
{
    if (!e || !span_ok(e->offset, e->size, len)) return -1;
    out->start = e->offset;
    out->len = e->size;
    return 0;
}

/* An entry's slot of the digest table, in the container's bytes. */
static int cnt_table_slot(const struct cnt *cnt, size_t len, uint32_t id, struct span *out)
{
    struct span table;
    int index = cnt_entry_index(cnt, id);

    if (index < 0 || cnt_payload(len, cnt_entry_of(cnt, ID_DIGESTS), &table) != 0) return -1;
    if ((uint64_t)index * 32 + 32 > table.len) return -1;
    out->start = table.start + (uint64_t)index * 32;
    out->len = 32;
    return 0;
}

/* The general digests' `param` slot (the sixth), in the container's bytes. */
static int cnt_general_param_slot(const struct cnt *cnt, size_t len, struct span *out)
{
    struct span general;

    if (cnt_payload(len, cnt_entry_of(cnt, ID_GENERAL_DIGESTS), &general) != 0) return -1;
    if (0x20 + 6 * 32 > general.len) return -1;
    out->start = general.start + 0x20 + 5 * 32;
    out->len = 32;
    return 0;
}

/* `CNT+0x100`'s input: the region from the body's start that the header sizes at 0x1C. */
static void cnt_rollup_input(const struct cnt *cnt, struct span *out)
{
    out->start = cnt->body_offset;
    out->len = cnt->header_size;
}

/* `CNT+0x120`'s input: the keys, the image key, the general digests and the first rows of the
 * entry table (as many as the header counts at 0x14). Returns a malloc'd buffer. */
static uint8_t *cnt_second_rollup_input(const struct cnt *cnt, const uint8_t *bytes, size_t len, size_t *out_len,
                                        struct pkg_name_status *why)
{
    struct span parts[4];
    uint8_t *buf;
    size_t used = 0;
    int i;

    if (cnt_payload(len, cnt_entry_of(cnt, ID_ENTRY_KEYS), &parts[0]) != 0 ||
        cnt_payload(len, cnt_entry_of(cnt, ID_IMAGE_KEY), &parts[1]) != 0 ||
        cnt_payload(len, cnt_entry_of(cnt, ID_GENERAL_DIGESTS), &parts[2]) != 0 ||
        cnt_payload(len, cnt_entry_of(cnt, ID_METAS), &parts[3]) != 0)
        return NULL;
    if ((uint64_t)cnt->sc_entries * CNT_ENTRY_BYTES > parts[3].len) return NULL;
    parts[3].len = (uint64_t)cnt->sc_entries * CNT_ENTRY_BYTES;
    *out_len = (size_t)(parts[0].len + parts[1].len + parts[2].len + parts[3].len);
    buf = malloc(*out_len ? *out_len : 1);
    if (!buf) {
        fail(why, "no_memory", "no memory to check the package's container");
        return NULL;
    }
    for (i = 0; i < 4; i++) {
        memcpy(buf + used, bytes + parts[i].start, (size_t)parts[i].len);
        used += (size_t)parts[i].len;
    }
    return buf;
}

/* Whether every digest a PS5 rename recomputes holds in the container as it is: the proof
 * that these formulas are this package's. Returns 0, or -1 naming the first that does not. */
static int ps5_holds(const struct cnt *cnt, const uint8_t *bytes, size_t len, const char **failed)
{
    uint8_t digest[PKG_SHA3_BYTES];
    struct span span;
    uint8_t *pre = NULL;
    size_t pre_len = 0;

    *failed = NULL;
    if (cnt_payload(len, cnt_entry_of(cnt, ID_PARAM_JSON), &span) != 0) {
        *failed = "param.json";
        return -1;
    }
    pkg_sha3_256(bytes + span.start, (size_t)span.len, digest);
    if (cnt_table_slot(cnt, len, ID_PARAM_JSON, &span) != 0 || memcmp(bytes + span.start, digest, 32)) {
        *failed = "param.json's entry digest";
        return -1;
    }
    if (cnt_payload(len, cnt_entry_of(cnt, ID_GENERAL_DIGESTS), &span) != 0) {
        *failed = "the general digests";
        return -1;
    }
    pkg_sha3_256(bytes + span.start, (size_t)span.len, digest);
    if (cnt_table_slot(cnt, len, ID_GENERAL_DIGESTS, &span) != 0 || memcmp(bytes + span.start, digest, 32)) {
        *failed = "the general digests' entry digest";
        return -1;
    }
    if (cnt_payload(len, cnt_entry_of(cnt, ID_PARAM_JSON), &span) != 0) {
        *failed = "param.json";
        return -1;
    }
    pkg_sha3_256(bytes + span.start, (size_t)span.len, digest);
    if (cnt_general_param_slot(cnt, len, &span) != 0) {
        *failed = "the general digests' param slot";
        return -1;
    }
    if (memcmp(bytes + span.start, digest, 32)) {
        *failed = "the general digests' param slot";
        return -1;
    }
    cnt_rollup_input(cnt, &span);
    if (!span_ok(span.start, span.len, len)) {
        *failed = "the header rollup";
        return -1;
    }
    pkg_sha3_256(bytes + span.start, (size_t)span.len, digest);
    if (memcmp(digest, bytes + 0x100, 32)) {
        *failed = "the header rollup digest";
        return -1;
    }
    pre = cnt_second_rollup_input(cnt, bytes, len, &pre_len, NULL);
    if (!pre) {
        *failed = "the second rollup";
        return -1;
    }
    pkg_sha3_256(pre, pre_len, digest);
    free(pre);
    if (memcmp(digest, bytes + 0x120, 32)) {
        *failed = "the second rollup digest";
        return -1;
    }
    if (cnt_payload(len, cnt_entry_of(cnt, ID_DIGESTS), &span) != 0) {
        *failed = "the digest table";
        return -1;
    }
    pkg_sha3_256(bytes + span.start, (size_t)span.len, digest);
    if (memcmp(digest, bytes + 0x140, 32)) {
        *failed = "the digest table's digest";
        return -1;
    }
    if (!span_ok(cnt->body_offset, cnt->body_size, len)) {
        *failed = "the body";
        return -1;
    }
    pkg_sha3_256(bytes + cnt->body_offset, (size_t)cnt->body_size, digest);
    if (memcmp(digest, bytes + 0x160, 32)) {
        *failed = "the body digest";
        return -1;
    }
    pkg_sha3_256(bytes, 0xfe0, digest);
    if (memcmp(digest, bytes + 0xfe0, 32)) {
        *failed = "the package digest";
        return -1;
    }
    return 0;
}

/* ---- patches ---------------------------------------------------------------- */

static void patch_list_free(struct pkg_name_plan *plan)
{
    int i;

    for (i = 0; i < plan->count; i++) free(plan->patch[i].data);
    free(plan->patch);
    plan->patch = NULL;
    plan->count = 0;
}

/* The first and last bytes that differ between `old_bytes` and `new_bytes` (same length), as
 * one patch at `base + at`. */
static int patch_add(uint64_t base, size_t at, const uint8_t *old_bytes, const uint8_t *new_bytes, size_t len,
                     struct pkg_name_plan *plan, struct pkg_name_status *why)
{
    size_t first = 0, last, n;
    struct pkg_name_patch *next;

    while (first < len && old_bytes[first] == new_bytes[first]) first++;
    if (first == len) return 0;
    last = len - 1;
    while (last > first && old_bytes[last] == new_bytes[last]) last--;
    n = last - first + 1;
    if (plan->count >= MAX_PATCHES) return fail(why, "unsupported", "a rename needs more changes than this host plans");
    next = realloc(plan->patch, sizeof *plan->patch * (size_t)(plan->count + 1));
    if (!next) return fail(why, "no_memory", "no memory to plan the rename");
    plan->patch = next;
    plan->patch[plan->count].data = malloc(n);
    if (!plan->patch[plan->count].data) return fail(why, "no_memory", "no memory to plan the rename");
    memcpy(plan->patch[plan->count].data, new_bytes + first, n);
    plan->patch[plan->count].offset = base + at + first;
    plan->patch[plan->count].len = n;
    plan->count++;
    return 0;
}

static int cmp_patch(const void *a, const void *b)
{
    const struct pkg_name_patch *x = a, *y = b;

    return x->offset < y->offset ? -1 : x->offset > y->offset ? 1 : 0;
}

void pkg_name_overlay(const struct pkg_name_plan *plan, uint64_t offset, void *buffer, size_t len)
{
    uint64_t end = offset + len;
    uint8_t *buf = buffer;
    int i;

    if (!plan) return;
    for (i = 0; i < plan->count; i++) {
        const struct pkg_name_patch *p = &plan->patch[i];
        uint64_t p_end = p->offset + p->len, from, to;

        if (p->offset >= end || p_end <= offset) continue;
        from = p->offset > offset ? p->offset : offset;
        to = p_end < end ? p_end : end;
        memcpy(buf + (from - offset), p->data + (from - p->offset), (size_t)(to - from));
    }
}

void pkg_name_plan_free(struct pkg_name_plan *plan)
{
    if (!plan) return;
    patch_list_free(plan);
    memset(plan, 0, sizeof *plan);
}

/* ---- loading a package ------------------------------------------------------ */

struct ps5 {
    uint64_t size;
    uint64_t cnt_offset;
    uint8_t fih[FIH_HEAD_BYTES];
    struct cnt cnt;
};

enum load_kind { LOAD_PS5, LOAD_REFUSED };

struct loaded {
    enum load_kind kind;
    const char *refusal;
    char reason[PKG_NAME_STATUS_BYTES];
    struct ps5 ps5;
};

/* What the package is, by its first bytes: an official package is refused before its
 * container is read (it need not be readable at all). */
static int load_package(const struct pkg_name_reader *reader, uint64_t size, struct loaded *out, struct pkg_name_status *why)
{
    uint32_t magic;

    memset(out, 0, sizeof *out);
    if (size < 4) return fail(why, "format", "this is not a PS4 or PS5 package");
    if (size < FIH_HEAD_BYTES) return fail(why, "format", "the package's header is truncated");
    if (read_exact(reader, 0, out->ps5.fih, sizeof out->ps5.fih) != 0) return fail(why, "io", "the package could not be read");
    magic = be32(out->ps5.fih);
    if (magic == LIH_MAGIC) {
        out->kind = LOAD_REFUSED;
        out->refusal = "patch";
        snprintf(out->reason, sizeof out->reason,
                 "this is an update that holds only what changed (a delta): the name comes from the game it updates");
        return 0;
    }
    if (magic != FIH_MAGIC) {
        if (magic == CNT_MAGIC) {
            out->kind = LOAD_REFUSED;
            out->refusal = "unsupported";
            snprintf(out->reason, sizeof out->reason,
                     "this is a PS4 package: its name lives in param.sfo, which this does not change");
            return 0;
        }
        return fail(why, "format", "this is not a PS4 or PS5 package");
    }
    out->ps5.size = size;
    if (out->ps5.fih[FIH_SIGNED_AT] != 0) {
        out->kind = LOAD_REFUSED;
        out->refusal = "retail";
        snprintf(out->reason, sizeof out->reason,
                 "this is an official package: its name is under its publisher's signature, which only the publisher can "
                 "make again, so it can't be changed");
        return 0;
    }
    out->ps5.cnt_offset = le64(out->ps5.fih + FIH_CNT_OFFSET);
    if (cnt_head(reader, size, out->ps5.cnt_offset, &out->ps5.cnt, why) != 0) return -1;
    out->kind = LOAD_PS5;
    return 0;
}

struct ps5_view {
    struct loaded loaded;
    uint8_t *bytes;             /* the whole container, when it was read */
    size_t bytes_len;
    const uint8_t *param;       /* the param.json payload, in bytes or its own buffer */
    size_t param_len;
    uint8_t *param_own;
    struct param_doc doc;
    struct si si;
    int si_tried;
    struct pkg_name_entry entry[PKG_NAME_MAX_ENTRIES];
    int entry_count;
    char name[PKG_NAME_TEXT_BYTES];
    char default_language[PKG_NAME_KEY_BYTES];
    int default_index;
    int other_names;
};

static void view_free(struct ps5_view *v)
{
    free(v->bytes);
    free(v->param_own);
    param_doc_free(&v->doc);
    si_free(&v->si);
    cnt_free(&v->loaded.ps5.cnt);
    memset(v, 0, sizeof *v);
}

/* Reads what the package says its name is. `full` also reads the container's bytes (which a
 * plan needs and a plain read does not). 0 on success, with the view either ready or holding
 * the package's refusal. */
static int view_prepare(const struct pkg_name_reader *reader, uint64_t size, struct ps5_view *v, int full,
                        struct pkg_name_status *why)
{
    const struct cnt_entry *param;
    int i;

    memset(v, 0, sizeof *v);
    if (load_package(reader, size, &v->loaded, why) != 0) return -1;
    if (v->loaded.kind == LOAD_REFUSED) return 0;
    param = cnt_entry_of(&v->loaded.ps5.cnt, ID_PARAM_JSON);
    if (!param) {
        v->loaded.kind = LOAD_REFUSED;
        v->loaded.refusal = "no_name";
        snprintf(v->loaded.reason, sizeof v->loaded.reason, "the package has no param.json, so it holds no name");
        return 0;
    }
    if (param->flags1 & CNT_ENCRYPTED) {
        v->loaded.kind = LOAD_REFUSED;
        v->loaded.refusal = "unsupported";
        snprintf(v->loaded.reason, sizeof v->loaded.reason, "the package's param.json is encrypted");
        return 0;
    }
    if (full) {
        if (cnt_read_all(reader, size, &v->loaded.ps5.cnt, &v->bytes, &v->bytes_len, why) != 0) return -1;
        if (!span_ok(param->offset, param->size, v->bytes_len))
            return fail(why, "format", "the package's param.json is out of range");
        v->param = v->bytes + param->offset;
        v->param_len = param->size;
    } else {
        if (param->size > (8u << 20)) return fail(why, "unsupported", "the package's param.json is too large to read");
        v->param_own = malloc(param->size ? param->size : 1);
        if (!v->param_own) return fail(why, "no_memory", "no memory to read the package's param.json");
        if (read_exact(reader, v->loaded.ps5.cnt_offset + param->offset, v->param_own, param->size) != 0)
            return fail(why, "io", "the package could not be read");
        v->param = v->param_own;
        v->param_len = param->size;
    }
    if (scan_param(v->param, v->param_len, &v->doc, why) != 0) return -1;
    if (v->doc.name_count == 0) {
        v->loaded.kind = LOAD_REFUSED;
        v->loaded.refusal = "no_name";
        snprintf(v->loaded.reason, sizeof v->loaded.reason, "the package's param.json holds no name (titleName)");
        return 0;
    }
    v->entry_count = v->doc.name_count;
    for (i = 0; i < v->entry_count; i++) {
        snprintf(v->entry[i].key, sizeof v->entry[i].key, "%s", v->doc.name[i].key);
        snprintf(v->entry[i].name, sizeof v->entry[i].name, "%s", v->doc.name[i].value);
    }
    v->default_index = param_default_index(&v->doc);
    if (v->default_index < 0) v->default_index = 0;
    snprintf(v->name, sizeof v->name, "%s", v->entry[v->default_index].name);
    snprintf(v->default_language, sizeof v->default_language, "%s", v->entry[v->default_index].key);
    for (i = 0; i < v->entry_count; i++)
        if (strcmp(v->entry[i].name, v->name)) v->other_names++;
    return 0;
}

/* The longest name the manifest (pfsimage.xml) allows, or INT_MAX when it does not repeat the
 * name at all. `strict` turns an unreadable ZIP into a failure (a plan must not guess). */
static int view_manifest_room(const struct pkg_name_reader *reader, struct ps5_view *v, int strict, struct pkg_name_status *why)
{
    const struct si_member *m;
    uint8_t *xml = NULL;
    long room;

    if (!v->si_tried) {
        v->si_tried = 1;
        if (si_read(reader, v->loaded.ps5.size, &v->si, why) != 0) {
            if (strict) return -1;
            if (why) why->code = NULL;
            return 0x7fffffff;
        }
    }
    m = si_find(&v->si, "pfsimage.xml");
    if (!m) return 0x7fffffff;
    if (m->size > MAX_MANIFEST_BYTES) {
        if (strict) {
            fail(why, "unsupported", "the package's manifest (pfsimage.xml) is too large to rewrite");
            return -1;
        }
        return 0x7fffffff;
    }
    xml = malloc((size_t)m->size ? (size_t)m->size : 1);
    if (!xml) {
        fail(why, "no_memory", "no memory to read the package's manifest");
        return strict ? -1 : 0x7fffffff;
    }
    if (read_exact(reader, m->offset, xml, (size_t)m->size) != 0) {
        free(xml);
        if (strict) {
            fail(why, "io", "the package could not be read");
            return -1;
        }
        return 0x7fffffff;
    }
    room = manifest_room(xml, (size_t)m->size, v->name);
    free(xml);
    if (room < 0) return 0x7fffffff;
    return (int)(room > 0x7fffffff ? 0x7fffffff : room);
}

static int min_int(int a, int b) { return a < b ? a : b; }

/* The room a new name has, as the reference's names_with_room computes it. */
static void view_fill_room(const struct ps5_view *v, int manifest, struct pkg_name *out)
{
    int which_default[PKG_NAME_MAX_ENTRIES], which_all[PKG_NAME_MAX_ENTRIES];
    int count_default = 0, count_all = 0, i;
    long used_total = 0, spare = 0;

    for (i = 0; i < v->entry_count; i++) {
        which_all[count_all++] = i;
        if (!strcmp(v->doc.name[i].value, v->name)) which_default[count_default++] = i;
    }
    out->room_default = min_int(min_int(param_room(&v->doc, which_default, count_default), manifest), PKG_NAME_MAX_BYTES);
    out->room_all = min_int(min_int(param_room(&v->doc, which_all, count_all), manifest), PKG_NAME_MAX_BYTES);
    for (i = 0; i < v->doc.ws_count; i++) spare += (long)v->doc.ws[i].len;
    for (i = 0; i < v->entry_count; i++) used_total += (long)(v->doc.name[i].span_len - 2);
    out->room_shared = (int)(used_total + spare);
    for (i = 0; i < v->entry_count; i++) {
        snprintf(out->room_entry[i].key, sizeof out->room_entry[i].key, "%s", v->entry[i].key);
        out->room_entry[i].used = (int)(v->doc.name[i].span_len - 2);
        out->room_entry[i].max = i == v->default_index ? min_int(manifest, PKG_NAME_MAX_BYTES) : PKG_NAME_MAX_BYTES;
    }
}

static void view_fill_names(const struct ps5_view *v, struct pkg_name *out)
{
    int i;

    memset(out, 0, sizeof *out);
    out->room_default = -1;
    out->room_all = -1;
    out->room_shared = -1;
    if (v->loaded.kind == LOAD_REFUSED) {
        out->renamable = 0;
        out->refusal = v->loaded.refusal;
        snprintf(out->reason, sizeof out->reason, "%s", v->loaded.reason);
        return;
    }
    out->renamable = 1;
    snprintf(out->content_id, sizeof out->content_id, "%s", v->loaded.ps5.cnt.content_id);
    snprintf(out->name, sizeof out->name, "%s", v->name);
    snprintf(out->default_language, sizeof out->default_language, "%s", v->default_language);
    out->count = v->entry_count;
    for (i = 0; i < v->entry_count; i++) out->entry[i] = v->entry[i];
    out->other_names = v->other_names;
}

/* ---- planning ---------------------------------------------------------------- */

/* A ZIP member's CRC-32 in its local header and in the central directory, brought up to date
 * when both held the right one for the member as it was (a ZIP whose CRCs were already off is
 * not "repaired" on the way). */
static int zip_crc(const struct pkg_name_reader *reader, const struct si_member *m, const uint8_t *old_bytes,
                   const uint8_t *new_bytes, size_t len, struct pkg_name_plan *plan, struct pkg_name_status *why)
{
    uint8_t field[4], was_bytes[4], now_bytes[4];
    uint32_t was, now;
    int rc;

    if (!len || !memcmp(old_bytes, new_bytes, len)) return 0;
    if (read_exact(reader, m->local + 14, field, sizeof field) != 0) return fail(why, "io", "the package could not be read");
    was = pkg_crc32(old_bytes, len);
    if ((m->flags & 8) != 0 || le32(field) != was || m->crc != was) return 0;
    now = pkg_crc32(new_bytes, len);
    was_bytes[0] = (uint8_t)was;
    was_bytes[1] = (uint8_t)(was >> 8);
    was_bytes[2] = (uint8_t)(was >> 16);
    was_bytes[3] = (uint8_t)(was >> 24);
    now_bytes[0] = (uint8_t)now;
    now_bytes[1] = (uint8_t)(now >> 8);
    now_bytes[2] = (uint8_t)(now >> 16);
    now_bytes[3] = (uint8_t)(now >> 24);
    rc = patch_add(m->local + 14, 0, was_bytes, now_bytes, 4, plan, why);
    if (rc != 0) return rc;
    return patch_add(m->central + 16, 0, was_bytes, now_bytes, 4, plan, why);
}

struct plan_digests {
    uint8_t old_param[32], new_param[32];
    uint8_t old_package[32], new_package[32];
    uint8_t old_body[32], new_body[32];
};

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

    return x < y ? -1 : x > y ? 1 : 0;
}

/* The trailing ZIP's part of a rename: playgo-chunk.crc for every block the container's
 * changes touch, pfsimage.xml's digests and name, and each member's own ZIP CRC-32. */
static int plan_zip(const struct pkg_name_reader *reader, struct ps5_view *v, struct pkg_name_plan *plan,
                    const struct plan_digests *digests, struct pkg_name_status *why)
{
    const struct si_member *m;
    uint64_t *blocks = NULL;
    int block_count = 0, block_cap = 0, i, rc = -1;

    if (!v->si_tried) {
        v->si_tried = 1;
        if (si_read(reader, v->loaded.ps5.size, &v->si, why) != 0) return -1;
    }
    if (v->si.count == 0) return 0;
    for (i = 0; i < plan->count; i++) {
        if (plan->patch[i].offset + plan->patch[i].len > v->si.zip_start)
            return fail(why, "unsupported", "the package's container runs into the ZIP that ends it");
        {
            uint64_t first = plan->patch[i].offset / OUTER_BLOCK;
            uint64_t last = (plan->patch[i].offset + plan->patch[i].len - 1) / OUTER_BLOCK;
            uint64_t b;

            for (b = first; b <= last; b++) {
                if (grow((void **)&blocks, &block_cap, block_count + 1, sizeof *blocks) != 0) {
                    fail(why, "no_memory", "no memory to plan the rename");
                    goto done;
                }
                blocks[block_count++] = b;
            }
        }
    }
    qsort(blocks, (size_t)block_count, sizeof *blocks, cmp_u64);
    {
        int unique = 0;

        for (i = 0; i < block_count; i++)
            if (i == 0 || blocks[i] != blocks[i - 1]) blocks[unique++] = blocks[i];
        block_count = unique;
    }
    m = si_find(&v->si, "/playgo-chunk.crc");
    if (m) {
        uint64_t want = (v->si.zip_start + OUTER_BLOCK - 1) / OUTER_BLOCK * 4;
        uint8_t *old_table = NULL, *new_table = NULL;

        if (m->size != want)
            return fail(why, "unsupported",
                        "the package's block checksums (playgo-chunk.crc) are not one per 64 KiB block, so they can't be "
                        "brought up to date");
        if (m->size > (32u << 20)) return fail(why, "unsupported", "the package's block checksums are too large");
        old_table = malloc((size_t)m->size ? (size_t)m->size : 1);
        new_table = malloc((size_t)m->size ? (size_t)m->size : 1);
        if (!old_table || !new_table) {
            free(old_table);
            free(new_table);
            fail(why, "no_memory", "no memory to plan the rename");
            goto done;
        }
        if (read_exact(reader, m->offset, old_table, (size_t)m->size) != 0) {
            free(old_table);
            free(new_table);
            fail(why, "io", "the package could not be read");
            goto done;
        }
        memcpy(new_table, old_table, (size_t)m->size);
        for (i = 0; i < block_count; i++) {
            uint64_t b = blocks[i], start = b * OUTER_BLOCK;
            size_t len = (size_t)((v->si.zip_start - start) < OUTER_BLOCK ? v->si.zip_start - start : OUTER_BLOCK);
            uint8_t *block;
            uint32_t old_crc, new_crc;
            size_t at = (size_t)b * 4;

            if (len == 0) continue;
            block = malloc(len);
            if (!block) {
                free(old_table);
                free(new_table);
                fail(why, "no_memory", "no memory to plan the rename");
                goto done;
            }
            if (read_exact(reader, start, block, len) != 0) {
                free(block);
                free(old_table);
                free(new_table);
                fail(why, "io", "the package could not be read");
                goto done;
            }
            old_crc = pkg_crc32c(block, len);
            if (le32(old_table + at) != old_crc) {
                free(block);
                free(old_table);
                free(new_table);
                fail(why, "damaged",
                     "the package's block checksums (playgo-chunk.crc) don't match its bytes: it is damaged or made "
                     "another way, and is left as it is");
                goto done;
            }
            pkg_name_overlay(plan, start, block, len);
            new_crc = pkg_crc32c(block, len);
            free(block);
            if (new_crc != old_crc) {
                uint8_t was[4], now[4];

                was[0] = (uint8_t)old_crc;
                was[1] = (uint8_t)(old_crc >> 8);
                was[2] = (uint8_t)(old_crc >> 16);
                was[3] = (uint8_t)(old_crc >> 24);
                now[0] = (uint8_t)new_crc;
                now[1] = (uint8_t)(new_crc >> 8);
                now[2] = (uint8_t)(new_crc >> 16);
                now[3] = (uint8_t)(new_crc >> 24);
                if (patch_add(m->offset, at, was, now, 4, plan, why) != 0) {
                    free(old_table);
                    free(new_table);
                    goto done;
                }
                memcpy(new_table + at, now, 4);
            }
        }
        if (zip_crc(reader, m, old_table, new_table, (size_t)m->size, plan, why) != 0) {
            free(old_table);
            free(new_table);
            goto done;
        }
        free(old_table);
        free(new_table);
    }
    m = si_find(&v->si, "pfsimage.xml");
    if (m) {
        uint8_t *old_xml = NULL, *new_xml = NULL;
        size_t len = (size_t)m->size;
        int changed = 0;

        if (m->size > MAX_MANIFEST_BYTES) {
            fail(why, "unsupported", "the package's manifest (pfsimage.xml) is too large to rewrite");
            goto done;
        }
        old_xml = malloc(len ? len : 1);
        if (!old_xml) {
            fail(why, "no_memory", "no memory to plan the rename");
            goto done;
        }
        if (read_exact(reader, m->offset, old_xml, len) != 0) {
            free(old_xml);
            fail(why, "io", "the package could not be read");
            goto done;
        }
        new_xml = malloc(len ? len : 1);
        if (!new_xml) {
            free(old_xml);
            fail(why, "no_memory", "no memory to plan the rename");
            goto done;
        }
        memcpy(new_xml, old_xml, len);
        if (strcmp(plan->previous, plan->name)) {
            size_t renamed_len = 0;
            int renamed = 0;
            uint8_t *renamed_xml = set_manifest_name(new_xml, len, plan->previous, plan->name, &renamed_len, &renamed, why);

            if (renamed < 0) {
                free(old_xml);
                free(new_xml);
                goto done;
            }
            if (renamed_xml) {
                free(new_xml);
                new_xml = renamed_xml;
            }
        }
        {
            int one = 0;

            if (set_manifest_digest(new_xml, len, "param-digest", digests->old_param, digests->new_param, &one, why) != 0) {
                free(old_xml);
                free(new_xml);
                goto done;
            }
            changed |= one;
            if (set_manifest_digest(new_xml, len, "package-digest", digests->old_package, digests->new_package, &one, why) != 0) {
                free(old_xml);
                free(new_xml);
                goto done;
            }
            changed |= one;
            if (set_manifest_digest(new_xml, len, "body-digest", digests->old_body, digests->new_body, &one, why) != 0) {
                free(old_xml);
                free(new_xml);
                goto done;
            }
            changed |= one;
        }
        if (memcmp(old_xml, new_xml, len)) {
            if (patch_add(m->offset, 0, old_xml, new_xml, len, plan, why) != 0 || zip_crc(reader, m, old_xml, new_xml, len, plan, why) != 0) {
                free(old_xml);
                free(new_xml);
                goto done;
            }
        }
        (void)changed;
        free(old_xml);
        free(new_xml);
    }
    rc = 0;
done:
    free(blocks);
    return rc;
}

/* Plans the rename `edits` describes: the container's digests are recomputed in memory and the
 * result is proven to check out before any patch is returned. */
static int ps5_plan(const struct pkg_name_reader *reader, uint64_t size, const struct pkg_name_edit *edits, int edit_count,
                    struct pkg_name_plan *out, struct pkg_name_status *why)
{
    struct ps5_view v;
    int *index = NULL;
    char **names = NULL;
    int changed = 0, i, k, rc = -1;
    struct span regions[5];
    uint8_t *saved[5] = {NULL, NULL, NULL, NULL, NULL};
    const char *failed = NULL;
    struct plan_digests digests;
    uint8_t *new_param = NULL;

    memset(out, 0, sizeof *out);
    if (view_prepare(reader, size, &v, 1, why) != 0) return -1;
    if (v.loaded.kind == LOAD_REFUSED) {
        fail(why, v.loaded.refusal, "%s", v.loaded.reason);
        goto done;
    }
    if (ps5_holds(&v.loaded.ps5.cnt, v.bytes, v.bytes_len, &failed) != 0) {
        fail(why, "damaged",
             "%s does not hold in this package, so its digests follow a rule this app does not know (or the package "
             "is damaged)",
             failed ? failed : "a digest");
        goto done;
    }
    index = calloc((size_t)edit_count + 1, sizeof *index);
    names = calloc((size_t)edit_count + 1, sizeof *names);
    if (!index || !names) {
        fail(why, "no_memory", "no memory to plan the rename");
        goto done;
    }
    snprintf(out->previous, sizeof out->previous, "%s", v.name);
    snprintf(out->name, sizeof out->name, "%s", v.name);
    out->len = size;
    for (k = 0; k < edit_count; k++) {
        int found = -1;

        for (i = 0; i < v.entry_count; i++)
            if (!strcmp(v.entry[i].key, edits[k].key)) {
                found = i;
                break;
            }
        if (found < 0) {
            if (edits[k].key && edits[k].key[0])
                fail(why, "name_language",
                     "this package has no name for \"%s\": a language's name can be changed, but a language can't be added",
                     edits[k].key);
            else
                fail(why, "name_language", "this package has no name outside any language");
            goto done;
        }
        if (!strcmp(v.entry[found].name, edits[k].name)) continue;
        index[changed] = found;
        names[changed] = malloc(strlen(edits[k].name) + 1);
        if (!names[changed]) {
            fail(why, "no_memory", "no memory to plan the rename");
            goto done;
        }
        strcpy(names[changed], edits[k].name);
        changed++;
    }
    out->changed = changed;
    if (changed == 0) {
        rc = 0;
        goto done;
    }
    {
        int default_after = v.default_index;
        int default_name_index = -1;

        for (i = 0; i < v.entry_count; i++)
            if (!strcmp(v.entry[i].name, v.name)) default_name_index = i;
        (void)default_name_index;
        for (k = 0; k < changed; k++)
            if (index[k] == default_after && default_after >= 0) snprintf(out->name, sizeof out->name, "%s", names[k]);
        if (default_after < 0) snprintf(out->name, sizeof out->name, "%s", v.name);
    }
    new_param = edit_param(v.param, v.param_len, &v.doc, index, (const char *const *)names, changed, why);
    if (!new_param) goto done;
    /* Everything the change touches in the container, as it was. */
    if (cnt_payload(v.bytes_len, cnt_entry_of(&v.loaded.ps5.cnt, ID_PARAM_JSON), &regions[0]) != 0 ||
        cnt_payload(v.bytes_len, cnt_entry_of(&v.loaded.ps5.cnt, ID_DIGESTS), &regions[1]) != 0 ||
        cnt_payload(v.bytes_len, cnt_entry_of(&v.loaded.ps5.cnt, ID_GENERAL_DIGESTS), &regions[2]) != 0) {
        fail(why, "format", "the container lost an entry while it was read");
        goto done;
    }
    regions[3].start = 0x100;
    regions[3].len = 0x80;
    regions[4].start = 0xfe0;
    regions[4].len = CNT_SIGNATURE_AT + CNT_SIGNATURE_BYTES - 0xfe0;
    for (i = 0; i < 5; i++) {
        if (!span_ok(regions[i].start, regions[i].len, v.bytes_len)) {
            fail(why, "unsupported", "the package's container is too short to hold its header");
            goto done;
        }
        saved[i] = malloc((size_t)regions[i].len ? (size_t)regions[i].len : 1);
        if (!saved[i]) {
            fail(why, "no_memory", "no memory to plan the rename");
            goto done;
        }
        memcpy(saved[i], v.bytes + regions[i].start, (size_t)regions[i].len);
    }
    pkg_sha3_256(v.bytes + regions[0].start, (size_t)regions[0].len, digests.old_param);
    memcpy(digests.old_package, v.bytes + 0xfe0, 32);
    memcpy(digests.old_body, v.bytes + 0x160, 32);

    /* The entry, then each digest over it, innermost first. */
    memcpy(v.bytes + regions[0].start, new_param, (size_t)regions[0].len);
    pkg_sha3_256(new_param, (size_t)regions[0].len, digests.new_param);
    {
        struct span slot, general;
        uint8_t general_digest[PKG_SHA3_BYTES];

        if (cnt_table_slot(&v.loaded.ps5.cnt, v.bytes_len, ID_PARAM_JSON, &slot) != 0) {
            fail(why, "format", "the package's digest table lost param.json's slot");
            goto done;
        }
        memcpy(v.bytes + slot.start, digests.new_param, 32);
        if (cnt_general_param_slot(&v.loaded.ps5.cnt, v.bytes_len, &slot) != 0) {
            fail(why, "format", "the package's general digests lost their param slot");
            goto done;
        }
        memcpy(v.bytes + slot.start, digests.new_param, 32);
        if (cnt_payload(v.bytes_len, cnt_entry_of(&v.loaded.ps5.cnt, ID_GENERAL_DIGESTS), &general) != 0) {
            fail(why, "format", "the package's general digests are out of range");
            goto done;
        }
        pkg_sha3_256(v.bytes + general.start, (size_t)general.len, general_digest);
        if (cnt_table_slot(&v.loaded.ps5.cnt, v.bytes_len, ID_GENERAL_DIGESTS, &slot) != 0) {
            fail(why, "format", "the package's digest table lost its own slot");
            goto done;
        }
        memcpy(v.bytes + slot.start, general_digest, 32);
    }
    {
        struct span rollup, digest_slot, body_span;
        uint8_t hash[PKG_SHA3_BYTES];
        uint8_t *pre;
        size_t pre_len = 0;

        cnt_rollup_input(&v.loaded.ps5.cnt, &rollup);
        if (!span_ok(rollup.start, rollup.len, v.bytes_len)) {
            fail(why, "format", "the package's header rollup is out of range");
            goto done;
        }
        pkg_sha3_256(v.bytes + rollup.start, (size_t)rollup.len, hash);
        memcpy(v.bytes + 0x100, hash, 32);
        pre = cnt_second_rollup_input(&v.loaded.ps5.cnt, v.bytes, v.bytes_len, &pre_len, why);
        if (!pre) {
            fail(why, "format", "the package's second rollup is out of range");
            goto done;
        }
        pkg_sha3_256(pre, pre_len, hash);
        free(pre);
        memcpy(v.bytes + 0x120, hash, 32);
        if (cnt_payload(v.bytes_len, cnt_entry_of(&v.loaded.ps5.cnt, ID_DIGESTS), &digest_slot) != 0) {
            fail(why, "format", "the package's digest table is out of range");
            goto done;
        }
        pkg_sha3_256(v.bytes + digest_slot.start, (size_t)digest_slot.len, hash);
        memcpy(v.bytes + 0x140, hash, 32);
        body_span.start = v.loaded.ps5.cnt.body_offset;
        body_span.len = v.loaded.ps5.cnt.body_size;
        if (!span_ok(body_span.start, body_span.len, v.bytes_len)) {
            fail(why, "format", "the package's body is out of range");
            goto done;
        }
        pkg_sha3_256(v.bytes + body_span.start, (size_t)body_span.len, digests.new_body);
        memcpy(v.bytes + 0x160, digests.new_body, 32);
        pkg_sha3_256(v.bytes, 0xfe0, digests.new_package);
        memcpy(v.bytes + 0xfe0, digests.new_package, 32);
    }
    {
        uint8_t head_digest[PKG_SHA3_BYTES], signature[PKG_RSA_MAX_BYTES];
        size_t modulus_len = 0;
        const uint8_t *modulus = pkg_ps5_metadata_modulus(&modulus_len);

        pkg_sha3_256(v.bytes, CNT_SIGNATURE_AT, head_digest);
        if (pkg_rsa_pkcs1_encrypt(modulus, modulus_len, head_digest, sizeof head_digest, signature) != 0) {
            fail(why, "unsupported", "the package's header signature could not be made again");
            goto done;
        }
        memcpy(v.bytes + CNT_SIGNATURE_AT, signature, modulus_len);
    }
    if (ps5_holds(&v.loaded.ps5.cnt, v.bytes, v.bytes_len, &failed) != 0) {
        fail(why, "unsupported", "the renamed container did not come out right (%s); nothing was changed",
             failed ? failed : "a digest");
        goto done;
    }
    for (i = 0; i < 5; i++) {
        if (patch_add(v.loaded.ps5.cnt_offset, (size_t)regions[i].start, saved[i], v.bytes + regions[i].start,
                      (size_t)regions[i].len, out, why) != 0)
            goto done;
    }
    if (plan_zip(reader, &v, out, &digests, why) != 0) goto done;
    qsort(out->patch, (size_t)out->count, sizeof *out->patch, cmp_patch);
    {
        uint64_t end = 0;

        for (i = 0; i < out->count; i++) {
            if (out->patch[i].offset < end || out->patch[i].offset + out->patch[i].len > size) {
                fail(why, "unsupported", "the planned changes overlap; nothing was changed");
                goto done;
            }
            end = out->patch[i].offset + out->patch[i].len;
        }
    }
    rc = 0;
done:
    free(new_param);
    for (i = 0; i < 5; i++) free(saved[i]);
    if (names) {
        for (i = 0; i < changed; i++) free(names[i]);
        free(names);
    }
    free(index);
    view_free(&v);
    if (rc != 0) pkg_name_plan_free(out);
    return rc;
}

/* ---- the calls --------------------------------------------------------------- */

int pkg_name_read(const struct pkg_name_reader *reader, uint64_t size, struct pkg_name *out,
                  struct pkg_name_status *why)
{
    struct ps5_view v;
    int manifest;

    if (why) {
        why->code = NULL;
        why->text[0] = 0;
    }
    memset(out, 0, sizeof *out);
    if (view_prepare(reader, size, &v, 0, why) != 0) return -1;
    view_fill_names(&v, out);
    if (v.loaded.kind == LOAD_REFUSED) {
        view_free(&v);
        return 0;
    }
    manifest = view_manifest_room(reader, &v, 0, why);
    if (manifest < 0) {
        view_free(&v);
        return -1;
    }
    view_fill_room(&v, manifest, out);
    view_free(&v);
    return 0;
}

int pkg_name_plan(const struct pkg_name_reader *reader, uint64_t size, const struct pkg_name_edit *edits, int edit_count,
                  struct pkg_name_plan *out, struct pkg_name_status *why)
{
    int i;

    if (why) {
        why->code = NULL;
        why->text[0] = 0;
    }
    memset(out, 0, sizeof *out);
    if (!edits || edit_count <= 0) {
        fail(why, "name_empty", "no name was given");
        return -1;
    }
    for (i = 0; i < edit_count; i++)
        if (!edits[i].key || !edits[i].name) return fail(why, "name_empty", "no name was given");
    return ps5_plan(reader, size, edits, edit_count, out, why);
}

int pkg_name_plan_one(const struct pkg_name_reader *reader, uint64_t size, const char *name, int all_languages,
                      struct pkg_name_plan *out, struct pkg_name_status *why)
{
    struct ps5_view v;
    struct pkg_name_edit *edits = NULL;
    char clean[PKG_NAME_TEXT_BYTES];
    int count = 0, i, rc;

    if (why) {
        why->code = NULL;
        why->text[0] = 0;
    }
    memset(out, 0, sizeof *out);
    if (pkg_name_clean(name, clean, sizeof clean, why) != 0) return -1;
    if (view_prepare(reader, size, &v, 0, why) != 0) return -1;
    if (v.loaded.kind == LOAD_REFUSED) {
        fail(why, v.loaded.refusal, "%s", v.loaded.reason);
        view_free(&v);
        return -1;
    }
    edits = calloc((size_t)v.entry_count + 1, sizeof *edits);
    if (!edits) {
        view_free(&v);
        return fail(why, "no_memory", "no memory to plan the rename");
    }
    for (i = 0; i < v.entry_count; i++) {
        if (!all_languages && strcmp(v.entry[i].name, v.name)) continue;
        edits[count].key = strdup(v.entry[i].key);
        edits[count].name = clean;
        if (!edits[count].key) {
            fail(why, "no_memory", "no memory to plan the rename");
            goto done;
        }
        count++;
    }
    rc = ps5_plan(reader, size, edits, count, out, why);
done:
    for (i = 0; i < count; i++) free((void *)edits[i].key);
    free(edits);
    view_free(&v);
    return rc;
}
