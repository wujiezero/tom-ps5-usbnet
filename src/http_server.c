/* SPDX-License-Identifier: GPL-3.0-or-later */
/* See http_server.h. Serves one fixed page and the backend's routes, and touches no file
 * itself. A POST from another site's page is refused by its Origin header. */
#include "http_server.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define MAX_HEAD 16384
#define MAX_FIELD 160
#define MAX_QUERY 8192                  /* two percent-encoded paths */
#define JSON_BYTES 1024
#define KEEP_ALIVE_MAX 64

struct request {
    char method[8], path[32], query[MAX_QUERY], host[MAX_FIELD], origin[MAX_FIELD], range[64];
    uint64_t length;
    int has_length;
    int accept_gzip;
    int want_keep_alive;
    size_t head_used, body_prefix;
};

static __thread int g_ka_allowed;
static __thread int g_ka_sent;

static const char *status_text(int status)
{
    switch (status) {
    case 200: return "OK";
    case 206: return "Partial Content";
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 413: return "Payload Too Large";
    case 416: return "Range Not Satisfiable";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    default:  return "Error";
    }
}

int http_write_all(struct http_stream *stream, const void *data, size_t length)
{
    const uint8_t *p = data;

    while (length) {
        ssize_t n = stream->write(stream->context, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n;
        length -= (size_t)n;
    }
    return 0;
}

static int respond(struct http_stream *stream, int status, const char *type, const char *body)
{
    char head[320];
    size_t size = strlen(body);
    int ka = g_ka_allowed && status >= 200 && status < 400;
    int n = snprintf(head, sizeof head, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
        "Cache-Control: no-store\r\nConnection: %s\r\n%s\r\n", status, status_text(status), type, size,
        ka ? "keep-alive" : "close", ka ? "Keep-Alive: timeout=10, max=64\r\n" : "");

    if (ka) g_ka_sent = 1;
    if (http_write_all(stream, head, (size_t)n) != 0) return -1;
    return http_write_all(stream, body, size);
}

/* Compact RFC 1951/1952 gzip inflater used only when a client omits Accept-Encoding: gzip.
 * Browsers send Accept-Encoding: gzip and receive app_page_gz directly with zero CPU work. */
struct inf_state {
    const uint8_t *in;
    size_t in_len, in_pos;
    uint8_t *out;
    size_t out_cap, out_pos;
    uint32_t bitbuf;
    int bitcnt;
};

struct inf_huff {
    uint16_t count[16];
    uint16_t symbol[288];
};

static int inf_bits(struct inf_state *s, int need)
{
    uint32_t val = s->bitbuf;

    while (s->bitcnt < need) {
        if (s->in_pos >= s->in_len) return -1;
        val |= (uint32_t)s->in[s->in_pos++] << s->bitcnt;
        s->bitcnt += 8;
    }
    s->bitbuf = val >> need;
    s->bitcnt -= need;
    return (int)(val & ((1u << need) - 1u));
}

static int inf_huff_build(struct inf_huff *h, const uint8_t *lengths, int n)
{
    uint16_t offs[16];
    int i, len, left = 1;

    memset(h->count, 0, sizeof h->count);
    for (i = 0; i < n; i++) {
        if (lengths[i] > 15) return -1;
        h->count[lengths[i]]++;
    }
    if (h->count[0] == (uint16_t)n) return 0;
    for (len = 1; len <= 15; len++) {
        left <<= 1;
        left -= h->count[len];
        if (left < 0) return -1;
    }
    offs[1] = 0;
    for (len = 1; len < 15; len++) offs[len + 1] = (uint16_t)(offs[len] + h->count[len]);
    for (i = 0; i < n; i++)
        if (lengths[i]) h->symbol[offs[lengths[i]]++] = (uint16_t)i;
    return 0;
}

static int inf_huff_decode(struct inf_state *s, const struct inf_huff *h)
{
    int code = 0, first = 0, index = 0, len;

    for (len = 1; len <= 15; len++) {
        int b = inf_bits(s, 1), count;

        if (b < 0) return -1;
        code |= b;
        count = h->count[len];
        if (code - count < first) return h->symbol[index + (code - first)];
        index += count;
        first = (first + count) << 1;
        code <<= 1;
    }
    return -1;
}

static int inf_codes(struct inf_state *s, const struct inf_huff *lencode, const struct inf_huff *distcode)
{
    static const uint16_t lens[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    static const uint8_t lext[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    static const uint16_t dists[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
    static const uint8_t dext[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

    for (;;) {
        int sym = inf_huff_decode(s, lencode);

        if (sym < 0) return -1;
        if (sym < 256) {
            if (s->out_pos >= s->out_cap) return -1;
            s->out[s->out_pos++] = (uint8_t)sym;
        } else if (sym == 256) {
            return 0;
        } else {
            int extra, dsym, dextra, len, dist;

            if (sym > 285) return -1;
            sym -= 257;
            extra = inf_bits(s, lext[sym]);
            if (extra < 0) return -1;
            len = (int)lens[sym] + extra;
            dsym = inf_huff_decode(s, distcode);
            if (dsym < 0 || dsym >= 30) return -1;
            dextra = inf_bits(s, dext[dsym]);
            if (dextra < 0) return -1;
            dist = (int)dists[dsym] + dextra;
            if ((size_t)dist > s->out_pos || s->out_pos + (size_t)len > s->out_cap) return -1;
            while (len--) {
                s->out[s->out_pos] = s->out[s->out_pos - (size_t)dist];
                s->out_pos++;
            }
        }
    }
}

static int inf_stored(struct inf_state *s)
{
    uint16_t len, nlen;

    s->bitbuf = 0;
    s->bitcnt = 0;
    if (s->in_pos + 4 > s->in_len) return -1;
    len = (uint16_t)(s->in[s->in_pos] | ((uint16_t)s->in[s->in_pos + 1] << 8));
    nlen = (uint16_t)(s->in[s->in_pos + 2] | ((uint16_t)s->in[s->in_pos + 3] << 8));
    s->in_pos += 4;
    if (len != (uint16_t)~nlen) return -1;
    if (s->in_pos + len > s->in_len || s->out_pos + len > s->out_cap) return -1;
    memcpy(s->out + s->out_pos, s->in + s->in_pos, len);
    s->in_pos += len;
    s->out_pos += len;
    return 0;
}

static int inf_fixed(struct inf_state *s)
{
    uint8_t lengths[288];
    struct inf_huff lencode, distcode;
    int i;

    for (i = 0; i < 144; i++) lengths[i] = 8;
    for (; i < 256; i++) lengths[i] = 9;
    for (; i < 280; i++) lengths[i] = 7;
    for (; i < 288; i++) lengths[i] = 8;
    if (inf_huff_build(&lencode, lengths, 288) != 0) return -1;
    for (i = 0; i < 30; i++) lengths[i] = 5;
    if (inf_huff_build(&distcode, lengths, 30) != 0) return -1;
    return inf_codes(s, &lencode, &distcode);
}

static int inf_dynamic(struct inf_state *s)
{
    static const uint8_t order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    uint8_t lengths[286 + 30];
    struct inf_huff lencode, distcode;
    int nlen, ndist, ncode, i;

    nlen = inf_bits(s, 5);
    ndist = inf_bits(s, 5);
    ncode = inf_bits(s, 4);
    if (nlen < 0 || ndist < 0 || ncode < 0) return -1;
    nlen += 257;
    ndist += 1;
    ncode += 4;
    if (nlen > 286 || ndist > 30) return -1;
    memset(lengths, 0, 19);
    for (i = 0; i < ncode; i++) {
        int v = inf_bits(s, 3);

        if (v < 0) return -1;
        lengths[order[i]] = (uint8_t)v;
    }
    if (inf_huff_build(&lencode, lengths, 19) != 0) return -1;
    i = 0;
    while (i < nlen + ndist) {
        int sym = inf_huff_decode(s, &lencode);

        if (sym < 0) return -1;
        if (sym < 16) {
            lengths[i++] = (uint8_t)sym;
        } else {
            uint8_t rep = 0;
            int cnt;

            if (sym == 16) {
                if (i == 0) return -1;
                rep = lengths[i - 1];
                cnt = inf_bits(s, 2);
                if (cnt < 0) return -1;
                cnt += 3;
            } else if (sym == 17) {
                cnt = inf_bits(s, 3);
                if (cnt < 0) return -1;
                cnt += 3;
            } else {
                cnt = inf_bits(s, 7);
                if (cnt < 0) return -1;
                cnt += 11;
            }
            if (i + cnt > nlen + ndist) return -1;
            while (cnt--) lengths[i++] = rep;
        }
    }
    if (!lengths[256]) return -1;
    if (inf_huff_build(&lencode, lengths, nlen) != 0) return -1;
    if (inf_huff_build(&distcode, lengths + nlen, ndist) != 0) return -1;
    return inf_codes(s, &lencode, &distcode);
}

static int gunzip_bytes(const uint8_t *gz, size_t gz_len, uint8_t *out, size_t out_len)
{
    struct inf_state s;
    size_t pos = 10;
    uint8_t flg;
    int last;

    if (gz_len < 18 || gz[0] != 0x1f || gz[1] != 0x8b || gz[2] != 0x08) return -1;
    flg = gz[3];
    if (flg & 0x04) {
        size_t xlen;

        if (pos + 2 > gz_len - 8) return -1;
        xlen = (size_t)gz[pos] | ((size_t)gz[pos + 1] << 8);
        pos += 2 + xlen;
    }
    if (flg & 0x08) {
        while (pos < gz_len - 8 && gz[pos]) pos++;
        pos++;
    }
    if (flg & 0x10) {
        while (pos < gz_len - 8 && gz[pos]) pos++;
        pos++;
    }
    if (flg & 0x02) pos += 2;
    if (pos > gz_len - 8) return -1;
    memset(&s, 0, sizeof s);
    s.in = gz + pos;
    s.in_len = gz_len - 8 - pos;
    s.out = out;
    s.out_cap = out_len;
    do {
        int type;

        last = inf_bits(&s, 1);
        type = inf_bits(&s, 2);
        if (last < 0 || type < 0) return -1;
        if (type == 0) {
            if (inf_stored(&s) != 0) return -1;
        } else if (type == 1) {
            if (inf_fixed(&s) != 0) return -1;
        } else if (type == 2) {
            if (inf_dynamic(&s) != 0) return -1;
        } else {
            return -1;
        }
    } while (!last);
    return s.out_pos == out_len ? 0 : -1;
}

static int respond_page(struct http_stream *stream, int accept_gzip)
{
    char head[320];
    int ka = g_ka_allowed, n;

    if (accept_gzip) {
        n = snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
            "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\nContent-Length: %u\r\n"
            "Cache-Control: no-store\r\nConnection: %s\r\n%s\r\n", app_page_gz_length,
            ka ? "keep-alive" : "close", ka ? "Keep-Alive: timeout=10, max=64\r\n" : "");
        if (ka) g_ka_sent = 1;
        if (http_write_all(stream, head, (size_t)n) != 0) return -1;
        return http_write_all(stream, app_page_gz, app_page_gz_length);
    }
    {
        uint8_t *plain = malloc(app_page_length);
        int result;

        if (!plain) return respond(stream, 503, "text/plain", "no memory");
        if (gunzip_bytes(app_page_gz, app_page_gz_length, plain, app_page_length) != 0) {
            free(plain);
            return respond(stream, 500, "text/plain", "asset error");
        }
        n = snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
            "Vary: Accept-Encoding\r\nContent-Length: %u\r\n"
            "Cache-Control: no-store\r\nConnection: %s\r\n%s\r\n", app_page_length,
            ka ? "keep-alive" : "close", ka ? "Keep-Alive: timeout=10, max=64\r\n" : "");
        if (ka) g_ka_sent = 1;
        result = http_write_all(stream, head, (size_t)n);
        if (result == 0) result = http_write_all(stream, plain, app_page_length);
        free(plain);
        return result;
    }
}

/* The tab and home-screen icon: the same PNG the console's tile shows. */
static int respond_icon(struct http_stream *stream)
{
    char head[256];
    int ka = g_ka_allowed;
    int n = snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %u\r\n"
        "Cache-Control: max-age=86400\r\nConnection: %s\r\n%s\r\n", app_icon_length,
        ka ? "keep-alive" : "close", ka ? "Keep-Alive: timeout=10, max=64\r\n" : "");

    if (ka) g_ka_sent = 1;
    if (http_write_all(stream, head, (size_t)n) != 0) return -1;
    return http_write_all(stream, app_icon, app_icon_length);
}

int http_respond(struct http_stream *stream, int status, const char *type, const char *body)
{
    return respond(stream, status, type, body);
}

static int respond_json(struct http_stream *stream, int result, const char *json)
{
    return respond(stream, result == 0 ? 200 : 503, "application/json", json[0] ? json : "{}");
}

static void copy_field(char *out, size_t capacity, const char *value, size_t length)
{
    if (length >= capacity) length = capacity - 1;
    memcpy(out, value, length);
    out[length] = 0;
}

static const char *line_end(const char *line, const char *end)
{
    const char *p;

    for (p = line; p + 1 < end; p++)
        if (p[0] == '\r' && p[1] == '\n') return p;
    return NULL;
}

static int header_has_token(const char *value, size_t length, const char *token)
{
    size_t tlen = strlen(token), i = 0;

    while (i < length) {
        size_t start, end;

        while (i < length && (value[i] == ' ' || value[i] == '\t' || value[i] == ',')) i++;
        start = i;
        while (i < length && value[i] != ',' && value[i] != ';') i++;
        end = i;
        while (end > start && (value[end - 1] == ' ' || value[end - 1] == '\t')) end--;
        if (end - start == tlen && !strncasecmp(value + start, token, tlen)) return 1;
        while (i < length && value[i] != ',') i++;
        if (i < length && value[i] == ',') i++;
    }
    return 0;
}

static int parse_header(struct request *q, const char *line, size_t length)
{
    const char *colon = memchr(line, ':', length);
    const char *value;
    size_t name_length, value_length;

    if (!colon) return -1;
    name_length = (size_t)(colon - line);
    value = colon + 1;
    value_length = length - name_length - 1;
    while (value_length && (*value == ' ' || *value == '\t')) {
        value++;
        value_length--;
    }
    while (value_length && (value[value_length - 1] == ' ' || value[value_length - 1] == '\t')) value_length--;
    if (name_length == 4 && !strncasecmp(line, "host", 4)) {
        copy_field(q->host, sizeof q->host, value, value_length);
    } else if (name_length == 6 && !strncasecmp(line, "origin", 6)) {
        copy_field(q->origin, sizeof q->origin, value, value_length);
    } else if (name_length == 5 && !strncasecmp(line, "range", 5)) {
        copy_field(q->range, sizeof q->range, value, value_length);
    } else if (name_length == 15 && !strncasecmp(line, "accept-encoding", 15)) {
        if (header_has_token(value, value_length, "gzip")) q->accept_gzip = 1;
    } else if (name_length == 10 && !strncasecmp(line, "connection", 10)) {
        if (header_has_token(value, value_length, "close")) q->want_keep_alive = -1;
        else if (q->want_keep_alive >= 0 && header_has_token(value, value_length, "keep-alive")) q->want_keep_alive = 1;
    } else if (name_length == 14 && !strncasecmp(line, "content-length", 14)) {
        uint64_t total = 0;
        size_t i;

        if (!value_length || value_length > 19) return -1;
        for (i = 0; i < value_length; i++) {
            if (value[i] < '0' || value[i] > '9') return -1;
            total = total * 10 + (uint64_t)(value[i] - '0');
        }
        q->length = total;
        q->has_length = 1;
    }
    return 0;
}

static int parse_request_line(struct request *q, const char *line, size_t length)
{
    const char *space = memchr(line, ' ', length);
    const char *target, *second, *mark;

    if (!space || (size_t)(space - line) >= sizeof q->method) return -1;
    copy_field(q->method, sizeof q->method, line, (size_t)(space - line));
    target = space + 1;
    second = memchr(target, ' ', length - (size_t)(target - line));
    if (!second || *target != '/') return -1;
    mark = memchr(target, '?', (size_t)(second - target));
    if (!mark) mark = second;
    if ((size_t)(mark - target) >= sizeof q->path) return -1;
    copy_field(q->path, sizeof q->path, target, (size_t)(mark - target));
    if (mark != second) {
        if ((size_t)(second - mark - 1) >= sizeof q->query) return -1;  /* a cut path would be another path */
        copy_field(q->query, sizeof q->query, mark + 1, (size_t)(second - mark - 1));
    }
    return 0;
}

/* Reads up to the blank line. Whatever arrived after it stays at the end of `head`.
 * Returns 0 on success, 1 on clean EOF before any bytes of a new request, -1 on error. */
static int read_head(struct http_stream *stream, char *head, size_t carry, struct request *q)
{
    const char *line, *end, *found = NULL;

    memset(q, 0, sizeof *q);
    q->head_used = carry;
    for (line = head; line + 3 < head + q->head_used; line++)
        if (!memcmp(line, "\r\n\r\n", 4)) {
            found = line;
            break;
        }
    while (!found) {
        ssize_t n;

        if (q->head_used == MAX_HEAD) return -1;
        n = stream->read(stream->context, head + q->head_used, MAX_HEAD - q->head_used);
        if (n < 0 && errno == EINTR) continue;
        if (q->head_used == 0 && (n == 0 || (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)))) return 1;
        if (n <= 0) return -1;
        q->head_used += (size_t)n;
        for (line = head; line + 3 < head + q->head_used; line++)
            if (!memcmp(line, "\r\n\r\n", 4)) {
                found = line;
                break;
            }
    }
    end = found + 2;
    q->body_prefix = q->head_used - (size_t)(found + 4 - head);
    line = head;
    {
        const char *stop = line_end(line, end);

        if (!stop || parse_request_line(q, line, (size_t)(stop - line)) != 0) return -1;
        line = stop + 2;
    }
    while (line < end) {
        const char *stop = line_end(line, end);

        if (!stop || parse_header(q, line, (size_t)(stop - line)) != 0) return -1;
        line = stop + 2;
    }
    return 0;
}

static const char *query_value(const char *query, const char *key)
{
    size_t key_length = strlen(key);
    const char *p = query;

    while (*p) {
        const char *next = strchr(p, '&');

        if (!strncmp(p, key, key_length) && p[key_length] == '=') return p + key_length + 1;
        if (!next) break;
        p = next + 1;
    }
    return NULL;
}

static int hex_digit(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

static int decode_param(const char *query, const char *key, char *out, size_t capacity, int plus_as_space)
{
    const char *p = query_value(query, key);
    size_t used = 0;

    if (!p) {
        if (capacity) out[0] = 0;
        return 1;
    }
    while (*p && *p != '&') {
        int c = (unsigned char)*p++;

        if (c == '+' && plus_as_space) {
            c = ' ';
        } else if (c == '%') {
            int high = hex_digit(p[0]), low = high < 0 ? -1 : hex_digit(p[1]);

            if (low < 0) return -1;
            c = high * 16 + low;
            p += 2;
        }
        if (!c || used + 1 >= capacity) return -1;
        out[used++] = (char)c;
    }
    out[used] = 0;
    return 0;
}

int http_query_text(const char *query, const char *key, char *out, size_t capacity)
{
    return decode_param(query, key, out, capacity, 0) == 0 ? 0 : -1;
}

int http_form_text(const char *body, const char *key, char *out, size_t capacity)
{
    return decode_param(body, key, out, capacity, 1);
}

uint64_t http_query_number(const char *query, const char *key)
{
    const char *p = query_value(query, key);

    return p && *p >= '0' && *p <= '9' ? strtoull(p, NULL, 10) : 0;
}

int http_query_flag(const char *query, const char *key)
{
    const char *p = query_value(query, key);

    return p && *p == '1';
}

/* A name in Host could be another site's, rebound to this address. */
static int host_is_address(const char *host)
{
    int has_digit = 0;

    if (!host[0]) return 0;
    if (!strncasecmp(host, "localhost", 9) && (!host[9] || host[9] == ':')) {
        if (!host[9]) return 1;
        for (host += 10; *host; host++)
            if (*host < '0' || *host > '9') return 0;
        return 1;
    }
    if (!strncmp(host, "[::1]", 5) && (!host[5] || host[5] == ':')) {
        if (!host[5]) return 1;
        for (host += 6; *host; host++)
            if (*host < '0' || *host > '9') return 0;
        return 1;
    }
    for (; *host; host++) {
        if (*host >= '0' && *host <= '9') has_digit = 1;
        else if (*host != '.' && *host != ':') return 0;
    }
    return has_digit;
}

static size_t strip_default_port(const char *authority)
{
    size_t len = strlen(authority);

    if (len > 3 && !strcmp(authority + len - 3, ":80")) return len - 3;
    return len;
}

static int same_origin(const struct request *q)
{
    const char *origin_auth;
    size_t olen, hlen;

    if (!q->origin[0]) return 1;
    if (strncasecmp(q->origin, "http://", 7) != 0) return 0;
    origin_auth = q->origin + 7;
    olen = strip_default_port(origin_auth);
    hlen = strip_default_port(q->host);
    return olen == hlen && !strncasecmp(origin_auth, q->host, hlen);
}

int http_serve(const struct http_backend *b, struct http_stream *stream)
{
    char head[MAX_HEAD], json[JSON_BYTES];
    struct request q;
    size_t carry = 0;
    int requests = 0;

    for (;;) {
        int rc = read_head(stream, head, carry, &q);
        int post, result = 0;

        if (rc == 1 && requests > 0) return 0;
        if (rc != 0) {
            g_ka_allowed = 0;
            g_ka_sent = 0;
            return respond(stream, 400, "text/plain", "bad request");
        }
        requests++;
        post = !strcmp(q.method, "POST");
        json[0] = 0;
        g_ka_allowed = (q.want_keep_alive > 0 && (!q.has_length || q.length == 0) &&
            requests < KEEP_ALIVE_MAX && strcmp(q.path, "/api/exit") != 0);
        g_ka_sent = 0;
        if (!post && strcmp(q.method, "GET")) {
            g_ka_allowed = 0;
            return respond(stream, 405, "text/plain", "method not allowed");
        }
        if (post && !same_origin(&q)) {
            g_ka_allowed = 0;
            return respond(stream, 403, "text/plain", "other origin");
        }
        if (!host_is_address(q.host)) {
            g_ka_allowed = 0;
            return respond(stream, 403, "text/plain", "other host");
        }
        if (b->route) {
            struct http_request request = {q.method, q.path, q.query, q.host, q.range, q.length, q.has_length,
                (const uint8_t *)head + q.head_used - q.body_prefix, q.body_prefix};
            int handled = b->route(b->context, &request, stream);

            if (handled != HTTP_NOT_MINE) {
                result = handled;
                goto next;
            }
        }
        if (!post) {
            if (!strcmp(q.path, "/")) result = respond_page(stream, q.accept_gzip);
            else if (!strcmp(q.path, "/icon.png") || !strcmp(q.path, "/favicon.ico")) result = respond_icon(stream);
            else if (!strcmp(q.path, "/api/info")) result = respond_json(stream, b->info(b->context, json, sizeof json), json);
            else result = respond(stream, 404, "text/plain", "not found");
        } else if (!strcmp(q.path, "/api/exit")) {
            g_ka_allowed = 0;
            result = respond_json(stream, 0, json);
            b->stop(b->context);
            return result;
        } else {
            result = respond(stream, 404, "text/plain", "not found");
        }
next:
        g_ka_allowed = 0;
        if (result != 0 || !g_ka_sent) return result;
        if (q.body_prefix > 0) memmove(head, head + q.head_used - q.body_prefix, q.body_prefix);
        carry = q.body_prefix;
    }
}
