/* SPDX-License-Identifier: GPL-3.0-or-later */
/* See http_fetch.h. IPv4 literals only, no redirects, no tokens in logs. */
#include "http_fetch.h"
#include "smb_client.h"
#include "smb_net.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>



#define HTTP_DIAL_MS 5000
#define HTTP_IO_MS 30000

/* Every upstream read and write waits for readiness first; a stalled upstream
 * must cost a bounded timeout, not hang the pkg_stream worker (and with it
 * pkg_stream_stop). Lowered by the host tests. */
static int g_io_ms = HTTP_IO_MS;

#ifdef MGMT_TESTING
void http_fetch_test_set_io_ms(int ms)
{
    g_io_ms = ms;
}
#endif

struct conn {
    int fd;
    int lwip;
};

struct conn_state {
    struct conn conn;
    char host[16];
    uint16_t port;
    int valid;
};

static pthread_key_t g_conn_key;
static pthread_once_t g_conn_key_once = PTHREAD_ONCE_INIT;

/* Per-thread stop flag, set by the pkg_stream worker to the stream's own stop
 * flag: a canceled install must not wait out the upstream I/O timeout. */
static __thread const int *g_stop_flag;

void http_fetch_set_stop(const int *flag)
{
    g_stop_flag = flag;
}

static int stop_requested(void)
{
    return g_stop_flag && __atomic_load_n(g_stop_flag, __ATOMIC_RELAXED);
}

static void conn_close(struct conn *c);

static void conn_state_free(void *opaque)
{
    struct conn_state *state = opaque;

    if (state) {
        conn_close(&state->conn);
        free(state);
    }
}

static void conn_key_make(void)
{
    (void)pthread_key_create(&g_conn_key, conn_state_free);
}

static struct conn_state *conn_state(void)
{
    struct conn_state *state;

    pthread_once(&g_conn_key_once, conn_key_make);
    state = pthread_getspecific(g_conn_key);
    if (!state) {
        state = calloc(1, sizeof *state);
        if (!state) return NULL;
        state->conn.fd = -1;
        pthread_setspecific(g_conn_key, state);
    }
    return state;
}


int http_url_parse(const char *text, struct http_url *out)
{
    const char *p, *slash, *colon, *host_end, *path;
    char host[32];
    unsigned long port = 0;
    size_t len;
    struct in_addr address;

    memset(out, 0, sizeof *out);
    if (!text || strncmp(text, "http://", 7)) return -1;
    p = text + 7;
    slash = strchr(p, '/');
    if (!slash || slash == p) return -1;
    colon = memchr(p, ':', (size_t)(slash - p));
    host_end = colon ? colon : slash;
    if (host_end == p || host_end - p >= (ptrdiff_t)sizeof host) return -1;
    memcpy(host, p, (size_t)(host_end - p));
    host[host_end - p] = 0;
    if (inet_pton(AF_INET, host, &address) != 1) return -1;
    if (colon) {
        p = colon + 1;
        if (!isdigit((unsigned char)*p)) return -1;
        while (isdigit((unsigned char)*p)) {
            port = port * 10 + (unsigned long)(*p - '0');
            if (port > 65535) return -1;
            p++;
        }
        if (!port || p != slash) return -1;
    } else {
        port = 80;
        p = slash;
    }
    path = p;
    len = strlen(path);
    if (!len || len > 512) return -1;
    for (p = path; *p; p++) {
        unsigned char c = (unsigned char)*p;

        if (c == '%') {
            if (!isxdigit((unsigned char)p[1]) || !isxdigit((unsigned char)p[2])) return -1;
            p += 2;
            continue;
        }
        if (!isalnum(c) && !strchr("._/-~:?=&+@(),;!$'", (char)c)) return -1;
    }
    snprintf(out->host, sizeof out->host, "%s", host);
    out->port = (uint16_t)port;
    snprintf(out->path, sizeof out->path, "%s", path);
    return 0;
}

static int finish_connect_kernel(int fd, uint32_t address, uint16_t port)
{
    struct sockaddr_in to;
    int error = 0;
    socklen_t len = sizeof error;
    int flags, rc, waited = 0;

    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = port;
    to.sin_addr.s_addr = address;
    flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    rc = connect(fd, (struct sockaddr *)&to, sizeof to);
    if (rc != 0 && errno != EINPROGRESS) return -1;
    if (rc != 0) {
        for (;;) {
            struct pollfd pfd = {fd, POLLOUT, 0};
            int slice = HTTP_DIAL_MS - waited, prc;

            if (stop_requested()) {
                errno = ECANCELED;
                return -1;
            }
            if (slice <= 0) {
                errno = ETIMEDOUT;
                return -1;
            }
            if (slice > 500) slice = 500;
            do {
                prc = poll(&pfd, 1, slice);
            } while (prc < 0 && errno == EINTR);
            if (prc > 0) break;
            if (prc < 0) return -1;
            waited += slice;
        }
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) != 0 || error) {
            errno = error ? error : ECONNREFUSED;
            return -1;
        }
    }
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    return 0;
}

static int finish_connect_lwip(int fd, uint32_t address, uint16_t port) __attribute__((unused));
static int finish_connect_lwip(int fd, uint32_t address, uint16_t port)
{
#ifdef MGMT_TESTING
    (void)fd;
    (void)address;
    (void)port;
    errno = ENOSYS;
    return -1;
#else
    int error = 0, rc, waited = 0;

    if (smb_lwip_nonblocking(fd, 1) != 0) return -1;
    rc = smb_lwip_connect(fd, address, port);
    if (rc != 0 && errno != EINPROGRESS) return -1;
    if (rc != 0) {
        for (;;) {
            int slice = HTTP_DIAL_MS - waited, prc;

            if (stop_requested()) {
                errno = ECANCELED;
                return -1;
            }
            if (slice <= 0) {
                errno = ETIMEDOUT;
                return -1;
            }
            if (slice > 500) slice = 500;
            prc = smb_lwip_poll(fd, SMB_LWIP_OUT, slice);
            if (prc > 0) break;
            if (prc < 0) return -1;
            waited += slice;
        }
        if (smb_lwip_error(fd, &error) != 0 || error) {
            errno = error ? error : ECONNREFUSED;
            return -1;
        }
    }
    (void)smb_lwip_nonblocking(fd, 0);
    return 0;
#endif
}

static void conn_close(struct conn *c)
{
    if (c->fd >= 0) {
#ifndef MGMT_TESTING
        if (c->lwip) smb_lwip_close(c->fd);
        else
#endif
            close(c->fd);
    }
    c->fd = -1;
}

static int dial_one(const struct http_url *url, int lwip, struct conn *out)
{
    struct in_addr a;
    int fd;

    if (inet_pton(AF_INET, url->host, &a) != 1) return -1;
#ifdef MGMT_TESTING
    if (lwip) return -1;
#endif
    if (lwip) {
#ifdef MGMT_TESTING
        return -1;
#else
        fd = smb_lwip_socket();
        if (fd < 0) return -1;
        if (finish_connect_lwip(fd, a.s_addr, htons(url->port)) != 0) {
            smb_lwip_close(fd);
            return -1;
        }
        out->fd = fd;
        out->lwip = 1;
        return 0;
#endif
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (finish_connect_kernel(fd, a.s_addr, htons(url->port)) != 0) {
        close(fd);
        return -1;
    }
    out->fd = fd;
    out->lwip = 0;
    return 0;
}

static int dial(const struct http_url *url, struct conn *out)
{
    out->fd = -1;
    out->lwip = 0;
#ifndef MGMT_TESTING
    if (smb_client_adapter_up() && dial_one(url, 1, out) == 0) return 0;
#endif
    return dial_one(url, 0, out);
}

static int conn_wait(struct conn *c, int out)
{
    int waited = 0;

    for (;;) {
        int slice = g_io_ms - waited, rc;

        if (stop_requested()) {
            errno = ECANCELED;
            return -1;
        }
        if (slice <= 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (slice > 500) slice = 500;
        if (!c->lwip) {
            struct pollfd p = {c->fd, (short)(out ? POLLOUT : POLLIN), 0};

            do {
                rc = poll(&p, 1, slice);
            } while (rc < 0 && errno == EINTR);
            if (rc > 0) return 0;
            if (rc < 0) return -1;
        } else {
#ifndef MGMT_TESTING
            rc = smb_lwip_poll(c->fd, out ? SMB_LWIP_OUT : SMB_LWIP_IN, slice);
            if (rc > 0) return 0;
            if (rc < 0) return -1; /* lwip_poll already set errno */
#else
            errno = ENOSYS;
            return -1;
#endif
        }
        waited += slice;
    }
}

static ssize_t conn_read(struct conn *c, void *buf, size_t len)
{
    if (conn_wait(c, 0) != 0) return -1;
    if (!c->lwip) return read(c->fd, buf, len);
#ifndef MGMT_TESTING
    {
        struct iovec iov = {buf, len};

        return (ssize_t)smb_lwip_readv(c->fd, &iov, 1);
    }
#else
    errno = ENOSYS;
    return -1;
#endif
}

static ssize_t conn_write(struct conn *c, const void *buf, size_t len)
{
    if (conn_wait(c, 1) != 0) return -1;
    if (!c->lwip) return write(c->fd, buf, len);
#ifndef MGMT_TESTING
    {
        struct iovec iov = {(void *)buf, len};

        return (ssize_t)smb_lwip_writev(c->fd, &iov, 1);
    }
#else
    errno = ENOSYS;
    return -1;
#endif
}


static struct conn *conn_for(const struct http_url *url, struct conn_state *state)
{
    if (!state) return NULL;
    if (state->valid && state->conn.fd >= 0 && state->port == url->port && !strcmp(state->host, url->host)) return &state->conn;
    conn_close(&state->conn);
    state->valid = 0;
    if (dial(url, &state->conn) != 0) return NULL;
    snprintf(state->host, sizeof state->host, "%s", url->host);
    state->port = url->port;
    state->valid = 1;
    return &state->conn;
}

static void conn_drop(struct conn_state *state)
{
    if (state) {
        conn_close(&state->conn);
        state->valid = 0;
    }
}

static int write_all(struct conn *c, const void *buf, size_t len)
{
    const unsigned char *p = buf;

    while (len) {
        ssize_t n = conn_write(c, p, len);

        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

struct reply {
    int status;
    uint64_t content_length;
    uint64_t range_first, range_last, range_total;
    /* ps5-manage's PKG source answers every request with Connection: close; the
     * cached connection is dead for the next range and must be dropped once the
     * body has been read rather than failing the next request first. */
    int has_range, close_after, keep_alive;
    char etag[128];
    char modified[128];
    size_t header_end;
};

#ifdef MGMT_TESTING
int http_fetch_test_writes;
#endif

static void header_value(char *p, char *out, size_t cap)
{
    size_t len;

    while (*p == ' ' || *p == '\t') p++;
    snprintf(out, cap, "%s", p);
    len = strlen(out);
    while (len > 0 && (out[len - 1] == ' ' || out[len - 1] == '\t')) out[--len] = 0;
}

static int validator_mismatch(const char *validator, const struct reply *r)
{
    if (!validator || !validator[0]) return 0;
    if (validator[0] == '"' || !strncmp(validator, "W/\"", 3))
        return r->etag[0] && strcmp(validator, r->etag) != 0;
    return r->modified[0] && strcmp(validator, r->modified) != 0;
}

static int parse_head(char *head, struct reply *r)
{
    char *line, *save = NULL;

    int http10;

    memset(r, 0, sizeof *r);
    line = strtok_r(head, "\r\n", &save);
    {
        char version[16] = "";

        if (!line || sscanf(line, "HTTP/%15s %d", version, &r->status) != 2) return -1;
        http10 = !strcmp(version, "1.0");
    }
    while ((line = strtok_r(NULL, "\r\n", &save)) != NULL) {
        char *colon = strchr(line, ':');

        if (!colon) continue;
        *colon = 0;
        if (!strcasecmp(line, "Content-Length")) r->content_length = strtoull(colon + 1, NULL, 10);
        else if (!strcasecmp(line, "ETag")) header_value(colon + 1, r->etag, sizeof r->etag);
        else if (!strcasecmp(line, "Last-Modified")) header_value(colon + 1, r->modified, sizeof r->modified);
        else if (!strcasecmp(line, "Connection")) {
            if (strcasestr(colon + 1, "close")) r->close_after = 1;
            else if (strcasestr(colon + 1, "keep-alive")) r->keep_alive = 1;
        } else if (!strcasecmp(line, "Content-Range")) {
            const char *v = colon + 1;

            while (*v == ' ' || *v == '\t') v++;
            if (!strncasecmp(v, "bytes ", 6) &&
                sscanf(v + 6, "%" SCNu64 "-%" SCNu64 "/%" SCNu64, &r->range_first, &r->range_last, &r->range_total) == 3)
                r->has_range = 1;
        }
    }
    if (http10 && !r->keep_alive) r->close_after = 1;
    return 0;
}

/* One request per connection. Every range request carries If-Range; a changed
 * source can then only be 200 or a contradictory 206, both source_changed. */
static int fetch_once(const struct http_url *url, uint64_t first, uint64_t last, const char *etag, unsigned char *out, size_t len,
    struct reply *reply)
{
    struct conn_state *state = conn_state();
    struct conn *c;
    char request[1200], *head = malloc(16384), *end;
    size_t used = 0, body_have = 0;
    int n, result = HTTP_FETCH_FAILED;

    if (!head) return HTTP_FETCH_FAILED;
    c = conn_for(url, state);
    if (!c) {
        free(head);
        return HTTP_FETCH_UNREACHABLE;
    }
    n = snprintf(request, sizeof request,
        "GET %s HTTP/1.1\r\nHost: %s:%u\r\nRange: bytes=%" PRIu64 "-%" PRIu64 "\r\n%s%s%sConnection: keep-alive\r\nUser-Agent: tom-ps5-usbnet\r\n\r\n",
        url->path, url->host, url->port, first, last, etag && etag[0] ? "If-Range: " : "", etag && etag[0] ? etag : "", etag && etag[0] ? "\r\n" : "");
#ifdef MGMT_TESTING
    __atomic_fetch_add(&http_fetch_test_writes, 1, __ATOMIC_RELAXED);
#endif
    if (n <= 0 || write_all(c, request, (size_t)n) != 0) {
        conn_drop(state);
        free(head);
        return HTTP_FETCH_FAILED;
    }
    for (;;) {
        ssize_t got = conn_read(c, head + used, 16383 - used);

        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) goto out;
        used += (size_t)got;
        head[used] = 0;
        end = strstr(head, "\r\n\r\n");
        if (end) {
            size_t head_len = (size_t)(end - head) + 4;
            size_t extra = used - head_len;
            char *copy;

            if (extra > len) goto out;
            copy = malloc(head_len + 1);
            if (!copy) goto out;
            memcpy(copy, head, head_len);
            copy[head_len] = 0;
            if (parse_head(copy, reply) != 0) {
                free(copy);
                goto out;
            }
            free(copy);
            if (extra) memcpy(out, end + 4, extra);
            body_have = extra;
            break;
        }
        if (used >= 16383) goto out;
    }
    if (reply->status == 200 && first == 0 && len == (size_t)(last - first + 1) && reply->content_length == len) {
        /* probe on a small file */
    } else if (reply->status != 206 || !reply->has_range || reply->range_first != first || reply->range_last != last ||
        reply->content_length != len) {
        if (reply->status == 200 && etag && etag[0]) result = HTTP_FETCH_CHANGED;
        goto out;
    }
    if (validator_mismatch(etag, reply)) {
        result = HTTP_FETCH_CHANGED;
        goto out;
    }
    while (body_have < len) {
        ssize_t got = conn_read(c, out + body_have, len - body_have);

        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) goto out;
        body_have += (size_t)got;
    }
    if (reply->close_after) conn_drop(state);
    free(head);
    return 0;
out:
    conn_drop(state);
    free(head);
    return result;
}

int http_fetch_probe(const struct http_url *url, uint64_t *size, char *etag, size_t etag_cap, char *modified, size_t modified_cap,
    unsigned char header[128])
{
    struct reply r;
    int rc = fetch_once(url, 0, 127, NULL, header, 128, &r);

    /* The probing thread installs afterwards; its cached connection must not be
     * held open for the whole install. */
    http_fetch_conn_drop();
    if (rc != 0) return rc;
    if (!r.has_range || !r.range_total) return HTTP_FETCH_FAILED;
    *size = r.range_total;
    snprintf(etag, etag_cap, "%s", r.etag);
    snprintf(modified, modified_cap, "%s", r.modified);
    return 0;
}

int http_fetch_range(const struct http_url *url, uint64_t first, uint64_t last, const char *etag, unsigned char *out, size_t len)
{
    struct reply r;
    int attempt, rc = HTTP_FETCH_FAILED;

    for (attempt = 0; attempt < 3; attempt++) {
        rc = fetch_once(url, first, last, etag, out, len, &r);
        if (rc != HTTP_FETCH_FAILED) break;
        usleep(100000);
    }
    return rc;
}

void http_fetch_conn_drop(void)
{
    conn_drop(conn_state());
}

#define STREAM_CHUNK (64 * 1024)
#define STREAM_ATTEMPTS 6

/* One streaming request for [first, last]: the body goes to the sink in pieces as
 * it arrives. 0 when the whole range was delivered; HTTP_FETCH_SINK when the sink
 * itself failed (the installer side; not an upstream error); HTTP_FETCH_FAILED on
 * a drop mid-body or an invalid reply. *delivered counts what the sink accepted. */
static int stream_once(const struct http_url *url, uint64_t first, uint64_t last, const char *etag, http_sink_fn sink, void *ctx,
    uint64_t *delivered, int *connected)
{
    struct conn_state *state = conn_state();
    struct conn *c;
    struct reply reply;
    uint64_t len = last - first + 1;
    char request[1200], *head = malloc(16384), *end;
    size_t used = 0, body_have = 0, head_len = 0;
    int n, result = HTTP_FETCH_FAILED;

    *delivered = 0;
    if (!head) return HTTP_FETCH_FAILED;
    c = conn_for(url, state);
    if (!c) {
        free(head);
        return HTTP_FETCH_UNREACHABLE;
    }
    *connected = 1;
    n = snprintf(request, sizeof request,
        "GET %s HTTP/1.1\r\nHost: %s:%u\r\nRange: bytes=%" PRIu64 "-%" PRIu64 "\r\n%s%s%sConnection: keep-alive\r\nUser-Agent: tom-ps5-usbnet\r\n\r\n",
        url->path, url->host, url->port, first, last, etag && etag[0] ? "If-Range: " : "", etag && etag[0] ? etag : "", etag && etag[0] ? "\r\n" : "");
#ifdef MGMT_TESTING
    __atomic_fetch_add(&http_fetch_test_writes, 1, __ATOMIC_RELAXED);
#endif
    if (n <= 0 || write_all(c, request, (size_t)n) != 0) {
        conn_drop(state);
        free(head);
        return HTTP_FETCH_FAILED;
    }
    for (;;) {
        ssize_t got = conn_read(c, head + used, 16383 - used);

        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) goto out;
        used += (size_t)got;
        head[used] = 0;
        end = strstr(head, "\r\n\r\n");
        if (end) {
            char *copy;

            head_len = (size_t)(end - head) + 4;
            copy = malloc(head_len + 1);
            if (!copy) goto out;
            memcpy(copy, head, head_len);
            copy[head_len] = 0;
            n = parse_head(copy, &reply);
            free(copy);
            if (n != 0) goto out;
            body_have = used - head_len;
            break;
        }
        if (used >= 16383) goto out;
    }
    if (reply.status != 206 || !reply.has_range || reply.range_first != first || reply.range_last != last ||
        reply.content_length != len) {
        if (reply.status == 200 && etag && etag[0]) result = HTTP_FETCH_CHANGED;
        goto out;
    }
    if (validator_mismatch(etag, &reply)) {
        result = HTTP_FETCH_CHANGED;
        goto out;
    }
    {
        unsigned char *piece = malloc(STREAM_CHUNK);
        uint64_t left = len;
        int sink_bad = 0;

        if (!piece) goto out;
        if (body_have) {
            size_t first_piece = body_have < (size_t)left ? body_have : (size_t)left;

            if (sink(ctx, (unsigned char *)head + head_len, first_piece) != 0) sink_bad = 1;
            else {
                *delivered += first_piece;
                left -= first_piece;
            }
        }
        while (!sink_bad && left) {
            size_t want = left < STREAM_CHUNK ? (size_t)left : STREAM_CHUNK;
            size_t got_body = 0;

            while (got_body < want) {
                ssize_t got = conn_read(c, piece + got_body, want - got_body);

                if (got < 0 && errno == EINTR) continue;
                if (got <= 0) {
                    if (got_body > 0) {
                        if (sink(ctx, piece, got_body) != 0) {
                            free(piece);
                            conn_drop(state);
                            free(head);
                            return HTTP_FETCH_SINK;
                        }
                        *delivered += got_body;
                        left -= got_body;
                    }
                    free(piece);
                    goto out;
                }
                got_body += (size_t)got;
            }
            if (sink(ctx, piece, got_body) != 0) {
                sink_bad = 1;
                break;
            }
            *delivered += got_body;
            left -= got_body;
        }
        free(piece);
        if (sink_bad) {
            conn_drop(state);
            free(head);
            return HTTP_FETCH_SINK;
        }
    }
    if (reply.close_after) conn_drop(state);
    free(head);
    return 0;
out:
    conn_drop(state);
    free(head);
    return result;
}

/* One installer range over one upstream GET, resumed in place when the body drops:
 * the retry asks for the bytes still missing, so a slow upstream (a NAS reopening
 * the file per request) is asked for every byte once. */
int http_fetch_stream(const struct http_url *url, uint64_t first, uint64_t last, const char *etag, http_sink_fn sink, void *ctx)
{
    uint64_t total = last - first + 1, done = 0;
    int attempt, ever_connected = 0, rc = HTTP_FETCH_FAILED;

    for (attempt = 0; attempt < STREAM_ATTEMPTS && done < total; attempt++) {
        uint64_t piece = 0;

        if (stop_requested()) return HTTP_FETCH_SINK;
        rc = stream_once(url, first + done, last, etag, sink, ctx, &piece, &ever_connected);
        done += piece;
        if (rc == 0) return 0;
        if (rc == HTTP_FETCH_SINK || rc == HTTP_FETCH_CHANGED) return rc;
        if (stop_requested()) return HTTP_FETCH_SINK;
        usleep(100000);
    }
    if (rc == HTTP_FETCH_UNREACHABLE) return ever_connected ? HTTP_FETCH_FAILED : HTTP_FETCH_UNREACHABLE;
    return HTTP_FETCH_FAILED;
}
