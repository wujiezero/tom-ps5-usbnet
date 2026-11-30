/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef HTTP_FETCH_H
#define HTTP_FETCH_H
/* Small HTTP/1.1 range client for PKG URLs. Uses the USB adapter's lwIP stack
 * first when it is up, then the console's kernel stack. */
#include <stddef.h>
#include <stdint.h>

#define HTTP_FETCH_BAD_URL -1
#define HTTP_FETCH_UNREACHABLE -2
#define HTTP_FETCH_FAILED -3
#define HTTP_FETCH_CHANGED -4
#define HTTP_FETCH_SINK -5

struct http_url {
    char host[16];
    uint16_t port;
    char path[513];
};

int http_url_parse(const char *text, struct http_url *out);
int http_fetch_probe(const struct http_url *url, uint64_t *size, char *etag, size_t etag_cap, char *modified, size_t modified_cap,
    unsigned char header[128]);
int http_fetch_range(const struct http_url *url, uint64_t first, uint64_t last, const char *etag, unsigned char *out, size_t len);

/* Streams [first, last] from the URL to the sink in pieces as they arrive: one
 * upstream GET per call, a drop mid-body reconnects and resumes at the missing
 * offset (bounded retries, If-Range kept). http_fetch_conn_drop() drops the calling
 * thread's cached keep-alive connection. */
typedef int (*http_sink_fn)(void *ctx, const unsigned char *data, size_t len);
int http_fetch_stream(const struct http_url *url, uint64_t first, uint64_t last, const char *etag, http_sink_fn sink, void *ctx);
void http_fetch_conn_drop(void);

/* Arms a per-thread stop flag polled during upstream I/O; pass NULL to clear. */
void http_fetch_set_stop(const int *flag);
#endif
