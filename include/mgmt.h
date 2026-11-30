/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MGMT_H
#define MGMT_H
/* Management API v1 for ps5-manage. Routes under /mgmt/, JSON only, and the
 * small growing JSON writer its large replies share. */
#include "http_server.h"

#include <stddef.h>
#include <stdint.h>

struct jbuf {
    char *data;
    size_t used, capacity;
    int failed;
};

void jb_init(struct jbuf *j);
void jb_add(struct jbuf *j, const char *text);
void jb_addf(struct jbuf *j, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void jb_string(struct jbuf *j, const char *value);
void jb_free(struct jbuf *j);

int mgmt_route(const struct http_request *request, struct http_stream *stream);
int mgmt_error(struct http_stream *stream, int status, const char *code, const char *detail);

/* In a MGMT_TESTING build a console absolute path is resolved under this root.
 * The logical path is what mount.lnk and the API carry; the translated path is
 * only for local filesystem calls. */
extern const char *mgmt_test_root;
const char *mgmt_real_path(const char *logical, char *out, size_t capacity);
#endif
