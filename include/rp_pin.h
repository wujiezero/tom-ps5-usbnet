/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef RP_PIN_H
#define RP_PIN_H
/* Remote Play pairing PIN generation, following ps5upload's remoteplay.c,
 * sys_registry.c, rp_pair.c and rp_keys.h. */
#include "http_server.h"
int rp_pin_route(const struct http_request *request, struct http_stream *stream);
#endif
