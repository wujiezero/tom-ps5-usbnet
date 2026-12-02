/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef PROFILE_H
#define PROFILE_H
/* Offline PSN account activation (offact) and pre-signin NP state backup/restore,
 * following ps5upload's profile.c / runtime.c and ps5-payload-dev/offact. */
#include "http_server.h"

int profile_route(const struct http_request *request, struct http_stream *stream);
#endif
