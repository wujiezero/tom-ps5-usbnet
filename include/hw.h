/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef HW_H
#define HW_H
/* Hardware telemetry: sensors, clocks, memory, running game and FPS. */
#include "http_server.h"
int hw_route(const struct http_request *request, struct http_stream *stream);
#endif
