/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef APPS_H
#define APPS_H
/* Registered/PKG title listing, folder-game registration, startup remounts,
 * and the staging/nullfs/AppInstUtil helpers shared with the tile. Follows
 * ps5upload's payload/src/register.c. */
#include "http_server.h"
#include "install_guard.h"

#include <stddef.h>
#include <stdint.h>

#define APPS_TITLE_ID_TILE "PSUN00001"

int apps_valid_title(const char *id);
int apps_system_title(const char *id);
void apps_remove_tree(const char *path, int depth);
int apps_install_guard(const char *id, install_guard_hit_t *hit);

int apps_stage(const char *source_real, const char *id);
int apps_bind(const char *id, const char *source_real, const char **err);
int apps_unbind(const char *id);
int apps_install(const char *id, uint32_t *rc);
int apps_uninstall(const char *id, uint32_t *rc);

int apps_remount_once(void);
void apps_remount_start(void);
int apps_route(const struct http_request *request, struct http_stream *stream);
int apps_title_name(const char *id, const char *source, char *out, size_t capacity);
#endif
