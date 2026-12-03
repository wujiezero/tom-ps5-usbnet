/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef PKG_INSTALL_H
#define PKG_INSTALL_H
/* Streaming installation of a .pkg/.fpkg stored on a NAS (SMB) share.
 * Validates the package header over SMB, exposes a loopback HTTP/1.1 Range
 * endpoint (pkg_stream.h), invokes Sony's libSceAppInstUtil (pkg_appinst.h), and
 * tracks progress/cancellation through files.c's background job slot. */
#include "http_server.h"
#include "pkg_name.h"
#include "smb_client.h"

/* A name the user picked for the game, before the install starts (pkg_name.h). The name is
 * changed in the bytes as they are streamed, never in the package: the installer gets the
 * renamed package and the source file is left as it is. */
struct pkg_rename {
    int active;                 /* a name was given */
    int all;                    /* title applies to every language */
    int by_language;            /* names[] holds the edits */
    char title[PKG_NAME_TEXT_BYTES];
    int count;
    char keys[PKG_NAME_MAX_ENTRIES][PKG_NAME_KEY_BYTES];
    char names[PKG_NAME_MAX_ENTRIES][PKG_NAME_TEXT_BYTES];
    struct pkg_name_edit edits[PKG_NAME_MAX_ENTRIES];   /* point into keys/names */
};

/* Optional log callback for streaming install events (never receives filenames or IPs). */
void pkg_install_set_log(void (*log)(const char *line));

/* Returns 1 if `path` ends with ".pkg" or ".fpkg" (case-insensitive) with a non-empty stem. */
int pkg_install_is_pkg_name(const char *path);

/* Starts an async NAS streaming install job on files.c's job slot and replies on `stream`.
 * `rename` (NULL: none) is the name the game installs under. */
int pkg_install_smb(const struct smb_server *server, const char *share, const char *path, const struct pkg_rename *rename,
                    const char *client, struct http_stream *stream);

/* Fills `rename` from an install request's query: `title` with `all`, or one `lang\tname`
 * line per language in `names` (URL-decoded). 0 with `rename->active` 0 when no name was
 * given; -1 when the request does not parse. */
int pkg_install_rename_query(const char *query, struct pkg_rename *rename);

/* GET /smb/name: the name the package at a NAS share gives its game, and how long a new one
 * may be, as JSON. Synchronous: the share is read on the calling thread. */
int pkg_install_smb_name(const struct smb_server *server, const char *share, const char *path, struct http_stream *stream);

/* GET /mgmt/pkg/name?url=: the same for a package an HTTP server serves. */
int pkg_install_url_name_route(const struct http_request *request, struct http_stream *stream);

/* Browser streaming install routes under /pkg/browser/. Returns HTTP_NOT_MINE outside /pkg/. */
int pkg_install_route(const struct http_request *request, struct http_stream *stream);

/* /mgmt/pkg/install: form-encoded url= and optional name=. */
int pkg_install_url_route(const struct http_request *request, struct http_stream *stream);
#endif
