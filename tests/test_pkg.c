/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Tests for PKG name detection, loopback HTTP/1.1 Range streaming (pkg_stream),
 * and end-to-end NAS PKG streaming installation (pkg_install + pkg_appinst_stub). */
#include "files.h"
#include "pkg_install.h"
#include "pkg_stream.h"
#include "smb_client.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "test-pkg failed at line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

extern const char *smb_fake_root;
extern int smb_fake_sessions;

extern int pkg_stub_mode;
extern uint32_t pkg_stub_error;
extern int pkg_stub_delay_ms;
extern uint64_t pkg_stub_verified_bytes;
extern uint32_t pkg_stub_hash;

struct memory {
    const uint8_t *in;
    size_t in_length, in_at;
    char *out;
    size_t out_length;
};

static char g_root[256], g_nas[300], g_volume[300], g_last_log[2048];

static void record_log(const char *line)
{
    size_t cur = strlen(g_last_log);

    if (cur + strlen(line) + 2 < sizeof g_last_log)
        snprintf(g_last_log + cur, sizeof g_last_log - cur, "%s\n", line);
}

static ssize_t memory_read(void *context, void *data, size_t length)
{
    struct memory *m = context;
    size_t left = m->in_length - m->in_at, n = length < left ? length : left;

    memcpy(data, m->in + m->in_at, n);
    m->in_at += n;
    return (ssize_t)n;
}

static ssize_t memory_write(void *context, const void *data, size_t length)
{
    struct memory *m = context;

    m->out = realloc(m->out, m->out_length + length + 1);
    memcpy(m->out + m->out_length, data, length);
    m->out_length += length;
    m->out[m->out_length] = 0;
    return (ssize_t)length;
}

static int noop_route(void *c, const struct http_request *r, struct http_stream *s)
{
    int rc = pkg_install_route(r, s);

    (void)c;
    return rc != HTTP_NOT_MINE ? rc : files_route(r, s);
}

static int noop_info(void *c, char *o, size_t n) { (void)c; (void)o; (void)n; return 0; }
static const struct http_backend g_backend = {.route = noop_route, .info = noop_info};

static int fs_request_bin(const char *method, const char *target, const void *data, size_t length, char **body)
{
    size_t room = 4096 + length;
    char *wire = malloc(room), *split;
    int used = snprintf(wire, room, "%s %s HTTP/1.1\r\nHost: 192.0.2.5\r\n", method, target), status = 0;
    struct memory m = {0};
    struct http_stream stream = {&m, memory_read, memory_write};

    if (!strcmp(method, "POST")) used += snprintf(wire + used, room - (size_t)used, "Content-Length: %zu\r\n", length);
    used += snprintf(wire + used, room - (size_t)used, "\r\n");
    if (data && length) memcpy(wire + used, data, length);
    m.in = (uint8_t *)wire;
    m.in_length = (size_t)used + length;
    http_serve(&g_backend, &stream);
    free(wire);
    if (!m.out) return 0;
    sscanf(m.out, "HTTP/1.1 %d", &status);
    split = strstr(m.out, "\r\n\r\n");
    if (body) *body = strdup(split ? split + 4 : "");
    free(m.out);
    return status;
}

static int fs_request(const char *method, const char *target, const char *data, char **body)
{
    return fs_request_bin(method, target, data, data ? strlen(data) : 0, body);
}

static void write_fake_pkg_magic(const char *path, size_t size, const char *magic4)
{
    FILE *f = fopen(path, "wb");
    size_t i;

    CHECK(f);
    for (i = 0; i < size; i++) {
        uint8_t b = (uint8_t)((i * 131 + 7) & 0xff);

        if (magic4 && i < 4) b = (uint8_t)magic4[i];
        fputc(b, f);
    }
    fclose(f);
}

static void write_fake_pkg(const char *path, size_t size, int valid_magic)
{
    write_fake_pkg_magic(path, size, valid_magic ? "\x7f" "CNT" : NULL);
}

static uint32_t fnv1a_file(const char *path, uint64_t start, size_t len)
{
    FILE *f = fopen(path, "rb");
    uint8_t buf[4096];
    uint32_t h = 2166136261u;
    size_t left = len;

    CHECK(f && fseeko(f, (off_t)start, SEEK_SET) == 0);
    while (left > 0) {
        size_t want = left < sizeof buf ? left : sizeof buf;
        size_t got = fread(buf, 1, want, f), i;

        CHECK(got == want);
        for (i = 0; i < got; i++) {
            h ^= buf[i];
            h *= 16777619u;
        }
        left -= got;
    }
    fclose(f);
    return h;
}

static void wait_job(const char *want_substr);

static uint32_t fnv1a_bytes(const uint8_t *bytes, size_t len)
{
    uint32_t h = 2166136261u;
    size_t i;

    for (i = 0; i < len; i++) {
        h ^= bytes[i];
        h *= 16777619u;
    }
    return h;
}

static uint8_t *read_all(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    uint8_t *bytes;
    long size;

    CHECK(f != NULL);
    CHECK(fseek(f, 0, SEEK_END) == 0);
    size = ftell(f);
    CHECK(size > 0 && fseek(f, 0, SEEK_SET) == 0);
    bytes = malloc((size_t)size);
    CHECK(bytes && fread(bytes, 1, (size_t)size, f) == (size_t)size);
    fclose(f);
    *out_len = (size_t)size;
    return bytes;
}

/* The package the reference implementation's patch list produces, in memory. */
static uint8_t *reference_renamed(const char *patch_path, size_t *out_len)
{
    static const char *const original = "tests/fixtures/pkg_name/pretty/original.pkg";
    size_t pkg_len = 0, patch_len = 0;
    uint8_t *pkg = read_all(original, &pkg_len), *patches = read_all(patch_path, &patch_len), *at = patches;
    uint32_t count, i;

    CHECK(patch_len >= 4);
    count = (uint32_t)at[0] | ((uint32_t)at[1] << 8) | ((uint32_t)at[2] << 16) | ((uint32_t)at[3] << 24);
    at += 4;
    for (i = 0; i < count; i++) {
        uint64_t offset = 0;
        uint32_t len = 0, k;

        for (k = 0; k < 8; k++) offset |= (uint64_t)at[k] << (8 * k);
        at += 8;
        for (k = 0; k < 4; k++) len |= (uint32_t)at[k] << (8 * k);
        at += 4;
        CHECK(offset + len <= pkg_len && (size_t)(at - patches) + len <= patch_len);
        memcpy(pkg + offset, at, len);
        at += len;
    }
    free(patches);
    *out_len = pkg_len;
    return pkg;
}

static void copy_file(const char *from, const char *to)
{
    size_t len = 0;
    uint8_t *bytes = read_all(from, &len);
    FILE *f = fopen(to, "wb");

    CHECK(f && fwrite(bytes, 1, len, f) == len);
    fclose(f);
    free(bytes);
}

/* The install dialog's probe: what the package calls itself, and how long a new name may be. */
static void test_name_probe(void)
{
    struct smb_server srv = {.host = "nas.test", .user = "me", .password = "pw"};
    struct memory m = {0};
    struct http_stream stream = {&m, memory_read, memory_write};
    char path[600];

    snprintf(path, sizeof path, "%s/media/rename.pkg", g_nas);
    copy_file("tests/fixtures/pkg_name/pretty/original.pkg", path);
    CHECK(pkg_install_smb_name(&srv, "media", "rename.pkg", &stream) == 0);
    CHECK(m.out != NULL);
    CHECK(strstr(m.out, "\"renamable\":true") != NULL);
    CHECK(strstr(m.out, "\"name\":\"Rise of the Example-example.invalid-abc\"") != NULL);
    CHECK(strstr(m.out, "\"default_language\":\"en-US\"") != NULL);
    CHECK(strstr(m.out, "\"other_names\":1") != NULL);
    CHECK(strstr(m.out, "\"room\":{\"default_name\":94,\"all_languages\":69,\"shared\":207") != NULL);
    CHECK(strstr(m.out, "\"entry\":\"ja-JP\",\"name\":\"テストゲーム\"") != NULL || strstr(m.out, "\"key\":\"ja-JP\"") != NULL);
    free(m.out);
    CHECK(smb_fake_sessions == 0);

    /* A package this cannot rename says why, and does not read as renamable. */
    {
        char retail[600];
        FILE *f;

        snprintf(retail, sizeof retail, "%s/media/retail.pkg", g_nas);
        copy_file("tests/fixtures/pkg_name/pretty/original.pkg", retail);
        f = fopen(retail, "r+b");
        CHECK(f != NULL);
        CHECK(fseek(f, 5, SEEK_SET) == 0 && fputc(0x80, f) == 0x80);
        fclose(f);
        memset(&m, 0, sizeof m);
        stream.context = &m;
        CHECK(pkg_install_smb_name(&srv, "media", "retail.pkg", &stream) == 0);
        CHECK(m.out && strstr(m.out, "\"renamable\":false") && strstr(m.out, "\"refusal\":\"retail\""));
        free(m.out);
    }
    printf("test-pkg: name probe reads the package's names and room\n");
}

/* An install whose bytes are the renamed package the reference implementation produced. */
static void run_rename_install(const char *query, const char *patch_name, const char *want_state)
{
    struct smb_server srv = {.host = "nas.test", .user = "me", .password = "pw"};
    struct memory m = {0};
    struct http_stream stream = {&m, memory_read, memory_write};
    struct pkg_rename rename;
    char patches[600];
    int status = 0;

    CHECK(pkg_install_rename_query(query, &rename) == 0);
    CHECK(rename.active);
    pkg_stub_hash = 0;
    pkg_stub_verified_bytes = 0;
    pkg_stub_mode = 0;
    pkg_stub_delay_ms = 0;
    CHECK(pkg_install_smb(&srv, "media", "rename.pkg", &rename, "test1", &stream) == 0);
    CHECK(m.out && sscanf(m.out, "HTTP/1.1 %d", &status) == 1 && status == 200);
    free(m.out);
    wait_job(want_state);
    if (!strcmp(want_state, "\"state\":\"done\"")) {
        size_t want_len = 0;
        uint8_t *want;
        uint32_t hash;

        snprintf(patches, sizeof patches, "tests/fixtures/pkg_name/pretty/%s.patches", patch_name);
        want = reference_renamed(patches, &want_len);
        hash = fnv1a_bytes(want, want_len);
        CHECK(pkg_stub_verified_bytes == want_len);
        if (pkg_stub_hash != hash) {
            fprintf(stderr, "%s: served hash %08x, the reference's %08x\n", patch_name, pkg_stub_hash, hash);
            exit(1);
        }
        free(want);
    } else {
        CHECK(pkg_stub_verified_bytes == 0);
    }
    CHECK(smb_fake_sessions == 0);
}

static void test_rename_install(void)
{
    char path[600];

    snprintf(path, sizeof path, "%s/media/rename.pkg", g_nas);
    copy_file("tests/fixtures/pkg_name/pretty/original.pkg", path);

    /* The default language's name, as the reference fixture renamed it. */
    run_rename_install("title=Renamed%20Example&all=0", "shorter.default", "\"state\":\"done\"");
    /* One name per language, both changed. */
    run_rename_install(
        "names=en-US%09Per%20Language%20EN%0Aja-JP%09%E8%A8%80%E8%AA%9E%E3%81%94%E3%81%A8%E3%81%AE%E5%90%8D%E5%89%8D",
        "each.keys", "\"state\":\"done\"");
    /* Every language the same name. */
    run_rename_install("title=Every%20Language&all=1", "all.every", "\"state\":\"done\"");

    /* A name that does not fit is refused before the installer is started. */
    {
        char query[512];
        size_t i;

        snprintf(query, sizeof query, "title=");
        for (i = 0; i < 200; i++) strcat(query, "x");
        run_rename_install(query, "", "\"error\":\"rename_too_long\"");
    }
    /* A retail-signed package is refused, and never served. */
    {
        FILE *f;

        copy_file("tests/fixtures/pkg_name/pretty/original.pkg", path);
        f = fopen(path, "r+b");
        CHECK(f && fseek(f, 5, SEEK_SET) == 0 && fputc(0x80, f) == 0x80);
        fclose(f);
        run_rename_install("title=Renamed%20Example&all=0", "", "\"error\":\"rename_retail\"");
    }
    printf("test-pkg: renames serve the reference's bytes and refuse what it refuses\n");
}

static int parse_url(const char *url, uint16_t *port, char *path, size_t cap)
{
    const char *p, *slash;

    CHECK(strncmp(url, "http://127.0.0.1:", 17) == 0);
    p = url + 17;
    slash = strchr(p, '/');
    CHECK(slash);
    *port = (uint16_t)atoi(p);
    snprintf(path, cap, "%s", slash);
    return 0;
}

static int connect_loopback(uint16_t port)
{
    struct sockaddr_in sa;
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    CHECK(fd >= 0);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0);
    return fd;
}

static void send_str(int fd, const char *s)
{
    size_t len = strlen(s), off = 0;

    while (off < len) {
        ssize_t n = write(fd, s + off, len - off);

        CHECK(n > 0);
        off += (size_t)n;
    }
}

static void recv_http_response(int fd, int *status, char *hdr, size_t hdr_cap, uint8_t **body_out, size_t *body_len)
{
    size_t used = 0, clen = 0, got = 0;
    char *end = NULL;
    char *cl;

    while (used + 1 < hdr_cap) {
        ssize_t n = read(fd, hdr + used, hdr_cap - 1 - used);

        CHECK(n > 0);
        used += (size_t)n;
        hdr[used] = 0;
        end = strstr(hdr, "\r\n\r\n");
        if (end) break;
    }
    CHECK(end);
    CHECK(sscanf(hdr, "HTTP/1.%*d %d", status) == 1);
    cl = strstr(hdr, "Content-Length:");
    if (cl && cl < end) clen = (size_t)strtoull(cl + 15, NULL, 10);
    *body_len = clen;
    *body_out = malloc(clen + 1);
    CHECK(*body_out);
    {
        size_t hdr_bytes = (size_t)(end + 4 - hdr);
        size_t extra = used - hdr_bytes;

        if (extra > clen) extra = clen;
        if (extra) memcpy(*body_out, hdr + hdr_bytes, extra);
        got = extra;
        hdr[hdr_bytes] = 0;
    }
    while (got < clen) {
        ssize_t n = read(fd, *body_out + got, clen - got);

        CHECK(n > 0);
        got += (size_t)n;
    }
    (*body_out)[clen] = 0;
}

struct conc_arg {
    uint16_t port;
    const char *path;
    const char *file_path;
    uint64_t start;
    size_t len;
};

static void *conc_worker(void *opaque)
{
    struct conc_arg *a = opaque;
    char req[512], hdr[2048];
    uint8_t *body = NULL;
    size_t body_len = 0;
    int status = 0, fd = connect_loopback(a->port);
    uint32_t h = 2166136261u, expected;
    size_t i;

    snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=%" PRIu64 "-%" PRIu64 "\r\nConnection: close\r\n\r\n",
        a->path, a->start, a->start + a->len - 1);
    send_str(fd, req);
    recv_http_response(fd, &status, hdr, sizeof hdr, &body, &body_len);
    close(fd);
    CHECK(status == 206 && body_len == a->len);
    for (i = 0; i < body_len; i++) {
        h ^= body[i];
        h *= 16777619u;
    }
    free(body);
    expected = fnv1a_file(a->file_path, a->start, a->len);
    CHECK(h == expected);
    return NULL;
}

static void test_names(void)
{
    CHECK(pkg_install_is_pkg_name("game.pkg"));
    CHECK(pkg_install_is_pkg_name("sub/Game.PKG"));
    CHECK(pkg_install_is_pkg_name("patch/update.FpKg"));
    CHECK(!pkg_install_is_pkg_name(".pkg"));
    CHECK(!pkg_install_is_pkg_name("sub/.fpkg"));
    CHECK(!pkg_install_is_pkg_name("game.pkg.bin"));
    CHECK(!pkg_install_is_pkg_name("game.bin"));
    CHECK(!pkg_install_is_pkg_name(""));
}

static void test_stream_server(void)
{
    char pkg_path[600], url[256], url_path[128], req[512], hdr[2048];
    struct smb_server srv = {.host = "nas.test", .user = "me", .password = "pw"};
    struct smb_session *s = NULL;
    struct smb_entry entry;
    void *file = NULL;
    struct pkg_stream *st = NULL;
    uint16_t port = 0;
    int fd, status = 0, i;
    uint8_t *body = NULL;
    size_t body_len = 0, file_size = 300000;
    pthread_t thr[4];
    struct conc_arg args[4];

    snprintf(pkg_path, sizeof pkg_path, "%s/media/stream.pkg", g_nas);
    write_fake_pkg(pkg_path, file_size, 1);

    CHECK(smb_connect_share(&srv, "media", &s, NULL) == 0);
    CHECK(smb_stat(s, "stream.pkg", &entry) == 0);
    CHECK(smb_open_file(s, "stream.pkg", &file) == 0);
    CHECK(pkg_stream_start(&srv, "media", "stream.pkg", s, file, entry.size, entry.mtime, &st) == 0);

    pkg_stream_url(st, url, sizeof url);
    parse_url(url, &port, url_path, sizeof url_path);

    /* Keep-alive connection: HEAD + 206 partial + 416 + 404 + 405 */
    fd = connect_loopback(port);
    snprintf(req, sizeof req, "HEAD %s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", url_path);
    send_str(fd, req);
    /* Wait only for HEAD headers (body_len for HEAD would read Content-Length bytes if we didn't handle HEAD) */
    {
        size_t used = 0;

        while (used + 1 < sizeof hdr) {
            ssize_t n = read(fd, hdr + used, sizeof hdr - 1 - used);

            CHECK(n > 0);
            used += (size_t)n;
            hdr[used] = 0;
            if (strstr(hdr, "\r\n\r\n")) break;
        }
        CHECK(strstr(hdr, "HTTP/1.1 200 OK") && strstr(hdr, "Accept-Ranges: bytes") && strstr(hdr, "ETag:") && strstr(hdr, "Last-Modified:"));
        CHECK(strstr(hdr, "Content-Length: 300000"));
    }

    /* Sequential 206 partial ranges on the same keep-alive socket */
    snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=0-63\r\n\r\n", url_path);
    send_str(fd, req);
    recv_http_response(fd, &status, hdr, sizeof hdr, &body, &body_len);
    CHECK(status == 206 && body_len == 64 && body[0] == 0x7f && body[1] == 'C' && body[2] == 'N' && body[3] == 'T');
    CHECK(strstr(hdr, "Content-Range: bytes 0-63/300000"));
    free(body);

    /* Suffix range (-128) */
    snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=-128\r\n\r\n", url_path);
    send_str(fd, req);
    recv_http_response(fd, &status, hdr, sizeof hdr, &body, &body_len);
    CHECK(status == 206 && body_len == 128 && strstr(hdr, "Content-Range: bytes 299872-299999/300000"));
    free(body);

    /* Clamped range end beyond EOF */
    snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=299000-99999999\r\n\r\n", url_path);
    send_str(fd, req);
    recv_http_response(fd, &status, hdr, sizeof hdr, &body, &body_len);
    CHECK(status == 206 && body_len == 1000 && strstr(hdr, "Content-Range: bytes 299000-299999/300000"));
    free(body);

    /* Out-of-bounds range -> 416 */
    snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=99999999-\r\n\r\n", url_path);
    send_str(fd, req);
    recv_http_response(fd, &status, hdr, sizeof hdr, &body, &body_len);
    CHECK(status == 416 && strstr(hdr, "Content-Range: bytes */300000"));
    free(body);

    /* Wrong path -> 404 */
    send_str(fd, "GET /pkg/wrong/package.pkg HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    recv_http_response(fd, &status, hdr, sizeof hdr, &body, &body_len);
    CHECK(status == 404);
    free(body);

    /* Wrong method -> 405 */
    snprintf(req, sizeof req, "POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", url_path);
    send_str(fd, req);
    recv_http_response(fd, &status, hdr, sizeof hdr, &body, &body_len);
    CHECK(status == 405);
    free(body);
    close(fd);

    /* Concurrent Range reads across 4 threads */
    for (i = 0; i < 4; i++) {
        args[i].port = port;
        args[i].path = url_path;
        args[i].file_path = pkg_path;
        args[i].start = (uint64_t)i * 75000;
        args[i].len = 75000;
        CHECK(pthread_create(&thr[i], NULL, conc_worker, &args[i]) == 0);
    }
    for (i = 0; i < 4; i++) pthread_join(thr[i], NULL);
    CHECK(pkg_stream_served(st) >= 300000);

    pkg_stream_stop(st);
    CHECK(smb_fake_sessions == 0);
}

static void wait_job(const char *want_substr)
{
    int i;
    char last[1024] = "";

    for (i = 0; i < 500; i++) {
        char *body = NULL;
        int match;

        CHECK(fs_request("GET", "/fs/job", NULL, &body) == 200);
        match = strstr(body, want_substr) != NULL;
        if (!match && !strstr(body, "\"state\":\"running\"")) {
            fprintf(stderr, "unexpected job state: %s (wanted %s)\n", body, want_substr);
            exit(1);
        }
        snprintf(last, sizeof last, "%s", body);
        free(body);
        if (match) return;
        usleep(10000);
    }
    fprintf(stderr, "job stuck: %s (wanted %s)\n", last, want_substr);
    CHECK(!"job timed out");
}

static void run_install_direct(const char *rel_path, const char *want_substr, int cancel_after_start)
{
    struct smb_server srv = {.host = "nas.test", .user = "me", .password = "pw"};
    struct memory m = {0};
    struct http_stream stream = {&m, memory_read, memory_write};
    int status = 0;

    CHECK(pkg_install_smb(&srv, "media", rel_path, NULL, "test1", &stream) == 0);
    CHECK(m.out && sscanf(m.out, "HTTP/1.1 %d", &status) == 1 && status == 200);
    free(m.out);
    if (cancel_after_start) {
        char *body = NULL;

        usleep(60000);
        CHECK(fs_request("POST", "/fs/cancel", "", &body) == 200);
        free(body);
    }
    wait_job(want_substr);
}

static void test_install_orchestrator(void)
{
    char good_path[600], bad_path[600];
    uint32_t expected_hash;
    char *body = NULL;

    snprintf(good_path, sizeof good_path, "%s/media/good.fpkg", g_nas);
    write_fake_pkg(good_path, 200 * 1024, 1);
    expected_hash = fnv1a_file(good_path, 0, 200 * 1024);

    /* 1. Happy path end-to-end */
    pkg_stub_mode = 0;
    pkg_stub_delay_ms = 0;
    pkg_stub_verified_bytes = 0;
    pkg_stub_hash = 0;
    run_install_direct("good.fpkg", "\"state\":\"done\"", 0);
    CHECK(pkg_stub_verified_bytes == 200 * 1024);
    CHECK(pkg_stub_hash == expected_hash);
    CHECK(fs_request("GET", "/fs/transfers", NULL, &body) == 200);
    CHECK(strstr(body, "\"kind\":\"pkg\"") && strstr(body, "\"name\":\"good.fpkg\""));
    free(body);
    CHECK(smb_fake_sessions == 0);

    /* 1b. PS5 FIH magic accepted end-to-end */
    snprintf(bad_path, sizeof bad_path, "%s/media/ps5game.pkg", g_nas);
    write_fake_pkg_magic(bad_path, 65536, "\x7f" "FIH");
    run_install_direct("ps5game.pkg", "\"state\":\"done\"", 0);
    CHECK(smb_fake_sessions == 0);

    /* 1c. LIH patch magic accepted end-to-end */
    snprintf(bad_path, sizeof bad_path, "%s/media/ps5patch.pkg", g_nas);
    write_fake_pkg_magic(bad_path, 65536, "\x7f" "LIH");
    run_install_direct("ps5patch.pkg", "\"state\":\"done\"", 0);
    CHECK(smb_fake_sessions == 0);

    /* 2. Bad magic rejected before starting HTTP stream */
    snprintf(bad_path, sizeof bad_path, "%s/media/badmagic.pkg", g_nas);
    write_fake_pkg(bad_path, 4096, 0);
    run_install_direct("badmagic.pkg", "\"error\":\"bad_pkg\"", 0);
    CHECK(smb_fake_sessions == 0);

    /* 3. Installer refuses start with Sony error code -> exposed in detail */
    pkg_stub_mode = 1;
    pkg_stub_error = 0x80b22403u;
    run_install_direct("good.fpkg", "\"error\":\"install_refused\",\"detail\":\"0x80b22403\"", 0);

    /* 4. Installer fails mid-transfer with out-of-space code -> mapped to no_space + detail */
    pkg_stub_mode = 2;
    pkg_stub_error = 0x80990005u;
    g_last_log[0] = 0;
    run_install_direct("good.fpkg", "\"error\":\"no_space\",\"detail\":\"0x80990005\"", 0);
    CHECK(strstr(g_last_log, "0x80990005") && !strstr(g_last_log, "good.fpkg"));
    CHECK(smb_fake_sessions == 0);

    /* 5. Cancellation mid-install */
    pkg_stub_mode = 0;
    pkg_stub_delay_ms = 40;
    run_install_direct("good.fpkg", "\"state\":\"canceled\"", 1);
    pkg_stub_delay_ms = 0;
    CHECK(smb_fake_sessions == 0);
}

struct browser_pull_arg {
    const char *file_path;
};

static void *browser_pull_worker(void *opaque)
{
    struct browser_pull_arg *a = opaque;
    FILE *f = fopen(a->file_path, "rb");

    CHECK(f);
    for (;;) {
        char *body = NULL;
        uint64_t req = 0, off = 0;
        size_t len = 0;

        CHECK(fs_request("GET", "/pkg/browser/need", NULL, &body) == 200);
        if (strstr(body, "\"done\":true")) {
            free(body);
            break;
        }
        if (sscanf(body, "{\"req\":%" PRIu64 ",\"offset\":%" PRIu64 ",\"len\":%zu}", &req, &off, &len) == 3) {
            uint8_t *buf = malloc(len);
            char target[128], *cbody = NULL;

            CHECK(buf && fseeko(f, (off_t)off, SEEK_SET) == 0 && fread(buf, 1, len, f) == len);
            snprintf(target, sizeof target, "/pkg/browser/chunk?req=%" PRIu64, req);
            (void)fs_request_bin("POST", target, buf, len, &cbody);
            free(cbody);
            free(buf);
        }
        free(body);
    }
    fclose(f);
    return NULL;
}

static void *browser_pull_one_and_leave(void *arg)
{
    struct browser_pull_arg *a = arg;
    FILE *f = fopen(a->file_path, "rb");
    int i;

    CHECK(f);
    for (i = 0; i < 40; i++) {
        char *body = NULL;
        uint64_t req = 0, off = 0;
        size_t len = 0;

        CHECK(fs_request("GET", "/pkg/browser/need", NULL, &body) == 200);
        if (sscanf(body, "{\"req\":%" PRIu64 ",\"offset\":%" PRIu64 ",\"len\":%zu}", &req, &off, &len) == 3) {
            uint8_t *buf = malloc(len);
            char target[128], *cbody = NULL;

            CHECK(buf && fseeko(f, (off_t)off, SEEK_SET) == 0 && fread(buf, 1, len, f) == len);
            snprintf(target, sizeof target, "/pkg/browser/chunk?req=%" PRIu64, req);
            (void)fs_request_bin("POST", target, buf, len, &cbody);
            free(cbody);
            free(buf);
            free(body);
            break;
        }
        free(body);
    }
    fclose(f);
    return NULL;
}

static void test_browser_streaming(void)
{
    char local_pkg[600], target[512], *body = NULL;
    uint8_t hdr[128], bad_hdr[128];
    FILE *f;
    uint32_t expected_hash;
    pthread_t p1, p2;
    struct browser_pull_arg arg = {.file_path = local_pkg};

    CHECK(fs_request("GET", "/pkg/browser/status", NULL, &body) == 200);
    CHECK(strstr(body, "\"active\":false"));
    free(body);

    snprintf(local_pkg, sizeof local_pkg, "%s/browser.pkg", g_root);
    write_fake_pkg(local_pkg, 200 * 1024, 1);
    expected_hash = fnv1a_file(local_pkg, 0, 200 * 1024);
    f = fopen(local_pkg, "rb");
    CHECK(f && fread(hdr, 1, sizeof hdr, f) == sizeof hdr);
    fclose(f);
    memcpy(bad_hdr, hdr, sizeof bad_hdr);
    bad_hdr[0] = 0;

    /* Validation checks */
    CHECK(fs_request_bin("POST", "/pkg/browser/start?name=bad.bin&size=204800", hdr, sizeof hdr, &body) == 400);
    CHECK(strstr(body, "not_pkg"));
    free(body);
    CHECK(fs_request_bin("POST", "/pkg/browser/start?name=bad.pkg&size=204800", bad_hdr, sizeof bad_hdr, &body) == 400);
    CHECK(strstr(body, "bad_pkg"));
    free(body);
    CHECK(fs_request_bin("POST", "/pkg/browser/start?name=bad.pkg&size=100", hdr, sizeof hdr, &body) == 400);
    CHECK(strstr(body, "bad_pkg"));
    free(body);

    /* PS5 FIH magic accepted by browser_start */
    snprintf(target, sizeof target, "/pkg/browser/start?name=browser.pkg&size=%u&mtime=1700000000&client=br1", 200 * 1024);
    hdr[1] = 'F';
    hdr[2] = 'I';
    hdr[3] = 'H';
    CHECK(fs_request_bin("POST", target, hdr, sizeof hdr, &body) == 200);
    free(body);
    CHECK(fs_request("POST", "/fs/cancel", "", &body) == 200);
    free(body);
    wait_job("\"state\":\"canceled\"");

    /* Happy path end-to-end with 2 concurrent browser pull threads */
    hdr[1] = 'C';
    hdr[2] = 'N';
    hdr[3] = 'T';
    pkg_stub_mode = 0;
    pkg_stub_delay_ms = 0;
    pkg_stub_verified_bytes = 0;
    pkg_stub_hash = 0;
    CHECK(fs_request_bin("POST", target, hdr, sizeof hdr, &body) == 200);
    free(body);
    CHECK(pthread_create(&p1, NULL, browser_pull_worker, &arg) == 0);
    CHECK(pthread_create(&p2, NULL, browser_pull_worker, &arg) == 0);
    wait_job("\"state\":\"done\"");
    pthread_join(p1, NULL);
    pthread_join(p2, NULL);
    CHECK(pkg_stub_verified_bytes == 200 * 1024);
    CHECK(pkg_stub_hash == expected_hash);

    /* Simulate browser refresh/reconnect mid-transfer via /pkg/browser/status on a >4MiB PKG */
    {
        char big_pkg[600], big_target[512];
        size_t big_sz = 5 * 1024 * 1024;
        uint32_t big_hash;
        struct browser_pull_arg big_arg = {.file_path = big_pkg};

        snprintf(big_pkg, sizeof big_pkg, "%s/resume.pkg", g_root);
        write_fake_pkg(big_pkg, big_sz, 1);
        big_hash = fnv1a_file(big_pkg, 0, big_sz);
        snprintf(big_target, sizeof big_target, "/pkg/browser/start?name=resume.pkg&size=%zu&mtime=1700000000&client=br1", big_sz);
        pkg_stub_delay_ms = 0;
        pkg_stub_verified_bytes = 0;
        pkg_stub_hash = 0;
        CHECK(fs_request_bin("POST", big_target, hdr, sizeof hdr, &body) == 200);
        free(body);
        CHECK(pthread_create(&p1, NULL, browser_pull_one_and_leave, &big_arg) == 0);
        pthread_join(p1, NULL);
        CHECK(fs_request("GET", "/pkg/browser/status", NULL, &body) == 200);
        CHECK(strstr(body, "\"active\":true") && strstr(body, "\"name\":\"resume.pkg\"") && strstr(body, "\"size\":5242880"));
        free(body);
        CHECK(pthread_create(&p2, NULL, browser_pull_worker, &big_arg) == 0);
        wait_job("\"state\":\"done\"");
        pthread_join(p2, NULL);
        CHECK(pkg_stub_verified_bytes == big_sz);
        CHECK(pkg_stub_hash == big_hash);
        CHECK(fs_request("GET", "/pkg/browser/status", NULL, &body) == 200);
        CHECK(strstr(body, "\"active\":false"));
        free(body);
    }

    /* Abandoned PULL_INFLIGHT chunk recovered immediately via POST /pkg/browser/resume */
    {
        char *need_body = NULL;

        pkg_stub_mode = 0;
        pkg_stub_delay_ms = 0;
        pkg_stub_verified_bytes = 0;
        pkg_stub_hash = 0;
        CHECK(fs_request_bin("POST", target, hdr, sizeof hdr, &body) == 200);
        free(body);
        /* Poll /pkg/browser/need until we claim an in-flight chunk, then drop it without posting /chunk */
        for (;;) {
            CHECK(fs_request("GET", "/pkg/browser/need", NULL, &need_body) == 200);
            if (strstr(need_body, "\"req\":")) {
                free(need_body);
                break;
            }
            free(need_body);
        }
        /* Requeue in-flight slots as the refreshed browser page does, then finish with a fresh worker */
        CHECK(fs_request("POST", "/pkg/browser/resume", "", &body) == 200);
        free(body);
        CHECK(pthread_create(&p1, NULL, browser_pull_worker, &arg) == 0);
        wait_job("\"state\":\"done\"");
        pthread_join(p1, NULL);
        CHECK(pkg_stub_verified_bytes == 200 * 1024);
        CHECK(pkg_stub_hash == expected_hash);
    }

    /* Cancel mid-transfer */
    pkg_stub_delay_ms = 40;
    CHECK(fs_request_bin("POST", target, hdr, sizeof hdr, &body) == 200);
    free(body);
    CHECK(pthread_create(&p1, NULL, browser_pull_worker, &arg) == 0);
    usleep(60000);
    CHECK(fs_request("POST", "/fs/cancel", "", &body) == 200);
    free(body);
    wait_job("\"state\":\"canceled\"");
    pthread_join(p1, NULL);
    pkg_stub_delay_ms = 0;
}

int main(void)
{
    char path[600], command[700];

    snprintf(g_root, sizeof g_root, "%s/tom-usbnet-pkg-XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
    CHECK(mkdtemp(g_root));
    snprintf(g_nas, sizeof g_nas, "%s/nas", g_root);
    snprintf(g_volume, sizeof g_volume, "%s/vol", g_root);
    CHECK(mkdir(g_nas, 0755) == 0 && mkdir(g_volume, 0755) == 0);
    snprintf(path, sizeof path, "%s/media", g_nas);
    CHECK(mkdir(path, 0755) == 0);

    smb_fake_root = g_nas;
    files_test_root = g_volume;
    pkg_install_set_log(record_log);

    test_names();
    test_stream_server();
    test_install_orchestrator();
    test_name_probe();
    test_rename_install();
    test_browser_streaming();

    snprintf(command, sizeof command, "rm -rf '%s'", g_root);
    CHECK(system(command) == 0);
    printf("test-pkg: ok\n");
    return 0;
}
