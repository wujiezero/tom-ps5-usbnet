/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Host tests for management API v1. Console paths live under a temporary root;
 * Sony calls, mounts and the installer are tests/sony_stub.c. */
#include "apps.h"
#include "files.h"
#include "http_fetch.h"
#include "mgmt.h"
#include "sony.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "test-mgmt failed at line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

extern const char *files_test_root;
extern void sony_test_install_resolver(void);
extern void sony_test_reset(void);
extern void sony_test_reg_int(uint32_t, int);
extern void sony_test_reg_text(uint32_t, const char *);
extern void sony_test_reg_bin(uint32_t, const unsigned char[8]);
extern int sony_test_pin_rc(int);
extern int sony_test_install_rc(int);
extern int sony_test_uninstall_rc(int);
extern int sony_test_standby_calls(void);
extern int sony_test_cancel_calls(void);
extern const char *sony_test_mount_source(const char *);
extern int sony_test_mount_nullfs(const char *, const char *);
extern int sony_test_unmount(const char *);
extern void sony_test_big_app(int, const char *);
extern int pkg_stub_mode;
extern uint32_t pkg_stub_hash;
extern uint64_t pkg_stub_verified_bytes;
extern int apps_remount_once(void);
extern int hw_test_pid_list[64];
extern int hw_test_pid_count;
extern void http_fetch_test_set_io_ms(int);
extern int http_fetch_test_writes;


void say(const char *fmt, ...)
{
    (void)fmt;
}

void checkpoint(void)
{
}

struct memory {
    const uint8_t *in;
    size_t in_length, in_at;
    char *out;
    size_t out_length;
};

static char g_root[256];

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
    CHECK(m->out);
    memcpy(m->out + m->out_length, data, length);
    m->out_length += length;
    m->out[m->out_length] = 0;
    return (ssize_t)length;
}

static int route(void *c, const struct http_request *r, struct http_stream *s)
{
    int rc = mgmt_route(r, s);

    (void)c;
    return rc != HTTP_NOT_MINE ? rc : files_route(r, s);
}
static int info(void *c, char *o, size_t n) { (void)c; (void)o; (void)n; return 0; }
static const struct http_backend backend = {.route = route, .info = info};

static int request_raw(const char *method, const char *target, const uint8_t *data, size_t length, char **body)
{
    size_t room = 4096 + length;
    char *wire = malloc(room), *split;
    int used = snprintf(wire, room, "%s %s HTTP/1.1\r\nHost: 192.0.2.5\r\n", method, target), status = 0;
    struct memory m = {0};
    struct http_stream stream = {&m, memory_read, memory_write};

    CHECK(wire);
    if (data && length > 0)
        used += snprintf(wire + used, room - (size_t)used, "Content-Type: application/octet-stream\r\nContent-Length: %zu\r\n", length);
    used += snprintf(wire + used, room - (size_t)used, "\r\n");
    if (data && length > 0) memcpy(wire + used, data, length);
    m.in = (uint8_t *)wire;
    m.in_length = (size_t)used + length;
    http_serve(&backend, &stream);
    free(wire);
    CHECK(m.out);
    CHECK(sscanf(m.out, "HTTP/1.1 %d", &status) == 1);
    split = strstr(m.out, "\r\n\r\n");
    if (body) *body = strdup(split ? split + 4 : "");
    free(m.out);
    return status;
}

static int request(const char *method, const char *target, const char *data, char **body)
{
    size_t length = data ? strlen(data) : 0, room = 4096 + length;
    char *wire = malloc(room), *split;
    int used = snprintf(wire, room, "%s %s HTTP/1.1\r\nHost: 192.0.2.5\r\n", method, target), status = 0;
    struct memory m = {0};
    struct http_stream stream = {&m, memory_read, memory_write};

    CHECK(wire);
    if (data) used += snprintf(wire + used, room - (size_t)used, "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %zu\r\n", length);
    used += snprintf(wire + used, room - (size_t)used, "\r\n");
    if (data) memcpy(wire + used, data, length);
    m.in = (uint8_t *)wire;
    m.in_length = (size_t)used + length;
    http_serve(&backend, &stream);
    free(wire);
    CHECK(m.out);
    CHECK(sscanf(m.out, "HTTP/1.1 %d", &status) == 1);
    split = strstr(m.out, "\r\n\r\n");
    if (body) *body = strdup(split ? split + 4 : "");
    free(m.out);
    return status;
}

static void mk(const char *relative)
{
    char path[512];

    snprintf(path, sizeof path, "%s%s", g_root, relative);
    for (char *p = path + strlen(g_root) + 1; *p; p++)
        if (*p == '/') {
            *p = 0;
            (void)mkdir(path, 0777);
            *p = '/';
        }
    CHECK(mkdir(path, 0777) == 0 || errno == EEXIST);
}

static void put(const char *relative, const char *text)
{
    char path[512];
    FILE *f;

    snprintf(path, sizeof path, "%s%s", g_root, relative);
    f = fopen(path, "wb");
    CHECK(f);
    CHECK(fwrite(text, 1, strlen(text), f) == strlen(text));
    fclose(f);
}

static void make_game(const char *id, const char *folder, const char *name)
{
    char dir[160], file[256], json[512];

    snprintf(dir, sizeof dir, "%s/sce_sys", folder);
    mk(dir);
    snprintf(file, sizeof file, "%s/eboot.bin", folder);
    put(file, "eboot");
    snprintf(json, sizeof json,
        "{\"titleId\":\"%s\",\"localizedParameters\":{\"defaultLanguage\":\"en-US\",\"en-US\":{\"titleName\":\"%s\"}}}", id, name);
    snprintf(file, sizeof file, "%s/param.json", dir);
    put(file, json);
}

static void setup_tree(void)
{
    char tmpl[] = "/private/tmp/tom-mgmt-XXXXXX";

    CHECK(mkdtemp(tmpl));
    snprintf(g_root, sizeof g_root, "%s", tmpl);
    mgmt_test_root = g_root;
    mk("/user/appmeta");
    mk("/user/app");
    mk("/system_ex/app");
    mk("/system_data/priv/mms");
    mk("/data/tom-ps5-usbnet");
    mk("/mnt/ext0/homebrew");
    mk("/mnt/ext0/user/app");
    mk("/mnt/ext1/user/app");
    mk("/user/home");
}

static void test_apps_list(void)
{
    char *body;
    int st;

    mk("/user/appmeta/PPSA01234");
    put("/user/appmeta/PPSA01234/param.json",
        "{\"titleId\":\"PPSA01234\",\"localizedParameters\":{\"defaultLanguage\":\"en-US\",\"en-US\":{\"titleName\":\"A \\\"quoted\\\" game\"}}}");
    mk("/user/app/PPSA01234");
    put("/user/app/PPSA01234/mount.lnk", "/mnt/ext0/homebrew/PPSA01234\n");
    make_game("PPSA01234", "/mnt/ext0/homebrew/PPSA01234", "fallback");
    mk("/user/appmeta/NPXS00001");
    mk("/user/appmeta/PSUN00001");
    mk("/user/appmeta/PPSA07777");
    put("/user/appmeta/PPSA07777/param.sfo", "bad");
    mk("/mnt/ext0/user/app/PPSA09999");
    st = request("GET", "/mgmt/apps", NULL, &body);
    CHECK(st == 200);
    CHECK(strstr(body, "\"title_id\":\"PPSA01234\""));
    CHECK(strstr(body, "A \\\"quoted\\\" game"));
    CHECK(strstr(body, "\"origin\":\"registered\""));
    CHECK(strstr(body, "\"source\":\"/mnt/ext0/homebrew/PPSA01234\""));
    CHECK(strstr(body, "\"system\":true"));
    CHECK(strstr(body, "\"app_dirs\":["));
    CHECK(strstr(body, "PPSA09999"));
    CHECK(!strstr(body, "PSUN00001"));
    CHECK(strstr(body, "\"incomplete\":false"));
    free(body);
}

static void test_appdb(void)
{
    char *body;
    int st;

    put("/system_data/priv/mms/app.db", "db-bytes");
    put("/system_data/priv/mms/app.db-wal", "wal-bytes");
    st = request("GET", "/mgmt/appdb", NULL, &body);
    CHECK(st == 200 && !strcmp(body, "db-bytes"));
    free(body);
    st = request("GET", "/mgmt/appdb?part=wal", NULL, &body);
    CHECK(st == 200 && !strcmp(body, "wal-bytes"));
    free(body);
    st = request("GET", "/mgmt/appdb?part=evil", NULL, &body);
    CHECK(st == 400 && strstr(body, "\"error\":\"bad_request\""));
    free(body);
}

static int exists(const char *logical)
{
    char path[512];
    struct stat st;

    snprintf(path, sizeof path, "%s%s", g_root, logical);
    return lstat(path, &st) == 0;
}

static void test_register_unregister(void)
{
    char *body;
    int st;

    make_game("PPSA01235", "/mnt/ext0/homebrew/PPSA01235", "Registered Game");
    st = request("POST", "/mgmt/apps/register?path=/mnt/ext0/homebrew/PPSA01235", NULL, &body);
    if (st != 200) fprintf(stderr, "register status %d body %s\n", st, body);
    CHECK(st == 200);
    CHECK(strstr(body, "\"title_id\":\"PPSA01235\""));
    CHECK(strstr(body, "\"title_name\":\"Registered Game\""));
    CHECK(strstr(body, "\"used_nullfs\":true"));
    free(body);
    CHECK(exists("/user/app/PPSA01235/sce_sys/param.json"));
    CHECK(exists("/user/appmeta/PPSA01235/param.json"));
    {
        char real[512], expected[512];
        snprintf(real, sizeof real, "%s/system_ex/app/PPSA01235", g_root);
        snprintf(expected, sizeof expected, "%s/mnt/ext0/homebrew/PPSA01235", g_root);
        CHECK(sony_test_mount_source(real) && !strcmp(sony_test_mount_source(real), expected));
    }
    {
        char line[512];
        FILE *f;
        snprintf(line, sizeof line, "%s/data/tom-ps5-usbnet/apps.txt", g_root);
        f = fopen(line, "r");
        CHECK(f);
        CHECK(fgets(line, sizeof line, f));
        fclose(f);
        CHECK(strstr(line, "PPSA01235\t/mnt/ext0/homebrew/PPSA01235"));
    }

    st = request("POST", "/mgmt/apps/register?path=/mnt/ext0/homebrew/PPSA01235/../PPSA01235", NULL, &body);
    CHECK(st == 400 && strstr(body, "\"error\":\"bad_path\""));
    free(body);
    st = request("POST", "/mgmt/apps/register?path=/etc/passwd", NULL, &body);
    CHECK(st == 400);
    free(body);
    st = request("POST", "/mgmt/apps/register?path=/mnt/ext0/homebrew", NULL, &body);
    CHECK(st == 400 && strstr(body, "\"error\":\"not_game\""));
    free(body);

    make_game("PPSA01236", "/mnt/ext0/homebrew/PPSA01236", "Rollback");
    sony_test_install_rc((int)0x80990010u);
    st = request("POST", "/mgmt/apps/register?path=/mnt/ext0/homebrew/PPSA01236", NULL, &body);
    CHECK(st == 502 && strstr(body, "\"error\":\"install_refused\"") && strstr(body, "0x80990010"));
    free(body);
    CHECK(!exists("/user/app/PPSA01236"));
    CHECK(!exists("/user/appmeta/PPSA01236"));
    sony_test_install_rc(0);

    st = request("POST", "/mgmt/apps/unregister?title_id=PPSA01235&registration_only=1", NULL, &body);
    CHECK(st == 200 && strstr(body, "\"sony_uninstall_refused\":false") && strstr(body, "\"still_present\":false"));
    free(body);
    CHECK(!exists("/user/app/PPSA01235"));
    st = request("POST", "/mgmt/apps/unregister?title_id=PPSA01235&registration_only=1", NULL, &body);
    CHECK(st == 409 && strstr(body, "\"error\":\"not_registered\""));
    free(body);
    st = request("POST", "/mgmt/apps/unregister?title_id=NPXS00001", NULL, &body);
    CHECK(st == 400 && strstr(body, "\"error\":\"system_title\""));
    free(body);

}

static void test_install_guard(void)
{
    char *body, real[512];
    int st;

    /* A console-installed package on the internal drive refuses a register before
     * anything is written, and nothing staged for it is touched. */
    make_game("PPSA01240", "/mnt/ext0/homebrew/PPSA01240", "Guarded");
    mk("/user/app/PPSA01240");
    put("/user/app/PPSA01240/app.pkg", "pkg");
    put("/user/app/PPSA01240/keep.bin", "keep");
    st = request("POST", "/mgmt/apps/register?path=/mnt/ext0/homebrew/PPSA01240", NULL, &body);
    CHECK(st == 409 && strstr(body, "\"error\":\"installed\"") && strstr(body, "\"detail\":\"internal\""));
    free(body);
    CHECK(exists("/user/app/PPSA01240/app.pkg"));
    CHECK(exists("/user/app/PPSA01240/keep.bin"));
    CHECK(!exists("/user/appmeta/PPSA01240"));

    /* M.2 extended storage: the detail word is m2. */
    make_game("PPSA01241", "/mnt/ext0/homebrew/PPSA01241", "Guarded M2");
    mk("/mnt/ext1/user/app/PPSA01241");
    put("/mnt/ext1/user/app/PPSA01241/app.pkg", "pkg");
    st = request("POST", "/mgmt/apps/register?path=/mnt/ext0/homebrew/PPSA01241", NULL, &body);
    CHECK(st == 409 && strstr(body, "\"detail\":\"m2\""));
    free(body);

    /* registration_only refuses a guarded title with 409 installed. */
    st = request("POST", "/mgmt/apps/unregister?title_id=PPSA01240&registration_only=1", NULL, &body);
    CHECK(st == 409 && strstr(body, "\"error\":\"installed\"") && strstr(body, "\"detail\":\"internal\""));
    free(body);

    /* Without registration_only a guarded title is a PKG uninstall only: even a
     * mount.lnk next to it does not unbind or remove anything. */
    put("/user/app/PPSA01240/mount.lnk", "/mnt/ext0/homebrew/PPSA01240\n");
    snprintf(real, sizeof real, "%s/system_ex/app/PPSA01240", g_root);
    CHECK(sony_test_mount_nullfs(real, "x") == 0);
    st = request("POST", "/mgmt/apps/unregister?title_id=PPSA01240", NULL, &body);
    CHECK(st == 200);
    free(body);
    CHECK(exists("/user/app/PPSA01240/app.pkg"));
    CHECK(exists("/user/app/PPSA01240/keep.bin"));
    CHECK(exists("/user/app/PPSA01240/mount.lnk"));
    CHECK(sony_test_mount_source(real) != NULL);
    (void)sony_test_unmount(real);
    {
        char linkpath[512];
        snprintf(linkpath, sizeof linkpath, "%s/user/app/PPSA01240/mount.lnk", g_root);
        (void)unlink(linkpath);
    }
}

static void test_big_store(void)
{
    char line[600], store[512], padded[16384];
    FILE *f;
    int i;

    /* Longer than the old 8 KiB fixed buffer: entries past the cut must survive a
     * rewrite and still be read by the remount. */
    snprintf(store, sizeof store, "%s/data/tom-ps5-usbnet/apps.txt", g_root);
    f = fopen(store, "wb");
    CHECK(f);
    for (i = 0; i < 200; i++)
        fprintf(f, "PPSA1%04d\t/mnt/ext0/homebrew/PPSA1%04d-padding-padding-padding\n", i, i);
    fprintf(f, "PPSA01242\t/mnt/ext0/homebrew/PPSA01242\n");
    fclose(f);

    make_game("PPSA01243", "/mnt/ext0/homebrew/PPSA01243", "Appender");
    {
        char *body;
        int st = request("POST", "/mgmt/apps/register?path=/mnt/ext0/homebrew/PPSA01243", NULL, &body);
        CHECK(st == 200);
        free(body);
    }
    f = fopen(store, "rb");
    CHECK(f);
    memset(padded, 0, sizeof padded);
    CHECK(fread(padded, 1, sizeof padded - 1, f) > 8192);
    fclose(f);
    CHECK(strstr(padded, "PPSA10000\t"));
    CHECK(strstr(padded, "PPSA10199\t"));
    CHECK(strstr(padded, "PPSA01242\t/mnt/ext0/homebrew/PPSA01242"));
    CHECK(strstr(padded, "PPSA01243\t/mnt/ext0/homebrew/PPSA01243"));

    /* The valid line sits past the 8 KiB point; the remount must still reach it.
     * PPSA01243 is already mounted from the register, so only PPSA01242 is new. */
    mk("/user/app/PPSA01242");
    put("/user/app/PPSA01242/mount.lnk", "/mnt/ext0/homebrew/PPSA01242\n");
    make_game("PPSA01242", "/mnt/ext0/homebrew/PPSA01242", "Late line");
    snprintf(line, sizeof line, "%s/system_ex/app/PPSA01242", g_root);
    CHECK(!sony_test_mount_source(line));
    CHECK(apps_remount_once() >= 1);
    CHECK(sony_test_mount_source(line) != NULL);

    /* A guarded line is skipped by the remount. */
    mk("/mnt/ext1/user/app/PPSA01242");
    put("/mnt/ext1/user/app/PPSA01242/app.pkg", "pkg");
    (void)sony_test_unmount(line);
    CHECK(apps_remount_once() == 0);
    CHECK(!sony_test_mount_source(line));
    {
        char pkgpath[512];
        snprintf(pkgpath, sizeof pkgpath, "%s/mnt/ext1/user/app/PPSA01242/app.pkg", g_root);
        (void)unlink(pkgpath);
    }
}

static void test_remount(void)
{
    char real[512];

    make_game("PPSA01237", "/mnt/ext0/homebrew/PPSA01237", "Again");
    mk("/user/app/PPSA01237");
    put("/user/app/PPSA01237/mount.lnk", "/mnt/ext0/homebrew/PPSA01237\n");
    put("/data/tom-ps5-usbnet/apps.txt", "bad line\nPPSA01237\t/mnt/ext0/homebrew/PPSA01237\nNPXS00001\t/mnt/ext0/no\n");
    CHECK(apps_remount_once() == 1);
    snprintf(real, sizeof real, "%s/system_ex/app/PPSA01237", g_root);
    CHECK(sony_test_mount_source(real) != NULL);
}

static void test_saves(void)
{
    char *body;
    int st;

    mk("/user/home/abcdef01/savedata_prospero/PPSA01234/sub");
    put("/user/home/abcdef01/savedata_prospero/PPSA01234/sub/file.bin", "12345");
    mk("/user/home/abcdef01/savedata/PPSA01234");
    put("/user/home/abcdef01/savedata/PPSA01234/file.bin", "x");
    st = request("GET", "/mgmt/saves", NULL, &body);
    CHECK(st == 200);
    CHECK(strstr(body, "/user/home/abcdef01/savedata_prospero/PPSA01234"));
    CHECK(strstr(body, "\"title_id\":\"PPSA01234\""));
    CHECK(strstr(body, "\"size\":5"));
    CHECK(strstr(body, "\"truncated\":false"));
    free(body);
    st = request("GET", "/mgmt/saves?title_id=PPSA09999", NULL, &body);
    CHECK(st == 200 && strstr(body, "\"saves\":[]"));
    free(body);
    st = request("POST", "/mgmt/saves/delete?path=/user/home/abcdef01/savedata_prospero/PPSA01234", NULL, &body);
    CHECK(st == 200 && !strcmp(body, "{}"));
    free(body);
    CHECK(!exists("/user/home/abcdef01/savedata_prospero/PPSA01234"));
    st = request("POST", "/mgmt/saves/delete?path=/user/home/abcdef01/savedata/PPSA01234/../PPSA01234", NULL, &body);
    CHECK(st == 400 && strstr(body, "\"error\":\"bad_path\""));
    free(body);
}

static void test_rp(void)
{
    unsigned char account[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    char *body;
    int st;

    sony_test_reg_int(125829376u, 10000001);
    sony_test_reg_bin(125830400u, account);
    sony_test_reg_text(125829632u, "tester");
    sony_test_reg_int(1098973184u, 0);
    st = request("POST", "/mgmt/rp/pin", NULL, &body);
    CHECK(st == 200);
    CHECK(strstr(body, "\"pin\":\"12345678\""));
    CHECK(strstr(body, "\"account_id\":\"AQIDBAUGBwg=\""));
    CHECK(strstr(body, "\"user_name\":\"tester\""));
    CHECK(strstr(body, "\"account_via\":\"foreground\""));
    free(body);
    sony_test_pin_rc((int)0x80fc0009u);
    st = request("POST", "/mgmt/rp/pin", NULL, &body);
    CHECK(st == 502 && strstr(body, "\"error\":\"pin_failed\"") && strstr(body, "0x80fc0009"));
    free(body);
    sony_test_pin_rc(0);
    st = request("POST", "/mgmt/rp/cancel", NULL, &body);
    CHECK(st == 200 && sony_test_cancel_calls() > 0);
    free(body);
}

static void test_hw_standby(void)
{
    char *body;
    int st;

    sony_test_big_app(4242, "PPSA01234");
    hw_test_pid_list[0] = 4242;
    hw_test_pid_count = 1;
    st = request("GET", "/mgmt/hw", NULL, &body);
    CHECK(st == 200);
    CHECK(strstr(body, "\"model\":\"CFI-2000\""));
    CHECK(strstr(body, "\"freq_mhz\":3200"));
    CHECK(strstr(body, "\"cores\":16"));
    CHECK(strstr(body, "\"total_bytes\":17179869184"));
    CHECK(strstr(body, "\"used_bytes\":4596957184"));
    CHECK(strstr(body, "\"source\":\"page_table\""));
    CHECK(strstr(body, "\"temp_c\":55.0"));
    CHECK(strstr(body, "\"soc_temp_c\":61.0"));
    CHECK(strstr(body, "\"power_w\":"));
    CHECK(strstr(body, "\"load_pct\":33.0"));
    CHECK(strstr(body, "\"fan_pct\":50.0"));
    if (!strstr(body, "\"direct_bytes\":4294967296")) fprintf(stderr, "hw body: %s\n", body);
    CHECK(strstr(body, "\"direct_bytes\":4294967296"));
    CHECK(strstr(body, "\"title_id\":\"PPSA01234\""));
    free(body);
    hw_test_pid_count = 0;
    st = request("POST", "/mgmt/power/standby", NULL, &body);
    CHECK(st == 200 && !strcmp(body, "{}"));
    free(body);
    usleep(1200000);
    CHECK(sony_test_standby_calls() == 1);
}

/* ---- upstream HTTP range server ---------------------------------------------- */

struct upstream {
    int fd;
    uint16_t port;
    int stop;
    int conns;
    pthread_t thread;
    int requests;
    int change_after;
    uint64_t starts[64];
    uint64_t ends[64];
    int nstarts;
    uint64_t drop_at, drop_after;
    uint64_t stall_end;
    int dropped, close_each;
    unsigned char *data;
    size_t size;
};

static void serve_conn(int fd, struct upstream *u)
{
    for (;;) {
        char req[2048] = "", head[512];
        ssize_t n = read(fd, req, sizeof req - 1);
        uint64_t a = 0, b = 0, len;
        const char *etag;

        if (n <= 0) return;
        {
            int count = __atomic_add_fetch(&u->requests, 1, __ATOMIC_RELAXED);

            etag = u->change_after && count > u->change_after ? "\"new\"" : "\"old\"";
        }
        CHECK(strstr(req, "Range: bytes="));
        CHECK(sscanf(strstr(req, "Range: bytes="), "Range: bytes=%" SCNu64 "-%" SCNu64, &a, &b) == 2);
        CHECK(b < u->size && b >= a);
        {
            int slot = __atomic_fetch_add(&u->nstarts, 1, __ATOMIC_RELAXED);

            if (slot < 64) {
                u->starts[slot] = a;
                u->ends[slot] = b;
            }
        }
        len = b - a + 1;
        snprintf(head, sizeof head,
            "HTTP/1.1 206 Partial Content\r\nContent-Length: %" PRIu64 "\r\nContent-Range: bytes %" PRIu64 "-%" PRIu64 "/%zu\r\nETag: %s\r\nConnection: %s\r\n\r\n",
            len, a, b, u->size, etag, u->close_each ? "close" : "keep-alive");
        if (write(fd, head, strlen(head)) != (ssize_t)strlen(head)) return;
        if (u->drop_after && a == u->drop_at && !u->dropped) {
            /* Drop mid-body once: head plus a piece, then the connection dies. */
            u->dropped = 1;
            if (write(fd, u->data + a, u->drop_after) != (ssize_t)u->drop_after) return;
            return;
        }
        if (u->stall_end && b == u->stall_end) {
            /* Stall after head plus a piece: the connection stays open and silent. */
            if (write(fd, u->data + a, u->drop_after) != (ssize_t)u->drop_after) return;
            while (!__atomic_load_n(&u->stop, __ATOMIC_ACQUIRE)) usleep(50000);
            return;
        }
        if (write(fd, u->data + a, len) != (ssize_t)len) return;
        if (u->close_each) return;
    }
}


struct upstream_conn {
    int fd;
    struct upstream *u;
};

static void *upstream_conn_main(void *arg)
{
    struct upstream_conn *c = arg;
    struct upstream *u = c->u;

    serve_conn(c->fd, u);
    close(c->fd);
    free(c);
    __atomic_sub_fetch(&u->conns, 1, __ATOMIC_RELEASE);
    return NULL;
}

static void *upstream_main(void *arg)
{
    struct upstream *u = arg;

    while (!__atomic_load_n(&u->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd p = {u->fd, POLLIN, 0};
        int rc = poll(&p, 1, 50);

        if (rc > 0 && (p.revents & POLLIN)) {
            int fd = accept(u->fd, NULL, NULL);

            if (fd >= 0) {
                struct upstream_conn *c = malloc(sizeof *c);
                pthread_t thread;

                CHECK(c);
                c->fd = fd;
                c->u = u;
                __atomic_add_fetch(&u->conns, 1, __ATOMIC_ACQ_REL);
                CHECK(pthread_create(&thread, NULL, upstream_conn_main, c) == 0);
                pthread_detach(thread);
            }
        }
    }
    return NULL;
}

static uint8_t *read_all(const char *path, size_t *out_len);

/* The package at `path`, served as it is: what the reference implementation renamed. */
static void upstream_start_file(struct upstream *u, const char *path)
{
    struct sockaddr_in a;
    socklen_t alen = sizeof a;

    memset(u, 0, sizeof *u);
    u->data = read_all(path, &u->size);
    u->fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(u->fd >= 0);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(u->fd, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(listen(u->fd, 8) == 0);
    CHECK(getsockname(u->fd, (struct sockaddr *)&a, &alen) == 0);
    u->port = ntohs(a.sin_port);
    CHECK(pthread_create(&u->thread, NULL, upstream_main, u) == 0);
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
static uint8_t *reference_renamed(size_t *out_len)
{
    size_t pkg_len = 0, patch_len = 0;
    uint8_t *pkg = read_all("tests/fixtures/pkg_name/pretty/original.pkg", &pkg_len);
    uint8_t *patches = read_all("tests/fixtures/pkg_name/pretty/shorter.default.patches", &patch_len), *at = patches;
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

static void upstream_start(struct upstream *u, size_t size)
{
    struct sockaddr_in a;
    socklen_t alen = sizeof a;
    size_t i;

    memset(u, 0, sizeof *u);
    u->size = size;
    u->data = malloc(size);
    CHECK(u->data);
    for (i = 0; i < size; i++) {
        u->data[i] = (unsigned char)((i * 131 + 7) & 0xff);
        if (i == 0) u->data[i] = 0x7f;
        else if (i < 4) u->data[i] = (unsigned char)"CNT"[i - 1];
    }
    u->fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(u->fd >= 0);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(u->fd, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(listen(u->fd, 8) == 0);
    CHECK(getsockname(u->fd, (struct sockaddr *)&a, &alen) == 0);
    u->port = ntohs(a.sin_port);
    CHECK(pthread_create(&u->thread, NULL, upstream_main, u) == 0);
}

static void upstream_stop(struct upstream *u)
{
    int i;

    __atomic_store_n(&u->stop, 1, __ATOMIC_RELEASE);
    pthread_join(u->thread, NULL);
    for (i = 0; i < 100 && __atomic_load_n(&u->conns, __ATOMIC_ACQUIRE) > 0; i++)
        usleep(10000);
    close(u->fd);
    free(u->data);
}

static void wait_job_done(char *out, size_t cap)
{
    int i;

    for (i = 0; i < 100; i++) {
        char *body = NULL;
        int st = request("GET", "/fs/job", NULL, &body);

        CHECK(st == 200);
        snprintf(out, cap, "%s", body);
        free(body);
        if (!strstr(out, "\"state\":\"running\"")) return;
        usleep(50000);
    }
    fprintf(stderr, "job stuck: %s\n", out);
    CHECK(0);
}

static void install_and_wait(struct upstream *u, const char *form, char *job, size_t cap, int *requests)
{
    char *body;
    int st, i, before = u ? __atomic_load_n(&u->requests, __ATOMIC_ACQUIRE) : 0;

    st = request("POST", "/mgmt/pkg/install", form, &body);
    CHECK(st == 200 && !strcmp(body, "{}"));
    free(body);
    wait_job_done(job, cap);
    if (u && !u->stall_end) {
        for (i = 0; i < 100 && __atomic_load_n(&u->conns, __ATOMIC_ACQUIRE) > 0; i++)
            usleep(10000);
    }
    if (requests) *requests = __atomic_load_n(&u->requests, __ATOMIC_ACQUIRE) - before;
}

/* A URL install renamed before it starts: the probe, then the bytes the reference made. */
static void test_pkg_name(void)
{
    struct upstream u;
    char *body, form[1200], job[2048];
    size_t want_len = 0;
    uint8_t *want;
    uint32_t want_hash;
    int st;

    upstream_start_file(&u, "tests/fixtures/pkg_name/pretty/original.pkg");
    snprintf(form, sizeof form, "url=http%%3A%%2F%%2F127.0.0.1%%3A%u%%2Fgame.pkg", u.port);

    st = request("GET", "/mgmt/pkg/name?url=http%3A%2F%2F127.0.0.1%3A1%2Fgame.pkg", NULL, &body);
    CHECK(st == 200);
    free(body);
    {
        char path[256];

        snprintf(path, sizeof path, "/mgmt/pkg/name?url=http%%3A%%2F%%2F127.0.0.1%%3A%u%%2Fgame.pkg", u.port);
        st = request("GET", path, NULL, &body);
        CHECK(st == 200);
        CHECK(strstr(body, "\"renamable\":true") != NULL);
        CHECK(strstr(body, "\"name\":\"Rise of the Example-example.invalid-abc\"") != NULL);
        CHECK(strstr(body, "\"default_name\":94") != NULL);
        free(body);
    }

    /* The installer gets the reference's renamed bytes, not the file on the server. */
    pkg_stub_mode = 0;
    pkg_stub_hash = 0;
    pkg_stub_verified_bytes = 0;
    snprintf(job, sizeof job, "%s&title=Renamed%%20Example", form);
    {
        char *full = malloc(sizeof form + 64);

        CHECK(full != NULL);
        snprintf(full, sizeof form + 64, "%s&title=Renamed%%20Example", form);
        install_and_wait(&u, full, job, sizeof job, NULL);
        free(full);
    }
    CHECK(strstr(job, "\"state\":\"done\"") != NULL);
    want = reference_renamed(&want_len);
    want_hash = fnv1a_bytes(want, want_len);
    if ((size_t)pkg_stub_verified_bytes != want_len || pkg_stub_hash != want_hash) {
        fprintf(stderr, "url rename: served %llu bytes hash %08x, the reference's %zu hash %08x\n",
                (unsigned long long)pkg_stub_verified_bytes, pkg_stub_hash, want_len, want_hash);
        exit(1);
    }
    free(want);

    /* A name that does not fit is refused before the installer starts. */
    pkg_stub_hash = 0;
    pkg_stub_verified_bytes = 0;
    {
        char *full = malloc(sizeof form + 512);

        CHECK(full != NULL);
        snprintf(full, sizeof form + 512, "%s&title=", form);
        {
            size_t i;

            for (i = 0; i < 200; i++) strcat(full, "x");
        }
        install_and_wait(&u, full, job, sizeof job, NULL);
        free(full);
    }
    CHECK(strstr(job, "\"error\":\"rename_too_long\"") != NULL);
    CHECK(pkg_stub_verified_bytes == 0);
    upstream_stop(&u);
    printf("test-mgmt: url installs serve the reference's renamed bytes\n");
}

static void test_pkg_url(void)
{
    struct upstream u;
    char *body, form[1200], job[2048], url[256];
    int st, count, i, resumed;

    st = request("POST", "/mgmt/pkg/install", "url=http%3A%2F%2Fexample%2Fbad.pkg", &body);
    CHECK(st == 400 && strstr(body, "\"error\":\"bad_url\""));
    free(body);

    upstream_start(&u, 160 * 1024);
    snprintf(url, sizeof url, "http://127.0.0.1:%u/game.pkg", u.port);
    pkg_stub_mode = 0;

    /* The installer asks in 64 KiB ranges (three sequential plus a concurrent tail
     * here); each must cost exactly one upstream request, plus one for the probe. */
    snprintf(form, sizeof form, "url=http%%3A%%2F%%2F127.0.0.1%%3A%u%%2Fgame.pkg&name=Game.pkg", u.port);
    install_and_wait(&u, form, job, sizeof job, &count);
    CHECK(strstr(job, "\"state\":\"done\""));
    CHECK(strstr(job, "\"kind\":\"pkg\""));
    CHECK(pkg_stub_verified_bytes == u.size);
    if (count != 5) fprintf(stderr, "upstream requests for one install: %d\n", count);
    CHECK(count == 5);

    /* No name in the form: optional, falls back to the URL's basename. */
    snprintf(form, sizeof form, "url=http%%3A%%2F%%2F127.0.0.1%%3A%u%%2Fgame.pkg", u.port);
    install_and_wait(&u, form, job, sizeof job, &count);
    CHECK(strstr(job, "\"state\":\"done\""));
    CHECK(count == 5);

    /* A drop mid-body resumes at the missing offset: the second 64 KiB range dies
     * after 10000 bytes, so a request for 75536..131071 must appear, and the
     * installer still verifies the whole stream. */
    u.drop_at = 65536;
    u.drop_after = 10000;
    snprintf(form, sizeof form, "url=http%%3A%%2F%%2F127.0.0.1%%3A%u%%2Fgame.pkg&name=Game.pkg", u.port);
    install_and_wait(&u, form, job, sizeof job, NULL);
    if (!strstr(job, "\"state\":\"done\"")) fprintf(stderr, "drop job: %s\n", job);
    CHECK(strstr(job, "\"state\":\"done\""));
    CHECK(pkg_stub_verified_bytes == u.size);
    CHECK(u.dropped);
    resumed = 0;
    for (i = 0; i < u.nstarts && i < 64; i++)
        if (u.starts[i] == 75536 && u.ends[i] == 131071) resumed = 1;
    CHECK(resumed);
    u.drop_after = 0;

    u.change_after = u.requests + 1;
    snprintf(form, sizeof form, "url=http%%3A%%2F%%2F127.0.0.1%%3A%u%%2Fgame.pkg&name=Game.pkg", u.port);
    install_and_wait(&u, form, job, sizeof job, NULL);
    if (!strstr(job, "\"state\":\"failed\"")) fprintf(stderr, "changed job: %s\n", job);
    CHECK(strstr(job, "\"state\":\"failed\""));
    CHECK(strstr(job, "\"error\":\"source_changed\""));

    /* ps5-manage's PKG source answers every request with Connection: close and
     * closes the connection. Each installer range must still cost exactly one
     * upstream request: the cached connection is dropped once the body is read,
     * so no request is ever written to a stale socket and retried. */
    u.close_each = 1;
    snprintf(form, sizeof form, "url=http%%3A%%2F%%2F127.0.0.1%%3A%u%%2Fgame.pkg&name=Game.pkg", u.port);
    {
        int writes_before = __atomic_load_n(&http_fetch_test_writes, __ATOMIC_RELAXED), writes;

        install_and_wait(&u, form, job, sizeof job, &count);
        writes = __atomic_load_n(&http_fetch_test_writes, __ATOMIC_RELAXED) - writes_before;
        CHECK(strstr(job, "\"state\":\"done\""));
        CHECK(pkg_stub_verified_bytes == u.size);
        if (count != 5 || writes != 5) fprintf(stderr, "close-each upstream requests: %d writes: %d\n", count, writes);
        CHECK(count == 5);
        CHECK(writes == 5);
    }
    u.close_each = 0;

    /* An upstream that stalls mid-body without closing: bounded attempts with the
     * test I/O timeout must end the job as source_failed, well inside 10 s. The
     * stall matches the first installer range's end, so every resume stalls again. */
    http_fetch_test_set_io_ms(200);
    u.drop_after = 10000;
    u.stall_end = 65535;
    {
        struct timespec began, ended;
        double seconds;

        clock_gettime(CLOCK_MONOTONIC, &began);
        install_and_wait(&u, form, job, sizeof job, NULL);
        clock_gettime(CLOCK_MONOTONIC, &ended);
        seconds = (double)(ended.tv_sec - began.tv_sec) + (double)(ended.tv_nsec - began.tv_nsec) / 1e9;
        if (!strstr(job, "\"state\":\"failed\"") || seconds >= 10) fprintf(stderr, "stall job (%.2fs): %s\n", seconds, job);
        CHECK(seconds < 10);
    }
    if (!strstr(job, "\"error\":\"source_failed\"")) fprintf(stderr, "stall job error: %s\n", job);
    CHECK(strstr(job, "\"state\":\"failed\""));
    CHECK(strstr(job, "\"error\":\"source_failed\""));
    http_fetch_test_set_io_ms(30000);

    /* A stalled upstream must not hold the stream worker past a cancel: the stop
     * flag is polled during upstream I/O in 500 ms slices, so the job ends
     * canceled promptly even with the I/O timeout at its 30 s default. The stall
     * arm from above is still in place. */
    snprintf(form, sizeof form, "url=http%%3A%%2F%%2F127.0.0.1%%3A%u%%2Fgame.pkg&name=Game.pkg", u.port);
    st = request("POST", "/mgmt/pkg/install", form, &body);
    CHECK(st == 200 && !strcmp(body, "{}"));
    free(body);
    usleep(400000);
    {
        struct timespec began, ended;
        double seconds;

        clock_gettime(CLOCK_MONOTONIC, &began);
        st = request("POST", "/fs/cancel", "", &body);
        CHECK(st == 200);
        free(body);
        wait_job_done(job, sizeof job);
        clock_gettime(CLOCK_MONOTONIC, &ended);
        seconds = (double)(ended.tv_sec - began.tv_sec) + (double)(ended.tv_nsec - began.tv_nsec) / 1e9;
        if (!strstr(job, "\"state\":\"canceled\"") || seconds >= 5) fprintf(stderr, "cancel job (%.2fs): %s\n", seconds, job);
        CHECK(strstr(job, "\"state\":\"canceled\""));
        CHECK(seconds < 5);
    }
    upstream_stop(&u);

    snprintf(form, sizeof form, "url=http%%3A%%2F%%2F127.0.0.1%%3A9%%2Fgame.pkg");
    st = request("POST", "/mgmt/pkg/install", form, &body);
    CHECK(st == 200);
    free(body);
    wait_job_done(job, sizeof job);
    CHECK(strstr(job, "\"state\":\"failed\""));
    CHECK(strstr(job, "\"error\":\"source_unreachable\""));
    (void)url;

    /* URL parser supports default port 80 and percent-encoded / query paths. */
    {
        struct http_url parsed;

        CHECK(http_url_parse("http://127.0.0.1/dir/my%20game.pkg?tok=a+b&v=1", &parsed) == 0);
        CHECK(parsed.port == 80 && !strcmp(parsed.host, "127.0.0.1") && !strcmp(parsed.path, "/dir/my%20game.pkg?tok=a+b&v=1"));
        CHECK(http_url_parse("http://127.0.0.1/bad%2G.pkg", &parsed) != 0);
    }
    /* param.json: defaultLanguage selects the matching object key (not its value) and decodes UTF-8 \uXXXX. */
    {
        char name[128];

        mk("/user/appmeta/PPSA99999");
        put("/user/appmeta/PPSA99999/param.json",
            "{\"titleId\":\"PPSA99999\",\"localizedParameters\":{"
            "\"defaultLanguage\":\"zh-Hans\","
            "\"en-US\":{\"titleName\":\"English Title\"},"
            "\"zh-Hans\":{\"titleName\":\"\\u4E2D\\u6587\\u6E38\\u620F\"}}}");
        apps_title_name("PPSA99999", NULL, name, sizeof name);
        CHECK(!strcmp(name, "\xe4\xb8\xad\xe6\x96\x87\xe6\xb8\xb8\xe6\x88\x8f"));
    }
}

static void *concurrent_hw_worker(void *unused)
{
    char *body = NULL;
    int st;

    (void)unused;
    st = request("GET", "/mgmt/hw", NULL, &body);
    CHECK(st == 200 && body && strstr(body, "\"cores\":16"));
    free(body);
    return NULL;
}

static void test_hw_concurrent(void)
{
    pthread_t thr[4];
    int i;

    for (i = 0; i < 4; i++) CHECK(pthread_create(&thr[i], NULL, concurrent_hw_worker, NULL) == 0);
    for (i = 0; i < 4; i++) pthread_join(thr[i], NULL);
}

static void test_profile(void)
{
    char *body;
    int st;

    sony_test_reset();
    sony_test_reg_int(125829376u, 10000001);
    sony_test_reg_text(125829632u, "User1");
    mk("/system_data/priv/home/989681/np");
    put("/system_data/priv/home/989681/config.dat", "ORIGCFG");

    /* Info lists slot 1 unactivated */
    st = request("GET", "/mgmt/profile/info", NULL, &body);
    CHECK(st == 200 && strstr(body, "\"name\":\"User1\"") && strstr(body, "\"activated\":false"));
    free(body);

    /* Offline activate slot 1 with auto-derived ID */
    st = request("POST", "/mgmt/profile/activate?slot=1", NULL, &body);
    CHECK(st == 200 && strstr(body, "\"ok\":true") && strstr(body, "\"id\":\"0x") && strstr(body, "\"id_b64\":\""));
    free(body);

    st = request("GET", "/mgmt/profile/info", NULL, &body);
    CHECK(st == 200 && strstr(body, "\"activated\":true") && strstr(body, "\"offline_activated\":true"));
    free(body);

    /* Backup NP state before fake sign-in */
    st = request("POST", "/mgmt/profile/np/backup?slot=1&uid=10000001", NULL, &body);
    CHECK(st == 200 && strstr(body, "\"created\":true"));
    free(body);

    /* Simulate np-fake-signin writing online_id + auth.dat + config.dat */
    sony_test_reg_text(125874188u, "User1");
    sony_test_reg_text(125874193u, "1983-04-12");
    put("/system_data/priv/home/989681/np/auth.dat", "FAKEAUTH");
    put("/system_data/priv/home/989681/config.dat", "FAKECFG");

    st = request("GET", "/mgmt/profile/np/state?slot=1&uid=10000001", NULL, &body);
    CHECK(st == 200 && strstr(body, "\"signed_in\":true") && strstr(body, "\"backup\":true") && strstr(body, "\"dob\":\"1983-04-12\""));
    free(body);

    /* Restore puts config.dat back and removes auth.dat */
    st = request("POST", "/mgmt/profile/np/restore?uid=10000001", NULL, &body);
    CHECK(st == 200 && strstr(body, "\"ok\":true") && strstr(body, "\"failed\":0"));
    free(body);
    CHECK(!exists("/system_data/priv/home/989681/np/auth.dat"));

    /* Native NP fake sign-in: auto-backups, patches config.dat, writes auth.dat and 22 keys */
    {
        uint8_t auth[1200];
        memset(auth, 0, sizeof auth);
        auth[0] = 0x01;
        memcpy(auth + 0x44, "TESTTOKEN0123456789", 19);
        st = request_raw("POST", "/mgmt/profile/np/signin?slot=1&uid=10000001&region=jp", auth, sizeof auth, &body);
        CHECK(st == 200 && strstr(body, "\"ok\":true") && strstr(body, "\"backup_created\":true")
              && strstr(body, "\"auth_written\":true") && strstr(body, "\"signed_in\":true")
              && strstr(body, "\"country\":\"jp\"") && strstr(body, "\"locale\":\"ja-JP\"")
              && strstr(body, "\"dob\":\"1983-04-12\""));
        free(body);
        st = request("POST", "/mgmt/profile/np/signin?slot=1&uid=10000001&region=zz", NULL, &body);
        CHECK(st == 400 && strstr(body, "\"detail\":\"region\""));
        free(body);
    }
    st = request("GET", "/mgmt/profile/np/state?slot=1&uid=10000001", NULL, &body);
    CHECK(st == 200 && strstr(body, "\"signed_in\":true") && strstr(body, "\"online_id\":\"User1\"")
          && strstr(body, "\"sub_account\":2") && strstr(body, "\"age\":38") && strstr(body, "\"backup\":true"));
    free(body);
    /* Restore again removes auth.dat and restores original registry */
    st = request("POST", "/mgmt/profile/np/restore?uid=10000001", NULL, &body);
    CHECK(st == 200 && strstr(body, "\"ok\":true") && strstr(body, "\"failed\":0"));
    free(body);
    CHECK(!exists("/system_data/priv/home/989681/np/auth.dat"));

    /* Clear slot 1 -> native signin refuses unactivated slot */
    st = request("POST", "/mgmt/profile/clear?slot=1", NULL, &body);
    CHECK(st == 200 && strstr(body, "\"ok\":true"));
    free(body);
    st = request("POST", "/mgmt/profile/np/signin?slot=1&uid=10000001", NULL, &body);
    CHECK(st == 409 && strstr(body, "\"error\":\"not_activated\""));
    free(body);
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    setup_tree();
    sony_test_reset();
    sony_test_install_resolver();
    test_apps_list();
    test_appdb();
    test_register_unregister();
    test_install_guard();
    test_big_store();
    test_remount();
    test_saves();
    test_rp();
    test_hw_standby();
    test_hw_concurrent();
    test_pkg_url();
    test_pkg_name();
    test_profile();
    printf("test-mgmt: ok\n");
    return 0;
}
