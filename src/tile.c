/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The icon on the home screen. Follows ps5upload's register.c and webui_tile.c:
 * a folder holding sce_sys and a placeholder eboot.bin, a copy of sce_sys under
 * /user/app and /user/appmeta, the folder bound over /system_ex/app/<id>, and Sony's
 * installer told about it. Opening the icon starts the console's browser at the
 * deeplink, 127.0.0.1:TILE_PORT, which local_http.c answers.
 *
 * No mount.lnk is written: that file is what other tools take for a game of theirs.
 *
 * The first registration runs only from the page's button, and each step goes to the log
 * first. The bind is lost at every reboot; the next run binds it again and leaves Sony's
 * installer alone, which it knows from a mark written only after the installer agreed.
 * Files alone prove nothing: a run that stopped half-way leaves them too.
 * Deleting the files alone would leave a grey icon, so removing goes through Sony.
 *
 * libSceIpmi and libSceAppInstUtil are in this ELF's DT_NEEDED, in that order, as in
 * ps5upload: upstream says the order matters (ps5-payload-dev/sdk#26), and a
 * library opened with dlopen() is not searched by dlsym(RTLD_DEFAULT). */
#include "tile.h"
#include "apps.h"
#include "sony.h"
#include "http_server.h"
#include "crash.h"
#include "log.h"

#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>

#include <ps5/kernel.h>

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define TITLE TILE_TITLE_ID
#define TILE_DIR APP_DIR "/tile/" TITLE
#define REGISTERED_MARK APP_DIR "/tile/registered-" TITLE
#define USER_APP "/user/app/" TITLE
#define APPMETA "/user/appmeta/" TITLE
#define MOUNT_POINT "/system_ex/app/" TITLE
#define APPINST_ALREADY 0x80990002u
#define SHELLCORE_AUTHID 0x3800000000000010ULL
#define SYSTEM_AUTHID 0x4800000000000006ULL
#define SONY_SETTLE_US 200000
#define MAX_PATH_BYTES 512
#define TILE_STACK (1024 * 1024)

typedef int (*init_fn)(void);
typedef int (*install_dir_fn)(const char *, const char *, int);
typedef int (*install_all_fn)(void *);
typedef int (*uninstall_fn)(const char *, void *, void *);

static const char g_eboot[] = APP_NAME " home-screen icon: opens the browser on the console's page\n";

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_state[24] = "idle", g_error[32];
static int g_elevated;

static void set_state(const char *state, const char *error)
{
    pthread_mutex_lock(&g_lock);
    snprintf(g_state, sizeof g_state, "%s", state);
    snprintf(g_error, sizeof g_error, "%s", error);
    pthread_mutex_unlock(&g_lock);
}

void tile_status(char *out, size_t capacity)
{
    pthread_mutex_lock(&g_lock);
    snprintf(out, capacity, "{\"state\":\"%s\",\"error\":\"%s\"}", g_state, g_error);
    pthread_mutex_unlock(&g_lock);
}

int tile_elevate(void)
{
    static const uint8_t caps[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    static const uint8_t attrs[32] = {0, 0, 0, 0x80};
    intptr_t root;
    int rc = 0;

    rc |= kernel_set_ucred_uid(-1, 0);
    rc |= kernel_set_ucred_ruid(-1, 0);
    rc |= kernel_set_ucred_svuid(-1, 0);
    rc |= kernel_set_ucred_rgid(-1, 0);
    rc |= kernel_set_ucred_svgid(-1, 0);
    rc |= kernel_set_ucred_caps(-1, caps);
    rc |= kernel_set_ucred_attrs(-1, attrs);
    rc |= kernel_set_ucred_authid(-1, SYSTEM_AUTHID);
    root = kernel_get_root_vnode();
    if (root) {
        rc |= kernel_set_proc_rootdir(-1, root);
        rc |= kernel_set_proc_jaildir(-1, root);
    } else {
        rc = -1;
    }
    g_elevated = !rc;
    say("elevated: rc %d, uid %d, authid %#llx", rc, (int)getuid(), (unsigned long long)kernel_get_ucred_authid(getpid()));
    return rc ? -1 : 0;
}

/* ---- the files ------------------------------------------------------------ */

static int make_parents(const char *dir)
{
    char path[MAX_PATH_BYTES];
    size_t i, length = strlen(dir);

    if (length >= sizeof path) return -1;
    memcpy(path, dir, length + 1);
    for (i = 1; i <= length; i++) {
        if (path[i] != '/' && path[i]) continue;
        path[i] = 0;
        if (mkdir(path, 0777) != 0 && errno != EEXIST) return -1;
        path[i] = i < length ? '/' : 0;
    }
    return 0;
}

static int write_file(const char *path, const void *data, size_t length)
{
    const uint8_t *p = data;
    size_t left = length;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0666), ok = 0;

    if (fd < 0) return -1;
    while (left > 0) {
        ssize_t n = write(fd, p, left);

        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            ok = -1;
            break;
        }
        p += (size_t)n;
        left -= (size_t)n;
    }
    if (close(fd) != 0) ok = -1;
    return ok;
}

static int write_in(const char *dir, const char *name, const void *data, size_t length)
{
    char path[MAX_PATH_BYTES];

    snprintf(path, sizeof path, "%s/%s", dir, name);
    return write_file(path, data, length);
}

static int write_sce_sys(const char *dir, const char *param, size_t param_length)
{
    if (make_parents(dir) != 0) return -1;
    if (write_in(dir, "param.json", param, param_length) != 0) return -1;
    return write_in(dir, "icon0.png", app_icon, app_icon_length);
}

static int write_files(void)
{
    char param[512];
    int length = snprintf(param, sizeof param,
        "{\"applicationCategoryType\":66048,\"titleId\":\"" TITLE "\",\"deeplinkUri\":\"http://127.0.0.1:%d/\","
        "\"localizedParameters\":{\"defaultLanguage\":\"en-US\",\"en-US\":{\"titleName\":\"" APP_NAME "\"}}}", TILE_PORT);

    if (write_sce_sys(TILE_DIR "/sce_sys", param, (size_t)length) != 0) return -1;
    if (write_in(TILE_DIR, "eboot.bin", g_eboot, sizeof g_eboot - 1) != 0) return -1;
    return apps_stage(TILE_DIR, TITLE);
}

static void remove_tree(const char *path, int depth)
{
    (void)depth;
    apps_remove_tree(path, 0);
}

/* ---- the bind -------------------------------------------------------------- */

static int bound(void)
{
    struct statfs fs;

    return statfs(MOUNT_POINT, &fs) == 0 && !strcmp(fs.f_mntonname, MOUNT_POINT);
}


static const char *bind_folder(void)
{
    const char *failure = NULL;

    if (apps_bind(TITLE, TILE_DIR, &failure) != 0) return failure ? failure : "nmount";
    if (access(MOUNT_POINT "/eboot.bin", F_OK) != 0) {
        apps_unbind(TITLE);
        return "bind_hides_eboot";
    }
    return NULL;
}

/* ---- Sony's installer ------------------------------------------------------ */

static void step(const char *what)
{
    crash_stage(what);
    say("tile: %s", what);
    checkpoint();
}

static int registered(void)
{
    return access(REGISTERED_MARK, F_OK) == 0;
}

static const char *register_title(void)
{
    uint32_t rc = 0;

    step("calling the installer");
    if (apps_install(TITLE, &rc) != 0) {
        say("tile: the installer returned %#x", (unsigned)rc);
        return rc ? "install_refused" : "no_install_api";
    }
    say("tile: the installer returned %#x", (unsigned)rc);
    checkpoint();
    return NULL;
}

static void *install_thread(void *unused)
{
    const char *failure;
    int again = registered();

    (void)unused;
    if (!g_elevated) {
        say("tile: skipped, this process has no rights for it");
        set_state("failed", "no_rights");
        return NULL;
    }
    if (bound() && again) {
        say("tile: already on the home screen");
        set_state("installed", "");
        return NULL;
    }
    say("tile: %s", again ? "binding again after a reboot" : "registering");
    set_state("working", "");
    step("writing its files");
    if (write_files() != 0) {
        say("tile: writing its files failed: errno %d", errno);
        set_state("failed", "files");
        return NULL;
    }
    step("binding the folder");
    failure = bind_folder();
    if (failure) {
        if (!again) {
            remove_tree(USER_APP, 0);
            remove_tree(APPMETA, 0);
        }
        say("tile: bind failed at %s: errno %d", failure, errno);
        set_state("failed", failure);
        return NULL;
    }
    if (!again) {
        step("finding the installer");
        failure = register_title();
    }
    if (failure) {
        unmount(MOUNT_POINT, MNT_FORCE);
        if (!again) {
            remove_tree(USER_APP, 0);
            remove_tree(APPMETA, 0);
        }
        say("tile: %s", failure);
        set_state("failed", failure);
        return NULL;
    }
    if (!again && write_file(REGISTERED_MARK, "1", 1) != 0) say("tile: the mark could not be written: errno %d", errno);
    crash_stage("after the icon");
    say("home-screen icon is in place");
    checkpoint();
    set_state("installed", "");
    return NULL;
}

void tile_install(void)
{
    pthread_attr_t attr;
    pthread_t thread;

    pthread_mutex_lock(&g_lock);
    if (!strcmp(g_state, "working")) {
        pthread_mutex_unlock(&g_lock);
        return;
    }
    snprintf(g_state, sizeof g_state, "working");
    pthread_mutex_unlock(&g_lock);
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, TILE_STACK);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&thread, &attr, install_thread, NULL) != 0) set_state("failed", "no_thread");
    pthread_attr_destroy(&attr);
}

void tile_resume(void)
{
    if (registered()) tile_install();
    else say("tile: not registered; the page's button adds it");
}

static int uninstall(void)
{
    uint32_t rc = 0;
    int result;

    step("calling uninstall");
    result = apps_uninstall(TITLE, &rc);
    if (result == -2) {
        say("tile: no uninstall function");
        return -1;
    }
    say("tile: uninstall returned %#x", (unsigned)rc);
    return result == 0 ? 0 : -1;
}

int tile_remove(void)
{
    int result;

    if (!g_elevated) {
        say("tile: remove skipped, this process has no rights for it");
        set_state("failed", "no_rights");
        return -1;
    }
    pthread_mutex_lock(&g_lock);
    if (!strcmp(g_state, "working")) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    snprintf(g_state, sizeof g_state, "working");
    g_error[0] = 0;
    pthread_mutex_unlock(&g_lock);
    say("tile: removing");
    checkpoint();
    if (bound() && unmount(MOUNT_POINT, 0) != 0 && unmount(MOUNT_POINT, MNT_FORCE) != 0) {
        say("tile: unbind failed: errno %d", errno);
        set_state("failed", "unbind");
        return -1;
    }
    /* Never accepted by Sony: only staged files are left to clear. */
    result = registered() ? uninstall() : 0;
    if (result != 0) {
        /* Its files stay: a working icon beats a grey one. */
        set_state("failed", "uninstall_refused");
        return -1;
    }
    remove_tree(APPMETA, 0);
    remove_tree(USER_APP, 0);
    remove_tree(TILE_DIR, 0);
    unlink(REGISTERED_MARK);
    say("home-screen icon removed");
    checkpoint();
    set_state("removed", "");
    return 0;
}
