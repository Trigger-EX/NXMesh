/*
 * nxmesh-agent: a stand-in for a console's remote admin link, for the tests.
 *
 * Runs the same admin core as the sysmodule (core/src/admin.c) with a
 * directory standing in for the SD card. "Restarting the console" exits with
 * status 42, so a test can start it again and see what the next boot does.
 */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "nxm/admin.h"

static const char *g_root = ".";
static int g_fd = -1;
static unsigned g_drop_permille;
static uint64_t g_drop_rng = 0x1234567;

static uint64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
}

static bool drop(void) { return g_drop_permille && nxm_rand64(&g_drop_rng) % 1000 < g_drop_permille; }

static void full(char *out, size_t cap, const char *path) { snprintf(out, cap, "%s/%s", g_root, path); }

static int err_status(void) { return errno == ENOENT || errno == ENOTDIR ? NXM_ADM_E_NOENT : NXM_ADM_E_IO; }

static void mkparents(const char *full_path) {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", full_path);
    for (char *p = tmp + strlen(g_root) + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        mkdir(tmp, 0755);
        *p = '/';
    }
}

static int fs_stat(void *user, const char *path, bool *is_dir, uint64_t *size) {
    (void)user;
    char f[PATH_MAX];
    full(f, sizeof(f), path);
    struct stat st;
    if (stat(f, &st) != 0) return err_status();
    *is_dir = S_ISDIR(st.st_mode);
    *size = S_ISDIR(st.st_mode) ? 0 : (uint64_t)st.st_size;
    return NXM_ADM_OK;
}

static int fs_read(void *user, const char *path, uint64_t offset, uint8_t *buf, size_t len, size_t *got) {
    (void)user;
    char f[PATH_MAX];
    full(f, sizeof(f), path);
    int fd = open(f, O_RDONLY);
    if (fd < 0) return err_status();
    ssize_t n = pread(fd, buf, len, (off_t)offset);
    close(fd);
    if (n < 0) return NXM_ADM_E_IO;
    *got = (size_t)n;
    return NXM_ADM_OK;
}

static int fs_write(void *user, const char *path, uint64_t offset, const uint8_t *buf, size_t len) {
    (void)user;
    char f[PATH_MAX];
    full(f, sizeof(f), path);
    int fd = open(f, O_WRONLY);
    if (fd < 0) return err_status();
    ssize_t n = pwrite(fd, buf, len, (off_t)offset);
    close(fd);
    return n == (ssize_t)len ? NXM_ADM_OK : NXM_ADM_E_IO;
}

static int fs_create(void *user, const char *path) {
    (void)user;
    char f[PATH_MAX];
    full(f, sizeof(f), path);
    mkparents(f);
    int fd = open(f, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return err_status();
    close(fd);
    return NXM_ADM_OK;
}

static int fs_remove(void *user, const char *path) {
    (void)user;
    char f[PATH_MAX];
    full(f, sizeof(f), path);
    return unlink(f) == 0 ? NXM_ADM_OK : err_status();
}

static int fs_rename(void *user, const char *from, const char *to) {
    (void)user;
    char a[PATH_MAX], b[PATH_MAX];
    full(a, sizeof(a), from);
    full(b, sizeof(b), to);
    struct stat st;
    if (stat(b, &st) == 0) return NXM_ADM_E_IO; /* like FAT on the console */
    mkparents(b);
    return rename(a, b) == 0 ? NXM_ADM_OK : err_status();
}

static int fs_list(void *user, const char *path, uint32_t index, char *name, size_t name_cap, bool *is_dir,
                   uint64_t *size) {
    (void)user;
    char f[PATH_MAX];
    full(f, sizeof(f), path);
    DIR *d = opendir(f);
    if (!d) return err_status();
    uint32_t i = 0;
    struct dirent *e;
    int rc = NXM_ADM_E_NOENT;
    /* sorted order is not needed, but readdir order must be stable: it is
     * for an unchanged directory */
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (i++ != index) continue;
        snprintf(name, name_cap, "%s", e->d_name);
        char p[PATH_MAX + 260];
        snprintf(p, sizeof(p), "%s/%s", f, e->d_name);
        struct stat st;
        if (stat(p, &st) != 0) { rc = NXM_ADM_E_IO; break; }
        *is_dir = S_ISDIR(st.st_mode);
        *size = S_ISDIR(st.st_mode) ? 0 : (uint64_t)st.st_size;
        rc = NXM_ADM_OK;
        break;
    }
    closedir(d);
    return rc;
}

static void cb_send(void *user, nxm_addr to, const uint8_t *data, size_t len) {
    (void)user;
    if (drop()) return;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(to.ip);
    sa.sin_port = htons(to.port);
    sendto(g_fd, data, len, 0, (struct sockaddr *)&sa, sizeof(sa));
}

static void cb_random(void *user, uint8_t *out, size_t len) {
    (void)user;
    while (len) {
        ssize_t r = getrandom(out, len, 0);
        if (r <= 0) continue;
        out += r;
        len -= (size_t)r;
    }
}

static void cb_tai64n(void *user, uint8_t out[12]) {
    (void)user;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t sec = 0x400000000000000aull + (uint64_t)ts.tv_sec;
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(sec >> (56 - 8 * i));
    for (int i = 0; i < 4; i++) out[8 + i] = (uint8_t)((uint32_t)ts.tv_nsec >> (24 - 8 * i));
}

/* a test says "a game is running" by creating this file */
static bool cb_in_game(void *user) {
    (void)user;
    char f[PATH_MAX];
    full(f, sizeof(f), ".in_game");
    return access(f, F_OK) == 0;
}

static void cb_reboot(void *user) {
    (void)user;
    fprintf(stderr, "[agent] REBOOT\n");
    exit(42);
}

static void cb_log(void *user, const char *msg) {
    (void)user;
    fprintf(stderr, "[agent] %s\n", msg);
}

static void usage(void) {
    fprintf(stderr,
            "usage: nxmesh-agent --server HOST:PORT --server-key KEY --root DIR [--name NAME] [--version V]\n"
            "                    [--drop PERMILLE] [--duration SEC] [--offline] [--no-remote-admin]\n"
            "                    [--net-file PATH] [--keepalive MS] [--silent MS] [--retry-max MS]\n"
            "  --offline          do the boot check, then exit 0 (a start that never reaches the server)\n"
            "  --no-remote-admin  like remote_admin = no: the link is up, only INFO is answered\n"
            "  --net-file PATH    the network is up only while PATH exists (pause / resume)\n"
            "  --keepalive, --silent, --retry-max  shorten the link's timers for tests\n");
}

int main(int argc, char **argv) {
    const char *server = NULL, *key = NULL;
    nxm_adm_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    strcpy(cfg.name, "agent");
    strcpy(cfg.version, "test");
    double duration = 0;
    bool offline = false;
    const char *net_file = NULL;
    cfg.allow_ops = true;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--server") && i + 1 < argc) server = argv[++i];
        else if (!strcmp(argv[i], "--server-key") && i + 1 < argc) key = argv[++i];
        else if (!strcmp(argv[i], "--root") && i + 1 < argc) g_root = argv[++i];
        else if (!strcmp(argv[i], "--name") && i + 1 < argc) snprintf(cfg.name, sizeof(cfg.name), "%s", argv[++i]);
        else if (!strcmp(argv[i], "--version") && i + 1 < argc) snprintf(cfg.version, sizeof(cfg.version), "%s", argv[++i]);
        else if (!strcmp(argv[i], "--drop") && i + 1 < argc) g_drop_permille = (unsigned)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--duration") && i + 1 < argc) duration = atof(argv[++i]);
        else if (!strcmp(argv[i], "--offline")) offline = true;
        else if (!strcmp(argv[i], "--no-remote-admin")) cfg.allow_ops = false;
        else if (!strcmp(argv[i], "--net-file") && i + 1 < argc) net_file = argv[++i];
        else if (!strcmp(argv[i], "--keepalive") && i + 1 < argc) cfg.keepalive_us = (uint64_t)atoi(argv[++i]) * 1000ull;
        else if (!strcmp(argv[i], "--silent") && i + 1 < argc) cfg.silent_us = (uint64_t)atoi(argv[++i]) * 1000ull;
        else if (!strcmp(argv[i], "--retry-max") && i + 1 < argc) cfg.retry_max_us = (uint64_t)atoi(argv[++i]) * 1000ull;
        else { usage(); return 2; }
    }
    if (!server || !key) { usage(); return 2; }
    if (nxm_ns_key_from_base64(cfg.server_key, key) != 0) { fprintf(stderr, "bad --server-key\n"); return 2; }
    char host[128];
    snprintf(host, sizeof(host), "%s", server);
    char *colon = strrchr(host, ':');
    if (!colon) { usage(); return 2; }
    *colon = 0;
    struct in_addr ia;
    if (!inet_aton(host, &ia)) { fprintf(stderr, "--server needs an IPv4 address\n"); return 2; }
    nxm_addr srv = {ntohl(ia.s_addr), (uint16_t)atoi(colon + 1)};

    nxm_adm_cbs cb;
    memset(&cb, 0, sizeof(cb));
    cb.send = cb_send;
    cb.random = cb_random;
    cb.tai64n = cb_tai64n;
    cb.in_game = cb_in_game;
    cb.reboot = cb_reboot;
    cb.log = cb_log;
    nxm_adm_fs fs = {NULL, fs_stat, fs_read, fs_write, fs_create, fs_remove, fs_rename, fs_list};
    cb.fs = fs;

    /* exactly what the sysmodule does first thing at boot */
    if (nxm_admin_boot_check(&cb.fs, cb_log, NULL)) {
        fprintf(stderr, "[agent] REBOOT (rolled back)\n");
        return 43;
    }
    if (offline) return 0;

    g_fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    if (g_fd < 0 || bind(g_fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { perror("socket"); return 1; }

    static nxm_admin adm;
    cfg.seed = now_us();
    nxm_admin_init(&adm, &cfg, &cb);
    uint64_t start = now_us();
    bool net_up = !net_file || access(net_file, F_OK) == 0;
    if (net_up) nxm_admin_start(&adm, srv, start);
    else nxm_admin_pause(&adm, start);
    uint8_t buf[NXM_NS_MAX_WIRE + 64];
    for (;;) {
        struct pollfd pfd = {g_fd, POLLIN, 0};
        /* sleep until the link's next timer, like the sysmodule; the net file
         * is checked at least every 100 ms */
        uint64_t wait = nxm_admin_next_us(&adm, now_us(), net_file ? 100000ull : 1000000ull);
        int rc = poll(&pfd, 1, (int)((wait + 999) / 1000));
        uint64_t now = now_us();
        if (net_file) {
            bool up = access(net_file, F_OK) == 0;
            if (up && !net_up) nxm_admin_start(&adm, srv, now);
            else if (!up && net_up) nxm_admin_pause(&adm, now);
            net_up = up;
        }
        if (rc > 0 && (pfd.revents & POLLIN)) {
            for (;;) {
                struct sockaddr_in from;
                socklen_t fl = sizeof(from);
                ssize_t len = recvfrom(g_fd, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
                if (len < 0) break;
                if (drop() || !net_up) continue;
                nxm_addr a = {ntohl(from.sin_addr.s_addr), ntohs(from.sin_port)};
                nxm_admin_on_packet(&adm, a, buf, (size_t)len, now);
            }
        }
        nxm_admin_tick(&adm, now);
        if (duration > 0 && now - start > (uint64_t)(duration * 1e6)) break;
    }
    return 0;
}
