/*
 * nxmesh-server: room directory, NAT rendezvous and fallback relay.
 * One UDP port, one thread, no dependencies. Game-agnostic.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "admin_sock.h"
#include "nxm/server.h"

static int g_fd = -1;
static volatile sig_atomic_t g_stop;
static bool g_verbose;

static uint64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
}

static void log_line(void *user, const char *msg) {
    (void)user;
    time_t t = time(NULL);
    struct tm tm;
    gmtime_r(&t, &tm);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tm);
    printf("%s %s\n", ts, msg);
    fflush(stdout);
}

static void do_send(void *user, nxm_addr to, const uint8_t *data, size_t len) {
    (void)user;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(to.ip);
    sa.sin_port = htons(to.port);
    if (sendto(g_fd, data, len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        static unsigned long fails;
        /* log the first few and then every 1000th, so a bad path is visible */
        if (fails++ < 5 || fails % 1000 == 0)
            fprintf(stderr, "sendto %u.%u.%u.%u:%u len %zu failed: %s (%lu so far)\n", to.ip >> 24, (to.ip >> 16) & 255,
                    (to.ip >> 8) & 255, to.ip & 255, to.port, len, strerror(errno), fails);
    }
}

static void rand_bytes(void *user, uint8_t *out, size_t len) {
    (void)user;
    while (len) {
        ssize_t r = getrandom(out, len, 0);
        if (r <= 0) continue;
        out += r;
        len -= (size_t)r;
    }
}

static void tai64n(void *user, uint8_t out[12]) {
    (void)user;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t sec = 0x400000000000000aull + (uint64_t)ts.tv_sec;
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(sec >> (56 - 8 * i));
    for (int i = 0; i < 4; i++) out[8 + i] = (uint8_t)((uint32_t)ts.tv_nsec >> (24 - 8 * i));
}

/* `name` next to the binary (server.key, admin.sock), unless an option says otherwise */
static void default_path(char *out, size_t size, const char *name) {
    char exe[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n > 0) {
        exe[n] = 0;
        char *slash = strrchr(exe, '/');
        if (slash && (size_t)(slash - exe) + 1 + strlen(name) + 1 <= size) {
            snprintf(out, size, "%.*s/%s", (int)(slash - exe), exe, name);
            return;
        }
    }
    snprintf(out, size, "%s", name);
}

/* Load the private key, or make one. 0 on success. */
static int load_or_create_key(const char *path, uint8_t key[32], bool *created) {
    *created = false;
    FILE *f = fopen(path, "r");
    if (f) {
        char text[128] = {0};
        size_t n = fread(text, 1, sizeof(text) - 1, f);
        fclose(f);
        while (n && (text[n - 1] == '\n' || text[n - 1] == '\r' || text[n - 1] == ' ')) text[--n] = 0;
        if (nxm_ns_key_from_base64(key, text) != 0) {
            fprintf(stderr, "%s: not a key (expected 44 characters of base64)\n", path);
            return -1;
        }
        struct stat st;
        if (stat(path, &st) == 0 && (st.st_mode & 077))
            fprintf(stderr, "warning: %s is readable by other users; chmod 600 it\n", path);
        return 0;
    }
    if (errno != ENOENT) { perror(path); return -1; }
    rand_bytes(NULL, key, 32);
    nxm_ns_clamp(key);
    char b64[45];
    nxm_ns_key_to_base64(b64, key);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) { perror(path); return -1; }
    size_t len = strlen(b64);
    b64[len] = '\n';
    bool ok = write(fd, b64, len + 1) == (ssize_t)(len + 1);
    memset(b64, 0, sizeof(b64));
    if (close(fd) != 0 || !ok) { perror(path); return -1; }
    *created = true;
    return 0;
}

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void usage(const char *argv0) {
    fprintf(stderr,
            "usage: %s [--port N] [--bind ADDR] [--key FILE] [--print-key] [--admin-socket PATH] [--verbose]\n"
            "  --port N     UDP port to listen on (default %d)\n"
            "  --bind ADDR  IPv4 address to bind (default 0.0.0.0)\n"
            "  --key FILE   private key file (default: server.key next to this program;\n"
            "               created on first start). Keep it private and keep it: players\n"
            "               pin the public key, so a new file means new configs for all.\n"
            "  --print-key  print the public key players need, then exit\n"
            "  --admin-socket PATH  where tools/nxmesh-admin connects (default: admin.sock\n"
            "               next to this program; 'none' turns it off)\n"
            "  --verbose    log a stats line every 10 s\n",
            argv0, 11453);
}

int main(int argc, char **argv) {
    int port = 11453;
    const char *bind_addr = "0.0.0.0";
    char key_path[PATH_MAX], adm_path[PATH_MAX];
    default_path(key_path, sizeof(key_path), "server.key");
    default_path(adm_path, sizeof(adm_path), "admin.sock");
    bool print_key = false;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--key") && i + 1 < argc) snprintf(key_path, sizeof(key_path), "%s", argv[++i]);
        else if (!strcmp(argv[i], "--print-key")) print_key = true;
        else if (!strcmp(argv[i], "--admin-socket") && i + 1 < argc) snprintf(adm_path, sizeof(adm_path), "%s", argv[++i]);
        else if (!strcmp(argv[i], "--bind") && i + 1 < argc) bind_addr = argv[++i];
        else if (!strcmp(argv[i], "--verbose")) g_verbose = true;
        else { usage(argv[0]); return 2; }
    }
    if (port <= 0 || port > 65535) { usage(argv[0]); return 2; }

    uint8_t priv[32], pub[32];
    bool created;
    if (load_or_create_key(key_path, priv, &created) != 0) return 1;
    nxm_ns_pubkey(pub, priv);
    char pub64[45];
    nxm_ns_key_to_base64(pub64, pub);
    if (print_key) {
        printf("%s\n", pub64);
        return 0;
    }

    g_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_fd < 0) { perror("socket"); return 1; }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, bind_addr, &sa.sin_addr) != 1) { fprintf(stderr, "bad --bind address\n"); return 2; }
    int buf = 1 << 20;
    setsockopt(g_fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
    setsockopt(g_fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
    int tos = 0xB8;
    setsockopt(g_fd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
#ifdef IP_MTU_DISCOVER
    /* Relayed game frames run up to ~1490 bytes. With path MTU discovery on,
     * Linux sets DF and silently drops anything over a smaller cached path MTU
     * (a VPN, PPPoE or a second router on the way), which broke joining: the
     * big join packets vanished while small ones got through. Let the kernel
     * fragment instead. */
    int pmtu = IP_PMTUDISC_DONT;
    setsockopt(g_fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof(pmtu));
#endif
    if (bind(g_fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { perror("bind"); return 1; }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    nxm_server *srv = malloc(sizeof(*srv));
    if (!srv) return 1;
    uint64_t seed = now_us() ^ ((uint64_t)getpid() << 32) ^ (uint64_t)time(NULL);
    FILE *ur = fopen("/dev/urandom", "rb");
    if (ur) {
        uint64_t r = 0;
        if (fread(&r, sizeof(r), 1, ur) == 1) seed ^= r;
        fclose(ur);
    }
    nxm_srv_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.private_key, priv, 32);
    memset(priv, 0, sizeof(priv));
    cfg.seed = seed;
    cfg.send = do_send;
    cfg.log = log_line;
    cfg.adm_resp = adm_sock_on_resp;
    cfg.random = rand_bytes;
    cfg.tai64n = tai64n;
    nxm_server_init(srv, &cfg);
    memset(cfg.private_key, 0, 32);

    char line[PATH_MAX + 128];
    if (created) {
        snprintf(line, sizeof(line), "created a new server key in %s", key_path);
        log_line(NULL, line);
    }
    snprintf(line, sizeof(line), "nxmesh-server protocol v%d listening on %s:%d/udp", NXM_VERSION, bind_addr, port);
    log_line(NULL, line);
    snprintf(line, sizeof(line), "server_key = %s   (players put this line in config/nxmesh/config.ini)", pub64);
    log_line(NULL, line);
    if (strcmp(adm_path, "none") != 0 && adm_sock_open(adm_path) == 0) {
        snprintf(line, sizeof(line), "admin socket %s (tools/nxmesh-admin)", adm_path);
        log_line(NULL, line);
    }

    uint8_t pkt[NXM_MAX_PACKET + 64];
    uint64_t last_tick = 0, last_stats = now_us();
    while (!g_stop) {
        struct pollfd pfds[1 + ADM_SOCK_MAX_FDS];
        pfds[0].fd = g_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        int n_adm = adm_sock_pollfds(pfds + 1);
        /* No clients: nothing to time out, sleep until a packet (or the admin
         * tool) arrives. Only admin links (consoles at the HOME menu): a 1 s
         * tick is plenty. A game session or an admin request in flight: the
         * usual 20 ms. A packet wakes us at once in every case. */
        uint64_t hint = nxm_server_poll_hint_us(srv);
        if (adm_sock_busy() && (hint == 0 || hint > NXM_SRV_TICK_US)) hint = NXM_SRV_TICK_US;
        int timeout_ms = -1;
        if (hint) {
            uint64_t since = now_us() - last_tick;
            timeout_ms = since >= hint ? 0 : (int)((hint - since + 999) / 1000ull);
        }
        int rc = poll(pfds, (nfds_t)(1 + n_adm), timeout_ms);
        uint64_t now = now_us();
        if (rc > 0) adm_sock_handle(srv, pfds + 1, n_adm, now);
        if (rc > 0 && (pfds[0].revents & POLLIN)) {
            for (int burst = 0; burst < 256; burst++) {
                struct sockaddr_in from;
                socklen_t fl = sizeof(from);
                ssize_t len = recvfrom(g_fd, pkt, sizeof(pkt), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
                if (len < 0) break;
                nxm_addr a = {ntohl(from.sin_addr.s_addr), ntohs(from.sin_port)};
                nxm_server_on_packet(srv, a, pkt, (size_t)len, now);
            }
        }
        if (hint && now - last_tick >= hint) {
            nxm_server_tick(srv, now);
            adm_sock_tick(srv, now);
            last_tick = now;
        }
        if (g_verbose && now - last_stats >= 10000000ull) {
            last_stats = now;
            snprintf(line, sizeof(line), "stats: %u clients, %u rooms, %llu pkts in (%llu bad), %llu relayed (%llu bytes)",
                     srv->stats.clients, srv->stats.rooms, (unsigned long long)srv->stats.packets_in,
                     (unsigned long long)srv->stats.packets_bad, (unsigned long long)srv->stats.relayed_packets,
                     (unsigned long long)srv->stats.relayed_bytes);
            log_line(NULL, line);
        }
    }
    log_line(NULL, "shutting down");
    adm_sock_close();
    free(srv);
    close(g_fd);
    return 0;
}
