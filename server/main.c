/*
 * nxmesh-server: room directory, NAT rendezvous and fallback relay.
 * One UDP port, one thread, no dependencies. Game-agnostic.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "nxm/server.h"
#include "livelog.h"

static int g_fd = -1;
static volatile sig_atomic_t g_stop;
static bool g_verbose;

static uint64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
}

static void log_line(void *user, const char *msg) { livelog_text(user, msg); }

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

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void usage(const char *argv0) {
    fprintf(stderr,
            "usage: %s [--port N] [--bind ADDR] [--status FILE] [--summary SECS] [--verbose]\n"
            "  --port N     UDP port to listen on (default %d)\n"
            "  --bind ADDR  IPv4 address to bind (default 0.0.0.0)\n"
            "  --status FILE  rewrite a client/room summary here every second, for\n"
            "                 `watch -n1 cat FILE` (default /dev/shm/nxmesh-status.txt;\n"
            "                 'none' turns it off)\n"
            "  --summary SECS put that summary in the log every SECS seconds while\n"
            "                 anyone is around (default 60; 0 turns it off)\n"
            "  --verbose    log a stats line every 10 s\n",
            argv0, 11453);
}

int main(int argc, char **argv) {
    int port = 11453;
    const char *bind_addr = "0.0.0.0";
    const char *status_path = "/dev/shm/nxmesh-status.txt";
    int summary_secs = 60;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--bind") && i + 1 < argc) bind_addr = argv[++i];
        else if (!strcmp(argv[i], "--verbose")) g_verbose = true;
        else if (!strcmp(argv[i], "--status") && i + 1 < argc) status_path = argv[++i];
        else if (!strcmp(argv[i], "--summary") && i + 1 < argc) summary_secs = atoi(argv[++i]);
        else { usage(argv[0]); return 2; }
    }
    if (port <= 0 || port > 65535) { usage(argv[0]); return 2; }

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
    nxm_server_init(srv, seed, do_send, log_line, NULL);
    livelog_cfg lcfg = {port, strcmp(status_path, "none") ? status_path : NULL, summary_secs};
    livelog_init(srv, &lcfg, now_us());
    nxm_server_set_event_fn(srv, livelog_event);

    char line[128];
    snprintf(line, sizeof(line), "nxmesh-server protocol v%d listening on %s:%d/udp", NXM_VERSION, bind_addr, port);
    log_line(NULL, line);

    uint8_t pkt[NXM_MAX_PACKET + 64];
    uint64_t last_tick = 0, last_stats = now_us();
    while (!g_stop) {
        struct pollfd pfd = {g_fd, POLLIN, 0};
        int rc = poll(&pfd, 1, 20);
        uint64_t now = now_us();
        if (rc > 0 && (pfd.revents & POLLIN)) {
            for (int burst = 0; burst < 256; burst++) {
                struct sockaddr_in from;
                socklen_t fl = sizeof(from);
                ssize_t len = recvfrom(g_fd, pkt, sizeof(pkt), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
                if (len < 0) break;
                nxm_addr a = {ntohl(from.sin_addr.s_addr), ntohs(from.sin_port)};
                livelog_packet(a, pkt, (size_t)len, now);
                nxm_server_on_packet(srv, a, pkt, (size_t)len, now);
            }
        }
        if (now - last_tick >= 20000) {
            nxm_server_tick(srv, now);
            livelog_tick(now);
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
    free(srv);
    close(g_fd);
    return 0;
}
