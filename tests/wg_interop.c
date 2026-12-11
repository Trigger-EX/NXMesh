/* Interop check: the nxmesh session engine against a real WireGuard
 * (wireguard-go or the kernel), in plain-WireGuard transport mode.
 *
 *   wg_interop initiate PRIV HUBPUB HUBHOST:PORT OURVIP HUBVIP ECHOPORT
 *       we start the handshake, send 20 UDP datagrams to HUBVIP:ECHOPORT
 *       and count the echoes
 *   wg_interop respond PRIV HUBPUB HUBHOST:PORT OURVIP LISTENPORT SECONDS
 *       we wait for the hub to start the handshake and echo every UDP
 *       datagram that arrives for OURVIP
 * Prints one JSON line. Used by tests/wg_interop_test.py. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "nxm/noise.h"

static int g_fd;
static struct sockaddr_in g_hub;
static nxm_ns g_ns;
static nxm_ns_peer g_peer[1];
static uint8_t g_hub_pub[32];

static uint64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000;
}

static void cb_send(void *u, int peer, const nxm_addr *to, const uint8_t *d, size_t n, bool hs) {
    (void)u; (void)peer; (void)hs;
    struct sockaddr_in sa = g_hub;
    if (to) {
        sa.sin_addr.s_addr = htonl(to->ip);
        sa.sin_port = htons(to->port);
    }
    sendto(g_fd, d, n, 0, (struct sockaddr *)&sa, sizeof(sa));
}
static int cb_lookup(void *u, const uint8_t pub[32], nxm_addr from, bool create) {
    (void)u; (void)from; (void)create;
    return memcmp(pub, g_hub_pub, 32) == 0 ? 0 : -1;
}
static void cb_random(void *u, uint8_t *o, size_t n) {
    (void)u;
    while (n) {
        ssize_t r = getrandom(o, n, 0);
        if (r > 0) { o += r; n -= (size_t)r; }
    }
}
static void cb_tai(void *u, uint8_t o[12]) {
    (void)u;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t s = 0x400000000000000aull + (uint64_t)ts.tv_sec;
    for (int i = 0; i < 8; i++) o[i] = (uint8_t)(s >> (56 - 8 * i));
    for (int i = 0; i < 4; i++) o[8 + i] = (uint8_t)((uint32_t)ts.tv_nsec >> (24 - 8 * i));
}

static uint32_t ip_of(const char *s) {
    struct in_addr a;
    if (!inet_aton(s, &a)) { fprintf(stderr, "bad ip %s\n", s); exit(2); }
    return ntohl(a.s_addr);
}

static size_t build_udp(uint8_t *p, uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport, const uint8_t *d,
                        size_t n) {
    size_t tot = 28 + n;
    memset(p, 0, 28);
    p[0] = 0x45; p[2] = (uint8_t)(tot >> 8); p[3] = (uint8_t)tot; p[6] = 0x40; p[8] = 64; p[9] = 17;
    for (int i = 0; i < 4; i++) { p[12 + i] = (uint8_t)(src >> (24 - 8 * i)); p[16 + i] = (uint8_t)(dst >> (24 - 8 * i)); }
    uint32_t sum = 0;
    for (int i = 0; i < 20; i += 2) sum += (uint32_t)(p[i] << 8 | p[i + 1]);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    p[10] = (uint8_t)(~sum >> 8); p[11] = (uint8_t)~sum;
    p[20] = (uint8_t)(sport >> 8); p[21] = (uint8_t)sport; p[22] = (uint8_t)(dport >> 8); p[23] = (uint8_t)dport;
    p[24] = (uint8_t)((8 + n) >> 8); p[25] = (uint8_t)(8 + n);
    memcpy(p + 28, d, n);
    return tot;
}

int main(int argc, char **argv) {
    if (argc < 8) { fprintf(stderr, "usage: see source\n"); return 2; }
    bool initiate = !strcmp(argv[1], "initiate");
    uint8_t priv[32];
    if (nxm_ns_key_from_base64(priv, argv[2]) || nxm_ns_key_from_base64(g_hub_pub, argv[3])) {
        fprintf(stderr, "bad key\n");
        return 2;
    }
    char host[64];
    snprintf(host, sizeof(host), "%s", argv[4]);
    char *colon = strchr(host, ':');
    if (!colon) return 2;
    *colon = 0;
    memset(&g_hub, 0, sizeof(g_hub));
    g_hub.sin_family = AF_INET;
    g_hub.sin_addr.s_addr = htonl(ip_of(host));
    g_hub.sin_port = htons((uint16_t)atoi(colon + 1));
    uint32_t our_vip = ip_of(argv[5]);

    g_fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in me;
    memset(&me, 0, sizeof(me));
    me.sin_family = AF_INET;
    if (!initiate) me.sin_port = htons((uint16_t)atoi(argv[6]));
    if (bind(g_fd, (struct sockaddr *)&me, sizeof(me)) != 0) { perror("bind"); return 1; }

    nxm_ns_cbs cb = {NULL, cb_send, cb_lookup, cb_random, cb_tai};
    nxm_ns_init(&g_ns, priv, g_peer, 1, &cb);
    g_ns.raw = true;
    nxm_ns_peer_set(&g_ns, 0, g_hub_pub);

    uint32_t hub_vip = initiate ? ip_of(argv[6]) : 0;
    uint16_t echo_port = initiate ? (uint16_t)atoi(argv[7]) : 0;
    uint64_t deadline = now_us() + (initiate ? 8000000ull : (uint64_t)atoi(argv[7]) * 1000000ull);
    int sent = 0, echoed = 0, served = 0;
    uint64_t next_send = now_us();
    uint8_t buf[2048];
    while (now_us() < deadline) {
        uint64_t now = now_us();
        if (initiate && sent < 20 && now >= next_send) {
            uint8_t pkt[128], msg[16];
            int n = snprintf((char *)msg, sizeof(msg), "ping%02d", sent);
            size_t len = build_udp(pkt, our_vip, hub_vip, 40000, echo_port, msg, (size_t)n);
            nxm_ns_send(&g_ns, 0, pkt, len, NULL, true, now);
            sent++;
            next_send = now + 50000;
        }
        struct pollfd pfd = {g_fd, POLLIN, 0};
        if (poll(&pfd, 1, 10) > 0) {
            struct sockaddr_in from;
            socklen_t fl = sizeof(from);
            ssize_t n = recvfrom(g_fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
            if (n > 0) {
                nxm_addr fa = {ntohl(from.sin_addr.s_addr), ntohs(from.sin_port)};
                const uint8_t *pl;
                size_t pn;
                bool was;
                int peer = nxm_ns_recv(&g_ns, fa, buf, (size_t)n, now_us(), &pl, &pn, &was);
                if (peer == 0 && pl && pn >= 28 && pl[9] == 17) {
                    size_t tot = (size_t)(pl[2] << 8 | pl[3]);
                    if (tot > pn || tot < 28) continue;
                    uint32_t src = (uint32_t)pl[12] << 24 | (uint32_t)pl[13] << 16 | (uint32_t)pl[14] << 8 | pl[15];
                    uint16_t sport = (uint16_t)(pl[20] << 8 | pl[21]), dport = (uint16_t)(pl[22] << 8 | pl[23]);
                    if (initiate) {
                        if (tot - 28 == 6 && !memcmp(pl + 28, "ping", 4)) echoed++;
                    } else {
                        uint8_t out[2048];
                        size_t len = build_udp(out, our_vip, src, dport, sport, pl + 28, tot - 28);
                        nxm_ns_send(&g_ns, 0, out, len, NULL, true, now_us());
                        served++;
                    }
                }
            }
        }
        nxm_ns_tick(&g_ns, now_us());
        if (initiate && echoed == 20) break;
    }
    printf("{\"mode\": \"%s\", \"sent\": %d, \"echoed\": %d, \"served\": %d, \"handshakes_init\": %llu, "
           "\"handshakes_resp\": %llu, \"done\": %llu, \"bad_auth\": %llu, \"bad_mac\": %llu}\n",
           argv[1], sent, echoed, served, (unsigned long long)g_ns.stats.handshakes_init,
           (unsigned long long)g_ns.stats.handshakes_resp, (unsigned long long)g_ns.stats.handshakes_done,
           (unsigned long long)g_ns.stats.rx_bad_auth, (unsigned long long)g_ns.stats.rx_bad_mac);
    return initiate ? (echoed == 20 ? 0 : 1) : (served > 0 ? 0 : 1);
}
