/*
 * nxmesh-peer: a stand-in for "a Switch running a local-wireless game".
 *
 * It runs the exact node runtime the sysmodule uses and plays the part of the
 * game with ordinary UDP sockets, applying the same address translation the
 * console's socket interposer applies. Used by the end-to-end tests, and handy
 * for checking from a PC that a server is reachable and whether two networks
 * can hole-punch before trying it on consoles.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include "nxm_config.h"
#include "nxm_node.h"

static uint16_t GAME_PORT = 30000; /* --game-port: 12345 to reach SSBU's socket */
#define LCID 0x01006A800016E000ull /* Super Smash Bros. Ultimate */

static nxm_node g_node;
static volatile int g_stop;
static bool g_quiet;

static void log_cb(void *user, const char *msg) {
    (void)user;
    if (!g_quiet) fprintf(stderr, "[node] %s\n", msg);
}

static void *pump(void *arg) {
    (void)arg;
    while (!g_stop) nxm_node_poll(&g_node, 4);
    return NULL;
}

static void usage(void) {
    fprintf(stderr,
            "usage: nxmesh-peer --server HOST[:PORT] (host|join) [options]\n"
            "  --lobby NAME        lobby code (default: public)\n"
            "  --name NAME         player name\n"
            "  --duration SEC      how long to exchange traffic (default 10)\n"
            "  --local-ip IP       loopback address the fake game lives on (default 127.0.0.1)\n"
            "  --redundancy N      0-3, default auto\n"
            "  --force-relay       never use direct paths\n"
            "  --drop PERMILLE     drop this share of tunnel packets (testing)\n"
            "  --players N         host: wait for this many nodes before starting (default 2)\n"
            "  --game-port N       UDP port of the fake game on every node (default 30000; SSBU uses 12345)\n"
            "  --quiet             only print the final JSON summary\n"
            "WireGuard prototype (all four of key, hub-key, endpoint, address turn it on):\n"
            "  --wg-key B64        our private key (wg genkey)\n"
            "  --wg-hub-key B64    the hub's public key\n"
            "  --wg-endpoint H:P   the hub's UDP endpoint\n"
            "  --wg-address A/N    our VPN address and network, e.g. 10.77.0.2/24\n"
            "  --wg-keepalive SEC  persistent keepalive (default 25, 0 = off)\n");
}

int main(int argc, char **argv) {
    nxm_node_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.redundancy = NXM_REDUNDANCY_AUTO;
    cfg.local_ip = 0x7F000001u;
    cfg.log = log_cb;
    strcpy(cfg.lobby, "public");
    const char *mode = NULL, *name = "peer";
    int duration = 10, players = 2;
    bool wg_seen = false;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        const char *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(a, "host") || !strcmp(a, "join")) mode = a;
        else if (!strcmp(a, "--server") && v) {
            strncpy(cfg.server_host, v, sizeof(cfg.server_host) - 1);
            char *colon = strrchr(cfg.server_host, ':');
            if (colon) { *colon = 0; cfg.server_port = (uint16_t)atoi(colon + 1); }
            i++;
        } else if (!strcmp(a, "--lobby") && v) { strncpy(cfg.lobby, v, NXM_LOBBY_SIZE - 1); i++; }
        else if (!strcmp(a, "--name") && v) { name = v; i++; }
        else if (!strcmp(a, "--duration") && v) { duration = atoi(v); i++; }
        else if (!strcmp(a, "--players") && v) { players = atoi(v); i++; }
        else if (!strcmp(a, "--game-port") && v) { GAME_PORT = (uint16_t)atoi(v); i++; }
        else if (!strcmp(a, "--local-ip") && v) {
            struct in_addr ia;
            if (!inet_aton(v, &ia)) { usage(); return 2; }
            cfg.local_ip = ntohl(ia.s_addr);
            i++;
        } else if (!strcmp(a, "--redundancy") && v) { cfg.redundancy = (uint8_t)atoi(v); i++; }
        else if (!strcmp(a, "--drop") && v) { cfg.test_drop_permille = (uint16_t)atoi(v); i++; }
        else if (!strcmp(a, "--force-relay")) cfg.force_relay = true;
        else if (!strcmp(a, "--quiet")) g_quiet = true;
        else if (!strncmp(a, "--wg-", 5) && v) {
            /* reuse the config file parser for the WireGuard keys */
            char line[256];
            snprintf(line, sizeof(line), "wg_%s=%s\n", !strcmp(a + 5, "key") ? "private_key"
                                                        : !strcmp(a + 5, "hub-key") ? "hub_public_key" : a + 5, v);
            nxm_user_cfg uc;
            nxm_config_defaults(&uc);
            uc.node.wg = cfg.wg;
            memcpy(uc.node.wg_endpoint_host, cfg.wg_endpoint_host, sizeof(cfg.wg_endpoint_host));
            uc.node.wg_endpoint_port = cfg.wg_endpoint_port;
            if (!wg_seen) uc.node.wg.persistent_keepalive_s = 25;
            nxm_config_parse(&uc, line, strlen(line));
            cfg.wg = uc.node.wg;
            memcpy(cfg.wg_endpoint_host, uc.node.wg_endpoint_host, sizeof(cfg.wg_endpoint_host));
            cfg.wg_endpoint_port = uc.node.wg_endpoint_port;
            cfg.wg_enabled = uc.node.wg_enabled;
            wg_seen = true;
            i++;
        }
        else { usage(); return 2; }
    }
    if (!mode || !cfg.server_host[0]) { usage(); return 2; }

    if (nxm_node_init(&g_node, &cfg) != 0) { perror("node init"); return 1; }
    pthread_t th;
    pthread_create(&th, NULL, pump, NULL);

    int rc = nxm_node_wait_online(&g_node, 5000);
    if (rc) { fprintf(stderr, "could not reach the server (status %d)\n", rc); return 1; }
    nxm_stats st;
    nxm_node_stats(&g_node, &st);
    if (!g_quiet)
        fprintf(stderr, "online; server sees us as %u.%u.%u.%u:%u\n", st.public_addr.ip >> 24, (st.public_addr.ip >> 16) & 255,
                (st.public_addr.ip >> 8) & 255, st.public_addr.ip & 255, st.public_addr.port);

    if (!strcmp(mode, "host")) {
        uint8_t ni[NXM_NETINFO_SIZE];
        memset(ni, 0, sizeof(ni));
        uint64_t lcid = LCID;
        memcpy(ni + NXM_NI_LCID, &lcid, 8);
        uint64_t sid = nxm_now_us() * 2654435761u + (uint64_t)getpid();
        memcpy(ni + NXM_NI_SESSION_ID, &sid, 8);
        ni[NXM_NI_NETWORK_TYPE] = 2;
        ni[NXM_NI_NODE_COUNT_MAX] = 8;
        strncpy((char *)ni + NXM_NI_NODES + NXM_NODE_USERNAME, name, NXM_USERNAME_SIZE - 1);
        rc = nxm_node_create(&g_node, ni);
        if (rc) { fprintf(stderr, "create failed (status %d)\n", rc); return 1; }
    } else {
        uint8_t filter[NXM_SCANFILTER_SIZE];
        memset(filter, 0, sizeof(filter));
        uint64_t lcid = LCID;
        memcpy(filter + NXM_SF_LCID, &lcid, 8);
        nxm_put32(filter + NXM_SF_FLAG, NXM_SFF_LCID);
        static uint8_t rooms[NXM_CLI_MAX_SCAN][NXM_NETINFO_SIZE];
        int count = 0;
        for (int attempt = 0; attempt < 50 && count == 0; attempt++) {
            rc = nxm_node_scan(&g_node, filter, rooms, NXM_CLI_MAX_SCAN, &count);
            if (rc) { fprintf(stderr, "scan failed (status %d)\n", rc); return 1; }
            if (!count) nxm_sleep_ms(100);
        }
        if (!count) { fprintf(stderr, "no rooms found in lobby '%s'\n", cfg.lobby); return 1; }
        rc = nxm_node_join(&g_node, rooms[0] + NXM_NI_SESSION_ID, 1, name);
        if (rc) { fprintf(stderr, "join failed (status %d)\n", rc); return 1; }
    }

    uint8_t ni[NXM_NETINFO_SIZE];
    int my_slot = -1;
    for (int i = 0; i < 2000; i++) {
        if (nxm_node_room(&g_node, ni, &my_slot) && ni[NXM_NI_NODE_COUNT] >= players) break;
        nxm_sleep_ms(10);
    }
    if (!nxm_node_room(&g_node, ni, &my_slot) || ni[NXM_NI_NODE_COUNT] < players) {
        fprintf(stderr, "room never reached %d players\n", players);
        return 1;
    }
    if (!g_quiet) fprintf(stderr, "in room as node %d (10.13.0.%d), %d nodes\n", my_slot, my_slot + 1, ni[NXM_NI_NODE_COUNT]);
    nxm_sleep_ms(1500); /* let hole punching settle, as a game's lobby screen would */

    /* --- the "game": one UDP socket, 60 packets a second to every other node --- */
    int gs = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in ga;
    memset(&ga, 0, sizeof(ga));
    ga.sin_family = AF_INET;
    ga.sin_addr.s_addr = htonl(cfg.local_ip);
    ga.sin_port = htons(GAME_PORT);
    if (gs < 0 || bind(gs, (struct sockaddr *)&ga, sizeof(ga)) != 0) { perror("game socket"); return 1; }

    uint32_t tx_seq = 0;
    uint32_t rx_count[NXM_MAX_NODES] = {0}, rx_last[NXM_MAX_NODES] = {0}, rx_misorder[NXM_MAX_NODES] = {0};
    uint32_t rx_foreign = 0, rx_bad_port = 0;
    uint64_t start = nxm_now_us(), next = start, end = start + (uint64_t)duration * 1000000ull;
    uint8_t pkt[128];
    bool snapped = false;
    while (nxm_now_us() < end + 1000000ull) {
        uint64_t now = nxm_now_us();
        /* take the path statistics while everyone is surely still in the room (peers
         * start a few hundred ms apart); the tail only drains what is in flight
         */
        if (now + 300000ull >= end && !snapped) {
            nxm_node_stats(&g_node, &st);
            snapped = true;
        }
        if (now >= next && now < end) {
            next += 16667;
            if (!nxm_node_room(&g_node, ni, &my_slot)) break;
            for (int s = 0; s < NXM_MAX_NODES; s++) {
                if (s == my_slot || !nxm_ni_cnode(ni, s)[NXM_NODE_CONNECTED]) continue;
                /* the game addresses its peer by the virtual IP from NetworkInfo... */
                uint32_t ip = nxm_get32(nxm_ni_cnode(ni, s) + NXM_NODE_IP);
                uint16_t port = GAME_PORT;
                /* ...and the interposer redirects it */
                if (!nxm_node_nat_out(&g_node, &ip, &port)) continue;
                memset(pkt, 0x5A, sizeof(pkt));
                nxm_put32(pkt, tx_seq);
                pkt[4] = (uint8_t)my_slot;
                struct sockaddr_in to;
                memset(&to, 0, sizeof(to));
                to.sin_family = AF_INET;
                to.sin_addr.s_addr = htonl(ip);
                to.sin_port = htons(port);
                sendto(gs, pkt, 100, 0, (struct sockaddr *)&to, sizeof(to));
            }
            tx_seq++;
        }
        for (;;) {
            struct sockaddr_in from;
            socklen_t fl = sizeof(from);
            uint8_t in[2048];
            ssize_t len = recvfrom(gs, in, sizeof(in), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
            if (len < 0) break;
            uint32_t ip = ntohl(from.sin_addr.s_addr);
            uint16_t port = ntohs(from.sin_port);
            if (!nxm_node_nat_in(&g_node, &ip, &port)) { rx_foreign++; continue; }
            int s = nxm_ip_slot(ip);
            if (s < 0 || len != 100 || in[4] != s) { rx_foreign++; continue; }
            if (port != GAME_PORT) rx_bad_port++;
            uint32_t seq = nxm_get32(in);
            if (rx_count[s] && (int32_t)(seq - rx_last[s]) <= 0) rx_misorder[s]++;
            rx_last[s] = seq;
            rx_count[s]++;
        }
        nxm_sleep_ms(1);
    }

    if (!snapped) nxm_node_stats(&g_node, &st);
    printf("{\"slot\": %d, \"sent\": %u, \"foreign\": %u, \"bad_port\": %u, \"oversize\": %llu, \"peers\": [", my_slot, tx_seq,
           rx_foreign, rx_bad_port, (unsigned long long)g_node.dropped_oversize);
    bool first = true;
    for (int s = 0; s < NXM_MAX_NODES; s++) {
        if (!st.peers[s].present) continue;
        printf("%s{\"slot\": %d, \"path\": \"%s\", \"cand\": %d, \"rtt_ms\": %.2f, \"received\": %u, \"misordered\": %u, "
               "\"raw_loss\": %.3f, \"recovered\": %llu, \"redundancy\": %d, \"relayed\": %llu}",
               first ? "" : ", ", s, st.peers[s].path == NXM_PATH_DIRECT ? "direct" : st.peers[s].path == NXM_PATH_RELAY ? "relay" : "none",
               st.peers[s].cand, st.peers[s].rtt_us / 1000.0, rx_count[s], rx_misorder[s], st.peers[s].loss_permille / 1000.0,
               (unsigned long long)st.peers[s].rx_recovered, st.peers[s].redundancy, (unsigned long long)st.peers[s].tx_relayed);
        first = false;
    }
    printf("]");
    if (cfg.wg_enabled) {
        const nxm_wg_stats *w = &g_node.wg.stats;
        printf(", \"wg\": {\"handshakes\": %llu, \"handshake_ms\": %.2f, \"tx_packets\": %llu, \"tx_bytes\": %llu, "
               "\"rx_packets\": %llu, \"rx_bytes\": %llu, \"bad_auth\": %llu, \"replay\": %llu, \"queued_drop\": %llu}",
               (unsigned long long)w->handshakes_done, w->last_handshake_us / 1000.0, (unsigned long long)w->tx_packets,
               (unsigned long long)w->tx_bytes, (unsigned long long)w->rx_packets, (unsigned long long)w->rx_bytes,
               (unsigned long long)w->rx_bad_auth, (unsigned long long)w->rx_replay, (unsigned long long)w->tx_queued_drop);
    }
    printf("}\n");
    fflush(stdout);

    nxm_node_leave(&g_node);
    g_stop = 1;
    pthread_join(th, NULL);
    nxm_node_fini(&g_node);
    close(gs);
    return 0;
}
