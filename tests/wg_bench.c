/* WireGuard prototype: what one packet and one handshake cost on this CPU.
 * Builds for Linux (make build/wg_bench) and as a Switch homebrew app
 * (tools/wg-bench-nro) so the numbers can come from the real Cortex-A57. */
#include <stdio.h>
#include <string.h>

#include "nxm_wg.h"
#include "wg_crypto.h"

#ifdef __SWITCH__
#include <switch.h>
static uint64_t now_ns(void) { return armTicksToNs(armGetSystemTick()); }
#else
#include <time.h>
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
#endif

static uint8_t g_last[2048];
static size_t g_last_len;
static void env_send(void *u, const uint8_t *d, size_t n) { (void)u; memcpy(g_last, d, n); g_last_len = n; }
static void env_random(void *u, uint8_t *o, size_t n) {
    static uint32_t x = 0x12345678;
    (void)u;
    for (size_t i = 0; i < n; i++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; o[i] = (uint8_t)x; }
}
static void env_tai(void *u, uint8_t o[12]) { (void)u; memset(o, 0, 12); }

static volatile uint8_t g_sink;

int main(void) {
#ifdef __SWITCH__
    consoleInit(NULL);
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);
#endif
    printf("nxmesh WireGuard prototype benchmark\n\n");

    static nxm_wg wg;
    nxm_wg_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    memset(cfg.private_key, 1, 32);
    memset(cfg.hub_public_key, 9, 32);
    cfg.address = 0x0A4D0002u;
    cfg.allowed_net = 0x0A4D0000u;
    cfg.allowed_mask = 0xFFFFFF00u;
    nxm_wg_env env = {NULL, env_send, env_random, env_tai};
    nxm_wg_init(&wg, &cfg, &env);
    wg.cur.valid = true;
    wg.cur.initiator = true;
    wg.cur.local_index = 1;
    wg.cur.remote_index = 2;
    memset(wg.cur.send_key, 3, 32);
    memset(wg.cur.recv_key, 3, 32); /* same key both ways so we can open what we seal */

    printf("state: sizeof(nxm_wg) = %u bytes, no heap\n\n", (unsigned)sizeof(nxm_wg));
    printf("%8s %10s %10s %10s\n", "payload", "seal us", "open us", "ns/byte");
    static const size_t sizes[] = {64, 100, 200, 400, 800, 1200, 1380};
    static uint8_t payload[1400];
    memset(payload, 0x5a, sizeof(payload));
    enum { ITERS = 2000 };
    static uint8_t pkts[ITERS][1472];
    static size_t lens[ITERS];
    wg.cur.remote_index = wg.cur.local_index; /* our own packets are then valid input */
    for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
        size_t n = sizes[s];
        /* send path: inner IPv4/UDP header, pad, encrypt, hand to the socket callback */
        uint64_t t0 = now_ns();
        for (int i = 0; i < ITERS; i++) {
            nxm_wg_send_udp(&wg, 1000, 0x0A4D0003u, 2000, payload, n, 1);
            memcpy(pkts[i], g_last, g_last_len); /* copy is ~1% of the cost; kept for the open test */
            lens[i] = g_last_len;
        }
        uint64_t t1 = now_ns();
        /* receive path: decrypt, replay check, parse. The inner destination is
         * not ours, so it is dropped after decryption - the work is the same. */
        for (int i = 0; i < ITERS; i++) {
            nxm_wg_udp u;
            g_sink ^= (uint8_t)nxm_wg_on_packet(&wg, pkts[i], lens[i], 2, &u);
        }
        uint64_t t2 = now_ns();
        double seal_us = (double)(t1 - t0) / ITERS / 1000.0;
        double open_us = (double)(t2 - t1) / ITERS / 1000.0;
        printf("%8u %10.2f %10.2f %10.2f\n", (unsigned)n, seal_us, open_us,
               (seal_us + open_us) * 1000.0 / 2 / (double)(n + 28));
    }
    if (wg.stats.rx_bad_auth || wg.stats.rx_replay) printf("(unexpected: %llu auth failures)\n", (unsigned long long)wg.stats.rx_bad_auth);

    /* handshake: the initiator does 2 X25519 for the initiation (ephemeral
     * public key, DH with the hub's static) and 2 for the response */
    {
        const int iters = 50;
        uint8_t a[32], b[32], o[32];
        memset(a, 7, 32);
        memset(b, 9, 32);
        uint64_t t0 = now_ns();
        for (int i = 0; i < iters; i++) { wireguard_x25519(o, a, b); a[0] ^= o[0]; }
        uint64_t t1 = now_ns();
        double x_us = (double)(t1 - t0) / iters / 1000.0;
        wg.hs_pending = false;
        wg.cur.valid = false;
        t0 = now_ns();
        for (int i = 0; i < iters; i++) {
            wg.hs_pending = false;
            nxm_wg_connect(&wg, 10);
        }
        t1 = now_ns();
        double init_us = (double)(t1 - t0) / iters / 1000.0;
        printf("\nX25519: %.1f us; build handshake initiation: %.1f us;\n"
               "whole handshake on our side ~%.1f us (initiation + 2 X25519 + hashing for the response)\n",
               x_us, init_us, init_us + 2 * x_us + 20);
    }


#ifdef __SWITCH__
    printf("\nPress + to exit.\n");
    while (appletMainLoop()) {
        padUpdate(&pad);
        if (padGetButtonsDown(&pad) & HidNpadButton_Plus) break;
        consoleUpdate(NULL);
    }
    consoleExit(NULL);
#endif
    return 0;
}
