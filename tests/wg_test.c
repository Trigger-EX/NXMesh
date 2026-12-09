/* WireGuard prototype: known-answer tests for the primitives, and the
 * transport path (decrypt, replay window, cryptokey routing) driven by a fake
 * hub. Handshake interop with a real WireGuard is tests/wg_e2e_test.py. */
#include <stdio.h>
#include <string.h>

#include "nxm_wg.h"
#include "wg_crypto.h"

static int g_fail;
#define CHECK(c) do { if (!(c)) { g_fail++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

static void unhex(uint8_t *out, const char *h) {
    for (size_t i = 0; h[2 * i]; i++) {
        unsigned v;
        sscanf(h + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static uint8_t g_sent[2048];
static size_t g_sent_len;
static int g_sends;
static void env_send(void *u, const uint8_t *d, size_t n) { (void)u; memcpy(g_sent, d, n); g_sent_len = n; g_sends++; }
static void env_random(void *u, uint8_t *o, size_t n) { (void)u; for (size_t i = 0; i < n; i++) o[i] = (uint8_t)(i * 37 + 11); }
static void env_tai(void *u, uint8_t o[12]) { (void)u; memset(o, 0, 12); o[0] = 0x40; }

/* What the hub would send: a transport packet carrying an IPv4/UDP datagram. */
static size_t hub_packet(uint8_t *out, const nxm_wg *wg, uint64_t ctr, uint32_t src, uint32_t dst, const char *msg) {
    uint8_t *p = out + 16;
    size_t ml = strlen(msg), tot = 28 + ml;
    memset(p, 0, 64 + ml);
    p[0] = 0x45; p[2] = (uint8_t)(tot >> 8); p[3] = (uint8_t)tot; p[8] = 64; p[9] = 17;
    for (int i = 0; i < 4; i++) { p[12 + i] = (uint8_t)(src >> (24 - 8 * i)); p[16 + i] = (uint8_t)(dst >> (24 - 8 * i)); }
    p[20] = 0x2c; p[21] = 0xbd; p[22] = 0x30; p[23] = 0x39; /* 11453 -> 12345 */
    p[24] = (uint8_t)((8 + ml) >> 8); p[25] = (uint8_t)(8 + ml);
    memcpy(p + 28, msg, ml);
    size_t padded = (tot + 15) & ~(size_t)15;
    out[0] = 4; out[1] = out[2] = out[3] = 0;
    uint32_t idx = wg->cur.local_index;
    for (int i = 0; i < 4; i++) out[4 + i] = (uint8_t)(idx >> (8 * i));
    for (int i = 0; i < 8; i++) out[8 + i] = (uint8_t)(ctr >> (8 * i));
    chacha20poly1305_encrypt(p, p, padded, NULL, 0, ctr, wg->cur.recv_key);
    return 16 + padded + 16;
}

int main(void) {
    /* BLAKE2s-256("abc"), RFC 7693 appendix B */
    uint8_t h[32], want[32];
    blake2s(h, 32, NULL, 0, "abc", 3);
    unhex(want, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
    CHECK(!memcmp(h, want, 32));

    /* X25519, RFC 7748 section 5.2 */
    uint8_t sk[32], u[32], out[32];
    unhex(sk, "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    unhex(u, "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    unhex(want, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    wireguard_x25519(out, sk, u);
    CHECK(!memcmp(out, want, 32));

    /* public key from private key, RFC 7748 section 6.1 (Alice) */
    unhex(sk, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    unhex(want, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    nxm_wg_pubkey(out, sk);
    CHECK(!memcmp(out, want, 32));

    /* AEAD round trip and tamper detection */
    uint8_t key[32], buf[64 + 16], pt[64];
    memset(key, 7, 32);
    for (int i = 0; i < 64; i++) pt[i] = (uint8_t)i;
    chacha20poly1305_encrypt(buf, pt, 64, (const uint8_t *)"ad", 2, 42, key);
    uint8_t back[64];
    CHECK(chacha20poly1305_decrypt(back, buf, 80, (const uint8_t *)"ad", 2, 42, key) && !memcmp(back, pt, 64));
    buf[5] ^= 1;
    CHECK(!chacha20poly1305_decrypt(back, buf, 80, (const uint8_t *)"ad", 2, 42, key));

    /* base64 keys */
    uint8_t k[32];
    CHECK(nxm_wg_key_from_base64(k, "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=") == 0 && k[0] == 0xc8 && k[31] == 0x69);
    CHECK(nxm_wg_key_from_base64(k, "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBm!=") != 0);
    CHECK(nxm_wg_key_from_base64(k, "abc=") != 0);

    /* ---- client against a fake hub ---- */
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

    /* first send: no session, so a handshake initiation goes out and the data waits */
    uint64_t now = 1000000;
    CHECK(nxm_wg_send_udp(&wg, 12345, 0x0A4D0001u, 11453, (const uint8_t *)"hello", 5, now) == 0);
    CHECK(g_sends == 1 && g_sent_len == 148 && g_sent[0] == 1 && wg.q_count == 1);
    /* no re-initiation before REKEY_TIMEOUT, then a retry */
    nxm_wg_tick(&wg, now + 1000000);
    CHECK(g_sends == 1);
    nxm_wg_tick(&wg, now + 5400000);
    CHECK(g_sends == 2 && g_sent[0] == 1);
    /* the timestamp in successive initiations must increase even with a stuck clock */
    CHECK(wg.last_tai64n[11] == 1);

    /* pretend the handshake completed */
    wg.cur.valid = true;
    wg.cur.initiator = true;
    wg.cur.local_index = 0x11223344;
    wg.cur.remote_index = 0x55667788;
    wg.cur.birth_us = now;
    memset(wg.cur.send_key, 3, 32);
    memset(wg.cur.recv_key, 4, 32);
    wg.hs_pending = false;

    uint8_t pkt[256];
    nxm_wg_udp ud;
    size_t n = hub_packet(pkt, &wg, 0, 0x0A4D0001u, 0x0A4D0002u, "state");
    CHECK(nxm_wg_on_packet(&wg, pkt, n, now + 10, &ud) == 1);
    CHECK(ud.src_ip == 0x0A4D0001u && ud.src_port == 11453 && ud.dst_port == 12345 && ud.len == 5 &&
          !memcmp(ud.data, "state", 5));
    /* replay of the same counter is dropped */
    n = hub_packet(pkt, &wg, 0, 0x0A4D0001u, 0x0A4D0002u, "state");
    CHECK(nxm_wg_on_packet(&wg, pkt, n, now + 20, &ud) == 0 && wg.stats.rx_replay == 1);
    /* out of order inside the window is fine, far behind it is not */
    n = hub_packet(pkt, &wg, 3000, 0x0A4D0001u, 0x0A4D0002u, "jump");
    CHECK(nxm_wg_on_packet(&wg, pkt, n, now + 30, &ud) == 1);
    n = hub_packet(pkt, &wg, 2990, 0x0A4D0001u, 0x0A4D0002u, "late");
    CHECK(nxm_wg_on_packet(&wg, pkt, n, now + 40, &ud) == 1);
    n = hub_packet(pkt, &wg, 5, 0x0A4D0001u, 0x0A4D0002u, "ancient");
    CHECK(nxm_wg_on_packet(&wg, pkt, n, now + 50, &ud) == 0 && wg.stats.rx_replay == 2);
    /* source outside the VPN network: cryptokey routing says no */
    n = hub_packet(pkt, &wg, 3001, 0xC0A80001u, 0x0A4D0002u, "spoof");
    CHECK(nxm_wg_on_packet(&wg, pkt, n, now + 60, &ud) == 0 && wg.stats.rx_bad_inner == 1);
    /* tampered ciphertext */
    n = hub_packet(pkt, &wg, 3002, 0x0A4D0001u, 0x0A4D0002u, "evil");
    pkt[20] ^= 0x80;
    CHECK(nxm_wg_on_packet(&wg, pkt, n, now + 70, &ud) == 0 && wg.stats.rx_bad_auth == 1);

    /* sending now goes straight out as transport data, padded to 16 */
    int before = g_sends;
    CHECK(nxm_wg_send_udp(&wg, 12345, 0x0A4D0003u, 12345, (const uint8_t *)"0123456789", 10, now + 100) == 0);
    CHECK(g_sends == before + 1 && g_sent[0] == 4 && g_sent_len == 16 + 48 + 16);
    uint8_t dec[64];
    CHECK(chacha20poly1305_decrypt(dec, g_sent + 16, 64, NULL, 0, 0, wg.cur.send_key));
    CHECK(dec[0] == 0x45 && dec[19] == 3 && !memcmp(dec + 28, "0123456789", 10));

    /* passive keepalive 10 s after the last data we received, if we said nothing */
    before = g_sends;
    wg.last_tx_us = now + 50;
    nxm_wg_tick(&wg, now + 50 + 10100000);
    CHECK(g_sends == before + 1 && g_sent_len == 32);
    /* rekey after 120 s on the next send */
    before = g_sends;
    nxm_wg_send_udp(&wg, 1, 0x0A4D0001u, 1, (const uint8_t *)"x", 1, now + 121000000);
    CHECK(g_sends == before + 2 && g_sent[0] == 1 && wg.hs_pending);
    /* keys are gone after 180 s */
    nxm_wg_tick(&wg, now + 181000000);
    CHECK(!nxm_wg_up(&wg, now + 181000000) && !wg.cur.valid);

    printf("wg: %s (nxm_wg state %zu bytes)\n", g_fail ? "FAILED" : "ok", sizeof(nxm_wg));
    return g_fail ? 1 : 0;
}
