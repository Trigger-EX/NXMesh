/* Minimal WireGuard initiator for one hub peer. PROTOTYPE - see nxm_wg.h. */
#include "nxm_wg.h"

#include <string.h>

#include "wg_crypto.h"

#define REKEY_AFTER_MESSAGES (1ull << 60)
#define REJECT_AFTER_MESSAGES (~0ull - (1ull << 13))
#define S_US 1000000ull
#define REKEY_AFTER_TIME (120 * S_US)
#define REJECT_AFTER_TIME (180 * S_US)
#define REKEY_ATTEMPT_TIME (90 * S_US)
#define REKEY_TIMEOUT (5 * S_US)
#define KEEPALIVE_TIMEOUT (10 * S_US)
#define COOKIE_LIFETIME (120 * S_US)

#define MSG_INIT 1
#define MSG_RESP 2
#define MSG_COOKIE 3
#define MSG_DATA 4
#define INIT_LEN 148
#define RESP_LEN 92
#define COOKIE_LEN 64
#define DATA_HDR 16
#define TAG 16

static const char CONSTRUCTION[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const char IDENTIFIER[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
static const char LABEL_MAC1[] = "mac1----";
static const char LABEL_COOKIE[] = "cookie--";

/* ------------------------------------------------------------------ */
/* little helpers                                                      */

static void put32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t get32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put64le(uint8_t *p, uint64_t v) { put32le(p, (uint32_t)v); put32le(p + 4, (uint32_t)(v >> 32)); }
static uint64_t get64le(const uint8_t *p) { return get32le(p) | ((uint64_t)get32le(p + 4) << 32); }
static void put16be(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static uint16_t get16be(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static void put32be(uint8_t *p, uint32_t v) { put16be(p, (uint16_t)(v >> 16)); put16be(p + 2, (uint16_t)v); }
static uint32_t get32be(const uint8_t *p) { return ((uint32_t)get16be(p) << 16) | get16be(p + 2); }

/* ------------------------------------------------------------------ */
/* Noise primitives over BLAKE2s                                       */

static void hash2(uint8_t out[32], const void *a, size_t alen, const void *b, size_t blen) {
    blake2s_ctx c;
    blake2s_init(&c, 32, NULL, 0);
    blake2s_update(&c, a, alen);
    blake2s_update(&c, b, blen);
    blake2s_final(&c, out);
}

static void mix_hash(uint8_t h[32], const void *data, size_t len) { hash2(h, h, 32, data, len); }

static void hmac(uint8_t out[32], const uint8_t *key, size_t keylen, const void *in, size_t inlen) {
    uint8_t k[64], inner[32];
    blake2s_ctx c;
    memset(k, 0, sizeof(k));
    memcpy(k, key, keylen); /* keylen <= 32 everywhere we call it */
    for (int i = 0; i < 64; i++) k[i] ^= 0x36;
    blake2s_init(&c, 32, NULL, 0);
    blake2s_update(&c, k, 64);
    blake2s_update(&c, in, inlen);
    blake2s_final(&c, inner);
    for (int i = 0; i < 64; i++) k[i] ^= 0x36 ^ 0x5c;
    blake2s_init(&c, 32, NULL, 0);
    blake2s_update(&c, k, 64);
    blake2s_update(&c, inner, 32);
    blake2s_final(&c, out);
    crypto_zero(k, sizeof(k));
    crypto_zero(inner, sizeof(inner));
}

/* KDF_n: up to three 32-byte outputs (o2/o3 may be NULL). */
static void kdf(uint8_t *o1, uint8_t *o2, uint8_t *o3, const uint8_t chain[32], const uint8_t *in, size_t inlen) {
    uint8_t t0[32], t[33];
    hmac(t0, chain, 32, in, inlen);
    t[0] = 1;
    hmac(t, t0, 32, t, 1);
    memcpy(o1, t, 32);
    if (o2) {
        t[32] = 2;
        hmac(t, t0, 32, t, 33);
        memcpy(o2, t, 32);
        if (o3) {
            t[32] = 3;
            hmac(t, t0, 32, t, 33);
            memcpy(o3, t, 32);
        }
    }
    crypto_zero(t0, sizeof(t0));
    crypto_zero(t, sizeof(t));
}

static void mac16(uint8_t out[16], const uint8_t key[32], const uint8_t *in, size_t len) {
    blake2s(out, 16, key, 32, in, len);
}

static bool dh(uint8_t out[32], const uint8_t priv[32], const uint8_t pub[32]) {
    static const uint8_t zero[32] = {0};
    wireguard_x25519(out, priv, pub);
    return !crypto_equal(out, zero, 32);
}

static void clamp(uint8_t k[32]) {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
}

void nxm_wg_pubkey(uint8_t pub[32], const uint8_t priv[32]) {
    static const uint8_t base[32] = {9};
    uint8_t k[32];
    memcpy(k, priv, 32);
    clamp(k);
    wireguard_x25519(pub, k, base);
    crypto_zero(k, sizeof(k));
}

/* ------------------------------------------------------------------ */

static uint32_t jitter_us(nxm_wg *wg) {
    /* xorshift is fine for timer jitter */
    wg->rng ^= wg->rng << 13;
    wg->rng ^= wg->rng >> 17;
    wg->rng ^= wg->rng << 5;
    return wg->rng % 333334u;
}

void nxm_wg_init(nxm_wg *wg, const nxm_wg_cfg *cfg, const nxm_wg_env *env) {
    memset(wg, 0, sizeof(*wg));
    wg->cfg = *cfg;
    wg->env = *env;
    clamp(wg->cfg.private_key);
    nxm_wg_pubkey(wg->public_key, wg->cfg.private_key);
    if (!dh(wg->static_static, wg->cfg.private_key, wg->cfg.hub_public_key)) memset(wg->static_static, 0, 32);
    hash2(wg->mac1_key_hub, LABEL_MAC1, 8, wg->cfg.hub_public_key, 32);
    hash2(wg->mac1_key_ours, LABEL_MAC1, 8, wg->public_key, 32);
    hash2(wg->cookie_key_hub, LABEL_COOKIE, 8, wg->cfg.hub_public_key, 32);
    wg->env.random(wg->env.user, (uint8_t *)&wg->rng, sizeof(wg->rng));
    wg->rng |= 1;
}

static uint32_t new_index(nxm_wg *wg) {
    uint32_t idx = 0;
    while (idx == 0 || idx == wg->cur.local_index || idx == wg->prev.local_index)
        wg->env.random(wg->env.user, (uint8_t *)&idx, sizeof(idx));
    return idx;
}

static void send_raw(nxm_wg *wg, const uint8_t *p, size_t len, uint64_t now) {
    wg->env.send(wg->env.user, p, len);
    wg->last_tx_us = now;
}

/* ------------------------------------------------------------------ */
/* handshake                                                           */

static void send_initiation(nxm_wg *wg, uint64_t now) {
    uint8_t m[INIT_LEN], k[32], tmp[32];
    memset(m, 0, sizeof(m));

    uint8_t *C = wg->hs_chain, *H = wg->hs_hash;
    hash2(C, CONSTRUCTION, sizeof(CONSTRUCTION) - 1, "", 0);
    hash2(H, C, 32, IDENTIFIER, sizeof(IDENTIFIER) - 1);
    mix_hash(H, wg->cfg.hub_public_key, 32);

    wg->env.random(wg->env.user, wg->hs_eph_priv, 32);
    clamp(wg->hs_eph_priv);
    uint8_t eph_pub[32];
    nxm_wg_pubkey(eph_pub, wg->hs_eph_priv);

    wg->hs_index = new_index(wg);
    m[0] = MSG_INIT;
    put32le(m + 4, wg->hs_index);
    memcpy(m + 8, eph_pub, 32);
    kdf(C, NULL, NULL, C, eph_pub, 32);
    mix_hash(H, eph_pub, 32);

    dh(tmp, wg->hs_eph_priv, wg->cfg.hub_public_key);
    kdf(C, k, NULL, C, tmp, 32);
    wireguard_aead_encrypt(m + 40, wg->public_key, 32, H, 32, 0, k);
    mix_hash(H, m + 40, 48);

    kdf(C, k, NULL, C, wg->static_static, 32);
    uint8_t ts[12];
    wg->env.tai64n(wg->env.user, ts);
    /* never go backwards, even if the wall clock does */
    if (memcmp(ts, wg->last_tai64n, 12) <= 0) {
        memcpy(ts, wg->last_tai64n, 12);
        uint32_t ns = get32be(ts + 8) + 1;
        put32be(ts + 8, ns);
    }
    memcpy(wg->last_tai64n, ts, 12);
    wireguard_aead_encrypt(m + 88, ts, 12, H, 32, 0, k);
    mix_hash(H, m + 88, 28);

    mac16(m + 116, wg->mac1_key_hub, m, 116);
    memcpy(wg->hs_last_mac1, m + 116, 16);
    /* MAC(cookie, ...) is keyed BLAKE2s with a 16-byte key */
    if (wg->cookie_us && now - wg->cookie_us < COOKIE_LIFETIME) blake2s(m + 132, 16, wg->cookie, 16, m, 132);

    crypto_zero(k, sizeof(k));
    crypto_zero(tmp, sizeof(tmp));
    if (!wg->hs_pending) wg->hs_first_us = now;
    wg->hs_pending = true;
    wg->hs_sent_us = now;
    wg->stats.handshakes_sent++;
    send_raw(wg, m, sizeof(m), now);
}

static void start_handshake(nxm_wg *wg, uint64_t now, bool force) {
    if (wg->hs_pending && !force && now - wg->hs_sent_us < REKEY_TIMEOUT) return;
    send_initiation(wg, now);
}

static void send_transport(nxm_wg *wg, nxm_wg_keypair *kp, size_t plain_len, uint64_t now);

static void flush_queue(nxm_wg *wg, uint64_t now) {
    if (!wg->q_count) {
        /* confirm the session to the responder: it may not send until it hears from us */
        send_transport(wg, &wg->cur, 0, now);
        return;
    }
    for (int i = 0; i < wg->q_count; i++) {
        memcpy(wg->tx + DATA_HDR, wg->q[i], wg->q_len[i]);
        send_transport(wg, &wg->cur, wg->q_len[i], now);
    }
    wg->q_count = 0;
}

static void on_response(nxm_wg *wg, const uint8_t *m, uint64_t now) {
    if (!wg->hs_pending || get32le(m + 8) != wg->hs_index) { wg->stats.rx_unknown++; return; }
    uint8_t mac[16];
    mac16(mac, wg->mac1_key_ours, m, 60);
    if (!crypto_equal(mac, m + 60, 16)) { wg->stats.rx_bad_auth++; return; }

    uint8_t C[32], H[32], tmp[32], tau[32], k[32];
    memcpy(C, wg->hs_chain, 32);
    memcpy(H, wg->hs_hash, 32);
    const uint8_t *er = m + 12;
    kdf(C, NULL, NULL, C, er, 32);
    mix_hash(H, er, 32);
    bool ok = dh(tmp, wg->hs_eph_priv, er);
    kdf(C, NULL, NULL, C, tmp, 32);
    ok &= dh(tmp, wg->cfg.private_key, er);
    kdf(C, NULL, NULL, C, tmp, 32);
    kdf(C, tau, k, C, wg->cfg.preshared_key, 32);
    mix_hash(H, tau, 32);
    uint8_t nothing[1];
    ok &= wireguard_aead_decrypt(nothing, m + 44, 16, H, 32, 0, k);
    if (ok) {
        wg->prev = wg->cur;
        nxm_wg_keypair *kp = &wg->cur;
        memset(kp, 0, sizeof(*kp));
        kdf(kp->send_key, kp->recv_key, NULL, C, (const uint8_t *)"", 0);
        kp->valid = true;
        kp->initiator = true;
        kp->local_index = wg->hs_index;
        kp->remote_index = get32le(m + 4);
        kp->birth_us = now;
        wg->hs_pending = false;
        wg->stats.handshakes_done++;
        wg->stats.last_handshake_us = (uint32_t)(now - wg->hs_sent_us);
        wg->last_rx_us = now;
        crypto_zero(wg->hs_eph_priv, 32);
    } else {
        wg->stats.rx_bad_auth++;
    }
    crypto_zero(C, 32); crypto_zero(H, 32); crypto_zero(tmp, 32); crypto_zero(tau, 32); crypto_zero(k, 32);
    if (ok) flush_queue(wg, now);
}

static void on_cookie(nxm_wg *wg, const uint8_t *m, uint64_t now) {
    if (!wg->hs_pending || get32le(m + 4) != wg->hs_index) { wg->stats.rx_unknown++; return; }
    uint8_t cookie[16];
    if (!wireguard_xaead_decrypt(cookie, m + 32, 32, wg->hs_last_mac1, 16, m + 8, wg->cookie_key_hub)) {
        wg->stats.rx_bad_auth++;
        return;
    }
    memcpy(wg->cookie, cookie, 16);
    wg->cookie_us = now;
    wg->stats.cookies++;
    /* the hub is under load; our next retry (after REKEY_TIMEOUT) carries mac2 */
}

/* ------------------------------------------------------------------ */
/* transport                                                           */

static bool keypair_usable(const nxm_wg_keypair *kp, uint64_t now) {
    return kp->valid && now - kp->birth_us < REJECT_AFTER_TIME && kp->send_counter < REJECT_AFTER_MESSAGES;
}

/* plaintext is already at wg->tx + DATA_HDR */
static void send_transport(nxm_wg *wg, nxm_wg_keypair *kp, size_t plain_len, uint64_t now) {
    size_t padded = (plain_len + 15) & ~(size_t)15;
    if (padded > NXM_WG_MTU) padded = plain_len > NXM_WG_MTU ? plain_len : NXM_WG_MTU;
    memset(wg->tx + DATA_HDR + plain_len, 0, padded - plain_len);
    uint8_t *h = wg->tx;
    h[0] = MSG_DATA; h[1] = h[2] = h[3] = 0;
    put32le(h + 4, kp->remote_index);
    uint64_t ctr = kp->send_counter++;
    put64le(h + 8, ctr);
    wireguard_aead_encrypt(h + DATA_HDR, h + DATA_HDR, padded, NULL, 0, ctr, kp->send_key);
    wg->stats.tx_packets++;
    wg->stats.tx_bytes += DATA_HDR + padded + TAG;
    if (plain_len) wg->last_data_tx_us = now;
    send_raw(wg, h, DATA_HDR + padded + TAG, now);
    if (kp->initiator && (now - kp->birth_us >= REKEY_AFTER_TIME || kp->send_counter >= REKEY_AFTER_MESSAGES))
        start_handshake(wg, now, false);
}

static size_t build_udp(nxm_wg *wg, uint8_t *p, uint16_t sport, uint32_t dst, uint16_t dport, const uint8_t *data,
                        size_t len) {
    size_t total = 28 + len;
    p[0] = 0x45;
    p[1] = 0xB8; /* DSCP EF, same as the outer socket asks for */
    put16be(p + 2, (uint16_t)total);
    put16be(p + 4, wg->ip_id++);
    put16be(p + 6, 0x4000); /* DF */
    p[8] = 64;
    p[9] = 17;
    p[10] = p[11] = 0;
    put32be(p + 12, wg->cfg.address);
    put32be(p + 16, dst);
    uint32_t sum = 0;
    for (int i = 0; i < 20; i += 2) sum += get16be(p + i);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    put16be(p + 10, (uint16_t)~sum);
    put16be(p + 20, sport);
    put16be(p + 22, dport);
    put16be(p + 24, (uint16_t)(8 + len));
    put16be(p + 26, 0); /* UDP checksum is optional over IPv4; the AEAD already covers it */
    memcpy(p + 28, data, len);
    return total;
}

int nxm_wg_send_udp(nxm_wg *wg, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port, const uint8_t *data,
                    size_t len, uint64_t now) {
    if (28 + len > NXM_WG_MTU) return -1;
    wg->want_until_us = now + REKEY_ATTEMPT_TIME;
    if (keypair_usable(&wg->cur, now)) {
        size_t n = build_udp(wg, wg->tx + DATA_HDR, src_port, dst_ip, dst_port, data, len);
        send_transport(wg, &wg->cur, n, now);
        return 0;
    }
    if (wg->q_count == NXM_WG_QUEUE) {
        memmove(wg->q[0], wg->q[1], sizeof(wg->q[0]) * (NXM_WG_QUEUE - 1));
        memmove(wg->q_len, wg->q_len + 1, sizeof(wg->q_len[0]) * (NXM_WG_QUEUE - 1));
        wg->q_count--;
        wg->stats.tx_queued_drop++;
    }
    wg->q_len[wg->q_count] = (uint16_t)build_udp(wg, wg->q[wg->q_count], src_port, dst_ip, dst_port, data, len);
    wg->q_count++;
    start_handshake(wg, now, false);
    return 0;
}

/* Kernel-style sliding window; only called after the packet authenticated. */
static bool replay_ok(nxm_wg_keypair *kp, uint64_t ctr) {
    if (ctr >= REJECT_AFTER_MESSAGES) return false;
    ctr++;
    const uint64_t window = 2048 - 64;
    if (ctr + window < kp->rx_top) return false;
    if (ctr > kp->rx_top) {
        uint64_t cur = kp->rx_top >> 6, idx = ctr >> 6, diff = idx - cur;
        if (diff > 32) diff = 32;
        for (uint64_t i = 1; i <= diff; i++) kp->rx_bitmap[(cur + i) & 31] = 0;
        kp->rx_top = ctr;
    }
    uint64_t bit = 1ull << (ctr & 63);
    uint64_t *w = &kp->rx_bitmap[(ctr >> 6) & 31];
    if (*w & bit) return false;
    *w |= bit;
    return true;
}

static int on_data(nxm_wg *wg, uint8_t *m, size_t len, uint64_t now, nxm_wg_udp *out) {
    uint32_t idx = get32le(m + 4);
    nxm_wg_keypair *kp = NULL;
    if (wg->cur.valid && wg->cur.local_index == idx) kp = &wg->cur;
    else if (wg->prev.valid && wg->prev.local_index == idx) kp = &wg->prev;
    if (!kp || now - kp->birth_us >= REJECT_AFTER_TIME) { wg->stats.rx_unknown++; return 0; }
    uint64_t ctr = get64le(m + 8);
    size_t clen = len - DATA_HDR;
    if (!wireguard_aead_decrypt(m + DATA_HDR, m + DATA_HDR, clen, NULL, 0, ctr, kp->recv_key)) {
        wg->stats.rx_bad_auth++;
        return 0;
    }
    if (!replay_ok(kp, ctr)) { wg->stats.rx_replay++; return 0; }
    wg->last_rx_us = now;
    wg->stats.rx_packets++;
    wg->stats.rx_bytes += len;
    if (kp == &wg->cur && kp->initiator && now - kp->birth_us >= REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT)
        start_handshake(wg, now, false);
    size_t plen = clen - TAG;
    if (plen == 0) return 0; /* keepalive */
    wg->last_data_rx_us = now;

    const uint8_t *p = m + DATA_HDR;
    if (plen < 28 || (p[0] >> 4) != 4) { wg->stats.rx_bad_inner++; return 0; }
    size_t ihl = (size_t)(p[0] & 15) * 4;
    size_t tot = get16be(p + 2);
    if (ihl < 20 || tot > plen || tot < ihl + 8 || p[9] != 17 || (get16be(p + 6) & 0x3FFF) != 0) {
        wg->stats.rx_bad_inner++;
        return 0;
    }
    uint32_t src = get32be(p + 12), dst = get32be(p + 16);
    /* cryptokey routing: only accept sources the hub is allowed to speak for */
    if ((src & wg->cfg.allowed_mask) != (wg->cfg.allowed_net & wg->cfg.allowed_mask) || dst != wg->cfg.address) {
        wg->stats.rx_bad_inner++;
        return 0;
    }
    const uint8_t *u = p + ihl;
    size_t ulen = get16be(u + 4);
    if (ulen < 8 || ihl + ulen > tot) { wg->stats.rx_bad_inner++; return 0; }
    out->src_ip = src;
    out->dst_ip = dst;
    out->src_port = get16be(u);
    out->dst_port = get16be(u + 2);
    out->data = u + 8;
    out->len = ulen - 8;
    return 1;
}

int nxm_wg_on_packet(nxm_wg *wg, uint8_t *pkt, size_t len, uint64_t now, nxm_wg_udp *out) {
    if (len < 4 || pkt[1] || pkt[2] || pkt[3]) { wg->stats.rx_unknown++; return 0; }
    switch (pkt[0]) {
    case MSG_RESP:
        if (len == RESP_LEN) on_response(wg, pkt, now);
        else wg->stats.rx_unknown++;
        return 0;
    case MSG_COOKIE:
        if (len == COOKIE_LEN) on_cookie(wg, pkt, now);
        else wg->stats.rx_unknown++;
        return 0;
    case MSG_DATA:
        if (len >= DATA_HDR + TAG && ((len - DATA_HDR - TAG) & 15) == 0) return on_data(wg, pkt, len, now, out);
        wg->stats.rx_unknown++;
        return 0;
    default: /* MSG_INIT: we never act as responder */
        wg->stats.rx_unknown++;
        return 0;
    }
}

/* ------------------------------------------------------------------ */
/* timers                                                              */

static void send_keepalive(nxm_wg *wg, uint64_t now) {
    if (keypair_usable(&wg->cur, now)) send_transport(wg, &wg->cur, 0, now);
    else start_handshake(wg, now, false);
}

void nxm_wg_connect(nxm_wg *wg, uint64_t now) {
    wg->want_until_us = now + REKEY_ATTEMPT_TIME;
    if (!keypair_usable(&wg->cur, now)) start_handshake(wg, now, false);
}

bool nxm_wg_up(const nxm_wg *wg, uint64_t now) { return keypair_usable(&wg->cur, now); }

void nxm_wg_tick(nxm_wg *wg, uint64_t now) {
    if (wg->cur.valid && now - wg->cur.birth_us >= REJECT_AFTER_TIME) {
        crypto_zero(&wg->cur, sizeof(wg->cur));
    }
    if (wg->prev.valid && now - wg->prev.birth_us >= REJECT_AFTER_TIME) crypto_zero(&wg->prev, sizeof(wg->prev));

    bool persistent = wg->cfg.persistent_keepalive_s != 0;
    if (wg->hs_pending && now - wg->hs_sent_us >= REKEY_TIMEOUT + jitter_us(wg)) {
        if (persistent || now < wg->want_until_us) start_handshake(wg, now, true);
        else {
            wg->hs_pending = false;
            wg->q_count = 0;
            crypto_zero(wg->hs_eph_priv, 32);
        }
    }

    /* we got data and said nothing back for a while: let the hub know we're alive */
    if (wg->last_data_rx_us > wg->last_tx_us && now - wg->last_data_rx_us >= KEEPALIVE_TIMEOUT)
        send_keepalive(wg, now);

    /* we sent data and heard nothing: the session may be dead, make a new one */
    if (!wg->hs_pending && wg->last_data_tx_us > wg->last_rx_us &&
        now - wg->last_data_tx_us >= KEEPALIVE_TIMEOUT + REKEY_TIMEOUT) {
        start_handshake(wg, now, false);
    }

    if (persistent && now - wg->last_tx_us >= (uint64_t)wg->cfg.persistent_keepalive_s * S_US) send_keepalive(wg, now);
}

/* ------------------------------------------------------------------ */

static int b64v(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int nxm_wg_key_from_base64(uint8_t key[32], const char *s) {
    /* 32 bytes = 43 symbols + '=' */
    if (strlen(s) != 44 || s[43] != '=') return -1;
    uint32_t acc = 0;
    int bits = 0, o = 0;
    for (int i = 0; i < 43; i++) {
        int v = b64v(s[i]);
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o < 32) key[o++] = (uint8_t)(acc >> bits);
        }
    }
    return o == 32 ? 0 : -1;
}
