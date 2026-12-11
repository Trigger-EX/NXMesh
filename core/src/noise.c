/* WireGuard session engine. See nxm/noise.h. */
#include "nxm/noise.h"

#include "../crypto/wg_crypto.h"

#define S_US 1000000ull
#define REKEY_AFTER_MESSAGES (1ull << 60)
#define REJECT_AFTER_MESSAGES (~0ull - (1ull << 13))
#define REKEY_AFTER_TIME (120 * S_US)
#define REJECT_AFTER_TIME (180 * S_US)
#define REKEY_ATTEMPT_TIME (90 * S_US)
#define REKEY_TIMEOUT (5 * S_US)
#define KEEPALIVE_TIMEOUT (10 * S_US)
#define MAX_TIMER_HANDSHAKES (REKEY_ATTEMPT_TIME / REKEY_TIMEOUT)
#define COOKIE_SECRET_MAX_AGE (120 * S_US)
#define COOKIE_SECRET_LATENCY (5 * S_US)
#define INITIATIONS_PER_SECOND 50
#define REKEY_JITTER_US 333333u
/* simultaneous start, our initiation unanswered: how long to wait before a
 * fresh one (longer than most round trips, well above the 20 ms flood limit) */
#define TIE_RESEND_US 250000u
/* per-IP limit on handshake messages while under load (as WireGuard) */
#define RL_PACKETS_PER_SECOND 20
#define RL_BURST 5
#define RL_COST 1000u
#define RL_MAX (RL_COST * RL_BURST)
#define LOAD_THRESHOLD 64 /* handshake messages per second before we ask for cookies */

#define IDX_BITS 11
#define IDX_MASK ((1u << IDX_BITS) - 1)
#define LEN_PREFIX 2

static const char CONSTRUCTION[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const char IDENTIFIER[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
static const char LABEL_MAC1[] = "mac1----";
static const char LABEL_COOKIE[] = "cookie--";
static const uint8_t ZERO32[32] = {0};

/* ------------------------------------------------------------------ */
/* helpers                                                             */

static void put32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t get32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put64le(uint8_t *p, uint64_t v) { put32le(p, (uint32_t)v); put32le(p + 4, (uint32_t)(v >> 32)); }
static uint64_t get64le(const uint8_t *p) { return get32le(p) | ((uint64_t)get32le(p + 4) << 32); }

static void hash2(uint8_t out[32], const void *a, size_t alen, const void *b, size_t blen) {
    blake2s_ctx c;
    blake2s_init(&c, 32, NULL, 0);
    blake2s_update(&c, a, alen);
    blake2s_update(&c, b, blen);
    blake2s_final(&c, out);
}

static void mix_hash(uint8_t h[32], const void *data, size_t len) { hash2(h, h, 32, data, len); }

static void hmac(uint8_t out[32], const uint8_t key[32], const void *in, size_t inlen) {
    uint8_t k[64], inner[32];
    blake2s_ctx c;
    memset(k, 0, sizeof(k));
    memcpy(k, key, 32);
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

/* KDF1..3 (o2 / o3 may be NULL). o1 may alias chain. */
static void kdf(uint8_t *o1, uint8_t *o2, uint8_t *o3, const uint8_t chain[32], const uint8_t *in, size_t inlen) {
    uint8_t t0[32], t[33];
    hmac(t0, chain, in, inlen);
    t[0] = 1;
    hmac(t, t0, t, 1);
    memcpy(o1, t, 32);
    if (o2) {
        t[32] = 2;
        hmac(t, t0, t, 33);
        memcpy(o2, t, 32);
        if (o3) {
            t[32] = 3;
            hmac(t, t0, t, 33);
            memcpy(o3, t, 32);
        }
    }
    crypto_zero(t0, sizeof(t0));
    crypto_zero(t, sizeof(t));
}

static void mac16(uint8_t out[16], const uint8_t *key, size_t keylen, const uint8_t *in, size_t len) {
    blake2s(out, 16, key, keylen, in, len);
}

static bool dh(uint8_t out[32], const uint8_t priv[32], const uint8_t pub[32]) {
    wireguard_x25519(out, priv, pub);
    return !crypto_equal(out, ZERO32, 32);
}

void nxm_ns_clamp(uint8_t k[32]) {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
}

void nxm_ns_pubkey(uint8_t pub[32], const uint8_t priv[32]) {
    static const uint8_t base[32] = {9};
    uint8_t k[32];
    memcpy(k, priv, 32);
    nxm_ns_clamp(k);
    wireguard_x25519(pub, k, base);
    crypto_zero(k, sizeof(k));
}

static uint32_t jitter(nxm_ns *ns) {
    ns->jitter ^= ns->jitter << 13;
    ns->jitter ^= ns->jitter >> 17;
    ns->jitter ^= ns->jitter << 5;
    return ns->jitter % REKEY_JITTER_US;
}

static bool expired(uint64_t since_us, uint64_t age, uint64_t now) { return since_us == 0 || now - since_us >= age; }

/* ------------------------------------------------------------------ */
/* setup                                                               */

void nxm_ns_init(nxm_ns *ns, const uint8_t private_key[32], nxm_ns_peer *peers, int n_peers, const nxm_ns_cbs *cb) {
    memset(ns, 0, sizeof(*ns));
    ns->cb = *cb;
    memcpy(ns->priv, private_key, 32);
    nxm_ns_clamp(ns->priv);
    nxm_ns_pubkey(ns->pub, ns->priv);
    hash2(ns->mac1_key, LABEL_MAC1, 8, ns->pub, 32);
    hash2(ns->cookie_key, LABEL_COOKIE, 8, ns->pub, 32);
    ns->peers = peers;
    ns->n_peers = n_peers > (int)IDX_MASK + 1 ? (int)IDX_MASK + 1 : n_peers;
    memset(peers, 0, sizeof(*peers) * (size_t)ns->n_peers);
    ns->cb.random(ns->cb.user, (uint8_t *)&ns->jitter, sizeof(ns->jitter));
    ns->jitter |= 1;
    ns->load_threshold = LOAD_THRESHOLD;
}

static void queue_drop_peer(nxm_ns *ns, int peer) {
    int w = 0;
    for (int i = 0; i < ns->q_count; i++) {
        if (ns->queue[i].peer == peer) continue;
        if (w != i) ns->queue[w] = ns->queue[i];
        w++;
    }
    ns->q_count = w;
    ns->peers[peer].queued = 0;
}

static void wipe_sessions(nxm_ns_peer *p) {
    crypto_zero(&p->cur, sizeof(p->cur));
    crypto_zero(&p->prev, sizeof(p->prev));
    crypto_zero(&p->next, sizeof(p->next));
    crypto_zero(p->hs_eph_priv, 32);
    crypto_zero(p->hs_remote_eph, 32);
    crypto_zero(p->hs_hash, 32);
    crypto_zero(p->hs_chain, 32);
    p->hs_state = NXM_NS_HS_NONE;
    p->hs_attempts = 0;
    p->hs_jitter_us = 0;
    p->session_us = 0;
    p->lastminute_rekey = false;
}

void nxm_ns_peer_reset(nxm_ns *ns, int peer) {
    if (peer < 0 || peer >= ns->n_peers) return;
    nxm_ns_peer *p = &ns->peers[peer];
    wipe_sessions(p);
    p->hs_sent_us = p->tie_resend_us = p->tie_resend_at_us = 0;
    p->last_tx_us = p->last_rx_us = p->last_data_tx_us = p->last_data_rx_us = 0;
    p->gen++;
}

void nxm_ns_peer_clear(nxm_ns *ns, int peer) {
    if (peer < 0 || peer >= ns->n_peers) return;
    queue_drop_peer(ns, peer);
    uint8_t gen = ns->peers[peer].gen;
    crypto_zero(&ns->peers[peer], sizeof(ns->peers[peer]));
    ns->peers[peer].gen = (uint8_t)(gen + 1);
}

void nxm_ns_peer_set(nxm_ns *ns, int peer, const uint8_t remote_pub[32]) {
    if (peer < 0 || peer >= ns->n_peers) return;
    nxm_ns_peer *p = &ns->peers[peer];
    if (p->used && crypto_equal(p->remote_pub, remote_pub, 32)) return;
    nxm_ns_peer_clear(ns, peer);
    p->used = true;
    memcpy(p->remote_pub, remote_pub, 32);
    if (!dh(p->ss, ns->priv, remote_pub)) memset(p->ss, 0, 32);
    hash2(p->mac1_key, LABEL_MAC1, 8, remote_pub, 32);
    hash2(p->cookie_key, LABEL_COOKIE, 8, remote_pub, 32);
}

static bool kp_usable(const nxm_ns_keypair *kp, uint64_t now) {
    return kp->valid && now - kp->birth_us < REJECT_AFTER_TIME && kp->send_counter < REJECT_AFTER_MESSAGES;
}

bool nxm_ns_peer_up(const nxm_ns *ns, int peer, uint64_t now) {
    now++;
    if (peer < 0 || peer >= ns->n_peers) return false;
    return kp_usable(&ns->peers[peer].cur, now);
}

static uint32_t new_index(nxm_ns *ns, int peer) {
    const nxm_ns_peer *p = &ns->peers[peer];
    for (;;) {
        uint32_t r;
        ns->cb.random(ns->cb.user, (uint8_t *)&r, sizeof(r));
        uint32_t idx = (r << IDX_BITS) | (uint32_t)peer;
        if ((r << IDX_BITS) == 0) continue;
        if (idx == p->hs_local_index || idx == p->cur.local_index || idx == p->prev.local_index ||
            idx == p->next.local_index)
            continue;
        return idx;
    }
}

/* ------------------------------------------------------------------ */
/* MACs and cookies                                                    */

static void addr_bytes(uint8_t out[6], nxm_addr a) {
    out[0] = (uint8_t)(a.ip >> 24); out[1] = (uint8_t)(a.ip >> 16); out[2] = (uint8_t)(a.ip >> 8); out[3] = (uint8_t)a.ip;
    out[4] = (uint8_t)(a.port >> 8); out[5] = (uint8_t)a.port;
}

static void make_cookie(nxm_ns *ns, uint8_t cookie[16], nxm_addr from, uint64_t now) {
    if (expired(ns->cookie_secret_us, COOKIE_SECRET_MAX_AGE, now)) {
        ns->cb.random(ns->cb.user, ns->cookie_secret, 32);
        ns->cookie_secret_us = now ? now : 1;
    }
    uint8_t a[6];
    addr_bytes(a, from);
    mac16(cookie, ns->cookie_secret, 32, a, 6);
}

/* mac1 and mac2 over an outgoing handshake message of len bytes */
static void add_macs(nxm_ns_peer *p, uint8_t *m, size_t len, uint64_t now) {
    mac16(m + len - 32, p->mac1_key, 32, m, len - 32);
    memcpy(p->last_mac1, m + len - 32, 16);
    if (p->cookie_us && !expired(p->cookie_us, COOKIE_SECRET_MAX_AGE - COOKIE_SECRET_LATENCY, now))
        mac16(m + len - 16, p->cookie, 16, m, len - 16);
    else
        memset(m + len - 16, 0, 16);
}

static bool check_mac1(nxm_ns *ns, const uint8_t *m, size_t len) {
    uint8_t mac[16];
    mac16(mac, ns->mac1_key, 32, m, len - 32);
    return crypto_equal(mac, m + len - 32, 16);
}

static bool check_mac2(nxm_ns *ns, const uint8_t *m, size_t len, nxm_addr from, uint64_t now) {
    uint8_t cookie[16], mac[16];
    make_cookie(ns, cookie, from, now);
    mac16(mac, cookie, 16, m, len - 16);
    return crypto_equal(mac, m + len - 16, 16);
}

static void send_cookie_reply(nxm_ns *ns, const uint8_t *m, size_t len, nxm_addr from, uint64_t now) {
    uint8_t out[NXM_NS_COOKIE_LEN], cookie[16];
    out[0] = NXM_NS_MSG_COOKIE;
    out[1] = out[2] = out[3] = 0;
    memcpy(out + 4, m + 4, 4); /* their sender index */
    ns->cb.random(ns->cb.user, out + 8, 24);
    make_cookie(ns, cookie, from, now);
    wireguard_xaead_encrypt(out + 32, cookie, 16, m + len - 32, 16, out + 8, ns->cookie_key);
    ns->stats.cookies_sent++;
    /* peer -1: not tied to any peer we know, answer the address */
    ns->cb.send(ns->cb.user, -1, &from, out, sizeof(out), true);
}

static bool under_load(nxm_ns *ns, uint64_t now) {
    if (now - ns->load_window_us >= S_US) {
        ns->load_window_us = now;
        ns->load_count = 0;
    }
    if (++ns->load_count > ns->load_threshold) ns->under_load_until_us = now + S_US;
    return now < ns->under_load_until_us;
}

/* token bucket per source IP, only consulted under load */
static bool ratelimit_ok(nxm_ns *ns, uint32_t ip, uint64_t now) {
    uint32_t h = ip * 2654435761u;
    nxm_ns_rl *e = &ns->rl[h >> 24 & (NXM_NS_RATELIMIT_SLOTS - 1)];
    if (e->ip != ip || e->last_us == 0) {
        e->ip = ip;
        e->tokens = RL_MAX - RL_COST;
        e->last_us = now ? now : 1;
        return true;
    }
    uint64_t add = (now - e->last_us) * RL_PACKETS_PER_SECOND * RL_COST / S_US;
    e->last_us = now;
    uint64_t t = e->tokens + add;
    if (t > RL_MAX) t = RL_MAX;
    if (t < RL_COST) {
        e->tokens = (uint32_t)t;
        return false;
    }
    e->tokens = (uint32_t)(t - RL_COST);
    return true;
}

/* ------------------------------------------------------------------ */
/* handshake                                                           */

static void timers_data_sent(nxm_ns_peer *p, uint64_t now) {
    p->last_data_tx_us = now ? now : 1;
    /* "new handshake" timer: armed by the first data nobody has answered yet */
    if (!p->unanswered_tx_us) p->unanswered_tx_us = now ? now : 1;
}

static void timers_authenticated_rx(nxm_ns_peer *p, uint64_t now) {
    p->last_rx_us = now ? now : 1;
    p->unanswered_tx_us = 0;
}

static void tai64n(nxm_ns *ns, uint8_t ts[12]) {
    ns->cb.tai64n(ns->cb.user, ts);
    /* nanoseconds rounded down to 2^24 ns, as WireGuard does, so the field
     * does not leak a fine-grained clock */
    ts[9] = ts[10] = ts[11] = 0;
    if (memcmp(ts, ns->last_tai, 12) <= 0) {
        /* never repeat or go back: bump past the last one we used */
        memcpy(ts, ns->last_tai, 12);
        for (int i = 11; i >= 0; i--)
            if (++ts[i] != 0) break;
    }
    memcpy(ns->last_tai, ts, 12);
}

static void initial_chain(uint8_t C[32], uint8_t H[32], const uint8_t responder_pub[32]) {
    hash2(C, CONSTRUCTION, sizeof(CONSTRUCTION) - 1, "", 0);
    hash2(H, C, 32, IDENTIFIER, sizeof(IDENTIFIER) - 1);
    mix_hash(H, responder_pub, 32);
}

static void send_initiation(nxm_ns *ns, int peer, bool retry, uint64_t now) {
    nxm_ns_peer *p = &ns->peers[peer];
    if (!p->used) return;
    /* at most one initiation per REKEY_TIMEOUT */
    if (!expired(p->hs_sent_us, REKEY_TIMEOUT, now)) return;
    if (!retry) p->hs_attempts = 0;

    uint8_t m[NXM_NS_INIT_LEN], k[32], tmp[32], eph_pub[32], ts[12];
    memset(m, 0, sizeof(m));
    uint8_t *C = p->hs_chain, *H = p->hs_hash;
    initial_chain(C, H, p->remote_pub);
    ns->cb.random(ns->cb.user, p->hs_eph_priv, 32);
    nxm_ns_clamp(p->hs_eph_priv);
    nxm_ns_pubkey(eph_pub, p->hs_eph_priv);
    p->hs_local_index = new_index(ns, peer);

    m[0] = NXM_NS_MSG_INIT;
    put32le(m + 4, p->hs_local_index);
    memcpy(m + 8, eph_pub, 32);
    kdf(C, NULL, NULL, C, eph_pub, 32);
    mix_hash(H, eph_pub, 32);
    if (!dh(tmp, p->hs_eph_priv, p->remote_pub)) goto out;
    kdf(C, k, NULL, C, tmp, 32);
    wireguard_aead_encrypt(m + 40, ns->pub, 32, H, 32, 0, k);
    mix_hash(H, m + 40, 48);
    if (crypto_equal(p->ss, ZERO32, 32)) goto out;
    kdf(C, k, NULL, C, p->ss, 32);
    tai64n(ns, ts);
    wireguard_aead_encrypt(m + 88, ts, 12, H, 32, 0, k);
    mix_hash(H, m + 88, 28);
    add_macs(p, m, sizeof(m), now);

    p->hs_state = NXM_NS_HS_CREATED_INIT;
    p->hs_sent_us = now ? now : 1;
    p->hs_jitter_us = jitter(ns) + 1; /* armed retransmit timer */
    ns->stats.handshakes_init++;
    p->last_tx_us = now;
    ns->cb.send(ns->cb.user, peer, NULL, m, sizeof(m), true);
out:
    crypto_zero(k, sizeof(k));
    crypto_zero(tmp, sizeof(tmp));
}

static void add_keypair(nxm_ns_peer *p, const nxm_ns_keypair *kp) {
    if (kp->initiator) {
        if (p->next.valid) {
            p->prev = p->next;
            crypto_zero(&p->next, sizeof(p->next));
        } else {
            p->prev = p->cur;
        }
        p->cur = *kp;
    } else {
        /* not usable for sending until the initiator confirms it */
        p->next = *kp;
        crypto_zero(&p->prev, sizeof(p->prev));
    }
}

static void derive_session(nxm_ns *ns, int peer, const uint8_t C[32], bool initiator, uint32_t local, uint32_t remote,
                           uint64_t now) {
    nxm_ns_peer *p = &ns->peers[peer];
    nxm_ns_keypair kp;
    memset(&kp, 0, sizeof(kp));
    uint8_t a[32], b[32];
    kdf(a, b, NULL, C, (const uint8_t *)"", 0);
    memcpy(kp.send_key, initiator ? a : b, 32);
    memcpy(kp.recv_key, initiator ? b : a, 32);
    kp.valid = true;
    kp.initiator = initiator;
    kp.local_index = local;
    kp.remote_index = remote;
    kp.birth_us = now ? now : 1;
    add_keypair(p, &kp);
    crypto_zero(&kp, sizeof(kp));
    crypto_zero(a, 32);
    crypto_zero(b, 32);
    p->session_us = now ? now : 1;
    p->lastminute_rekey = false;
    p->hs_state = NXM_NS_HS_NONE;
    crypto_zero(p->hs_eph_priv, 32);
    crypto_zero(p->hs_chain, 32);
    crypto_zero(p->hs_hash, 32);
    ns->stats.handshakes_done++;
}

static void handshake_complete(nxm_ns_peer *p) {
    p->hs_jitter_us = 0; /* retransmit timer off */
    p->hs_attempts = 0;
}

static void flush_queue(nxm_ns *ns, int peer, uint64_t now);
static int send_transport(nxm_ns *ns, int peer, const uint8_t *data, size_t len, const nxm_addr *to, uint64_t now);

static void on_initiation(nxm_ns *ns, nxm_addr from, uint8_t *m, uint64_t now) {
    uint8_t C[32], H[32], k[32], tmp[32], spub[32], ts[12];
    initial_chain(C, H, ns->pub);
    const uint8_t *e = m + 8;
    kdf(C, NULL, NULL, C, e, 32);
    mix_hash(H, e, 32);
    int peer = -1;
    if (!dh(tmp, ns->priv, e)) goto bad;
    kdf(C, k, NULL, C, tmp, 32);
    if (!wireguard_aead_decrypt(spub, m + 40, 48, H, 32, 0, k)) goto bad;
    mix_hash(H, m + 40, 48);

    /* a known peer has DH(static, static) cached; a new one is only set up
     * after its timestamp proves it holds the private key */
    peer = ns->cb.lookup(ns->cb.user, spub, from, false);
    if (peer >= ns->n_peers || (peer >= 0 && (!ns->peers[peer].used || !crypto_equal(ns->peers[peer].remote_pub, spub, 32))))
        goto bad;
    if (peer >= 0) memcpy(tmp, ns->peers[peer].ss, 32);
    else if (!dh(tmp, ns->priv, spub)) goto bad;
    if (crypto_equal(tmp, ZERO32, 32)) goto bad;
    kdf(C, k, NULL, C, tmp, 32);
    if (!wireguard_aead_decrypt(ts, m + 88, 28, H, 32, 0, k)) goto bad;
    mix_hash(H, m + 88, 28);
    if (peer < 0) {
        peer = ns->cb.lookup(ns->cb.user, spub, from, true);
        if (peer < 0 || peer >= ns->n_peers || !ns->peers[peer].used || !crypto_equal(ns->peers[peer].remote_pub, spub, 32)) {
            ns->stats.rx_refused++;
            goto out;
        }
    }
    nxm_ns_peer *p = &ns->peers[peer];

    /* replayed or flooding initiations change nothing */
    if (memcmp(ts, p->last_ts, 12) <= 0) { ns->stats.rx_stale_ts++; goto out; }
    if (p->last_init_rx_us && now - p->last_init_rx_us < S_US / INITIATIONS_PER_SECOND) { ns->stats.rx_flood++; goto out; }
    /* both of us started at once: the lower public key keeps its own. Ours
     * may never have been accepted, though (lost, or it arrived before they
     * knew our key; they plainly know it now), and waiting out REKEY_TIMEOUT
     * would stall the pair for 5 s. So if no answer to ours turns up within
     * TIE_RESEND_US, send a fresh one, which they answer as the higher key
     * always does. At most once a second. */
    if (p->hs_state == NXM_NS_HS_CREATED_INIT && memcmp(ns->pub, p->remote_pub, 32) < 0) {
        if (!p->tie_resend_us || now - p->tie_resend_us >= S_US) {
            p->tie_resend_us = now;
            p->tie_resend_at_us = now + TIE_RESEND_US;
        }
        goto out;
    }

    memcpy(p->last_ts, ts, 12);
    p->last_init_rx_us = now ? now : 1;
    p->hs_state = NXM_NS_HS_CONSUMED_INIT;
    p->hs_remote_index = get32le(m + 4);
    memcpy(p->hs_remote_eph, e, 32);
    memcpy(p->hs_chain, C, 32);
    memcpy(p->hs_hash, H, 32);
    timers_authenticated_rx(p, now);

    /* response */
    {
        uint8_t r[NXM_NS_RESP_LEN], eph_priv[32], eph_pub[32], tau[32];
        memset(r, 0, sizeof(r));
        ns->cb.random(ns->cb.user, eph_priv, 32);
        nxm_ns_clamp(eph_priv);
        nxm_ns_pubkey(eph_pub, eph_priv);
        uint32_t local = new_index(ns, peer);
        r[0] = NXM_NS_MSG_RESP;
        put32le(r + 4, local);
        put32le(r + 8, p->hs_remote_index);
        memcpy(r + 12, eph_pub, 32);
        kdf(C, NULL, NULL, C, eph_pub, 32);
        mix_hash(H, eph_pub, 32);
        bool ok = dh(tmp, eph_priv, e);
        kdf(C, NULL, NULL, C, tmp, 32);
        ok &= dh(tmp, eph_priv, p->remote_pub);
        kdf(C, NULL, NULL, C, tmp, 32);
        kdf(C, tau, k, C, ZERO32, 32); /* no preshared key */
        mix_hash(H, tau, 32);
        wireguard_aead_encrypt(r + 44, NULL, 0, H, 32, 0, k);
        mix_hash(H, r + 44, 16);
        add_macs(p, r, sizeof(r), now);
        crypto_zero(eph_priv, 32);
        crypto_zero(tau, 32);
        if (ok) {
            derive_session(ns, peer, C, false, local, p->hs_remote_index, now);
            ns->stats.handshakes_resp++;
            p->last_tx_us = now;
            ns->cb.send(ns->cb.user, peer, &from, r, sizeof(r), true);
        }
    }
    goto out;
bad:
    ns->stats.rx_bad_auth++;
out:
    crypto_zero(C, 32); crypto_zero(H, 32); crypto_zero(k, 32); crypto_zero(tmp, 32); crypto_zero(ts, 12);
}

static void on_response(nxm_ns *ns, uint8_t *m, uint64_t now) {
    uint32_t idx = get32le(m + 8);
    int peer = (int)(idx & IDX_MASK);
    if (peer >= ns->n_peers) { ns->stats.rx_unknown_index++; return; }
    nxm_ns_peer *p = &ns->peers[peer];
    if (!p->used || p->hs_state != NXM_NS_HS_CREATED_INIT || p->hs_local_index != idx) {
        ns->stats.rx_unknown_index++;
        return;
    }
    uint8_t C[32], H[32], tmp[32], tau[32], k[32];
    memcpy(C, p->hs_chain, 32);
    memcpy(H, p->hs_hash, 32);
    const uint8_t *er = m + 12;
    kdf(C, NULL, NULL, C, er, 32);
    mix_hash(H, er, 32);
    bool ok = dh(tmp, p->hs_eph_priv, er);
    kdf(C, NULL, NULL, C, tmp, 32);
    ok &= dh(tmp, ns->priv, er);
    kdf(C, NULL, NULL, C, tmp, 32);
    kdf(C, tau, k, C, ZERO32, 32);
    mix_hash(H, tau, 32);
    uint8_t nothing[1];
    ok &= wireguard_aead_decrypt(nothing, m + 44, 16, H, 32, 0, k);
    if (ok) {
        derive_session(ns, peer, C, true, idx, get32le(m + 4), now);
        handshake_complete(p);
        timers_authenticated_rx(p, now);
        /* confirm the session: queued data, or an empty keepalive */
        if (p->queued) flush_queue(ns, peer, now);
        else send_transport(ns, peer, NULL, 0, NULL, now);
    } else {
        ns->stats.rx_bad_auth++;
    }
    crypto_zero(C, 32); crypto_zero(H, 32); crypto_zero(tmp, 32); crypto_zero(tau, 32); crypto_zero(k, 32);
}

static void on_cookie(nxm_ns *ns, const uint8_t *m, uint64_t now) {
    uint32_t idx = get32le(m + 4);
    int peer = (int)(idx & IDX_MASK);
    if (peer >= ns->n_peers) { ns->stats.rx_unknown_index++; return; }
    nxm_ns_peer *p = &ns->peers[peer];
    /* a cookie answers our initiation, or our response (whose index is next's) */
    bool ours = p->used && ((p->hs_state == NXM_NS_HS_CREATED_INIT && p->hs_local_index == idx) ||
                            (p->next.valid && p->next.local_index == idx));
    if (!ours) { ns->stats.rx_unknown_index++; return; }
    uint8_t cookie[16];
    if (!wireguard_xaead_decrypt(cookie, m + 32, 32, p->last_mac1, 16, m + 8, p->cookie_key)) {
        ns->stats.rx_bad_auth++;
        return;
    }
    memcpy(p->cookie, cookie, 16);
    p->cookie_us = now ? now : 1;
    ns->stats.cookies_rx++;
    /* the retransmit timer resends the initiation, now with mac2 */
}

/* ------------------------------------------------------------------ */
/* transport                                                           */

static int send_transport(nxm_ns *ns, int peer, const uint8_t *data, size_t len, const nxm_addr *to, uint64_t now) {
    nxm_ns_peer *p = &ns->peers[peer];
    nxm_ns_keypair *kp = &p->cur;
    if (!kp_usable(kp, now)) return -1;
    if (len + LEN_PREFIX > NXM_NS_MAX_PLAIN) return -1;
    uint8_t *h = ns->buf;
    size_t pre = ns->raw ? 0 : LEN_PREFIX;
    size_t plain = len ? pre + len : 0; /* keepalives are empty */
    size_t padded = (plain + 15) & ~(size_t)15;
    if (padded > NXM_NS_MAX_PLAIN) padded = NXM_NS_MAX_PLAIN > plain ? NXM_NS_MAX_PLAIN : plain;
    uint8_t *body = h + NXM_NS_DATA_HDR;
    if (len) {
        if (!ns->raw) {
            body[0] = (uint8_t)len;
            body[1] = (uint8_t)(len >> 8);
        }
        memmove(body + pre, data, len);
    }
    memset(body + plain, 0, padded - plain);
    h[0] = NXM_NS_MSG_DATA;
    h[1] = h[2] = h[3] = 0;
    put32le(h + 4, kp->remote_index);
    uint64_t ctr = kp->send_counter++;
    put64le(h + 8, ctr);
    wireguard_aead_encrypt(body, body, padded, NULL, 0, ctr, kp->send_key);
    ns->stats.tx_packets++;
    p->last_tx_us = now ? now : 1;
    if (len) timers_data_sent(p, now);
    ns->cb.send(ns->cb.user, peer, to, h, NXM_NS_DATA_HDR + padded + NXM_NS_TAG, false);
    /* keep the key fresh */
    if (kp->send_counter > REKEY_AFTER_MESSAGES || (kp->initiator && now - kp->birth_us >= REKEY_AFTER_TIME))
        send_initiation(ns, peer, false, now);
    return 0;
}

static void flush_queue(nxm_ns *ns, int peer, uint64_t now) {
    /* One at a time through a local copy: sending may call back into the
     * engine (a relayed packet goes out through another peer's session),
     * which may touch the queue. */
    uint8_t one[NXM_NS_MAX_PLAIN];
    for (;;) {
        int i = 0;
        while (i < ns->q_count && ns->queue[i].peer != peer) i++;
        if (i == ns->q_count) break;
        size_t len = ns->queue[i].len;
        memcpy(one, ns->queue[i].data, len);
        memmove(&ns->queue[i], &ns->queue[i + 1], sizeof(ns->queue[0]) * (size_t)(ns->q_count - i - 1));
        ns->q_count--;
        ns->peers[peer].queued--;
        if (send_transport(ns, peer, one, len, NULL, now) < 0) break;
    }
}

static void enqueue(nxm_ns *ns, int peer, const uint8_t *data, size_t len) {
    nxm_ns_peer *p = &ns->peers[peer];
    if (p->queued >= NXM_NS_QUEUE_PER_PEER || ns->q_count == NXM_NS_QUEUE) {
        /* drop this peer's oldest, or the oldest of anyone */
        int victim = 0;
        for (int i = 0; i < ns->q_count; i++)
            if (ns->queue[i].peer == peer) { victim = i; break; }
        ns->peers[ns->queue[victim].peer].queued--;
        memmove(&ns->queue[victim], &ns->queue[victim + 1], sizeof(ns->queue[0]) * (size_t)(ns->q_count - victim - 1));
        ns->q_count--;
        ns->stats.queue_drop++;
    }
    nxm_ns_qent *q = &ns->queue[ns->q_count++];
    q->peer = peer;
    q->len = (uint16_t)len;
    memcpy(q->data, data, len);
    p->queued++;
}

int nxm_ns_send(nxm_ns *ns, int peer, const uint8_t *data, size_t len, const nxm_addr *to, bool queue_ok,
                uint64_t now) {
    now++; /* internal clock starts at 1 so 0 can mean "never" */
    if (peer < 0 || peer >= ns->n_peers || !ns->peers[peer].used) return -1;
    if (len == 0 || len + LEN_PREFIX > NXM_NS_MAX_PLAIN) return -1;
    nxm_ns_peer *p = &ns->peers[peer];
    if (kp_usable(&p->cur, now)) return send_transport(ns, peer, data, len, to, now);
    if (queue_ok) enqueue(ns, peer, data, len);
    /* We just answered their initiation: the confirmation is a round trip
     * away and the queue goes out with it, so do not start a competing one. */
    if (p->next.valid && now - p->next.birth_us < REKEY_TIMEOUT) return 1;
    if (p->hs_state != NXM_NS_HS_CREATED_INIT || expired(p->hs_sent_us, REKEY_TIMEOUT, now))
        send_initiation(ns, peer, false, now);
    return 1;
}

/* WireGuard's sliding window: 2048 bits, checked after authentication */
static bool replay_ok(nxm_ns_keypair *kp, uint64_t ctr) {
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

static int on_data(nxm_ns *ns, uint8_t *m, size_t len, uint64_t now, const uint8_t **plain, size_t *plain_len) {
    uint32_t idx = get32le(m + 4);
    int peer = (int)(idx & IDX_MASK);
    if (peer >= ns->n_peers || !ns->peers[peer].used) { ns->stats.rx_unknown_index++; return -1; }
    nxm_ns_peer *p = &ns->peers[peer];
    nxm_ns_keypair *kp = NULL;
    if (p->cur.valid && p->cur.local_index == idx) kp = &p->cur;
    else if (p->next.valid && p->next.local_index == idx) kp = &p->next;
    else if (p->prev.valid && p->prev.local_index == idx) kp = &p->prev;
    if (!kp || now - kp->birth_us >= REJECT_AFTER_TIME) { ns->stats.rx_unknown_index++; return -1; }
    uint64_t ctr = get64le(m + 8);
    size_t clen = len - NXM_NS_DATA_HDR;
    uint8_t *body = m + NXM_NS_DATA_HDR;
    if (ctr >= REJECT_AFTER_MESSAGES || !wireguard_aead_decrypt(body, body, clen, NULL, 0, ctr, kp->recv_key)) {
        ns->stats.rx_bad_auth++;
        return -1;
    }
    if (!replay_ok(kp, ctr)) { ns->stats.rx_replay++; return -1; }
    ns->stats.rx_packets++;
    /* the initiator used the keypair we made as responder: it is confirmed */
    if (kp == &p->next) {
        p->prev = p->cur;
        p->cur = p->next;
        crypto_zero(&p->next, sizeof(p->next));
        kp = &p->cur;
        handshake_complete(p);
        if (p->queued) flush_queue(ns, peer, now);
    }
    timers_authenticated_rx(p, now);
    /* still on our own session close to its end: rekey once, now */
    if (kp == &p->cur && kp->initiator && !p->lastminute_rekey &&
        now - kp->birth_us >= REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT) {
        p->lastminute_rekey = true;
        send_initiation(ns, peer, false, now);
    }
    size_t pl = clen - NXM_NS_TAG;
    *plain = NULL;
    *plain_len = 0;
    if (pl == 0) return peer; /* keepalive */
    if (ns->raw) {
        p->last_data_rx_us = now ? now : 1;
        *plain = body;
        *plain_len = pl;
        return peer;
    }
    size_t n = (size_t)body[0] | ((size_t)body[1] << 8);
    if (pl < LEN_PREFIX || n == 0 || n > pl - LEN_PREFIX) { ns->stats.rx_malformed++; return peer; }
    p->last_data_rx_us = now ? now : 1;
    *plain = body + LEN_PREFIX;
    *plain_len = n;
    return peer;
}

bool nxm_ns_is_msg(const uint8_t *d, size_t len) {
    if (len < 4 || d[1] || d[2] || d[3]) return false;
    switch (d[0]) {
        case NXM_NS_MSG_INIT: return len == NXM_NS_INIT_LEN;
        case NXM_NS_MSG_RESP: return len == NXM_NS_RESP_LEN;
        case NXM_NS_MSG_COOKIE: return len == NXM_NS_COOKIE_LEN;
        case NXM_NS_MSG_DATA:
            return len >= NXM_NS_DATA_HDR + NXM_NS_TAG && len <= NXM_NS_MAX_WIRE &&
                   ((len - NXM_NS_DATA_HDR - NXM_NS_TAG) & 15) == 0;
        default: return false;
    }
}

int nxm_ns_recv(nxm_ns *ns, nxm_addr from, uint8_t *m, size_t len, uint64_t now, const uint8_t **plain,
                size_t *plain_len, bool *was_data) {
    now++; /* see nxm_ns_send */
    *plain = NULL;
    *plain_len = 0;
    *was_data = false;
    if (!nxm_ns_is_msg(m, len)) { ns->stats.rx_malformed++; return -1; }
    if (m[0] == NXM_NS_MSG_DATA) {
        int peer = on_data(ns, m, len, now, plain, plain_len);
        *was_data = peer >= 0;
        return peer;
    }
    if (m[0] == NXM_NS_MSG_COOKIE) {
        on_cookie(ns, m, now);
        return -1;
    }
    /* handshake: mac1 first, so strangers cost us one BLAKE2s */
    if (!check_mac1(ns, m, len)) { ns->stats.rx_bad_mac++; return -1; }
    if (under_load(ns, now)) {
        if (!check_mac2(ns, m, len, from, now)) {
            send_cookie_reply(ns, m, len, from, now);
            return -1;
        }
        if (!ratelimit_ok(ns, from.ip, now)) { ns->stats.rx_ratelimited++; return -1; }
    }
    if (m[0] == NXM_NS_MSG_INIT) on_initiation(ns, from, m, now);
    else on_response(ns, m, now);
    return -1;
}

/* ------------------------------------------------------------------ */
/* timers                                                              */

void nxm_ns_tick(nxm_ns *ns, uint64_t now) {
    now++; /* see nxm_ns_send */
    for (int i = 0; i < ns->n_peers; i++) {
        nxm_ns_peer *p = &ns->peers[i];
        if (!p->used) continue;

        /* keys past their life are useless; all key material goes after 3x */
        if (p->cur.valid && now - p->cur.birth_us >= REJECT_AFTER_TIME) crypto_zero(&p->cur, sizeof(p->cur));
        if (p->prev.valid && now - p->prev.birth_us >= REJECT_AFTER_TIME) crypto_zero(&p->prev, sizeof(p->prev));
        if (p->next.valid && now - p->next.birth_us >= REJECT_AFTER_TIME) crypto_zero(&p->next, sizeof(p->next));
        if (p->session_us && now - p->session_us >= 3 * REJECT_AFTER_TIME) {
            wipe_sessions(p);
            queue_drop_peer(ns, i);
        }

        /* simultaneous start and still no answer: see on_initiation */
        if (p->tie_resend_at_us && now >= p->tie_resend_at_us) {
            p->tie_resend_at_us = 0;
            if (p->hs_state == NXM_NS_HS_CREATED_INIT) {
                p->hs_sent_us = 0; /* lifts the REKEY_TIMEOUT gate for this one */
                send_initiation(ns, i, true, now);
            }
        }

        /* retransmit our initiation */
        if (p->hs_jitter_us && now - p->hs_sent_us >= REKEY_TIMEOUT + p->hs_jitter_us) {
            if (p->hs_attempts >= MAX_TIMER_HANDSHAKES) {
                /* give up; data that waited for it goes too */
                p->hs_jitter_us = 0;
                p->hs_attempts = 0;
                if (p->hs_state == NXM_NS_HS_CREATED_INIT) p->hs_state = NXM_NS_HS_NONE;
                crypto_zero(p->hs_eph_priv, 32);
                queue_drop_peer(ns, i);
            } else {
                p->hs_attempts++;
                send_initiation(ns, i, true, now);
            }
        }

        /* passive keepalive: they sent us data and we said nothing for 10 s */
        if (p->last_data_rx_us && p->last_data_rx_us > p->last_tx_us && now - p->last_data_rx_us >= KEEPALIVE_TIMEOUT) {
            if (send_transport(ns, i, NULL, 0, NULL, now) < 0) send_initiation(ns, i, false, now);
            p->last_data_rx_us = p->last_tx_us; /* one keepalive per silence */
        }

        /* we sent data and heard nothing back for 15 s: make a new session */
        if (p->unanswered_tx_us && now - p->unanswered_tx_us >= KEEPALIVE_TIMEOUT + REKEY_TIMEOUT) {
            p->unanswered_tx_us = 0;
            send_initiation(ns, i, false, now);
        }
    }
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

int nxm_ns_key_from_base64(uint8_t key[32], const char *s) {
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
    /* the two spare bits of the last symbol must be zero (canonical form) */
    if (acc & 3) return -1;
    return o == 32 ? 0 : -1;
}

void nxm_ns_key_to_base64(char out[45], const uint8_t key[32]) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int o = 0;
    for (int i = 0; i < 30; i += 3) {
        uint32_t v = ((uint32_t)key[i] << 16) | ((uint32_t)key[i + 1] << 8) | key[i + 2];
        out[o++] = T[v >> 18]; out[o++] = T[(v >> 12) & 63]; out[o++] = T[(v >> 6) & 63]; out[o++] = T[v & 63];
    }
    uint32_t v = ((uint32_t)key[30] << 16) | ((uint32_t)key[31] << 8);
    out[o++] = T[v >> 18]; out[o++] = T[(v >> 12) & 63]; out[o++] = T[(v >> 6) & 63];
    out[o++] = '=';
    out[o] = 0;
}
