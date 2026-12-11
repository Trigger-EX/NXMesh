/* The WireGuard session engine on its own: two (or more) engines wired
 * together in memory, with a controllable clock. */
#include <stdio.h>
#include <stdlib.h>

#include "nxm/noise.h"
#include "../core/crypto/wg_crypto.h"

static int g_fail;
#define CHECK(c) do { if (!(c)) { g_fail++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

static void unhex(uint8_t *out, const char *h) {
    for (size_t i = 0; h[2 * i]; i++) {
        unsigned v;
        sscanf(h + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

/* ---- a tiny network: up to 4 engines, a FIFO of datagrams ---- */
typedef struct {
    int from, to;
    size_t len;
    uint8_t d[NXM_NS_MAX_WIRE];
    bool handshake;
} pkt;

#define MAXQ 256
static pkt g_q[MAXQ];
static int g_qn;
static uint64_t g_now = 1000000;
static int g_drop_next; /* drop the next N datagrams */

typedef struct node {
    int id;
    nxm_ns ns;
    nxm_ns_peer peers[4];
    uint8_t priv[32], pub[32];
    uint8_t rx[64][64];
    int rx_n;
    bool accept_new;   /* lookup(create) may add unknown keys */
    uint64_t rng;
} node;
static node g_n[4];

static void cb_send(void *u, int peer, const nxm_addr *to, const uint8_t *d, size_t n, bool hs) {
    node *me = u;
    int dst = to ? (int)to->port : peer; /* in this test, peer numbers are node ids and the port names the node */
    if (g_drop_next > 0) { g_drop_next--; return; }
    if (g_qn == MAXQ) return;
    pkt *q = &g_q[g_qn++];
    q->from = me->id;
    q->to = dst;
    q->len = n;
    q->handshake = hs;
    memcpy(q->d, d, n);
}

static int cb_lookup(void *u, const uint8_t pub[32], nxm_addr from, bool create) {
    node *me = u;
    for (int i = 0; i < 4; i++)
        if (me->peers[i].used && !memcmp(me->peers[i].remote_pub, pub, 32)) return i;
    if (!create || !me->accept_new) return -1;
    int slot = (int)from.port; /* use the sender's id as its peer number */
    nxm_ns_peer_set(&me->ns, slot, pub);
    return slot;
}

static void cb_random(void *u, uint8_t *o, size_t n) {
    node *me = u;
    for (size_t i = 0; i < n; i++) {
        me->rng ^= me->rng << 13; me->rng ^= me->rng >> 7; me->rng ^= me->rng << 17;
        o[i] = (uint8_t)me->rng;
    }
}

static void cb_tai(void *u, uint8_t o[12]) {
    (void)u;
    uint64_t s = 0x400000000000000aull + g_now / 1000000;
    uint32_t ns = (uint32_t)(g_now % 1000000) * 1000;
    for (int i = 0; i < 8; i++) o[i] = (uint8_t)(s >> (56 - 8 * i));
    for (int i = 0; i < 4; i++) o[8 + i] = (uint8_t)(ns >> (24 - 8 * i));
}

static void mk(int id, uint8_t seed) {
    node *n = &g_n[id];
    memset(n, 0, sizeof(*n));
    n->id = id;
    n->rng = 0x9E3779B97F4A7C15ull * (uint64_t)(seed + 1);
    memset(n->priv, seed, 32);
    nxm_ns_clamp(n->priv);
    nxm_ns_pubkey(n->pub, n->priv);
    nxm_ns_cbs cb = {n, cb_send, cb_lookup, cb_random, cb_tai};
    nxm_ns_init(&n->ns, n->priv, n->peers, 4, &cb);
}

/* deliver everything queued (and whatever that triggers) */
static int pump(void) {
    int delivered = 0;
    for (int guard = 0; g_qn && guard < 10000; guard++) {
        pkt p = g_q[0];
        memmove(g_q, g_q + 1, sizeof(pkt) * (size_t)(--g_qn));
        node *n = &g_n[p.to];
        const uint8_t *pl;
        size_t pn;
        bool was;
        nxm_addr from = {0x0A000000u + (uint32_t)p.from, (uint16_t)p.from};
        int peer = nxm_ns_recv(&n->ns, from, p.d, p.len, g_now, &pl, &pn, &was);
        if (peer >= 0 && pl && pn && n->rx_n < 64) {
            memcpy(n->rx[n->rx_n], pl, pn < 64 ? pn : 64);
            n->rx_n++;
        }
        delivered++;
    }
    return delivered;
}

static void tick_all(void) {
    for (int i = 0; i < 4; i++) if (g_n[i].ns.peers) nxm_ns_tick(&g_n[i].ns, g_now);
}

static void advance(uint64_t us, uint64_t step) {
    for (uint64_t t = 0; t < us; t += step) {
        g_now += step;
        tick_all();
        pump();
    }
}

static void pair(int a, int b) {
    nxm_ns_peer_set(&g_n[a].ns, b, g_n[b].pub);
    nxm_ns_peer_set(&g_n[b].ns, a, g_n[a].pub);
}

int main(void) {
    /* primitives: BLAKE2s, X25519 (RFC 7693, RFC 7748) */
    uint8_t h[32], want[32], sk[32], u[32], out[32];
    blake2s(h, 32, NULL, 0, "abc", 3);
    unhex(want, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
    CHECK(!memcmp(h, want, 32));
    unhex(sk, "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    unhex(u, "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    unhex(want, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    wireguard_x25519(out, sk, u);
    CHECK(!memcmp(out, want, 32));
    unhex(sk, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    unhex(want, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    nxm_ns_pubkey(out, sk);
    CHECK(!memcmp(out, want, 32));

    /* base64 round trip and strictness */
    char b64[45];
    nxm_ns_key_to_base64(b64, want);
    uint8_t back[32];
    CHECK(nxm_ns_key_from_base64(back, b64) == 0 && !memcmp(back, want, 32));
    CHECK(!strcmp(b64, "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="));
    CHECK(nxm_ns_key_from_base64(back, "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmp=") != 0); /* non-canonical */
    CHECK(nxm_ns_key_from_base64(back, "short") != 0);

    /* ---- one side sends first: handshake, queued data, both directions ---- */
    mk(0, 1); mk(1, 2);
    pair(0, 1);
    CHECK(nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"hello", 6, NULL, true, g_now) == 1);
    CHECK(g_qn == 1 && g_q[0].len == NXM_NS_INIT_LEN && g_q[0].handshake);
    pump();
    CHECK(g_n[1].rx_n == 1 && !strcmp((char *)g_n[1].rx[0], "hello"));
    CHECK(nxm_ns_peer_up(&g_n[0].ns, 1, g_now));
    /* the responder can send once the initiator confirmed */
    CHECK(nxm_ns_peer_up(&g_n[1].ns, 0, g_now));
    CHECK(nxm_ns_send(&g_n[1].ns, 0, (const uint8_t *)"world", 6, NULL, true, g_now) == 0);
    pump();
    CHECK(g_n[0].rx_n == 1 && !strcmp((char *)g_n[0].rx[0], "world"));
    CHECK(g_n[0].ns.stats.handshakes_done == 1 && g_n[1].ns.stats.handshakes_done == 1);

    /* replayed and tampered transport packets are dropped */
    nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"once", 5, NULL, true, g_now);
    CHECK(g_qn == 1);
    pkt copy = g_q[0];
    pump();
    int before = g_n[1].rx_n;
    g_q[g_qn++] = copy;
    pump();
    CHECK(g_n[1].rx_n == before && g_n[1].ns.stats.rx_replay == 1);
    nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"evil", 5, NULL, true, g_now);
    g_q[0].d[20] ^= 1;
    pump();
    CHECK(g_n[1].rx_n == before && g_n[1].ns.stats.rx_bad_auth == 1);

    /* padding: ciphertext is a multiple of 16; keepalives are 32 bytes */
    nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"x", 1, NULL, true, g_now);
    CHECK(g_q[0].len == 16 + 16 + 16);
    pump();

    /* ---- a replayed initiation changes nothing ---- */
    mk(0, 1); mk(1, 2);
    pair(0, 1);
    nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"a", 2, NULL, true, g_now);
    pkt init = g_q[0];
    pump();
    uint32_t idx_before = g_n[1].peers[0].cur.local_index;
    g_now += 200000;
    g_q[g_qn++] = init;
    pump();
    CHECK(g_n[1].ns.stats.rx_stale_ts == 1 && g_n[1].peers[0].cur.local_index == idx_before);

    /* ---- wrong responder key: mac1 fails, no DH is spent ---- */
    mk(0, 1); mk(1, 2); mk(2, 3);
    nxm_ns_peer_set(&g_n[0].ns, 1, g_n[2].pub); /* node 0 thinks node 1 has node 2's key */
    nxm_ns_peer_set(&g_n[1].ns, 0, g_n[0].pub);
    nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"a", 2, NULL, true, g_now);
    pump();
    CHECK(g_n[1].ns.stats.rx_bad_mac == 1 && !nxm_ns_peer_up(&g_n[0].ns, 1, g_now));

    /* ---- unknown initiator: refused unless the embedder accepts it ---- */
    mk(0, 1); mk(1, 2);
    nxm_ns_peer_set(&g_n[0].ns, 1, g_n[1].pub); /* 1 does not know 0 */
    nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"a", 2, NULL, true, g_now);
    pump();
    CHECK(g_n[1].ns.stats.rx_refused == 1 && !nxm_ns_peer_up(&g_n[0].ns, 1, g_now));
    g_now += 6000000;
    g_n[1].accept_new = true; /* a server accepts any client key */
    tick_all();               /* retransmit */
    pump();
    CHECK(nxm_ns_peer_up(&g_n[0].ns, 1, g_now) && g_n[1].peers[0].used);
    CHECK(g_n[1].rx_n == 1); /* the queued packet survived the retry */

    /* ---- both start at once: they converge in one round trip ---- */
    mk(0, 1); mk(1, 2);
    pair(0, 1);
    nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"from0", 6, NULL, true, g_now);
    nxm_ns_send(&g_n[1].ns, 0, (const uint8_t *)"from1", 6, NULL, true, g_now);
    pump();
    CHECK(g_n[0].rx_n == 1 && g_n[1].rx_n == 1);
    CHECK(nxm_ns_peer_up(&g_n[0].ns, 1, g_now) && nxm_ns_peer_up(&g_n[1].ns, 0, g_now));
    CHECK(g_n[0].ns.stats.handshakes_done + g_n[1].ns.stats.handshakes_done == 2);

    /* ---- the lower key's initiation reached the higher one before it knew
     * that key (refused), then the higher one starts: no 5 s stall ---- */
    {
        mk(0, 1); mk(1, 2);
        int lo = memcmp(g_n[0].pub, g_n[1].pub, 32) < 0 ? 0 : 1, hi = 1 - lo;
        nxm_ns_peer_set(&g_n[lo].ns, hi, g_n[hi].pub); /* only the lower key knows the other so far */
        nxm_ns_send(&g_n[lo].ns, hi, (const uint8_t *)"lo", 3, NULL, true, g_now);
        pump(); /* refused: unknown key */
        CHECK(g_n[hi].ns.stats.rx_refused == 1);
        g_now += 100000;
        nxm_ns_peer_set(&g_n[hi].ns, lo, g_n[lo].pub); /* now it learns the key and starts */
        nxm_ns_send(&g_n[hi].ns, lo, (const uint8_t *)"hi", 3, NULL, true, g_now);
        pump();
        for (int t = 0; t < 40 && !(nxm_ns_peer_up(&g_n[lo].ns, hi, g_now) && nxm_ns_peer_up(&g_n[hi].ns, lo, g_now)); t++) {
            g_now += 10000;
            tick_all();
            pump();
        }
        CHECK(nxm_ns_peer_up(&g_n[lo].ns, hi, g_now) && nxm_ns_peer_up(&g_n[hi].ns, lo, g_now));
        CHECK(g_n[lo].rx_n == 1 && g_n[hi].rx_n == 1); /* both queued packets got through */
    }

    /* ---- lost handshakes are retried every 5 s, then given up after 90 s ---- */
    mk(0, 1); mk(1, 2);
    pair(0, 1);
    g_drop_next = 3; /* first initiation and two retries vanish */
    nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"late", 5, NULL, true, g_now);
    advance(12000000, 50000);
    CHECK(!nxm_ns_peer_up(&g_n[0].ns, 1, g_now));
    advance(5000000, 50000);
    CHECK(nxm_ns_peer_up(&g_n[0].ns, 1, g_now) && g_n[1].rx_n == 1);
    mk(0, 1); mk(1, 2);
    nxm_ns_peer_set(&g_n[0].ns, 1, g_n[1].pub); /* 1 never answers (does not know 0) */
    nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"x", 2, NULL, true, g_now);
    advance(100000000, 100000);
    uint64_t sent = g_n[0].ns.stats.handshakes_init;
    CHECK(sent >= 17 && sent <= 20 && g_n[0].ns.q_count == 0);
    advance(20000000, 100000);
    CHECK(g_n[0].ns.stats.handshakes_init == sent); /* stopped */

    /* ---- rekey after 120 s while traffic flows, no gap ---- */
    mk(0, 1); mk(1, 2);
    pair(0, 1);
    nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"a", 2, NULL, true, g_now);
    pump();
    int ok = 0, total = 0;
    for (int s = 0; s < 400; s++) { /* 200 s of 2 Hz traffic both ways */
        g_now += 500000;
        tick_all();
        if (nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"p", 2, NULL, true, g_now) == 0) ok++;
        if (nxm_ns_send(&g_n[1].ns, 0, (const uint8_t *)"q", 2, NULL, true, g_now) == 0) ok++;
        total += 2;
        pump();
    }
    CHECK(g_n[0].ns.stats.handshakes_done >= 2);
    CHECK(ok >= total - 4);
    CHECK(g_n[0].ns.stats.rx_bad_auth == 0 && g_n[1].ns.stats.rx_bad_auth == 0);

    /* ---- keys die after 180 s of silence; key material is wiped after 540 s ---- */
    g_now += 181000000;
    tick_all();
    CHECK(!nxm_ns_peer_up(&g_n[0].ns, 1, g_now));
    g_now += 400000000;
    tick_all();
    CHECK(!g_n[0].peers[1].cur.valid && !g_n[0].peers[1].prev.valid && g_n[0].peers[1].session_us == 0);

    /* ---- passive keepalive: data in, nothing out for 10 s -> empty packet ---- */
    mk(0, 1); mk(1, 2);
    pair(0, 1);
    nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"a", 2, NULL, true, g_now);
    pump();
    g_now += 3000000;
    nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"b", 2, NULL, true, g_now);
    pump();
    uint64_t tx1 = g_n[1].ns.stats.tx_packets;
    g_now += 10100000;
    tick_all();
    CHECK(g_n[1].ns.stats.tx_packets == tx1 + 1 && g_qn == 1 && g_q[0].len == 32);
    pump();

    /* ---- one way silence: new handshake after 15 s ---- */
    uint64_t hs = g_n[0].ns.stats.handshakes_init;
    g_drop_next = 1000;
    for (int i = 0; i < 40; i++) {
        g_now += 500000;
        nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"c", 2, NULL, true, g_now);
        tick_all();
    }
    CHECK(g_n[0].ns.stats.handshakes_init > hs);
    g_drop_next = 0;
    g_qn = 0;

    /* ---- under load: cookie reply, then mac2 gets through ---- */
    mk(0, 1); mk(1, 2);
    pair(0, 1);
    g_n[1].ns.load_threshold = 0; /* every handshake counts as load */
    nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"a", 2, NULL, true, g_now);
    pump();
    CHECK(g_n[1].ns.stats.cookies_sent == 1 && g_n[0].ns.stats.cookies_rx == 1 && !nxm_ns_peer_up(&g_n[0].ns, 1, g_now));
    advance(6000000, 100000);
    CHECK(nxm_ns_peer_up(&g_n[0].ns, 1, g_now) && g_n[1].rx_n == 1);
    /* per-IP rate limit while under load: a burst of valid-mac2 initiations */
    uint64_t rl0 = g_n[1].ns.stats.rx_ratelimited;
    for (int i = 0; i < 30; i++) {
        g_n[0].peers[1].hs_sent_us = 0; /* bypass our own 5 s limit to flood */
        g_n[0].peers[1].cur.valid = false;
        nxm_ns_send(&g_n[0].ns, 1, (const uint8_t *)"f", 2, NULL, false, g_now);
        pump();
    }
    CHECK(g_n[1].ns.stats.rx_ratelimited > rl0);

    /* ---- garbage never crashes and is never accepted ---- */
    uint64_t seed = 42;
    for (int i = 0; i < 20000; i++) {
        uint8_t junk[200];
        size_t n = (size_t)(seed % 200);
        for (size_t k = 0; k < n; k++) { seed = seed * 6364136223846793005ull + 1; junk[k] = (uint8_t)(seed >> 33); }
        if (n >= 4 && (i & 1)) { junk[0] = (uint8_t)(1 + i % 4); junk[1] = junk[2] = junk[3] = 0; }
        if ((i & 3) == 0 && n >= 32) n = (i & 4) ? NXM_NS_INIT_LEN : 32 + 16 * (i % 5);
        const uint8_t *pl;
        size_t pn;
        bool was;
        nxm_addr from = {1, 1};
        int r = nxm_ns_recv(&g_n[1].ns, from, junk, n, g_now, &pl, &pn, &was);
        CHECK(r < 0 || !pl);
    }

    printf("noise: %s (engine %zu bytes, peer %zu bytes)\n", g_fail ? "FAILED" : "ok", sizeof(nxm_ns),
           sizeof(nxm_ns_peer));
    return g_fail ? 1 : 0;
}
