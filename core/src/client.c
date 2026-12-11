#include "nxm/client.h"

#define PKT_HDR_DATA (NXM_HDR_SIZE + 6)
#define FRAME_HDR 7

static void emit(nxm_client *c, int ev, int arg) {
    if (c->cb.event) c->cb.event(c->cb.user, ev, arg);
}

static void tx(nxm_client *c, nxm_addr to, const uint8_t *data, size_t len) {
    if (nxm_addr_valid(to)) c->cb.send(c->cb.user, to, data, len);
}

/* Everything for the server goes through our session with it. */
static void srv_tx(nxm_client *c, const uint8_t *data, size_t len) {
    nxm_ns_send(&c->ns, NXM_CLI_SRV_PEER, data, len, NULL, true, c->now_us);
}

static bool cand_alive(const nxm_cand *k, uint64_t now_us);
static int peer_best(const nxm_client *c, const nxm_peer *p, uint64_t now_us);

/* An encrypted packet for a room peer, handed to the server to pass on. */
static void relay_to(nxm_client *c, int slot, const uint8_t *pkt, size_t len) {
    if (c->conn != NXM_CONN_ONLINE || c->orphaned) return;
    uint8_t buf[NXM_NS_MAX_PLAIN];
    nxm_wr w;
    nxm_wr_init(&w, buf, sizeof(buf));
    nxm_wr_hdr(&w, NXM_T_RELAY, c->client_id);
    nxm_wr_u8(&w, (uint8_t)slot);
    nxm_wr_bytes(&w, pkt, len);
    if (!w.err) srv_tx(c, buf, w.pos);
}

/* Where the session engine's datagrams go. */
static void ns_route(void *user, int peer, const nxm_addr *to, const uint8_t *data, size_t len, bool handshake) {
    nxm_client *c = user;
    if (peer == NXM_CLI_SRV_PEER || peer < 0 || peer >= NXM_MAX_NODES) {
        tx(c, to ? *to : c->cfg.server, data, len);
        return;
    }
    nxm_peer *p = &c->peers[peer];
    bool via_relay = to && nxm_addr_eq(*to, c->cfg.server);
    if (to && !handshake) {
        /* an answer goes back the way the packet came: direct, or relayed */
        if (via_relay) relay_to(c, peer, data, len);
        else tx(c, *to, data, len);
        return;
    }
    if (handshake) {
        /* we do not know yet which path works: try them all. That includes a
         * handshake response: the initiator takes the first copy and drops
         * the rest, and one lost response would otherwise cost a 5 s retry. */
        bool sent_to = !to || via_relay;
        if (!c->cfg.force_relay)
            for (int k = 0; k < NXM_CAND_COUNT; k++)
                if (p->cand[k].valid) {
                    tx(c, p->cand[k].addr, data, len);
                    if (to && nxm_addr_eq(p->cand[k].addr, *to)) sent_to = true;
                }
        if (!sent_to) tx(c, *to, data, len);
        relay_to(c, peer, data, len);
        return;
    }
    int best = peer_best(c, p, c->now_us);
    bool relay = best < 0;
    if (best >= 0) {
        tx(c, p->cand[best].addr, data, len);
        /* path looks shaky: cover it through the relay as well; the receiver's
         * replay window drops whichever copy arrives second */
        if (c->now_us - p->cand[best].last_rx_us > NXM_PATH_STALE_US) relay = true;
    }
    if (relay && c->conn == NXM_CONN_ONLINE && !c->orphaned) {
        relay_to(c, peer, data, len);
        if (c->count_relay) p->tx_relayed++;
    }
}

static void ns_random(void *user, uint8_t *out, size_t len) {
    nxm_client *c = user;
    c->cb.random(c->cb.user, out, len);
}

static void ns_tai64n(void *user, uint8_t out[12]) {
    nxm_client *c = user;
    c->cb.tai64n(c->cb.user, out);
}

/* We never accept a key we were not told about: the server's, or a room
 * member's from the server's KEYS. */
static int ns_lookup(void *user, const uint8_t pub[32], nxm_addr from, bool create) {
    nxm_client *c = user;
    (void)from;
    (void)create;
    for (int i = 0; i <= NXM_MAX_NODES; i++)
        if (c->ns_peers[i].used && memcmp(c->ns_peers[i].remote_pub, pub, 32) == 0) return i;
    return -1;
}

void nxm_client_init(nxm_client *c, const nxm_client_cfg *cfg, const nxm_client_cbs *cb) {
    memset(c, 0, sizeof(*c));
    c->cfg = *cfg;
    c->cfg.lobby[NXM_LOBBY_SIZE - 1] = 0;
    c->cb = *cb;
    c->rng = cfg->seed ^ 0xA5A5A5A55A5A5A5Aull;
    c->req_id = (uint16_t)nxm_rand64(&c->rng);
    c->scan_total = -1;
    /* a fresh static key every boot: nothing to register anywhere */
    uint8_t priv[32];
    c->cb.random(c->cb.user, priv, 32);
    nxm_ns_cbs ncb = {c, ns_route, ns_lookup, ns_random, ns_tai64n};
    nxm_ns_init(&c->ns, priv, c->ns_peers, NXM_MAX_NODES + 1, &ncb);
    memset(priv, 0, sizeof(priv));
    nxm_ns_peer_set(&c->ns, NXM_CLI_SRV_PEER, c->cfg.server_key);
}

/* ------------------------------------------------------------------ */
/* server session                                                      */

static void send_hello(nxm_client *c, uint64_t now_us) {
    uint8_t buf[64];
    nxm_wr w;
    nxm_wr_init(&w, buf, sizeof(buf));
    nxm_wr_hdr(&w, NXM_T_HELLO, c->client_id);
    nxm_wr_u32(&w, c->cfg.lan.ip);
    nxm_wr_u16(&w, c->cfg.lan.port);
    nxm_wr_bytes(&w, c->cfg.lobby, NXM_LOBBY_SIZE);
    c->now_us = now_us;
    srv_tx(c, buf, w.pos);
    c->last_hello_us = now_us;
}

void nxm_client_start(nxm_client *c, uint64_t now_us) {
    c->now_us = now_us;
    if (c->conn == NXM_CONN_ONLINE) return;
    c->conn = NXM_CONN_HELLO;
    send_hello(c, now_us);
}

static void room_reset_peers(nxm_client *c) {
    memset(c->peers, 0, sizeof(c->peers));
    memset(c->key_ids, 0, sizeof(c->key_ids));
    for (int i = 0; i < NXM_MAX_NODES; i++) nxm_ns_peer_clear(&c->ns, i);
}

void nxm_client_forget_room(nxm_client *c) {
    c->want_room = false;
    c->in_room = false;
    c->orphaned = false;
    c->room_key = 0;
    room_reset_peers(c);
}

static void room_closed(nxm_client *c, int reason) {
    if (!c->in_room) return;
    nxm_client_forget_room(c);
    emit(c, NXM_EV_ROOM_CLOSED, reason);
}

/* The server no longer knows our room. If we can still reach a peer directly,
 * a match in progress keeps running without it; the room just cannot change
 * any more. Otherwise it is over. */
static void room_lost_by_server(nxm_client *c, uint64_t now_us) {
    if (!c->in_room || c->orphaned) return;
    for (int i = 0; i < NXM_MAX_NODES; i++) {
        const nxm_peer *p = &c->peers[i];
        if (!p->present) continue;
        for (int k = 0; k < NXM_CAND_COUNT; k++) {
            if (cand_alive(&p->cand[k], now_us)) {
                c->orphaned = true;
                return;
            }
        }
    }
    room_closed(c, NXM_CLOSE_SIGNAL_LOST);
}

static void go_offline(nxm_client *c, uint64_t now_us) {
    if (c->conn == NXM_CONN_ONLINE) emit(c, NXM_EV_OFFLINE, 0);
    c->conn = NXM_CONN_HELLO;
    /* the server may have restarted and forgotten our session: start a new one */
    nxm_ns_peer_reset(&c->ns, NXM_CLI_SRV_PEER);
    send_hello(c, now_us);
}

static void req_finish(nxm_client *c, uint8_t status, uint32_t value) {
    c->req_done = true;
    c->req_status = status;
    c->req_value = value;
}

/* ------------------------------------------------------------------ */
/* requests                                                            */

static int req_begin(nxm_client *c, uint8_t type, nxm_wr *w) {
    if (c->req_type != 0 && !c->req_done) return NXM_E_BUSY;
    c->req_type = type;
    c->req_done = false;
    c->req_status = 0;
    c->req_value = 0;
    c->req_id++;
    nxm_wr_init(w, c->req_buf, sizeof(c->req_buf));
    nxm_wr_hdr(w, type, c->client_id);
    nxm_wr_u16(w, c->req_id);
    return NXM_OK;
}

static int req_commit(nxm_client *c, nxm_wr *w, uint64_t now_us) {
    if (w->err) { c->req_type = 0; return NXM_E_BAD_REQUEST; }
    c->req_len = w->pos;
    c->req_first_us = c->req_last_us = now_us;
    c->now_us = now_us;
    if (c->conn != NXM_CONN_ONLINE) {
        /* fail fast rather than make the game wait for a timeout */
        req_finish(c, NXM_E_OFFLINE, 0);
        return NXM_OK;
    }
    srv_tx(c, c->req_buf, c->req_len);
    return NXM_OK;
}

int nxm_client_scan(nxm_client *c, const uint8_t filter[NXM_SCANFILTER_SIZE], uint64_t now_us) {
    nxm_wr w;
    int rc = req_begin(c, NXM_T_SCAN, &w);
    if (rc) return rc;
    c->scan_total = -1;
    c->scan_got = 0;
    nxm_wr_bytes(&w, filter, NXM_SCANFILTER_SIZE);
    return req_commit(c, &w, now_us);
}

int nxm_client_create(nxm_client *c, const uint8_t netinfo[NXM_NETINFO_SIZE], uint64_t now_us) {
    nxm_wr w;
    int rc = req_begin(c, NXM_T_CREATE, &w);
    if (rc) return rc;
    nxm_client_forget_room(c);
    c->want_room = true;
    nxm_wr_bytes(&w, netinfo, NXM_NETINFO_SIZE);
    return req_commit(c, &w, now_us);
}

int nxm_client_update(nxm_client *c, uint8_t policy, bool has_adv, const uint8_t *adv, uint16_t adv_len, uint64_t now_us) {
    if (adv_len > NXM_ADV_MAX) return NXM_E_BAD_REQUEST;
    nxm_wr w;
    int rc = req_begin(c, NXM_T_UPDATE, &w);
    if (rc) return rc;
    nxm_wr_u8(&w, policy);
    nxm_wr_u8(&w, has_adv ? 1 : 0);
    nxm_wr_u16(&w, has_adv ? adv_len : 0);
    if (has_adv) nxm_wr_bytes(&w, adv, adv_len);
    return req_commit(c, &w, now_us);
}

int nxm_client_join(nxm_client *c, const uint8_t session_id[NXM_SESSION_ID_SIZE], uint16_t lcv,
                    const char *username, uint64_t now_us) {
    nxm_wr w;
    int rc = req_begin(c, NXM_T_JOIN, &w);
    if (rc) return rc;
    nxm_client_forget_room(c);
    c->want_room = true;
    char name[NXM_USERNAME_SIZE];
    memset(name, 0, sizeof(name));
    strncpy(name, username, NXM_USERNAME_SIZE - 1);
    nxm_wr_bytes(&w, session_id, NXM_SESSION_ID_SIZE);
    nxm_wr_u16(&w, lcv);
    nxm_wr_bytes(&w, name, NXM_USERNAME_SIZE);
    return req_commit(c, &w, now_us);
}

int nxm_client_leave(nxm_client *c, uint64_t now_us) {
    nxm_client_forget_room(c);
    nxm_wr w;
    /* leaving always wins over whatever was still pending */
    c->req_done = true;
    int rc = req_begin(c, NXM_T_LEAVE, &w);
    if (rc) return rc;
    return req_commit(c, &w, now_us);
}

bool nxm_client_req_done(const nxm_client *c, uint8_t *status, uint32_t *value) {
    if (c->req_type == 0 || !c->req_done) return false;
    if (status) *status = c->req_status;
    if (value) *value = c->req_value;
    return true;
}

int nxm_client_scan_count(const nxm_client *c) {
    int n = 0;
    for (int i = 0; i < NXM_CLI_MAX_SCAN; i++)
        if (c->scan_got & (1u << i)) n++;
    return n;
}

const uint8_t *nxm_client_scan_item(const nxm_client *c, int i) {
    for (int k = 0; k < NXM_CLI_MAX_SCAN; k++) {
        if (!(c->scan_got & (1u << k))) continue;
        if (i-- == 0) return c->scan_items[k];
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* peer paths                                                          */

static bool cand_alive(const nxm_cand *k, uint64_t now_us) {
    return k->valid && k->confirmed && now_us - k->last_rx_us < NXM_PATH_DEAD_US;
}

/* Best direct candidate, or -1. A LAN path beats a public one. */
static int peer_best(const nxm_client *c, const nxm_peer *p, uint64_t now_us) {
    if (c->cfg.force_relay) return -1;
    for (int i = 0; i < NXM_CAND_COUNT; i++)
        if (cand_alive(&p->cand[i], now_us)) return i;
    return -1;
}

static void cand_set(nxm_cand *k, nxm_addr a, uint64_t now_us) {
    if (k->valid && nxm_addr_eq(k->addr, a)) return;
    memset(k, 0, sizeof(*k));
    if (!nxm_addr_valid(a)) return;
    k->valid = true;
    k->addr = a;
    k->added_us = now_us;
}

static int peer_find_cand(const nxm_peer *p, nxm_addr from) {
    for (int i = 0; i < NXM_CAND_COUNT; i++)
        if (p->cand[i].valid && nxm_addr_eq(p->cand[i].addr, from)) return i;
    return -1;
}

static void send_to_peer(nxm_client *c, int slot, const uint8_t *pkt, size_t len, uint64_t now_us, bool count) {
    c->count_relay = count;
    nxm_ns_send(&c->ns, slot, pkt, len, NULL, true, now_us);
    c->count_relay = false;
}

static void send_punch(nxm_client *c, int slot, nxm_addr to, uint8_t flags, uint32_t echo, uint64_t now_us) {
    nxm_peer *p = &c->peers[slot];
    uint8_t buf[32];
    nxm_wr w;
    nxm_wr_init(&w, buf, sizeof(buf));
    nxm_wr_hdr(&w, NXM_T_PUNCH, c->room_key);
    nxm_wr_u8(&w, (uint8_t)c->my_slot);
    nxm_wr_u8(&w, (uint8_t)slot);
    nxm_wr_u8(&w, flags);
    nxm_wr_u8(&w, 0);
    nxm_wr_u16(&w, p->loss_permille);
    nxm_wr_u16(&w, 0);
    nxm_wr_u32(&w, (uint32_t)now_us);
    nxm_wr_u32(&w, echo);
    if ((flags & NXM_PUNCH_F_RELAYED) && c->conn != NXM_CONN_ONLINE) return;
    /* a probe for one particular path: sent there (to the server = relayed),
     * never queued; without a session this only starts the handshake */
    nxm_addr dst = (flags & NXM_PUNCH_F_RELAYED) ? c->cfg.server : to;
    nxm_ns_send(&c->ns, slot, buf, w.pos, &dst, false, now_us);
}

static uint8_t peer_redundancy(const nxm_client *c, const nxm_peer *p) {
    if (c->cfg.redundancy != NXM_REDUNDANCY_AUTO)
        return c->cfg.redundancy > NXM_MAX_REDUNDANCY ? NXM_MAX_REDUNDANCY : c->cfg.redundancy;
    /* Always carry the previous datagram: one lost packet then costs nothing
     * but a frame of delay instead of a retransmit timeout. Go deeper when the
     * peer reports real loss (Wi-Fi loses packets in bursts). */
    if (p->peer_loss_permille >= 30) return 3;
    if (p->peer_loss_permille >= 5) return 2;
    return 1;
}

static void rx_window_roll(nxm_peer *p, uint64_t now_us) {
    if (now_us - p->win_start_us < 1000000ull) return;
    uint16_t expected = (uint16_t)(p->rx_hi - p->win_base);
    if (expected >= 10 && expected < 0x8000) {
        uint32_t prim = p->win_primary > expected ? expected : p->win_primary;
        uint32_t deliv = p->win_delivered > expected ? expected : p->win_delivered;
        uint32_t raw = (expected - prim) * 1000u / expected;
        uint32_t res = (expected - deliv) * 1000u / expected;
        p->loss_permille = (uint16_t)((p->loss_permille * 3u + raw) / 4u);
        p->residual_permille = (uint16_t)((p->residual_permille * 3u + res) / 4u);
    } else if (expected < 10) {
        /* idle stream: let old loss figures decay */
        p->loss_permille = (uint16_t)(p->loss_permille * 3u / 4u);
        p->residual_permille = (uint16_t)(p->residual_permille * 3u / 4u);
    }
    p->win_base = p->rx_hi;
    p->win_primary = p->win_delivered = 0;
    p->win_start_us = now_us;
}

/* Returns true the first time a sequence number is seen. */
static bool rx_accept(nxm_peer *p, uint16_t seq) {
    if (!p->rx_any) {
        p->rx_any = true;
        p->rx_hi = seq;
        p->rx_mask = 1;
        p->win_base = (uint16_t)(seq - 1);
        return true;
    }
    int16_t d = (int16_t)(uint16_t)(seq - p->rx_hi);
    if (d > 0) {
        p->rx_mask = d >= 64 ? 0 : p->rx_mask << d;
        p->rx_mask |= 1;
        p->rx_hi = seq;
        return true;
    }
    int back = -d;
    if (back >= 64) return false;
    if (p->rx_mask & (1ull << back)) return false;
    p->rx_mask |= 1ull << back;
    return true;
}

/* One frame to one peer, carrying recent frames as redundancy. */
static void send_frame(nxm_client *c, int slot, uint16_t src_port, uint16_t dst_port, uint8_t flags,
                       const uint8_t *data, size_t len, uint64_t now_us) {
    nxm_peer *p = &c->peers[slot];
    uint8_t red = peer_redundancy(c, p);
    if (red > p->hist_count) red = p->hist_count;

    uint8_t pkt[NXM_MAX_PACKET];
    nxm_wr w;
    nxm_wr_init(&w, pkt, sizeof(pkt));
    nxm_wr_hdr(&w, NXM_T_DATA, c->room_key);
    nxm_wr_u8(&w, (uint8_t)c->my_slot);
    nxm_wr_u8(&w, (uint8_t)slot);
    nxm_wr_u16(&w, p->tx_seq);
    size_t nframes_pos = w.pos;
    nxm_wr_u8(&w, 1);
    nxm_wr_u8(&w, 0);
    nxm_wr_u16(&w, (uint16_t)len);
    nxm_wr_u16(&w, src_port);
    nxm_wr_u16(&w, dst_port);
    nxm_wr_u8(&w, flags);
    nxm_wr_bytes(&w, data, len);
    uint8_t nframes = 1;
    for (uint8_t i = 0; i < red; i++) {
        /* hist_head points at the slot the next frame goes into */
        const nxm_frame *f = &p->hist[(p->hist_head + NXM_MAX_REDUNDANCY - 1 - i) % NXM_MAX_REDUNDANCY];
        if (w.pos + FRAME_HDR + f->len > NXM_REDUNDANCY_BUDGET) break;
        nxm_wr_u16(&w, f->len);
        nxm_wr_u16(&w, f->sport);
        nxm_wr_u16(&w, f->dport);
        nxm_wr_u8(&w, f->flags);
        nxm_wr_bytes(&w, f->data, f->len);
        nframes++;
    }
    if (w.err) return;
    pkt[nframes_pos] = nframes;
    send_to_peer(c, slot, pkt, w.pos, now_us, true);

    nxm_frame *h = &p->hist[p->hist_head];
    h->len = (uint16_t)len;
    h->sport = src_port;
    h->dport = dst_port;
    h->flags = flags;
    memcpy(h->data, data, len);
    p->hist_head = (uint8_t)((p->hist_head + 1) % NXM_MAX_REDUNDANCY);
    if (p->hist_count < NXM_MAX_REDUNDANCY) p->hist_count++;
    p->tx_seq++;
    p->tx_frames++;
}

int nxm_client_send(nxm_client *c, int dst_slot, uint16_t src_port, uint16_t dst_port, const uint8_t *data,
                    size_t len, uint64_t now_us) {
    c->now_us = now_us;
    if (!c->in_room || len > NXM_MAX_PAYLOAD) return 0;
    bool bc = dst_slot == NXM_SLOT_BROADCAST;
    if (!bc && (dst_slot < 0 || dst_slot >= NXM_MAX_NODES)) return 0;
    uint8_t flags = bc ? NXM_FRAME_F_BROADCAST : 0;
    int sent = 0;
    for (int slot = 0; slot < NXM_MAX_NODES; slot++) {
        if (slot == c->my_slot || !c->peers[slot].present) continue;
        if (!bc && slot != dst_slot) continue;
        if (len > NXM_SPLIT_THRESHOLD) {
            size_t half = len / 2;
            send_frame(c, slot, src_port, dst_port, flags | NXM_FRAME_F_PART1, data, half, now_us);
            send_frame(c, slot, src_port, dst_port, flags | NXM_FRAME_F_PART2, data + half, len - half, now_us);
        } else {
            send_frame(c, slot, src_port, dst_port, flags, data, len, now_us);
        }
        sent++;
    }
    return sent;
}

/* ------------------------------------------------------------------ */
/* inbound                                                             */

/* Common checks for PUNCH/DATA; returns the peer or NULL. */
static nxm_peer *peer_packet(nxm_client *c, uint32_t key, uint8_t src, uint8_t dst) {
    if (!c->in_room || key != c->room_key) return NULL;
    if (src >= NXM_MAX_NODES || dst != c->my_slot || src == c->my_slot) return NULL;
    nxm_peer *p = &c->peers[src];
    return p->present ? p : NULL;
}

/* Note a packet that arrived straight from a peer (not through the server). */
static int peer_direct_rx(nxm_client *c, nxm_peer *p, nxm_addr from, uint64_t now_us) {
    int k = peer_find_cand(p, from);
    if (k < 0) {
        /* an address the server did not know about (e.g. a NAT that picked a
         * new port for us): learn it unless we already hold a working one */
        if (cand_alive(&p->cand[NXM_CAND_RFX], now_us)) return -1;
        cand_set(&p->cand[NXM_CAND_RFX], from, now_us);
        k = NXM_CAND_RFX;
    }
    p->cand[k].last_rx_us = now_us;
    c->last_peer_rx_us = now_us;
    return k;
}

static void on_punch(nxm_client *c, int via, nxm_addr from, uint32_t key, nxm_rd *r, uint64_t now_us) {
    uint8_t src = nxm_rd_u8(r), dst = nxm_rd_u8(r), flags = nxm_rd_u8(r);
    nxm_rd_u8(r);
    uint16_t loss = nxm_rd_u16(r);
    nxm_rd_u16(r);
    uint32_t t = nxm_rd_u32(r), echo = nxm_rd_u32(r);
    if (r->err || src != via) return; /* the session says who sent it */
    nxm_peer *p = peer_packet(c, key, src, dst);
    if (!p) return;
    bool relayed = (flags & NXM_PUNCH_F_RELAYED) != 0;
    /* a "relayed" punch is only believable from the server, and vice versa */
    if (relayed != nxm_addr_eq(from, c->cfg.server)) return;
    p->peer_loss_permille = loss > 1000 ? 1000 : loss;
    uint32_t rtt = (uint32_t)now_us - echo;
    if (relayed) {
        c->last_peer_rx_us = now_us;
        if (flags & NXM_PUNCH_F_REPLY) {
            if (rtt < 10000000u) p->relay_rtt_us = p->relay_rtt_us ? (p->relay_rtt_us * 3u + rtt) / 4u : rtt;
        } else {
            send_punch(c, src, from, NXM_PUNCH_F_REPLY | NXM_PUNCH_F_RELAYED, t, now_us);
        }
        return;
    }
    int k = peer_direct_rx(c, p, from, now_us);
    if (k < 0) return;
    if (flags & NXM_PUNCH_F_REPLY) {
        if (rtt < 10000000u) {
            nxm_cand *cd = &p->cand[k];
            cd->confirmed = true; /* our probe went out and its echo came back */
            cd->rtt_us = cd->rtt_us ? (cd->rtt_us * 3u + rtt) / 4u : rtt;
        }
    } else {
        send_punch(c, src, from, NXM_PUNCH_F_REPLY, t, now_us);
    }
}

static void on_data(nxm_client *c, int via, nxm_addr from, uint32_t key, nxm_rd *r, uint64_t now_us) {
    uint8_t src = nxm_rd_u8(r), dst = nxm_rd_u8(r);
    uint16_t seq = nxm_rd_u16(r);
    uint8_t nframes = nxm_rd_u8(r);
    nxm_rd_u8(r);
    if (r->err || nframes == 0 || nframes > 1 + NXM_MAX_REDUNDANCY || src != via) return;
    nxm_peer *p = peer_packet(c, key, src, dst);
    if (!p) return;
    if (nxm_addr_eq(from, c->cfg.server)) c->last_peer_rx_us = now_us;
    else if (peer_direct_rx(c, p, from, now_us) < 0) return;

    struct {
        const uint8_t *data;
        uint16_t len, sport, dport;
        uint8_t flags;
    } fr[1 + NXM_MAX_REDUNDANCY];
    for (uint8_t i = 0; i < nframes; i++) {
        fr[i].len = nxm_rd_u16(r);
        fr[i].sport = nxm_rd_u16(r);
        fr[i].dport = nxm_rd_u16(r);
        fr[i].flags = nxm_rd_u8(r);
        fr[i].data = nxm_rd_bytes(r, fr[i].len);
        if (r->err || fr[i].len > NXM_MAX_PAYLOAD) return;
    }
    rx_window_roll(p, now_us);
    /* oldest first so recovered datagrams reach the game in order */
    for (int i = nframes - 1; i >= 0; i--) {
        uint16_t s = (uint16_t)(seq - i);
        if (!rx_accept(p, s)) {
            if (i == 0) p->rx_dup++;
            continue;
        }
        p->rx_frames++;
        p->win_delivered++;
        if (i == 0) p->win_primary++;
        else p->rx_recovered++;
        bool bcast = (fr[i].flags & NXM_FRAME_F_BROADCAST) != 0;
        if (fr[i].flags & (NXM_FRAME_F_PART1 | NXM_FRAME_F_PART2)) {
            bool is2 = (fr[i].flags & NXM_FRAME_F_PART2) != 0;
            uint16_t want = is2 ? (uint16_t)(s - 1) : (uint16_t)(s + 1);
            bool pair = p->part_valid && p->part_is2 != is2 && p->part_seq == want && p->part_sport == fr[i].sport &&
                        p->part_dport == fr[i].dport && p->part_len + fr[i].len <= NXM_MAX_PAYLOAD;
            if (!pair) {
                /* keep this half until its other half shows up */
                memcpy(p->part_data, fr[i].data, fr[i].len);
                p->part_len = fr[i].len;
                p->part_seq = s;
                p->part_is2 = is2;
                p->part_sport = fr[i].sport;
                p->part_dport = fr[i].dport;
                p->part_valid = true;
                continue;
            }
            p->part_valid = false;
            if (is2) {
                memcpy(p->part_data + p->part_len, fr[i].data, fr[i].len);
            } else {
                memmove(p->part_data + fr[i].len, p->part_data, p->part_len);
                memcpy(p->part_data, fr[i].data, fr[i].len);
            }
            c->cb.deliver(c->cb.user, src, fr[i].sport, fr[i].dport, bcast, p->part_data, p->part_len + fr[i].len);
        } else {
            c->cb.deliver(c->cb.user, src, fr[i].sport, fr[i].dport, bcast, fr[i].data, fr[i].len);
        }
        /* the callback may not tear the room down under us, but be safe */
        if (!c->in_room) return;
    }
}

static void send_state_ack(nxm_client *c, uint32_t version) {
    uint8_t buf[16];
    nxm_wr w;
    nxm_wr_init(&w, buf, sizeof(buf));
    nxm_wr_hdr(&w, NXM_T_STATE_ACK, c->client_id);
    nxm_wr_u32(&w, version);
    srv_tx(c, buf, w.pos);
}

/* Give every member whose key we have a session slot. */
static void apply_keys(nxm_client *c) {
    if (!c->in_room) return;
    for (int i = 0; i < NXM_MAX_NODES; i++) {
        nxm_peer *p = &c->peers[i];
        if (!p->present || p->keyed || c->key_ids[i] != p->client_id) continue;
        static const uint8_t zero[32] = {0};
        if (!memcmp(c->keys[i], zero, 32)) continue;
        nxm_ns_peer_set(&c->ns, i, c->keys[i]);
        p->keyed = true;
    }
}

/* The server repeats STATE and KEYS until we ack, so only ack once we can
 * talk to every member. */
static void maybe_ack(nxm_client *c) {
    if (!c->have_state_version) return;
    if (c->in_room)
        for (int i = 0; i < NXM_MAX_NODES; i++)
            if (c->peers[i].present && !c->peers[i].keyed) return;
    send_state_ack(c, c->state_version);
}

static void on_keys(nxm_client *c, nxm_rd *r) {
    nxm_rd_u32(r); /* version: keys are matched to members by id instead */
    uint32_t ids[NXM_MAX_NODES];
    uint8_t keys[NXM_MAX_NODES][32];
    for (int i = 0; i < NXM_MAX_NODES; i++) {
        ids[i] = nxm_rd_u32(r);
        nxm_rd_copy(r, keys[i], 32);
    }
    if (r->err) return;
    memcpy(c->key_ids, ids, sizeof(ids));
    memcpy(c->keys, keys, sizeof(keys));
    apply_keys(c);
    maybe_ack(c);
}

static void on_state(nxm_client *c, nxm_rd *r, uint64_t now_us) {
    uint32_t version = nxm_rd_u32(r);
    uint32_t key = nxm_rd_u32(r);
    uint8_t slot = nxm_rd_u8(r);
    uint8_t flags = nxm_rd_u8(r);
    uint8_t reason = nxm_rd_u8(r);
    nxm_rd_u8(r);
    if (r->err) return;
    if (c->have_state_version && (int32_t)(version - c->state_version) <= 0) { /* old or duplicate */
        maybe_ack(c);
        return;
    }

    if (flags & NXM_STATE_F_CLOSED) {
        c->state_version = version;
        c->have_state_version = true;
        if (c->in_room && key == c->room_key) room_closed(c, reason ? reason : NXM_CLOSE_DESTROYED_BY_SYSTEM);
        maybe_ack(c);
        return;
    }
    const uint8_t *ni = nxm_rd_bytes(r, NXM_NETINFO_SIZE);
    struct {
        uint32_t id;
        nxm_addr pub, lan;
    } pe[NXM_MAX_NODES];
    for (int i = 0; i < NXM_MAX_NODES; i++) {
        pe[i].id = nxm_rd_u32(r);
        pe[i].pub.ip = nxm_rd_u32(r);
        pe[i].pub.port = nxm_rd_u16(r);
        pe[i].lan.ip = nxm_rd_u32(r);
        pe[i].lan.port = nxm_rd_u16(r);
    }
    if (r->err || slot >= NXM_MAX_NODES || key == 0) return;
    c->state_version = version;
    c->have_state_version = true;
    /* a push that raced with our own leave must not pull us back in */
    if (!c->want_room) {
        maybe_ack(c);
        return;
    }

    c->orphaned = false;
    if (!c->in_room || c->room_key != key) {
        room_reset_peers(c);
        c->room_joined_us = now_us;
    }
    c->in_room = true;
    c->room_key = key;
    c->my_slot = slot;
    c->last_peer_rx_us = now_us;
    memcpy(c->netinfo, ni, NXM_NETINFO_SIZE);
    for (int i = 0; i < NXM_MAX_NODES; i++) {
        nxm_peer *p = &c->peers[i];
        if (i == slot || pe[i].id == 0) {
            if (p->present) nxm_ns_peer_clear(&c->ns, i);
            memset(p, 0, sizeof(*p));
            continue;
        }
        if (!p->present || p->client_id != pe[i].id) {
            if (p->present) nxm_ns_peer_clear(&c->ns, i);
            memset(p, 0, sizeof(*p));
            p->present = true;
            p->client_id = pe[i].id;
            p->win_start_us = now_us;
        }
        cand_set(&p->cand[NXM_CAND_PUB], pe[i].pub, now_us);
        /* a LAN address only means something if we sit behind the same NAT */
        nxm_addr lan = {0, 0};
        if (pe[i].pub.ip == c->public_addr.ip && !nxm_addr_eq(pe[i].lan, pe[i].pub)) lan = pe[i].lan;
        cand_set(&p->cand[NXM_CAND_LAN], lan, now_us);
    }
    apply_keys(c);
    maybe_ack(c);
    emit(c, NXM_EV_ROOM_UPDATED, 0);
}

static void on_server_packet(nxm_client *c, int type, uint32_t session, nxm_rd *r, uint64_t now_us) {
    if (type == NXM_T_ERR) {
        uint8_t code = nxm_rd_u8(r);
        if (r->err) return;
        if (code == NXM_E_VERSION) {
            c->conn = NXM_CONN_VERSION_MISMATCH;
            emit(c, NXM_EV_OFFLINE, NXM_E_VERSION);
        } else if (code == NXM_E_NEED_HELLO && c->conn == NXM_CONN_ONLINE && session == c->client_id) {
            go_offline(c, now_us);
        }
        return;
    }
    if (type == NXM_T_WELCOME) {
        if (c->conn != NXM_CONN_HELLO) return;
        nxm_addr pub;
        pub.ip = nxm_rd_u32(r);
        pub.port = nxm_rd_u16(r);
        uint8_t resumed = nxm_rd_u8(r);
        uint8_t in_room = nxm_rd_u8(r);
        if (r->err || session == 0) return;
        if (!resumed) c->have_state_version = false; /* new session, versions restart */
        c->client_id = session;
        c->public_addr = pub;
        c->conn = NXM_CONN_ONLINE;
        c->last_server_rx_us = c->last_ping_us = now_us;
        if (c->in_room && !in_room) room_lost_by_server(c, now_us);
        /* a request built before we had a session carries a stale id */
        if (!resumed && c->req_type && !c->req_done) req_finish(c, NXM_E_OFFLINE, 0);
        emit(c, NXM_EV_ONLINE, 0);
        return;
    }
    if (c->conn != NXM_CONN_ONLINE || session != c->client_id) return;
    c->last_server_rx_us = now_us;
    switch (type) {
        case NXM_T_PONG: {
            uint32_t t = nxm_rd_u32(r);
            uint8_t in_room = nxm_rd_u8(r);
            if (r->err) break;
            uint32_t rtt = (uint32_t)now_us - t;
            if (rtt < 10000000u) c->server_rtt_us = c->server_rtt_us ? (c->server_rtt_us * 3u + rtt) / 4u : rtt;
            /* the server forgot our room (it restarted, or we timed out) */
            /* ...but ignore a PONG whose PING left before we joined */
            bool fresh = (int32_t)(t - (uint32_t)c->room_joined_us) > 0;
            if (c->in_room && !in_room && fresh) room_lost_by_server(c, now_us);
            break;
        }
        case NXM_T_RESP: {
            uint16_t id = nxm_rd_u16(r);
            uint8_t rtype = nxm_rd_u8(r), status = nxm_rd_u8(r);
            uint32_t value = nxm_rd_u32(r);
            if (r->err || c->req_done || rtype != c->req_type || id != c->req_id) break;
            req_finish(c, status, value);
            break;
        }
        case NXM_T_SCAN_ITEM: {
            uint16_t id = nxm_rd_u16(r);
            uint8_t idx = nxm_rd_u8(r), total = nxm_rd_u8(r);
            if (r->err || c->req_type != NXM_T_SCAN || c->req_done || id != c->req_id) break;
            if (total > NXM_CLI_MAX_SCAN) total = NXM_CLI_MAX_SCAN;
            c->scan_total = total;
            if (total > 0 && idx < total) {
                const uint8_t *ni = nxm_rd_bytes(r, NXM_NETINFO_SIZE);
                if (!ni) break;
                memcpy(c->scan_items[idx], ni, NXM_NETINFO_SIZE);
                c->scan_got |= 1u << idx;
            }
            if (nxm_client_scan_count(c) >= c->scan_total) req_finish(c, NXM_OK, (uint32_t)c->scan_total);
            break;
        }
        case NXM_T_STATE:
            on_state(c, r, now_us);
            break;
        case NXM_T_KEYS:
            on_keys(c, r);
            break;
        default:
            break;
    }
}

void nxm_client_on_packet(nxm_client *c, nxm_addr from, const uint8_t *data, size_t len, uint64_t now_us) {
    c->now_us = now_us;
    if (len >= 2 && data[0] == NXM_MAGIC0 && data[1] == NXM_MAGIC1) {
        /* an old (plaintext) server can only tell us it speaks another version */
        nxm_rd r;
        nxm_rd_init(&r, data, len);
        uint32_t session = 0;
        uint8_t ver = 0;
        if (!nxm_addr_eq(from, c->cfg.server) || nxm_rd_hdr(&r, &session, &ver) != NXM_T_ERR || ver == NXM_VERSION)
            return;
        if (nxm_rd_u8(&r) == NXM_E_VERSION && !r.err && c->conn == NXM_CONN_HELLO) {
            c->conn = NXM_CONN_VERSION_MISMATCH;
            emit(c, NXM_EV_OFFLINE, NXM_E_VERSION);
        }
        return;
    }
    if (len > sizeof(c->rxbuf)) return;
    memcpy(c->rxbuf, data, len);
    const uint8_t *plain;
    size_t plain_len;
    bool authenticated;
    int peer = nxm_ns_recv(&c->ns, from, c->rxbuf, len, now_us, &plain, &plain_len, &authenticated);
    if (peer < 0 || !plain) return;
    nxm_rd r;
    nxm_rd_init(&r, plain, plain_len);
    uint32_t session = 0;
    uint8_t ver = 0;
    int type = nxm_rd_hdr(&r, &session, &ver);
    if (type < 0 || ver != NXM_VERSION) return;
    if (peer == NXM_CLI_SRV_PEER) {
        if (!nxm_addr_eq(from, c->cfg.server)) return;
        if (type == NXM_T_PUNCH || type == NXM_T_DATA) return; /* peers' packets never come in the server's session */
        on_server_packet(c, type, session, &r, now_us);
        return;
    }
    if (type == NXM_T_PUNCH) on_punch(c, peer, from, session, &r, now_us);
    else if (type == NXM_T_DATA) on_data(c, peer, from, session, &r, now_us);
}

/* ------------------------------------------------------------------ */
/* timers                                                              */

void nxm_client_tick(nxm_client *c, uint64_t now_us) {
    c->now_us = now_us;
    if (c->conn == NXM_CONN_IDLE || c->conn == NXM_CONN_VERSION_MISMATCH) return;
    nxm_ns_tick(&c->ns, now_us);

    if (c->conn == NXM_CONN_HELLO) {
        if (now_us - c->last_hello_us >= NXM_HELLO_INTERVAL_US) send_hello(c, now_us);
    } else {
        if (now_us - c->last_server_rx_us > NXM_SERVER_SILENT_US) {
            go_offline(c, now_us);
        } else if (now_us - c->last_ping_us >= NXM_PING_INTERVAL_US) {
            uint8_t buf[16];
            nxm_wr w;
            nxm_wr_init(&w, buf, sizeof(buf));
            nxm_wr_hdr(&w, NXM_T_PING, c->client_id);
            nxm_wr_u32(&w, (uint32_t)now_us);
            srv_tx(c, buf, w.pos);
            c->last_ping_us = now_us;
        }
    }

    if (c->req_type && !c->req_done) {
        uint64_t limit = c->req_type == NXM_T_SCAN ? NXM_SCAN_TIMEOUT_US : NXM_REQ_TIMEOUT_US;
        if (now_us - c->req_first_us >= limit) {
            /* a scan that got part of its answer is still a usable scan */
            if (c->req_type == NXM_T_SCAN && c->scan_total >= 0) req_finish(c, NXM_OK, (uint32_t)nxm_client_scan_count(c));
            else req_finish(c, NXM_E_TIMEOUT, 0);
        } else if (now_us - c->req_last_us >= NXM_REQ_RETRY_US && c->conn == NXM_CONN_ONLINE &&
                   !(c->req_type == NXM_T_SCAN && c->scan_total >= 0)) {
            srv_tx(c, c->req_buf, c->req_len);
            c->req_last_us = now_us;
        }
    }

    if (!c->in_room) return;
    for (int slot = 0; slot < NXM_MAX_NODES; slot++) {
        nxm_peer *p = &c->peers[slot];
        if (!p->present || slot == c->my_slot) continue;
        rx_window_roll(p, now_us);
        bool any_fast = false;
        for (int k = 0; k < NXM_CAND_COUNT; k++)
            if (p->cand[k].valid && !p->cand[k].confirmed && now_us - p->cand[k].added_us < NXM_PUNCH_FAST_PERIOD_US)
                any_fast = true;
        uint64_t interval = any_fast ? NXM_PUNCH_FAST_US : NXM_PUNCH_SLOW_US;
        if (now_us - p->last_punch_us >= interval) {
            p->last_punch_us = now_us;
            if (!c->cfg.force_relay)
                for (int k = 0; k < NXM_CAND_COUNT; k++)
                    if (p->cand[k].valid) send_punch(c, slot, p->cand[k].addr, 0, 0, now_us);
        }
        /* without a direct path the relay carries our RTT probe and loss report */
        if (peer_best(c, p, now_us) < 0 && now_us - p->last_relay_punch_us >= NXM_PUNCH_SLOW_US) {
            p->last_relay_punch_us = now_us;
            send_punch(c, slot, c->cfg.server, NXM_PUNCH_F_RELAYED, 0, now_us);
        }
    }
    /* server gone and nobody left to talk to: the room is dead */
    if ((c->conn != NXM_CONN_ONLINE || c->orphaned) && now_us - c->last_peer_rx_us > NXM_ROOM_ORPHAN_US)
        room_closed(c, NXM_CLOSE_SIGNAL_LOST);
}

void nxm_client_get_stats(const nxm_client *c, uint64_t now_us, nxm_stats *out) {
    memset(out, 0, sizeof(*out));
    out->conn = c->conn;
    out->in_room = c->in_room;
    out->orphaned = c->orphaned;
    out->my_slot = c->my_slot;
    out->server_rtt_us = c->server_rtt_us;
    out->public_addr = c->public_addr;
    if (!c->in_room) return;
    for (int i = 0; i < NXM_MAX_NODES; i++) {
        const nxm_peer *p = &c->peers[i];
        nxm_peer_stats *s = &out->peers[i];
        if (!p->present || i == c->my_slot) continue;
        int best = peer_best(c, p, now_us);
        s->present = true;
        s->path = best >= 0 ? NXM_PATH_DIRECT : (c->conn == NXM_CONN_ONLINE ? NXM_PATH_RELAY : NXM_PATH_NONE);
        s->cand = best >= 0 ? (uint8_t)best : 0;
        s->rtt_us = best >= 0 ? p->cand[best].rtt_us : p->relay_rtt_us;
        s->redundancy = peer_redundancy(c, p);
        s->loss_permille = p->loss_permille;
        s->residual_permille = p->residual_permille;
        s->peer_loss_permille = p->peer_loss_permille;
        s->tx_frames = p->tx_frames;
        s->tx_relayed = p->tx_relayed;
        s->rx_frames = p->rx_frames;
        s->rx_recovered = p->rx_recovered;
    }
}
