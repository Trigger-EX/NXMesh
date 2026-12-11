#include "sim.h"

#include <stdio.h>
#include <stdlib.h>

double sim_frand(sim *s) { return (double)(nxm_rand64(&s->rng) >> 11) / (double)(1ull << 53); }

static uint32_t nat_public_ip(int nat_id) { return 0x64000000u + (uint32_t)nat_id; } /* 100.0.0.x */

static bool link_drop(sim *s, sim_link *l) {
    if (l->in_burst) {
        if (sim_frand(s) < l->burst_stay) return true;
        l->in_burst = false;
    }
    if (l->loss > 0 && sim_frand(s) < l->loss) {
        l->in_burst = l->burst_stay > 0;
        return true;
    }
    return false;
}

static uint32_t link_delay(sim *s, const sim_link *l) {
    return l->delay_us + (l->jitter_us ? (uint32_t)(sim_frand(s) * l->jitter_us) : 0);
}

static void push_event(sim *s, uint64_t at, nxm_addr from, nxm_addr to, int to_node, const uint8_t *data, size_t len) {
    if (s->n_events >= SIM_MAX_EVENTS || len > sizeof(s->events[0].data)) {
        int hist[64] = {0};
        for (int i = 0; i < s->n_events; i++) hist[s->events[i].data[3] & 63]++;
        fprintf(stderr, "sim: event queue overflow at t=%llu ms; queued packet types:", (unsigned long long)(s->now_us / 1000));
        for (int i = 0; i < 64; i++) if (hist[i]) fprintf(stderr, " %d:%d", i, hist[i]);
        fprintf(stderr, "\n");
        abort();
    }
    if (to_node != -3) {
        s->wire_pkts++;
        if (s->watch_len)
            for (size_t i = 0; i + s->watch_len <= len; i++)
                if (!memcmp(data + i, s->watch, s->watch_len)) { s->watch_hits++; break; }
        if (s->tap) s->tap(s, from, to, data, len);
    }
    sim_event *e = &s->events[s->n_events++];
    e->at_us = at;
    e->order = s->order++;
    e->from = from;
    e->to = to;
    e->to_node = to_node;
    e->len = (uint16_t)len;
    memcpy(e->data, data, len);
}

/* Outbound through the node's NAT: returns the public source address. */
static nxm_addr nat_out(sim *s, sim_node *n, nxm_addr dst) {
    if (n->nat == SIM_NAT_NONE) return n->priv;
    sim_mapping *free_m = NULL;
    for (int i = 0; i < SIM_MAX_MAPPINGS; i++) {
        sim_mapping *m = &s->maps[i];
        if (!m->used) {
            if (!free_m) free_m = m;
            continue;
        }
        if (!nxm_addr_eq(m->priv, n->priv)) continue;
        if (n->nat == SIM_NAT_SYMMETRIC && !nxm_addr_eq(m->dst, dst)) continue;
        bool known = false;
        for (int k = 0; k < m->n_allowed; k++)
            if (nxm_addr_eq(m->allowed[k], dst)) known = true;
        if (!known && m->n_allowed < 16) m->allowed[m->n_allowed++] = dst;
        return m->pub;
    }
    if (!free_m) {
        fprintf(stderr, "sim: out of NAT mappings\n");
        abort();
    }
    memset(free_m, 0, sizeof(*free_m));
    free_m->used = true;
    free_m->priv = n->priv;
    free_m->dst = dst;
    free_m->pub.ip = nat_public_ip(n->nat_id);
    free_m->pub.port = s->next_port++;
    free_m->allowed[free_m->n_allowed++] = dst;
    return free_m->pub;
}

/* Inbound: which node (if any) does a packet to public address `to` reach? */
static sim_node *nat_in(sim *s, nxm_addr from, nxm_addr to) {
    for (int i = 0; i < s->n_nodes; i++)
        if (s->nodes[i].nat == SIM_NAT_NONE && nxm_addr_eq(s->nodes[i].priv, to)) return &s->nodes[i];
    for (int i = 0; i < SIM_MAX_MAPPINGS; i++) {
        sim_mapping *m = &s->maps[i];
        if (!m->used || !nxm_addr_eq(m->pub, to)) continue;
        for (int k = 0; k < m->n_allowed; k++) {
            if (!nxm_addr_eq(m->allowed[k], from)) continue;
            for (int j = 0; j < s->n_nodes; j++)
                if (nxm_addr_eq(s->nodes[j].priv, m->priv)) return &s->nodes[j];
        }
        return NULL; /* mapping exists but the sender is filtered */
    }
    return NULL;
}

static void client_send(void *user, nxm_addr to, const uint8_t *data, size_t len) {
    sim_node *n = user;
    sim *s = n->sim;
    if (n->down) return;
    s->pkts_sent++;
    if (len > s->max_client_tx) s->max_client_tx = len;
    if (link_drop(s, &n->link)) { s->pkts_lost++; return; }
    uint64_t at = s->now_us + link_delay(s, &n->link);
    /* same LAN: private addresses reach each other without touching the NAT */
    for (int i = 0; i < s->n_nodes; i++) {
        sim_node *o = &s->nodes[i];
        if (o != n && o->nat_id == n->nat_id && n->nat != SIM_NAT_NONE && nxm_addr_eq(o->priv, to)) {
            push_event(s, at, n->priv, to, i, data, len);
            return;
        }
    }
    /* no hairpinning: our own NAT's public address is not reachable from inside */
    if (n->nat != SIM_NAT_NONE && to.ip == nat_public_ip(n->nat_id)) return;
    /* private addresses of other LANs are unroutable */
    if ((to.ip >> 24) == 192) return;
    nxm_addr src = nat_out(s, n, to);
    if (nxm_addr_eq(to, s->srv_addr)) push_event(s, at, src, to, -1, data, len);
    else push_event(s, at, src, to, -2, data, len);
}

void sim_inject(sim *s, nxm_addr from, nxm_addr to, const uint8_t *data, size_t len) {
    void (*tap)(struct sim *, nxm_addr, nxm_addr, const uint8_t *, size_t) = s->tap;
    s->tap = NULL;
    push_event(s, s->now_us + 1000, from, to, nxm_addr_eq(to, s->srv_addr) ? -1 : -2, data, len);
    s->tap = tap;
}

static void client_deliver(void *user, int src_slot, uint16_t sport, uint16_t dport, bool broadcast, const uint8_t *data, size_t len) {
    sim_node *n = user;
    if (n->n_rx >= SIM_MAX_RX) return;
    sim_rx *r = &n->rx[n->n_rx++];
    r->src_slot = src_slot;
    r->sport = sport;
    r->dport = dport;
    r->broadcast = broadcast;
    r->len = (uint16_t)len;
    r->tag = len >= 4 ? nxm_get32(data) : 0;
    r->tail = len >= 4 ? nxm_get32(data + len - 4) : 0;
    r->at_us = n->sim->now_us;
}

static void client_event(void *user, int ev, int arg) {
    sim_node *n = user;
    if (ev >= 0 && ev < 8) n->events[ev]++;
    if (ev == NXM_EV_ROOM_CLOSED) { n->n_closed++; n->last_close_reason = arg; }
    if (ev == NXM_EV_ROOM_UPDATED) n->n_updated++;
}

static void server_send(void *user, nxm_addr to, const uint8_t *data, size_t len) {
    sim *s = user;
    if (s->srv_down) return;
    s->pkts_sent++;
    push_event(s, s->now_us + 2000, s->srv_addr, to, -2, data, len);
}

void sim_random(void *user, uint8_t *out, size_t len) {
    uint64_t *st = user;
    for (size_t i = 0; i < len; i += 8) {
        uint64_t r = nxm_rand64(st);
        for (size_t k = 0; k < 8 && i + k < len; k++) out[i + k] = (uint8_t)(r >> (8 * k));
    }
}

static sim *g_tai_sim; /* the clock the TAI64N callbacks read */

static void sim_tai64n(void *user, uint8_t out[12]) {
    (void)user;
    uint64_t now = g_tai_sim ? g_tai_sim->now_us : 0;
    uint64_t sec = 0x400000000000000aull + 1700000000ull + now / 1000000;
    uint32_t ns = (uint32_t)(now % 1000000) * 1000;
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(sec >> (56 - 8 * i));
    for (int i = 0; i < 4; i++) out[8 + i] = (uint8_t)(ns >> (24 - 8 * i));
}

static uint64_t g_srv_rng;
static void srv_random(void *user, uint8_t *out, size_t len) {
    (void)user;
    sim_random(&g_srv_rng, out, len);
}

void sim_server_restart(sim *s, uint64_t seed, nxm_srv_send_fn send, void *user) {
    nxm_srv_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.private_key, s->srv_key, 32);
    cfg.seed = seed;
    cfg.send = send;
    cfg.random = srv_random;
    cfg.tai64n = sim_tai64n;
    cfg.user = user;
    g_srv_rng = seed ^ 0x5EC0;
    g_tai_sim = s;
    nxm_server_init(s->srv, &cfg);
}

static void node_random(void *user, uint8_t *out, size_t len) {
    sim_node *n = user;
    sim_random(&n->rng, out, len);
}

void sim_init(sim *s, uint64_t seed) {
    memset(s, 0, sizeof(*s));
    s->rng = seed;
    s->next_port = 20000;
    s->srv_addr.ip = 0x08080808u;
    s->srv_addr.port = 11453;
    s->srv = malloc(sizeof(*s->srv));
    s->events = malloc(sizeof(sim_event) * SIM_MAX_EVENTS);
    sim_random(&s->rng, s->srv_key, 32);
    sim_server_restart(s, seed ^ 0x1234, server_send, s);
}

void sim_free(sim *s) {
    free(s->srv);
    free(s->events);
}

sim_node *sim_add_client(sim *s, enum sim_nat nat, int nat_id, const char *lobby, uint8_t redundancy) {
    sim_node *n = &s->nodes[s->n_nodes];
    memset(n, 0, sizeof(*n));
    n->sim = s;
    n->index = s->n_nodes++;
    n->nat = nat;
    n->nat_id = nat_id;
    if (nat == SIM_NAT_NONE) {
        n->priv.ip = nat_public_ip(nat_id);
        n->priv.port = 40000;
    } else {
        n->priv.ip = 0xC0A80000u + (uint32_t)(nat_id << 8) + 10u + (uint32_t)n->index; /* 192.168.N.x */
        n->priv.port = 40000;
    }
    n->link.delay_us = 10000;
    nxm_client_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.server = s->srv_addr;
    cfg.lan = n->priv;
    cfg.redundancy = redundancy;
    cfg.seed = nxm_rand64(&s->rng);
    n->rng = nxm_rand64(&s->rng);
    memcpy(cfg.server_key, s->client_server_key ? s->client_server_key : nxm_server_pubkey(s->srv), 32);
    strncpy(cfg.lobby, lobby, NXM_LOBBY_SIZE - 1);
    nxm_client_cbs cb = {n, client_send, client_deliver, client_event, node_random, sim_tai64n};
    nxm_client_init(&n->cli, &cfg, &cb);
    nxm_client_start(&n->cli, s->now_us);
    return n;
}

static int next_event(sim *s) {
    int best = -1;
    for (int i = 0; i < s->n_events; i++) {
        const sim_event *e = &s->events[i];
        if (best < 0 || e->at_us < s->events[best].at_us ||
            (e->at_us == s->events[best].at_us && e->order < s->events[best].order))
            best = i;
    }
    return best;
}

void sim_run(sim *s, uint64_t duration_us) {
    uint64_t end = s->now_us + duration_us;
    uint64_t next_tick = s->now_us;
    static sim_event cur;
    for (;;) {
        int ei = next_event(s);
        uint64_t next_ev = ei >= 0 ? s->events[ei].at_us : UINT64_MAX;
        if (next_tick <= next_ev) {
            if (next_tick > end) break;
            s->now_us = next_tick;
            next_tick += 2000;
            if (!s->srv_down) nxm_server_tick(s->srv, s->now_us);
            for (int i = 0; i < s->n_nodes; i++)
                if (!s->nodes[i].down) nxm_client_tick(&s->nodes[i].cli, s->now_us);
            continue;
        }
        if (next_ev > end) break;
        cur = s->events[ei];
        s->events[ei] = s->events[--s->n_events];
        s->now_us = cur.at_us;
        if (cur.to_node == -1) {
            if (!s->srv_down) nxm_server_on_packet(s->srv, cur.from, cur.data, cur.len, s->now_us);
            continue;
        }
        sim_node *dst = cur.to_node >= 0 ? &s->nodes[cur.to_node] : nat_in(s, cur.from, cur.to);
        if (!dst) { s->pkts_filtered++; continue; }
        if (dst->down) continue;
        /* the receiver's access link adds its own delay and loss; model the
         * delay by re-queueing once */
        if (cur.to_node == -2) {
            if (link_drop(s, &dst->link)) { s->pkts_lost++; continue; }
            push_event(s, s->now_us + link_delay(s, &dst->link), cur.from, cur.to, dst->index, cur.data, cur.len);
            continue;
        }
        nxm_client_on_packet(&dst->cli, cur.from, cur.data, cur.len, s->now_us);
    }
    s->now_us = end;
}
