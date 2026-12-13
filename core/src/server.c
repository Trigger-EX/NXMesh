#include "nxm/server.h"

#include <stdarg.h>
#include <stdio.h>

#define CLIENT_INDEX_BITS 10
#define CLIENT_INDEX_MASK ((1u << CLIENT_INDEX_BITS) - 1)

static void slog(nxm_server *s, const char *fmt, ...) {
    if (!s->log) return;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    s->log(s->user, buf);
}

static void ns_send(void *user, int peer, const nxm_addr *to, const uint8_t *data, size_t len, bool handshake);
static int ns_lookup(void *user, const uint8_t pub[32], nxm_addr from, bool create);
static void ns_random(void *user, uint8_t *out, size_t len) {
    nxm_server *s = user;
    s->random(s->user, out, len);
}
static void ns_tai64n(void *user, uint8_t out[12]) {
    nxm_server *s = user;
    s->tai64n(s->user, out);
}

void nxm_server_init(nxm_server *s, const nxm_srv_cfg *cfg) {
    memset(s, 0, sizeof(*s));
    s->send = cfg->send;
    s->log = cfg->log;
    s->adm_resp = cfg->adm_resp;
    s->random = cfg->random;
    s->tai64n = cfg->tai64n;
    s->user = cfg->user;
    s->rng = cfg->seed;
    for (int i = 0; i < NXM_SRV_MAX_CLIENTS; i++) s->clients[i].room = -1;
    nxm_ns_cbs cb = {s, ns_send, ns_lookup, ns_random, ns_tai64n};
    nxm_ns_init(&s->ns, cfg->private_key, s->ns_peers, NXM_SRV_MAX_CLIENTS, &cb);
}

const uint8_t *nxm_server_pubkey(const nxm_server *s) { return s->ns.pub; }

static int client_index(nxm_server *s, const nxm_srv_client *c) { return (int)(c - s->clients); }

/* Everything we say to a client goes through its session. */
static void srv_tx(nxm_server *s, nxm_srv_client *c, const uint8_t *buf, size_t len) {
    nxm_ns_send(&s->ns, client_index(s, c), buf, len, NULL, true, s->now_us);
}

static void ns_send(void *user, int peer, const nxm_addr *to, const uint8_t *data, size_t len, bool handshake) {
    nxm_server *s = user;
    (void)handshake;
    if (to) s->send(s->user, *to, data, len);
    else if (peer >= 0 && peer < NXM_SRV_MAX_CLIENTS && s->clients[peer].used) s->send(s->user, s->clients[peer].addr, data, len);
}

static void send_err(nxm_server *s, nxm_srv_client *c, uint8_t code) {
    uint8_t buf[16];
    nxm_wr w;
    nxm_wr_init(&w, buf, sizeof(buf));
    nxm_wr_hdr(&w, NXM_T_ERR, c->id);
    nxm_wr_u8(&w, code);
    srv_tx(s, c, buf, w.pos);
}

/* A client still speaking protocol v1 (plaintext) learns it is out of date.
 * Smaller than the HELLO that triggers it, so useless as an amplifier. */
static void send_legacy_version_err(nxm_server *s, nxm_addr to, uint32_t session) {
    uint8_t buf[16];
    nxm_wr w;
    nxm_wr_init(&w, buf, sizeof(buf));
    nxm_wr_u8(&w, NXM_MAGIC0);
    nxm_wr_u8(&w, NXM_MAGIC1);
    nxm_wr_u8(&w, NXM_VERSION);
    nxm_wr_u8(&w, NXM_T_ERR);
    nxm_wr_u32(&w, session);
    nxm_wr_u8(&w, NXM_E_VERSION);
    s->send(s->user, to, buf, w.pos);
}

static void send_resp(nxm_server *s, nxm_srv_client *c) {
    uint8_t buf[32];
    nxm_wr w;
    nxm_wr_init(&w, buf, sizeof(buf));
    nxm_wr_hdr(&w, NXM_T_RESP, c->id);
    nxm_wr_u16(&w, c->resp_req_id);
    nxm_wr_u8(&w, c->resp_type);
    nxm_wr_u8(&w, c->resp_status);
    nxm_wr_u32(&w, c->resp_value);
    srv_tx(s, c, buf, w.pos);
}

static void respond(nxm_server *s, nxm_srv_client *c, uint16_t req_id, uint8_t type, uint8_t status, uint32_t value) {
    c->have_resp = true;
    c->resp_req_id = req_id;
    c->resp_type = type;
    c->resp_status = status;
    c->resp_value = value;
    send_resp(s, c);
}

/* Send this client's current room state (or the pending "closed" notice). */
static void push_state(nxm_server *s, nxm_srv_client *c, uint64_t now_us) {
    uint8_t buf[NXM_MAX_PACKET];
    nxm_wr w;
    nxm_wr_init(&w, buf, sizeof(buf));
    nxm_wr_hdr(&w, NXM_T_STATE, c->id);
    nxm_wr_u32(&w, c->push_version);
    if (c->push_closed || c->room < 0) {
        nxm_wr_u32(&w, c->closed_key);
        nxm_wr_u8(&w, 0);
        nxm_wr_u8(&w, NXM_STATE_F_CLOSED);
        nxm_wr_u8(&w, c->closed_reason);
        nxm_wr_u8(&w, 0);
    } else {
        const nxm_srv_room *r = &s->rooms[c->room];
        nxm_wr_u32(&w, r->key);
        nxm_wr_u8(&w, (uint8_t)c->slot);
        nxm_wr_u8(&w, 0);
        nxm_wr_u8(&w, 0);
        nxm_wr_u8(&w, 0);
        nxm_wr_bytes(&w, r->netinfo, NXM_NETINFO_SIZE);
        for (int i = 0; i < NXM_MAX_NODES; i++) {
            const nxm_srv_client *m = r->members[i] >= 0 ? &s->clients[r->members[i]] : NULL;
            nxm_wr_u32(&w, m ? m->id : 0);
            nxm_wr_u32(&w, m ? m->addr.ip : 0);
            nxm_wr_u16(&w, m ? m->addr.port : 0);
            nxm_wr_u32(&w, m ? m->lan.ip : 0);
            nxm_wr_u16(&w, m ? m->lan.port : 0);
        }
    }
    if (!w.err) srv_tx(s, c, buf, w.pos);
    /* the members' keys ride in their own packet, to keep STATE under the MTU */
    if (!c->push_closed && c->room >= 0) {
        const nxm_srv_room *r = &s->rooms[c->room];
        nxm_wr_init(&w, buf, sizeof(buf));
        nxm_wr_hdr(&w, NXM_T_KEYS, c->id);
        nxm_wr_u32(&w, c->push_version);
        for (int i = 0; i < NXM_MAX_NODES; i++) {
            const nxm_srv_client *m = r->members[i] >= 0 ? &s->clients[r->members[i]] : NULL;
            nxm_wr_u32(&w, m ? m->id : 0);
            if (m) nxm_wr_bytes(&w, m->pub, 32);
            else nxm_wr_zero(&w, 32);
        }
        if (!w.err) srv_tx(s, c, buf, w.pos);
    }
    c->last_push_us = now_us;
}

static void mark_push(nxm_server *s, nxm_srv_client *c, uint64_t now_us) {
    c->push_version++;
    push_state(s, c, now_us);
}

static void room_push_all(nxm_server *s, nxm_srv_room *r, uint64_t now_us) {
    for (int i = 0; i < NXM_MAX_NODES; i++)
        if (r->members[i] >= 0) mark_push(s, &s->clients[r->members[i]], now_us);
}

static void room_recount(nxm_srv_room *r) {
    uint8_t n = 0;
    for (int i = 0; i < NXM_MAX_NODES; i++) {
        uint8_t *node = nxm_ni_node(r->netinfo, i);
        node[NXM_NODE_ID] = (uint8_t)i;
        if (r->members[i] >= 0) {
            node[NXM_NODE_CONNECTED] = 1;
            n++;
        } else {
            node[NXM_NODE_CONNECTED] = 0;
        }
    }
    r->netinfo[NXM_NI_NODE_COUNT] = n;
}

static void room_set_node(nxm_srv_room *r, int slot, const nxm_srv_client *c, const uint8_t *username, uint16_t lcv) {
    uint8_t *node = nxm_ni_node(r->netinfo, slot);
    memset(node, 0, NXM_NODE_SIZE);
    nxm_put32(node + NXM_NODE_IP, nxm_slot_ip(slot));
    nxm_fake_mac(node + NXM_NODE_MAC, c->id);
    memcpy(node + NXM_NODE_USERNAME, username, NXM_USERNAME_SIZE);
    node[NXM_NODE_USERNAME + NXM_USERNAME_SIZE - 1] = 0;
    nxm_put16(node + NXM_NODE_LCV, lcv);
}

/* Tell a client its room is gone. */
static void client_closed(nxm_server *s, nxm_srv_client *c, uint32_t key, uint8_t reason, uint64_t now_us) {
    c->room = -1;
    c->slot = 0;
    c->push_closed = true;
    c->closed_reason = reason;
    c->closed_key = key;
    mark_push(s, c, now_us);
}

static void room_destroy(nxm_server *s, nxm_srv_room *r, uint8_t reason, int except_client, uint64_t now_us) {
    for (int i = 0; i < NXM_MAX_NODES; i++) {
        int ci = r->members[i];
        r->members[i] = -1;
        if (ci < 0) continue;
        nxm_srv_client *m = &s->clients[ci];
        if (ci == except_client) {
            m->room = -1;
            m->slot = 0;
        } else {
            client_closed(s, m, r->key, reason, now_us);
        }
    }
    slog(s, "room %08x closed (reason %u)", r->key, reason);
    r->used = false;
    s->stats.rooms--;
}

/* Remove a client from whatever room it is in. notify_self controls whether the
 * leaving client gets a "closed" push (no for a voluntary leave or a timeout). */
static void client_leave_room(nxm_server *s, nxm_srv_client *c, uint8_t host_reason, uint64_t now_us) {
    if (c->room < 0) return;
    nxm_srv_room *r = &s->rooms[c->room];
    int ci = client_index(s, c);
    if (c->slot == 0) {
        room_destroy(s, r, host_reason, ci, now_us);
        return;
    }
    r->members[c->slot] = -1;
    c->room = -1;
    c->slot = 0;
    room_recount(r);
    room_push_all(s, r, now_us);
}

static void client_free(nxm_server *s, nxm_srv_client *c, uint64_t now_us) {
    client_leave_room(s, c, NXM_CLOSE_DESTROYED_BY_SYSTEM, now_us);
    nxm_ns_peer_clear(&s->ns, client_index(s, c));
    if (c->adm) s->stats.adm_clients--;
    c->used = false;
    s->stats.clients--;
}

static nxm_srv_client *client_alloc(nxm_server *s, nxm_addr from, uint64_t now_us) {
    int per_ip = 0, free_idx = -1;
    for (int i = 0; i < NXM_SRV_MAX_CLIENTS; i++) {
        nxm_srv_client *c = &s->clients[i];
        if (!c->used) {
            if (free_idx < 0) free_idx = i;
            continue;
        }
        if (c->addr.ip == from.ip) per_ip++;
    }
    if (free_idx < 0 || per_ip >= NXM_SRV_MAX_PER_IP) return NULL;
    nxm_srv_client *c = &s->clients[free_idx];
    memset(c, 0, sizeof(*c));
    c->used = true;
    /* random upper bits make the id unguessable; low bits index the table */
    do {
        c->id = ((uint32_t)nxm_rand64(&s->rng) << CLIENT_INDEX_BITS) | (uint32_t)free_idx;
    } while (c->id == 0);
    c->addr = from;
    c->room = -1;
    c->last_rx_us = now_us;
    s->stats.clients++;
    return c;
}

static void send_welcome(nxm_server *s, nxm_srv_client *c, bool resumed) {
    uint8_t buf[32];
    nxm_wr w;
    nxm_wr_init(&w, buf, sizeof(buf));
    nxm_wr_hdr(&w, NXM_T_WELCOME, c->id);
    nxm_wr_u32(&w, c->addr.ip);
    nxm_wr_u16(&w, c->addr.port);
    nxm_wr_u8(&w, resumed ? 1 : 0);
    nxm_wr_u8(&w, c->room >= 0 ? 1 : 0);
    srv_tx(s, c, buf, w.pos);
}

/* The handshake named a client key: find its record, or (create) make one
 * once the initiator has proved it holds the key. */
static int ns_lookup(void *user, const uint8_t pub[32], nxm_addr from, bool create) {
    nxm_server *s = user;
    for (int i = 0; i < NXM_SRV_MAX_CLIENTS; i++)
        if (s->clients[i].used && memcmp(s->clients[i].pub, pub, 32) == 0) return i;
    if (!create) return -1;
    nxm_srv_client *c = client_alloc(s, from, s->now_us);
    if (!c) {
        slog(s, "refusing a new client from %u.%u.%u.%u: server full or too many from that address", from.ip >> 24,
             (from.ip >> 16) & 255, (from.ip >> 8) & 255, from.ip & 255);
        return -1;
    }
    memcpy(c->pub, pub, 32);
    int idx = client_index(s, c);
    nxm_ns_peer_set(&s->ns, idx, pub);
    return idx;
}

static void on_hello(nxm_server *s, nxm_srv_client *c, nxm_rd *r, uint64_t now_us) {
    nxm_addr lan;
    lan.ip = nxm_rd_u32(r);
    lan.port = nxm_rd_u16(r);
    char lobby[NXM_LOBBY_SIZE];
    nxm_rd_copy(r, lobby, NXM_LOBBY_SIZE);
    lobby[NXM_LOBBY_SIZE - 1] = 0;
    if (r->err) { s->stats.packets_bad++; return; }
    /* the session is the identity: a second HELLO on it is a resume */
    bool resumed = c->hello;
    c->hello = true;
    c->lan = lan;
    if (c->room < 0) memcpy(c->lobby, lobby, NXM_LOBBY_SIZE);
    send_welcome(s, c, resumed);
    /* a resumed member needs to learn the current endpoints again */
    if (resumed && c->room >= 0) room_push_all(s, &s->rooms[c->room], now_us);
}

static void on_scan(nxm_server *s, nxm_srv_client *c, nxm_rd *r) {
    uint16_t req_id = nxm_rd_u16(r);
    const uint8_t *filter = nxm_rd_bytes(r, NXM_SCANFILTER_SIZE);
    if (!filter) return;
    int match[NXM_SRV_MAX_SCAN], n = 0;
    for (int i = 0; i < NXM_SRV_MAX_ROOMS && n < NXM_SRV_MAX_SCAN; i++) {
        const nxm_srv_room *room = &s->rooms[i];
        if (!room->used || strncmp(room->lobby, c->lobby, NXM_LOBBY_SIZE) != 0) continue;
        if (nxm_scan_match(filter, room->netinfo)) match[n++] = i;
    }
    uint8_t buf[NXM_MAX_PACKET];
    for (int i = 0; i < (n ? n : 1); i++) {
        nxm_wr w;
        nxm_wr_init(&w, buf, sizeof(buf));
        nxm_wr_hdr(&w, NXM_T_SCAN_ITEM, c->id);
        nxm_wr_u16(&w, req_id);
        nxm_wr_u8(&w, (uint8_t)i);
        nxm_wr_u8(&w, (uint8_t)n);
        if (n) nxm_wr_bytes(&w, s->rooms[match[i]].netinfo, NXM_NETINFO_SIZE);
        srv_tx(s, c, buf, w.pos);
    }
}

static void on_create(nxm_server *s, nxm_srv_client *c, nxm_rd *r, uint64_t now_us) {
    uint16_t req_id = nxm_rd_u16(r);
    const uint8_t *ni = nxm_rd_bytes(r, NXM_NETINFO_SIZE);
    if (!ni) return;
    client_leave_room(s, c, NXM_CLOSE_DESTROYED_BY_USER, now_us);
    int ri = -1;
    for (int i = 0; i < NXM_SRV_MAX_ROOMS; i++)
        if (!s->rooms[i].used) { ri = i; break; }
    if (ri < 0) { respond(s, c, req_id, NXM_T_CREATE, NXM_E_SERVER_FULL, 0); return; }
    nxm_srv_room *room = &s->rooms[ri];
    memset(room, 0, sizeof(*room));
    room->used = true;
    do { room->key = (uint32_t)nxm_rand64(&s->rng); } while (room->key == 0);
    memcpy(room->lobby, c->lobby, NXM_LOBBY_SIZE);
    memcpy(room->netinfo, ni, NXM_NETINFO_SIZE);
    for (int i = 0; i < NXM_MAX_NODES; i++) room->members[i] = -1;

    uint8_t *out = room->netinfo;
    /* the session id is how stations name the room: it must be unique here */
    for (;;) {
        bool clash = false;
        for (int i = 0; i < NXM_SRV_MAX_ROOMS; i++) {
            if (i != ri && s->rooms[i].used &&
                memcmp(s->rooms[i].netinfo + NXM_NI_SESSION_ID, out + NXM_NI_SESSION_ID, NXM_SESSION_ID_SIZE) == 0) {
                clash = true;
                break;
            }
        }
        if (!clash) break;
        uint64_t a = nxm_rand64(&s->rng), b = nxm_rand64(&s->rng);
        memcpy(out + NXM_NI_SESSION_ID, &a, 8);
        memcpy(out + NXM_NI_SESSION_ID + 8, &b, 8);
    }
    nxm_fake_mac(out + NXM_NI_BSSID, c->id);
    if (out[NXM_NI_NODE_COUNT_MAX] == 0 || out[NXM_NI_NODE_COUNT_MAX] > NXM_MAX_NODES) out[NXM_NI_NODE_COUNT_MAX] = NXM_MAX_NODES;
    if (nxm_get16(out + NXM_NI_ADV_SIZE) > NXM_ADV_MAX) nxm_put16(out + NXM_NI_ADV_SIZE, NXM_ADV_MAX);
    if (out[NXM_NI_SSID] > 32) out[NXM_NI_SSID] = 32;

    /* keep the host's name/version, rebuild everything else in the node table */
    uint8_t username[NXM_USERNAME_SIZE];
    memcpy(username, ni + NXM_NI_NODES + NXM_NODE_USERNAME, NXM_USERNAME_SIZE);
    uint16_t lcv = nxm_get16(ni + NXM_NI_NODES + NXM_NODE_LCV);
    memset(out + NXM_NI_NODES, 0, NXM_NODE_SIZE * NXM_MAX_NODES);
    room->members[0] = client_index(s, c);
    room_set_node(room, 0, c, username, lcv);
    room_recount(room);

    c->room = ri;
    c->slot = 0;
    c->push_closed = false;
    s->stats.rooms++;
    slog(s, "room %08x created by %08x lcid %016llx lobby '%s'", room->key, c->id,
         (unsigned long long)nxm_get64(out + NXM_NI_LCID), room->lobby);
    respond(s, c, req_id, NXM_T_CREATE, NXM_OK, room->key);
    mark_push(s, c, now_us);
}

static void on_update(nxm_server *s, nxm_srv_client *c, nxm_rd *r, uint64_t now_us) {
    uint16_t req_id = nxm_rd_u16(r);
    uint8_t policy = nxm_rd_u8(r);
    uint8_t has_adv = nxm_rd_u8(r);
    uint16_t adv_len = nxm_rd_u16(r);
    const uint8_t *adv = nxm_rd_bytes(r, adv_len);
    if (r->err || adv_len > NXM_ADV_MAX) return;
    if (c->room < 0 || c->slot != 0) { respond(s, c, req_id, NXM_T_UPDATE, NXM_E_NOT_HOST, 0); return; }
    nxm_srv_room *room = &s->rooms[c->room];
    room->netinfo[NXM_NI_ACCEPT_POLICY] = policy;
    if (has_adv) {
        memset(room->netinfo + NXM_NI_ADV_DATA, 0, NXM_ADV_MAX);
        if (adv_len) memcpy(room->netinfo + NXM_NI_ADV_DATA, adv, adv_len);
        nxm_put16(room->netinfo + NXM_NI_ADV_SIZE, adv_len);
    }
    respond(s, c, req_id, NXM_T_UPDATE, NXM_OK, 0);
    room_push_all(s, room, now_us);
}

static void on_join(nxm_server *s, nxm_srv_client *c, nxm_rd *r, uint64_t now_us) {
    uint16_t req_id = nxm_rd_u16(r);
    const uint8_t *sid = nxm_rd_bytes(r, NXM_SESSION_ID_SIZE);
    uint16_t lcv = nxm_rd_u16(r);
    const uint8_t *username = nxm_rd_bytes(r, NXM_USERNAME_SIZE);
    if (r->err) return;
    client_leave_room(s, c, NXM_CLOSE_DESTROYED_BY_USER, now_us);
    nxm_srv_room *room = NULL;
    for (int i = 0; i < NXM_SRV_MAX_ROOMS; i++) {
        nxm_srv_room *k = &s->rooms[i];
        if (k->used && strncmp(k->lobby, c->lobby, NXM_LOBBY_SIZE) == 0 &&
            memcmp(k->netinfo + NXM_NI_SESSION_ID, sid, NXM_SESSION_ID_SIZE) == 0) {
            room = k;
            break;
        }
    }
    if (!room) { respond(s, c, req_id, NXM_T_JOIN, NXM_E_NO_ROOM, 0); return; }
    if (room->netinfo[NXM_NI_ACCEPT_POLICY] == NXM_POLICY_REJECT_ALL) {
        respond(s, c, req_id, NXM_T_JOIN, NXM_E_REJECTED, 0);
        return;
    }
    int slot = -1;
    for (int i = 1; i < room->netinfo[NXM_NI_NODE_COUNT_MAX]; i++)
        if (room->members[i] < 0) { slot = i; break; }
    if (slot < 0) { respond(s, c, req_id, NXM_T_JOIN, NXM_E_FULL, 0); return; }
    room->members[slot] = client_index(s, c);
    room_set_node(room, slot, c, username, lcv);
    room_recount(room);
    c->room = (int)(room - s->rooms);
    c->slot = slot;
    c->push_closed = false;
    respond(s, c, req_id, NXM_T_JOIN, NXM_OK, (uint32_t)slot);
    room_push_all(s, room, now_us);
}

static void on_relay(nxm_server *s, nxm_srv_client *c, nxm_rd *r) {
    uint8_t dst = nxm_rd_u8(r);
    size_t inner_len = nxm_rd_left(r);
    const uint8_t *inner = nxm_rd_bytes(r, inner_len);
    if (!inner || c->room < 0 || dst >= NXM_MAX_NODES || dst == c->slot) return;
    const nxm_srv_room *room = &s->rooms[c->room];
    if (room->members[dst] < 0) return;
    /* The inner packet is encrypted between the two consoles; we cannot read
     * it and only check that it has the shape of one. The receiver
     * authenticates it, so forging or replaying through us gets nowhere. */
    if (!nxm_ns_is_msg(inner, inner_len)) {
        s->stats.packets_bad++;
        return;
    }
    s->stats.relayed_packets++;
    s->stats.relayed_bytes += inner_len;
    s->send(s->user, s->clients[room->members[dst]].addr, inner, inner_len);
}

/* A console's remote admin link says hello (every 2 s); WELCOME is the answer
 * and its keepalive. */
static void on_adm_hello(nxm_server *s, nxm_srv_client *c, nxm_rd *r) {
    uint16_t adm_ver = nxm_rd_u16(r);
    uint8_t flags = nxm_rd_u8(r);
    uint32_t uptime = nxm_rd_u32(r);
    char name[32], version[32];
    nxm_rd_copy(r, name, sizeof(name));
    nxm_rd_copy(r, version, sizeof(version));
    if (r->err || adm_ver == 0) { s->stats.packets_bad++; return; }
    name[sizeof(name) - 1] = 0;
    version[sizeof(version) - 1] = 0;
    /* a game session cannot turn into an admin link or back */
    if (c->hello && !c->adm) { s->stats.packets_bad++; return; }
    if (!c->adm) {
        c->adm = true;
        s->stats.adm_clients++;
        slog(s, "admin link up: console '%s' (%s) as %08x from %u.%u.%u.%u:%u", name, version, c->id, c->addr.ip >> 24,
             (c->addr.ip >> 16) & 255, (c->addr.ip >> 8) & 255, c->addr.ip & 255, c->addr.port);
    }
    c->adm_flags = flags;
    c->adm_uptime_s = uptime;
    memcpy(c->adm_name, name, sizeof(name));
    memcpy(c->adm_version, version, sizeof(version));
    send_welcome(s, c, false);
}

static void on_adm_resp(nxm_server *s, nxm_srv_client *c, nxm_rd *r) {
    uint32_t req_id = nxm_rd_u32(r);
    uint8_t status = nxm_rd_u8(r);
    if (r->err || !c->adm) { s->stats.packets_bad++; return; }
    size_t len = nxm_rd_left(r);
    const uint8_t *data = nxm_rd_bytes(r, len);
    if (s->adm_resp) s->adm_resp(s->user, c->id, req_id, status, data, len);
}

const nxm_srv_client *nxm_server_adm_client(const nxm_server *s, uint32_t client_id) {
    const nxm_srv_client *c = &s->clients[client_id & CLIENT_INDEX_MASK];
    return c->used && c->adm && c->id == client_id ? c : NULL;
}

int nxm_server_adm_request(nxm_server *s, uint32_t client_id, uint32_t req_id, const uint8_t *body, size_t len) {
    nxm_srv_client *c = (nxm_srv_client *)nxm_server_adm_client(s, client_id);
    if (!c) return -1;
    uint8_t buf[NXM_MAX_PACKET];
    nxm_wr w;
    nxm_wr_init(&w, buf, sizeof(buf));
    nxm_wr_hdr(&w, NXM_T_ADM_REQ, c->id);
    nxm_wr_u32(&w, req_id);
    nxm_wr_bytes(&w, body, len);
    if (w.err) return -1;
    srv_tx(s, c, buf, w.pos);
    return 0;
}

void nxm_server_on_packet(nxm_server *s, nxm_addr from, const uint8_t *data, size_t len, uint64_t now_us) {
    s->now_us = now_us;
    s->stats.packets_in++;
    if (len >= 2 && data[0] == NXM_MAGIC0 && data[1] == NXM_MAGIC1) {
        /* protocol v1 in the clear: only ever answered with "update" */
        nxm_rd r;
        nxm_rd_init(&r, data, len);
        uint32_t session = 0;
        uint8_t ver = 0;
        if (nxm_rd_hdr(&r, &session, &ver) == NXM_T_HELLO && ver != NXM_VERSION && len >= 56)
            send_legacy_version_err(s, from, session);
        s->stats.packets_bad++;
        return;
    }
    if (len > sizeof(s->rxbuf)) { s->stats.packets_bad++; return; }
    memcpy(s->rxbuf, data, len);
    const uint8_t *plain;
    size_t plain_len;
    bool authenticated;
    int idx = nxm_ns_recv(&s->ns, from, s->rxbuf, len, now_us, &plain, &plain_len, &authenticated);
    if (idx < 0 || idx >= NXM_SRV_MAX_CLIENTS || !s->clients[idx].used) return;
    nxm_srv_client *c = &s->clients[idx];
    if (!authenticated) return;
    c->last_rx_us = now_us;
    /* roaming: an authenticated packet tells us where the client is now */
    if (!nxm_addr_eq(c->addr, from)) {
        c->addr = from;
        if (c->room >= 0) room_push_all(s, &s->rooms[c->room], now_us);
    }
    if (!plain) return; /* keepalive */

    nxm_rd r;
    nxm_rd_init(&r, plain, plain_len);
    uint8_t ver = 0;
    int type = nxm_rd_hdr(&r, NULL, &ver);
    if (type < 0 || ver != NXM_VERSION) { s->stats.packets_bad++; return; }
    if (type == NXM_T_ADM_HELLO) { on_adm_hello(s, c, &r); return; }
    if (type == NXM_T_ADM_RESP) { on_adm_resp(s, c, &r); return; }
    if (type == NXM_T_HELLO) {
        if (c->adm) { s->stats.packets_bad++; return; }
        on_hello(s, c, &r, now_us);
        return;
    }
    if (!c->hello) { send_err(s, c, NXM_E_NEED_HELLO); return; }

    switch (type) {
        case NXM_T_PING: {
            uint32_t t = nxm_rd_u32(&r);
            if (r.err) break;
            uint8_t buf[16];
            nxm_wr w;
            nxm_wr_init(&w, buf, sizeof(buf));
            nxm_wr_hdr(&w, NXM_T_PONG, c->id);
            nxm_wr_u32(&w, t);
            nxm_wr_u8(&w, c->room >= 0 ? 1 : 0);
            srv_tx(s, c, buf, w.pos);
            break;
        }
        case NXM_T_RELAY:
            on_relay(s, c, &r);
            break;
        case NXM_T_STATE_ACK: {
            uint32_t v = nxm_rd_u32(&r);
            if (!r.err && v == c->push_version) c->acked_version = v;
            break;
        }
        case NXM_T_SCAN:
            on_scan(s, c, &r);
            break;
        case NXM_T_CREATE:
        case NXM_T_UPDATE:
        case NXM_T_JOIN:
        case NXM_T_LEAVE: {
            /* peek the request id: a retransmit gets the cached answer */
            nxm_rd peek = r;
            uint16_t req_id = nxm_rd_u16(&peek);
            if (peek.err) break;
            if (c->have_resp && c->resp_req_id == req_id && c->resp_type == type) { send_resp(s, c); break; }
            if (type == NXM_T_CREATE) on_create(s, c, &r, now_us);
            else if (type == NXM_T_UPDATE) on_update(s, c, &r, now_us);
            else if (type == NXM_T_JOIN) on_join(s, c, &r, now_us);
            else {
                client_leave_room(s, c, NXM_CLOSE_DESTROYED_BY_USER, now_us);
                c->push_closed = false;
                c->acked_version = c->push_version;
                respond(s, c, req_id, NXM_T_LEAVE, NXM_OK, 0);
            }
            break;
        }
        default:
            s->stats.packets_bad++;
            break;
    }
}

void nxm_server_tick(nxm_server *s, uint64_t now_us) {
    s->last_tick_us = now_us;
    s->now_us = now_us;
    nxm_ns_tick(&s->ns, now_us);
    for (int i = 0; i < NXM_SRV_MAX_CLIENTS; i++) {
        nxm_srv_client *c = &s->clients[i];
        if (!c->used) continue;
        uint64_t timeout = c->adm ? NXM_ADM_SERVER_TIMEOUT_US : NXM_SRV_CLIENT_TIMEOUT_US;
        if (now_us - c->last_rx_us > timeout) {
            if (c->adm)
                slog(s, "admin link down: console '%s' (%08x) silent for %llu s", c->adm_name, c->id,
                     (unsigned long long)(timeout / 1000000ull));
            else slog(s, "client %08x timed out", c->id);
            client_free(s, c, now_us);
            continue;
        }
        if (c->acked_version != c->push_version && now_us - c->last_push_us >= NXM_SRV_PUSH_INTERVAL_US)
            push_state(s, c, now_us);
    }
}

uint64_t nxm_server_poll_hint_us(const nxm_server *s) {
    if (s->stats.clients == 0) return 0;
    /* rooms only exist with game clients in them, but be explicit: room state
     * pushes retransmit every 300 ms */
    if (s->stats.rooms > 0 || s->stats.clients > s->stats.adm_clients) return NXM_SRV_TICK_US;
    return NXM_SRV_SLOW_TICK_US;
}
