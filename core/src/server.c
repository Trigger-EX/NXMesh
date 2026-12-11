#include "nxm/server.h"

#include <stdarg.h>
#include <stdio.h>

#define CLIENT_INDEX_BITS 10
#define CLIENT_INDEX_MASK ((1u << CLIENT_INDEX_BITS) - 1)

#if defined(__GNUC__)
__attribute__((unused))
#endif
static void slog(nxm_server *s, const char *fmt, ...) {
    if (!s->log) return;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    s->log(s->user, buf);
}

/* Operator event; free when nobody listens. */
static void sev(nxm_server *s, nxm_srv_event_kind kind, nxm_addr from, const nxm_srv_client *c, uint32_t room, int slot,
                int code, const char *what) {
    if (!s->event) return;
    nxm_srv_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = kind;
    ev.from = from;
    ev.client = c ? c->id : 0;
    ev.room = room;
    ev.slot = slot;
    ev.code = code;
    ev.lobby = c ? c->lobby : NULL;
    ev.what = what;
    s->event(s->user, &ev);
}

void nxm_server_set_event_fn(nxm_server *s, nxm_srv_event_fn fn) { s->event = fn; }

void nxm_server_init(nxm_server *s, uint64_t seed, nxm_srv_send_fn send, nxm_srv_log_fn log, void *user) {
    memset(s, 0, sizeof(*s));
    s->send = send;
    s->log = log;
    s->user = user;
    s->rng = seed;
    for (int i = 0; i < NXM_SRV_MAX_CLIENTS; i++) s->clients[i].room = -1;
}

static nxm_srv_client *client_by_id(nxm_server *s, uint32_t id) {
    nxm_srv_client *c = &s->clients[id & CLIENT_INDEX_MASK];
    return (c->used && c->id == id) ? c : NULL;
}

static int client_index(nxm_server *s, const nxm_srv_client *c) { return (int)(c - s->clients); }

static void send_err(nxm_server *s, nxm_addr to, uint32_t session, uint8_t code) {
    uint8_t buf[16];
    nxm_wr w;
    nxm_wr_init(&w, buf, sizeof(buf));
    nxm_wr_hdr(&w, NXM_T_ERR, session);
    nxm_wr_u8(&w, code);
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
    s->send(s->user, c->addr, buf, w.pos);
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
    if (!w.err) s->send(s->user, c->addr, buf, w.pos);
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
    nxm_addr none = {0, 0};
    sev(s, NXM_SEV_ROOM_CLOSED, none, NULL, r->key, -1, reason, NULL);
    r->used = false;
    s->stats.rooms--;
}

/* Remove a client from whatever room it is in. notify_self controls whether the
 * leaving client gets a "closed" push (no for a voluntary leave or a timeout). */
static void client_leave_room(nxm_server *s, nxm_srv_client *c, uint8_t host_reason, uint64_t now_us) {
    if (c->room < 0) return;
    nxm_srv_room *r = &s->rooms[c->room];
    int ci = client_index(s, c);
    sev(s, NXM_SEV_LEAVE, c->addr, c, r->key, c->slot, 0, NULL);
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
    do { c->token = nxm_rand64(&s->rng); } while (c->token == 0);
    c->addr = from;
    c->room = -1;
    c->last_rx_us = now_us;
    s->stats.clients++;
    return c;
}

static void send_welcome(nxm_server *s, nxm_srv_client *c, bool resumed) {
    uint8_t buf[40];
    nxm_wr w;
    nxm_wr_init(&w, buf, sizeof(buf));
    nxm_wr_hdr(&w, NXM_T_WELCOME, c->id);
    nxm_wr_u64(&w, c->token);
    nxm_wr_u32(&w, c->addr.ip);
    nxm_wr_u16(&w, c->addr.port);
    nxm_wr_u8(&w, resumed ? 1 : 0);
    nxm_wr_u8(&w, c->room >= 0 ? 1 : 0);
    s->send(s->user, c->addr, buf, w.pos);
}

static void on_hello(nxm_server *s, nxm_addr from, uint32_t session, nxm_rd *r, uint64_t now_us) {
    uint64_t token = nxm_rd_u64(r);
    nxm_addr lan;
    lan.ip = nxm_rd_u32(r);
    lan.port = nxm_rd_u16(r);
    char lobby[NXM_LOBBY_SIZE];
    nxm_rd_copy(r, lobby, NXM_LOBBY_SIZE);
    lobby[NXM_LOBBY_SIZE - 1] = 0;
    /* HELLO must be at least as big as WELCOME so we are useless as an amplifier */
    if (r->err || r->len < 56) {
        s->stats.packets_bad++;
        sev(s, NXM_SEV_BAD, from, NULL, 0, -1, (int)r->len, "short HELLO");
        return;
    }

    nxm_srv_client *c = NULL;
    bool resumed = false, fresh = false;
    if (token != 0) {
        c = client_by_id(s, session);
        if (c && c->token == token) {
            resumed = true;
            if (!nxm_addr_eq(c->addr, from)) sev(s, NXM_SEV_RESUME, from, c, 0, -1, 0, "new address");
            c->addr = from; /* NAT rebinding: follow the client */
        } else {
            c = NULL;
        }
    }
    if (!c) {
        /* a retransmitted first HELLO must not allocate a second session */
        for (int i = 0; i < NXM_SRV_MAX_CLIENTS; i++) {
            nxm_srv_client *k = &s->clients[i];
            if (k->used && nxm_addr_eq(k->addr, from) && k->room < 0) { c = k; break; }
        }
    }
    if (!c) {
        c = client_alloc(s, from, now_us);
        if (!c) {
            sev(s, NXM_SEV_REFUSED, from, NULL, 0, -1, 0, "server full or too many clients from that address");
            send_err(s, from, 0, NXM_E_SERVER_FULL);
            return;
        }
        fresh = true;
    }
    c->last_rx_us = now_us;
    c->lan = lan;
    if (c->room < 0) memcpy(c->lobby, lobby, NXM_LOBBY_SIZE);
    if (fresh) sev(s, NXM_SEV_HELLO, from, c, 0, -1, 0, NULL);
    send_welcome(s, c, resumed);
    /* a resumed member needs to learn the current endpoints again, and its
     * peers need to learn its new one */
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
    sev(s, NXM_SEV_SCAN, c->addr, c, 0, -1, n, NULL);
    uint8_t buf[NXM_MAX_PACKET];
    for (int i = 0; i < (n ? n : 1); i++) {
        nxm_wr w;
        nxm_wr_init(&w, buf, sizeof(buf));
        nxm_wr_hdr(&w, NXM_T_SCAN_ITEM, c->id);
        nxm_wr_u16(&w, req_id);
        nxm_wr_u8(&w, (uint8_t)i);
        nxm_wr_u8(&w, (uint8_t)n);
        if (n) nxm_wr_bytes(&w, s->rooms[match[i]].netinfo, NXM_NETINFO_SIZE);
        s->send(s->user, c->addr, buf, w.pos);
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
    if (ri < 0) {
        sev(s, NXM_SEV_CREATE_FAIL, c->addr, c, 0, -1, NXM_E_SERVER_FULL, "no free room");
        respond(s, c, req_id, NXM_T_CREATE, NXM_E_SERVER_FULL, 0);
        return;
    }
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
    c->relayed_pkts = 0;
    s->stats.rooms++;
    sev(s, NXM_SEV_CREATE, c->addr, c, room->key, 0, out[NXM_NI_NODE_COUNT_MAX], NULL);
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
    if (!room) {
        sev(s, NXM_SEV_JOIN_FAIL, c->addr, c, 0, -1, NXM_E_NO_ROOM, "no such room");
        respond(s, c, req_id, NXM_T_JOIN, NXM_E_NO_ROOM, 0);
        return;
    }
    if (room->netinfo[NXM_NI_ACCEPT_POLICY] == NXM_POLICY_REJECT_ALL) {
        sev(s, NXM_SEV_JOIN_FAIL, c->addr, c, room->key, -1, NXM_E_REJECTED, "host is not accepting");
        respond(s, c, req_id, NXM_T_JOIN, NXM_E_REJECTED, 0);
        return;
    }
    int slot = -1;
    for (int i = 1; i < room->netinfo[NXM_NI_NODE_COUNT_MAX]; i++)
        if (room->members[i] < 0) { slot = i; break; }
    if (slot < 0) {
        sev(s, NXM_SEV_JOIN_FAIL, c->addr, c, room->key, -1, NXM_E_FULL, "room full");
        respond(s, c, req_id, NXM_T_JOIN, NXM_E_FULL, 0);
        return;
    }
    room->members[slot] = client_index(s, c);
    room_set_node(room, slot, c, username, lcv);
    room_recount(room);
    c->room = (int)(room - s->rooms);
    c->slot = slot;
    c->push_closed = false;
    c->relayed_pkts = 0;
    sev(s, NXM_SEV_JOIN, c->addr, c, room->key, slot, room->netinfo[NXM_NI_NODE_COUNT], NULL);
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
    /* only forward our own peer packets for this very room, from the slot the
     * sender really occupies */
    nxm_rd ir;
    nxm_rd_init(&ir, inner, inner_len);
    uint32_t key;
    uint8_t ver;
    int type = nxm_rd_hdr(&ir, &key, &ver);
    uint8_t src_slot = nxm_rd_u8(&ir), dst_slot = nxm_rd_u8(&ir);
    if (ir.err || (type != NXM_T_DATA && type != NXM_T_PUNCH) || key != room->key || src_slot != c->slot || dst_slot != dst) {
        s->stats.packets_bad++;
        sev(s, NXM_SEV_BAD, c->addr, c, room->key, c->slot, (int)inner_len, "relay packet does not match its room");
        return;
    }
    if (c->relayed_pkts++ == 0) sev(s, NXM_SEV_RELAY, c->addr, c, room->key, dst, 0, NULL);
    c->last_relay_us = c->last_rx_us;
    s->stats.relayed_packets++;
    s->stats.relayed_bytes += inner_len;
    s->send(s->user, s->clients[room->members[dst]].addr, inner, inner_len);
}

void nxm_server_on_packet(nxm_server *s, nxm_addr from, const uint8_t *data, size_t len, uint64_t now_us) {
    nxm_rd r;
    nxm_rd_init(&r, data, len);
    uint32_t session = 0;
    uint8_t ver = 0;
    int type = nxm_rd_hdr(&r, &session, &ver);
    s->stats.packets_in++;
    if (type < 0) {
        s->stats.packets_bad++;
        sev(s, NXM_SEV_BAD, from, NULL, 0, -1, (int)len, "not an nxmesh packet");
        return;
    }
    if (ver != NXM_VERSION) {
        sev(s, NXM_SEV_VERSION, from, NULL, 0, -1, ver, NULL);
        if (type == NXM_T_HELLO && len >= 56) send_err(s, from, session, NXM_E_VERSION);
        return;
    }
    if (type == NXM_T_HELLO) { on_hello(s, from, session, &r, now_us); return; }

    nxm_srv_client *c = client_by_id(s, session);
    if (!c || !nxm_addr_eq(c->addr, from)) {
        /* unknown session or moved endpoint: ask for a HELLO. The reply is
         * smaller than anything that can trigger it. */
        nxm_srv_client named = {0};
        named.id = session;
        sev(s, NXM_SEV_NEED_HELLO, from, session ? &named : NULL, 0, -1, type, c ? "known session from a new address" : NULL);
        if (type != NXM_T_RELAY) send_err(s, from, session, NXM_E_NEED_HELLO);
        return;
    }
    c->last_rx_us = now_us;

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
            s->send(s->user, c->addr, buf, w.pos);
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
            sev(s, NXM_SEV_BAD, from, c, 0, -1, type, "unknown message type");
            break;
    }
}

void nxm_server_tick(nxm_server *s, uint64_t now_us) {
    s->last_tick_us = now_us;
    for (int i = 0; i < NXM_SRV_MAX_CLIENTS; i++) {
        nxm_srv_client *c = &s->clients[i];
        if (!c->used) continue;
        if (now_us - c->last_rx_us > NXM_SRV_CLIENT_TIMEOUT_US) {
            sev(s, NXM_SEV_TIMEOUT, c->addr, c, c->room >= 0 ? s->rooms[c->room].key : 0, c->room >= 0 ? c->slot : -1,
                (int)((now_us - c->last_rx_us) / 1000000ull), NULL);
            client_free(s, c, now_us);
            continue;
        }
        if (c->acked_version != c->push_version && now_us - c->last_push_us >= NXM_SRV_PUSH_INTERVAL_US)
            push_state(s, c, now_us);
    }
}
