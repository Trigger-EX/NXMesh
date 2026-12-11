/*
 * Live operator log for nxmesh-server. See livelog.h.
 *
 * Event lines look like
 *   2026-12-11 02:40:01.123 HELLO   new client 1a2b3c4d from 203.0.113.5:40213 ...
 * with a fixed-width tag, so `tail -f` reads well and `grep JOIN` works.
 *
 * Flood control: the noisy kinds (first packet from an address, malformed
 * packets, unknown sessions, version mismatches, refusals, failed handshakes)
 * are logged at most once per source address per kind per minute, and all of
 * them together share a small token bucket. Lifecycle events share a larger
 * one, and scans are only logged when their result changes. Whatever is held
 * back is counted and reported in a DROPPED line every 10 s.
 */
#include "livelog.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#define SRC_SLOTS 1024
#define SRC_PROBE 16
#define SRC_IDLE_US (120 * 1000000ull)
#define SRC_DEDUP_US (60 * 1000000ull)
#define RELAY_ACTIVE_US (5 * 1000000ull)
#define SCAN_REPEAT_US (60 * 1000000ull)
#define DROP_REPORT_US (10 * 1000000ull)
#define STATUS_EVERY_US (1000000ull)

/* our own kind after the core's */
#define EV_NEW_SOURCE NXM_SEV_COUNT
#define EV_KINDS (NXM_SEV_COUNT + 1)

typedef struct {
    bool used;
    bool registered; /* became (or already was) a client */
    nxm_addr addr;
    uint64_t first_us, last_us, dedup_since_us;
    uint64_t pkts, bytes;
    uint32_t logged; /* bit per kind, cleared every SRC_DEDUP_US */
    char guess[40];
} src_entry;

typedef struct {
    double tokens, burst, per_us;
    uint64_t last_us;
} bucket;

typedef struct {
    uint32_t id;
    int last_n;
    uint64_t last_log_us;
    uint32_t since;
} scan_entry;

static struct {
    nxm_server *srv;
    livelog_cfg cfg;
    uint64_t now_us, start_us;
    src_entry src[SRC_SLOTS];
    scan_entry scans[NXM_SRV_MAX_CLIENTS];
    bucket noisy, life;
    uint64_t dropped[EV_KINDS];
    nxm_addr dropped_last;
    uint64_t last_drop_report_us, last_status_us, last_summary_us;
    bool summary_had_clients;
} L;

static const char *const kind_tag[EV_KINDS] = {
    [NXM_SEV_HELLO] = "HELLO",        [NXM_SEV_RESUME] = "RESUME",       [NXM_SEV_REFUSED] = "REFUSED",
    [NXM_SEV_HANDSHAKE_OK] = "HSHAKE", [NXM_SEV_HANDSHAKE_FAIL] = "HSFAIL", [NXM_SEV_VERSION] = "VERSION",
    [NXM_SEV_NEED_HELLO] = "NOHELLO", [NXM_SEV_BAD] = "BAD",            [NXM_SEV_SCAN] = "SCAN",
    [NXM_SEV_CREATE] = "CREATE",      [NXM_SEV_CREATE_FAIL] = "CREATE!", [NXM_SEV_JOIN] = "JOIN",
    [NXM_SEV_JOIN_FAIL] = "JOIN!",    [NXM_SEV_LEAVE] = "LEAVE",         [NXM_SEV_ROOM_CLOSED] = "CLOSED",
    [NXM_SEV_RELAY] = "RELAY",        [NXM_SEV_TIMEOUT] = "TIMEOUT",     [EV_NEW_SOURCE] = "NET",
};

static bool kind_noisy(int k) {
    return k == EV_NEW_SOURCE || k == NXM_SEV_BAD || k == NXM_SEV_NEED_HELLO || k == NXM_SEV_VERSION ||
           k == NXM_SEV_REFUSED || k == NXM_SEV_HANDSHAKE_FAIL;
}

/* ---- formatting helpers ---- */

static void timestamp(char *out, size_t size) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    time_t t = tv.tv_sec;
    struct tm tm;
    localtime_r(&t, &tm);
    char base[32];
    strftime(base, sizeof(base), "%Y-%m-%d %H:%M:%S", &tm);
    snprintf(out, size, "%s.%03d", base, (int)(tv.tv_usec / 1000));
}

static void emit(const char *tag, const char *text) {
    char ts[48];
    timestamp(ts, sizeof(ts));
    printf("%s %-7s %s\n", ts, tag, text);
    fflush(stdout);
}

void livelog_line(const char *tag, const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    emit(tag, buf);
}

void livelog_text(void *user, const char *msg) {
    (void)user;
    emit("INFO", msg);
}

typedef struct {
    char s[24];
} addr_str;

static addr_str fmt_addr(nxm_addr a) {
    addr_str r;
    if (!a.ip && !a.port) {
        snprintf(r.s, sizeof(r.s), "?");
        return r;
    }
    snprintf(r.s, sizeof(r.s), "%u.%u.%u.%u:%u", a.ip >> 24, (a.ip >> 16) & 255, (a.ip >> 8) & 255, a.ip & 255,
             a.port);
    return r;
}

/* Lobby codes and player names come from the network: printable ASCII only. */
static void clean(char *out, size_t size, const char *in, size_t max) {
    size_t o = 0;
    for (size_t i = 0; i < max && in[i] && o + 1 < size; i++) {
        unsigned char ch = (unsigned char)in[i];
        out[o++] = (ch >= 32 && ch < 127 && ch != '\'') ? (char)ch : '?';
    }
    out[o] = 0;
}

static const char *status_name(int code) {
    switch (code) {
        case NXM_E_NO_ROOM: return "no such room";
        case NXM_E_FULL: return "room full";
        case NXM_E_REJECTED: return "rejected";
        case NXM_E_SERVER_FULL: return "server full";
        default: return "error";
    }
}

static const char *close_name(int reason) {
    switch (reason) {
        case NXM_CLOSE_DESTROYED_BY_USER: return "host left or started over";
        case NXM_CLOSE_DESTROYED_BY_SYSTEM: return "host timed out or dropped";
        case NXM_CLOSE_BY_USER: return "closed by user";
        case NXM_CLOSE_BY_SYSTEM: return "closed by system";
        case NXM_CLOSE_REJECTED: return "rejected";
        case NXM_CLOSE_SIGNAL_LOST: return "signal lost";
        default: return "closed";
    }
}

static const char *type_name(int t) {
    switch (t) {
        case NXM_T_HELLO: return "HELLO";
        case NXM_T_WELCOME: return "WELCOME";
        case NXM_T_PING: return "PING";
        case NXM_T_PONG: return "PONG";
        case NXM_T_SCAN: return "SCAN";
        case NXM_T_CREATE: return "CREATE";
        case NXM_T_UPDATE: return "UPDATE";
        case NXM_T_JOIN: return "JOIN";
        case NXM_T_LEAVE: return "LEAVE";
        case NXM_T_STATE_ACK: return "STATE_ACK";
        case NXM_T_RELAY: return "RELAY";
        case NXM_T_PUNCH: return "PUNCH";
        case NXM_T_DATA: return "DATA";
        default: return "?";
    }
}

/* What does a first packet look like? Protocol-agnostic on purpose, so it
 * still says something useful once the session layer is encrypted. */
static void guess_packet(char *out, size_t size, const uint8_t *d, size_t len) {
    if (len >= 4 && d[0] == NXM_MAGIC0 && d[1] == NXM_MAGIC1)
        snprintf(out, size, "nxmesh v%u %s", d[2], type_name(d[3]));
    else if (len == 148 && d[0] == 1 && !d[1] && !d[2] && !d[3])
        snprintf(out, size, "handshake initiation");
    else if (len >= 32 && d[0] == 4 && !d[1] && !d[2] && !d[3])
        snprintf(out, size, "encrypted session data");
    else if (len == 0)
        snprintf(out, size, "empty");
    else
        snprintf(out, size, "not nxmesh");
}

/* ---- sources ---- */

static uint32_t src_hash(nxm_addr a) { return (a.ip * 2654435761u) ^ ((uint32_t)a.port * 40503u); }

static bool src_live(const src_entry *e) { return e->used && L.now_us - e->last_us < SRC_IDLE_US; }

static src_entry *src_find(nxm_addr a) {
    uint32_t h = src_hash(a);
    for (int i = 0; i < SRC_PROBE; i++) {
        src_entry *e = &L.src[(h + (uint32_t)i) & (SRC_SLOTS - 1)];
        if (src_live(e) && nxm_addr_eq(e->addr, a)) return e;
    }
    return NULL;
}

/* returns the entry and whether it is new */
static src_entry *src_get(nxm_addr a, bool *fresh) {
    *fresh = false;
    src_entry *e = src_find(a);
    if (e) return e;
    uint32_t h = src_hash(a);
    src_entry *victim = NULL;
    for (int i = 0; i < SRC_PROBE; i++) {
        src_entry *k = &L.src[(h + (uint32_t)i) & (SRC_SLOTS - 1)];
        if (!src_live(k)) { victim = k; break; }
        if (!victim || k->last_us < victim->last_us) victim = k;
    }
    memset(victim, 0, sizeof(*victim));
    victim->used = true;
    victim->addr = a;
    victim->first_us = victim->dedup_since_us = L.now_us;
    *fresh = true;
    /* an existing client whose entry expired is not news */
    for (int i = 0; i < NXM_SRV_MAX_CLIENTS; i++) {
        const nxm_srv_client *c = &L.srv->clients[i];
        if (c->used && nxm_addr_eq(c->addr, a)) { victim->registered = true; *fresh = false; break; }
    }
    return victim;
}

/* ---- rate limiting ---- */

static void bucket_init(bucket *b, double burst, double per_sec) {
    b->tokens = b->burst = burst;
    b->per_us = per_sec / 1e6;
    b->last_us = L.now_us;
}

static bool bucket_take(bucket *b) {
    b->tokens += (double)(L.now_us - b->last_us) * b->per_us;
    if (b->tokens > b->burst) b->tokens = b->burst;
    b->last_us = L.now_us;
    if (b->tokens < 1.0) return false;
    b->tokens -= 1.0;
    return true;
}

/* Should an event of this kind from this address be printed? */
static bool admit(int kind, nxm_addr from) {
    if (kind_noisy(kind)) {
        src_entry *e = src_find(from);
        if (e) {
            if (L.now_us - e->dedup_since_us >= SRC_DEDUP_US) {
                e->logged = 0;
                e->dedup_since_us = L.now_us;
            }
            if (e->logged & (1u << kind)) goto drop;
            /* the NET line for this very packet already said it is not ours */
            if (kind == NXM_SEV_BAD && e->pkts == 1 && (e->logged & (1u << EV_NEW_SOURCE))) {
                e->logged |= 1u << kind;
                return false;
            }
        }
        if (!bucket_take(&L.noisy)) goto drop;
        if (e) e->logged |= 1u << kind;
        return true;
    }
    if (bucket_take(&L.life)) return true;
drop:
    L.dropped[kind]++;
    L.dropped_last = from;
    return false;
}

static void report_drops(void) {
    char buf[512];
    size_t o = 0;
    uint64_t total = 0;
    for (int k = 0; k < EV_KINDS; k++) {
        if (!L.dropped[k]) continue;
        total += L.dropped[k];
        int n = snprintf(buf + o, sizeof(buf) - o, "%s%s x%llu", o ? ", " : "", kind_tag[k],
                         (unsigned long long)L.dropped[k]);
        if (n > 0 && (size_t)n < sizeof(buf) - o) o += (size_t)n;
        L.dropped[k] = 0;
    }
    if (!total) return;
    livelog_line("DROPPED", "%llu repeated or flooding events not shown in the last %d s: %s (last from %s)",
                 (unsigned long long)total, (int)(DROP_REPORT_US / 1000000ull), buf, fmt_addr(L.dropped_last).s);
}

/* ---- client and room views ---- */

static const nxm_srv_client *client_of(uint32_t id) {
    if (!id) return NULL;
    const nxm_srv_client *c = &L.srv->clients[id % NXM_SRV_MAX_CLIENTS];
    return (c->used && c->id == id) ? c : NULL;
}

static void player_name(char *out, size_t size, const nxm_srv_client *c) {
    out[0] = 0;
    if (!c || c->room < 0) return;
    const uint8_t *node = nxm_ni_cnode(L.srv->rooms[c->room].netinfo, c->slot);
    clean(out, size, (const char *)node + NXM_NODE_USERNAME, NXM_USERNAME_SIZE);
}

static int room_players(const nxm_srv_room *r) {
    int n = 0;
    for (int i = 0; i < NXM_MAX_NODES; i++) n += r->members[i] >= 0;
    return n;
}

static void path_desc(char *out, size_t size, const nxm_srv_client *c) {
    if (c->room < 0) {
        snprintf(out, size, "not in a room");
        return;
    }
    if (room_players(&L.srv->rooms[c->room]) < 2) {
        snprintf(out, size, "alone in room");
        return;
    }
    if (c->relayed_pkts && L.now_us - c->last_relay_us < RELAY_ACTIVE_US)
        snprintf(out, size, "RELAY via server (%llu pkts)", (unsigned long long)c->relayed_pkts);
    else if (c->relayed_pkts)
        snprintf(out, size, "direct now (relayed %llu pkts earlier)", (unsigned long long)c->relayed_pkts);
    else
        snprintf(out, size, "direct (nothing relayed)");
}

/* ---- events ---- */

void livelog_event(void *user, const nxm_srv_event *ev) {
    (void)user;
    int k = (int)ev->kind;
    if (k < 0 || k >= NXM_SEV_COUNT) return;
    const nxm_srv_client *c = client_of(ev->client);
    if (k == NXM_SEV_HELLO || k == NXM_SEV_RESUME || k == NXM_SEV_HANDSHAKE_OK) {
        src_entry *e = src_find(ev->from);
        if (e) e->registered = true;
    }
    if (k == NXM_SEV_SCAN) {
        scan_entry *se = &L.scans[ev->client % NXM_SRV_MAX_CLIENTS];
        bool news = se->id != ev->client || se->last_n != ev->code || L.now_us - se->last_log_us >= SCAN_REPEAT_US;
        if (se->id != ev->client) { se->id = ev->client; se->since = 0; }
        if (!news) { se->since++; return; }
        uint32_t since = se->since;
        se->last_n = ev->code;
        se->last_log_us = L.now_us;
        se->since = 0;
        if (!admit(k, ev->from)) return;
        char lobby[NXM_LOBBY_SIZE];
        clean(lobby, sizeof(lobby), ev->lobby ? ev->lobby : "", NXM_LOBBY_SIZE);
        char extra[48] = "";
        if (since) snprintf(extra, sizeof(extra), " (%u more scans since the last line)", since);
        livelog_line("SCAN", "%08x (%s) lobby '%s': %d room%s found%s", ev->client, fmt_addr(ev->from).s, lobby,
                     ev->code, ev->code == 1 ? "" : "s", extra);
        return;
    }
    if (!admit(k, ev->from)) return;

    const char *tag = kind_tag[k];
    addr_str from = fmt_addr(ev->from);
    char lobby[NXM_LOBBY_SIZE] = "";
    if (ev->lobby) clean(lobby, sizeof(lobby), ev->lobby, NXM_LOBBY_SIZE);
    char name[NXM_USERNAME_SIZE + 8] = "";
    {
        char n[NXM_USERNAME_SIZE];
        player_name(n, sizeof(n), c);
        if (n[0]) snprintf(name, sizeof(name), " '%s'", n);
    }

    switch (ev->kind) {
        case NXM_SEV_HELLO:
            livelog_line(tag, "new client %08x from %s, lan %s, lobby '%s' (%u client%s now)", ev->client, from.s,
                         c ? fmt_addr(c->lan).s : "?", lobby, L.srv->stats.clients,
                         L.srv->stats.clients == 1 ? "" : "s");
            break;
        case NXM_SEV_RESUME:
            livelog_line(tag, "client %08x is back from %s (%s)", ev->client, from.s, ev->what ? ev->what : "resumed");
            break;
        case NXM_SEV_REFUSED:
            livelog_line(tag, "%s: %s", from.s, ev->what ? ev->what : "refused");
            break;
        case NXM_SEV_HANDSHAKE_OK:
            if (ev->client) livelog_line(tag, "%s: secure session up for client %08x", from.s, ev->client);
            else livelog_line(tag, "%s: secure session up", from.s);
            break;
        case NXM_SEV_HANDSHAKE_FAIL:
            livelog_line(tag, "%s: handshake failed: %s", from.s, ev->what ? ev->what : "unknown reason");
            break;
        case NXM_SEV_VERSION:
            livelog_line(tag, "%s speaks protocol v%d, this server speaks v%d; it was told to update", from.s, ev->code,
                         NXM_VERSION);
            break;
        case NXM_SEV_NEED_HELLO:
            livelog_line(tag, "%s sent %s for %s %08x; asked it to say HELLO again%s", from.s, type_name(ev->code),
                         ev->what ? "a session at another address:" : "unknown session", ev->client,
                         ev->what ? "" : " (normal once after a server restart)");
            break;
        case NXM_SEV_BAD:
            if (ev->client)
                livelog_line(tag, "%s client %08x: %s (%d)", from.s, ev->client, ev->what ? ev->what : "bad packet",
                             ev->code);
            else
                livelog_line(tag, "%s: %s (%d bytes)", from.s, ev->what ? ev->what : "bad packet", ev->code);
            break;
        case NXM_SEV_CREATE:
            livelog_line(tag, "room %08x created by %08x%s (%s), lobby '%s', up to %d players", ev->room, ev->client,
                         name, from.s, lobby, ev->code);
            break;
        case NXM_SEV_CREATE_FAIL:
            livelog_line(tag, "%08x (%s) could not create a room: %s", ev->client, from.s,
                         ev->what ? ev->what : status_name(ev->code));
            break;
        case NXM_SEV_JOIN:
            livelog_line(tag, "%08x%s (%s) joined room %08x as slot %d, %d players now", ev->client, name, from.s,
                         ev->room, ev->slot, ev->code);
            break;
        case NXM_SEV_JOIN_FAIL:
            if (ev->room)
                livelog_line(tag, "%08x (%s) could not join room %08x: %s", ev->client, from.s, ev->room,
                             ev->what ? ev->what : status_name(ev->code));
            else
                livelog_line(tag, "%08x (%s) could not join: %s", ev->client, from.s,
                             ev->what ? ev->what : status_name(ev->code));
            break;
        case NXM_SEV_LEAVE:
            livelog_line(tag, "%08x%s left room %08x slot %d%s", ev->client, name, ev->room, ev->slot,
                         ev->slot == 0 ? " (host: the room closes)" : "");
            break;
        case NXM_SEV_ROOM_CLOSED:
            livelog_line(tag, "room %08x closed: %s (%u room%s left)", ev->room, close_name(ev->code),
                         L.srv->stats.rooms ? L.srv->stats.rooms - 1 : 0, L.srv->stats.rooms == 2 ? "" : "s");
            break;
        case NXM_SEV_RELAY:
            livelog_line(tag, "%08x%s (%s) -> slot %d in room %08x goes through this server (no direct path yet)",
                         ev->client, name, from.s, ev->slot, ev->room);
            break;
        case NXM_SEV_TIMEOUT:
            livelog_line(tag, "%08x%s (%s) silent for %d s, dropped (%u client%s left)", ev->client, name, from.s,
                         ev->code, L.srv->stats.clients ? L.srv->stats.clients - 1 : 0,
                         L.srv->stats.clients == 2 ? "" : "s");
            break;
        default:
            break;
    }
}

/* ---- raw packets ---- */

void livelog_packet(nxm_addr from, const uint8_t *data, size_t len, uint64_t now_us) {
    L.now_us = now_us;
    bool fresh;
    src_entry *e = src_get(from, &fresh);
    e->last_us = now_us;
    e->pkts++;
    e->bytes += len;
    if (!fresh) return;
    guess_packet(e->guess, sizeof(e->guess), data, len);
    if (admit(EV_NEW_SOURCE, from))
        livelog_line("NET", "first packet from %s (%zu bytes, %s)", fmt_addr(from).s, len, e->guess);
}

/* ---- summary ---- */

typedef void (*sink_fn)(void *ctx, const char *line);

static void fmt_age(char *out, size_t size, uint64_t us) {
    if (us < 10000000ull) snprintf(out, size, "%.1fs", (double)us / 1e6);
    else if (us < 3600000000ull) snprintf(out, size, "%llus", (unsigned long long)(us / 1000000ull));
    else snprintf(out, size, "%lluh%02llum", (unsigned long long)(us / 3600000000ull),
                  (unsigned long long)(us / 60000000ull % 60));
}

static void summary(sink_fn sink, void *ctx, bool full) {
    const nxm_server *s = L.srv;
    char line[512], age[24];
    fmt_age(age, sizeof(age), L.now_us - L.start_us);
    snprintf(line, sizeof(line),
             "%u client%s, %u room%s | up %s | %llu pkts in (%llu bad) | relayed %llu pkts, %.1f MB",
             s->stats.clients, s->stats.clients == 1 ? "" : "s", s->stats.rooms, s->stats.rooms == 1 ? "" : "s", age,
             (unsigned long long)s->stats.packets_in, (unsigned long long)s->stats.packets_bad,
             (unsigned long long)s->stats.relayed_packets, (double)s->stats.relayed_bytes / 1e6);
    sink(ctx, line);

    for (int i = 0; i < NXM_SRV_MAX_ROOMS; i++) {
        const nxm_srv_room *r = &s->rooms[i];
        if (!r->used) continue;
        char lobby[NXM_LOBBY_SIZE];
        clean(lobby, sizeof(lobby), r->lobby, NXM_LOBBY_SIZE);
        snprintf(line, sizeof(line), "  room %08x  lobby '%s'  %d/%d players  %s", r->key, lobby, room_players(r),
                 r->netinfo[NXM_NI_NODE_COUNT_MAX],
                 r->netinfo[NXM_NI_ACCEPT_POLICY] == NXM_POLICY_REJECT_ALL ? "closed to new players" : "open");
        sink(ctx, line);
    }
    for (int i = 0; i < NXM_SRV_MAX_CLIENTS; i++) {
        const nxm_srv_client *c = &s->clients[i];
        if (!c->used) continue;
        char lobby[NXM_LOBBY_SIZE], n[NXM_USERNAME_SIZE], where[64] = "", path[64];
        clean(lobby, sizeof(lobby), c->lobby, NXM_LOBBY_SIZE);
        player_name(n, sizeof(n), c);
        if (c->room >= 0)
            snprintf(where, sizeof(where), "  room %08x slot %d%s", s->rooms[c->room].key, c->slot,
                     c->slot == 0 ? " (host)" : "");
        path_desc(path, sizeof(path), c);
        fmt_age(age, sizeof(age), L.now_us - c->last_rx_us);
        snprintf(line, sizeof(line), "  client %08x  %-21s lan %-21s lobby '%s'%s%s%s%s  heard %s ago  %s", c->id,
                 fmt_addr(c->addr).s, fmt_addr(c->lan).s, lobby, n[0] ? "  name '" : "", n, n[0] ? "'" : "", where,
                 age, path);
        sink(ctx, line);
    }

    /* addresses that talked to us but never became a client: the "someone
     * tried and failed" view */
    int others = 0, shown = 0;
    for (int i = 0; i < SRC_SLOTS; i++) {
        const src_entry *e = &L.src[i];
        if (!src_live(e) || e->registered) continue;
        others++;
        if (shown >= (full ? 20 : 5)) continue;
        shown++;
        fmt_age(age, sizeof(age), L.now_us - e->last_us);
        snprintf(line, sizeof(line), "  unregistered %-21s %llu pkts, last %s ago, first looked like: %s",
                 fmt_addr(e->addr).s, (unsigned long long)e->pkts, age, e->guess);
        sink(ctx, line);
    }
    if (others > shown) {
        snprintf(line, sizeof(line), "  ... and %d more unregistered addresses in the last %d s", others - shown,
                 (int)(SRC_IDLE_US / 1000000ull));
        sink(ctx, line);
    }
    if (!s->stats.clients && !others) sink(ctx, "  nobody connected, and no other traffic in the last 2 minutes");
}

static void sink_log(void *ctx, const char *line) {
    (void)ctx;
    emit("STATUS", line);
}

static void sink_file(void *ctx, const char *line) { fprintf((FILE *)ctx, "%s\n", line); }

static void write_status(void) {
    char tmp[600];
    snprintf(tmp, sizeof(tmp), "%s.tmp", L.cfg.status_path);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    char ts[48];
    timestamp(ts, sizeof(ts));
    fprintf(f, "nxmesh-server on udp/%d at %s\n", L.cfg.port, ts);
    summary(sink_file, f, true);
    if (fclose(f) == 0) rename(tmp, L.cfg.status_path);
    else remove(tmp);
}

/* ---- lifecycle ---- */

void livelog_init(nxm_server *srv, const livelog_cfg *cfg, uint64_t now_us) {
    memset(&L, 0, sizeof(L));
    L.srv = srv;
    L.cfg = *cfg;
    L.now_us = L.start_us = now_us;
    L.last_drop_report_us = L.last_status_us = L.last_summary_us = now_us;
    for (int i = 0; i < NXM_SRV_MAX_CLIENTS; i++) L.scans[i].last_n = -1;
    bucket_init(&L.noisy, 20, 0.5);
    bucket_init(&L.life, 200, 20);
}

void livelog_tick(uint64_t now_us) {
    L.now_us = now_us;
    if (now_us - L.last_drop_report_us >= DROP_REPORT_US) {
        L.last_drop_report_us = now_us;
        report_drops();
    }
    if (L.cfg.status_path && now_us - L.last_status_us >= STATUS_EVERY_US) {
        L.last_status_us = now_us;
        write_status();
    }
    if (L.cfg.summary_secs > 0 && now_us - L.last_summary_us >= (uint64_t)L.cfg.summary_secs * 1000000ull) {
        L.last_summary_us = now_us;
        /* when idle, only say so once */
        bool busy = L.srv->stats.clients > 0;
        if (!busy) {
            for (int i = 0; i < SRC_SLOTS && !busy; i++) busy = src_live(&L.src[i]) && !L.src[i].registered;
        }
        if (busy || L.summary_had_clients) summary(sink_log, NULL, false);
        L.summary_had_clients = busy;
    }
}
