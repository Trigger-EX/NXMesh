/*
 * nxmesh wire protocol - shared by the Switch sysmodule, the room server and the tests.
 *
 * Everything is little-endian and goes over a single UDP socket per endpoint.
 * All parsing goes through the bounds-checked reader below; a short or malformed
 * packet sets rd->err and yields zeros, it never reads out of bounds.
 */
#ifndef NXM_PROTO_H
#define NXM_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NXM_MAGIC0 0x4E /* 'N' */
#define NXM_MAGIC1 0x58 /* 'X' */
#define NXM_VERSION 1
#define NXM_HDR_SIZE 8

#define NXM_MAX_NODES 8
#define NXM_NETINFO_SIZE 0x480
#define NXM_SCANFILTER_SIZE 0x60
#define NXM_ADV_MAX 384
#define NXM_USERNAME_SIZE 33
#define NXM_LOBBY_SIZE 32
#define NXM_SESSION_ID_SIZE 16
/* nn::ldn::SecurityConfig passphrase. The game picks it; the radio's keys are
 * derived from it, so a bridge to a real console needs the joiner's. */
#define NXM_PASSPHRASE_MAX 64

/* Largest game datagram we carry, and the largest datagram we ever build. */
#define NXM_MAX_PAYLOAD 1472
#define NXM_MAX_PACKET 1600
/* Redundant copies are only piggybacked while the datagram stays under this,
 * so we never push a normal-sized game packet into IP fragmentation. */
#define NXM_REDUNDANCY_BUDGET 1200
#define NXM_MAX_REDUNDANCY 3

#define NXM_SLOT_BROADCAST 0xFF

enum nxm_type {
    /* client <-> server */
    NXM_T_HELLO = 1,
    NXM_T_WELCOME = 2,
    NXM_T_PING = 3,
    NXM_T_PONG = 4,
    NXM_T_SCAN = 5,
    NXM_T_SCAN_ITEM = 6,
    NXM_T_CREATE = 7,
    NXM_T_UPDATE = 8,
    NXM_T_JOIN = 9,
    NXM_T_LEAVE = 10,
    NXM_T_RESP = 11,
    NXM_T_STATE = 12,
    NXM_T_STATE_ACK = 13,
    NXM_T_ERR = 14,
    NXM_T_RELAY = 15,
    /* bridged rooms: the server asks the host before it admits a joiner */
    NXM_T_JOIN_ASK = 16,    /* server -> host */
    NXM_T_JOIN_ANSWER = 17, /* host -> server */
    /* peer <-> peer (directly, or wrapped in RELAY) */
    NXM_T_PUNCH = 32,
    NXM_T_DATA = 33,
};

enum nxm_status {
    NXM_OK = 0,
    NXM_E_TIMEOUT = 1,
    NXM_E_NO_ROOM = 2,
    NXM_E_FULL = 3,
    NXM_E_REJECTED = 4,
    NXM_E_BAD_REQUEST = 5,
    NXM_E_SERVER_FULL = 6,
    NXM_E_NOT_HOST = 7,
    NXM_E_NEED_HELLO = 8,
    NXM_E_VERSION = 9,
    NXM_E_BUSY = 10,
    NXM_E_OFFLINE = 11,
};

/* Values match nn::ldn::DisconnectReason as used by ldn_mitm. */
enum nxm_close_reason {
    NXM_CLOSE_NONE = 0,
    NXM_CLOSE_BY_USER = 1,
    NXM_CLOSE_BY_SYSTEM = 2,
    NXM_CLOSE_DESTROYED_BY_USER = 3,
    NXM_CLOSE_DESTROYED_BY_SYSTEM = 4,
    NXM_CLOSE_REJECTED = 5,
    NXM_CLOSE_SIGNAL_LOST = 6,
};

#define NXM_STATE_F_CLOSED 0x01
/* CREATE flags (an optional byte after the NetworkInfo; older servers ignore
 * it). A bridged room stands in for a real console's local network: the host
 * is an air bridge, which must admit every joiner over the radio first, and
 * node addresses are the ones that network really uses. */
#define NXM_CREATE_F_BRIDGED 0x01
#define NXM_PUNCH_F_REPLY 0x01
#define NXM_PUNCH_F_RELAYED 0x02
#define NXM_FRAME_F_BROADCAST 0x01
/* A game datagram bigger than NXM_SPLIT_THRESHOLD travels as two frames with
 * consecutive sequence numbers: PART1 then PART2. Some home routers mangle
 * the UDP checksum of packets near 1500 bytes (seen: every one of them dropped
 * on the way to the server), and the Switch's own path MTU is about 1400, so
 * nothing on the wire gets near that size. */
#define NXM_FRAME_F_PART1 0x02
#define NXM_FRAME_F_PART2 0x04
#define NXM_SPLIT_THRESHOLD 1100

/* IPv4 endpoint, host byte order. */
typedef struct {
    uint32_t ip;
    uint16_t port;
} nxm_addr;

static inline bool nxm_addr_eq(nxm_addr a, nxm_addr b) { return a.ip == b.ip && a.port == b.port; }
static inline bool nxm_addr_valid(nxm_addr a) { return a.ip != 0 && a.port != 0; }

/* ---- bounds-checked reader ---- */
typedef struct {
    const uint8_t *p;
    size_t len, pos;
    int err;
} nxm_rd;

static inline void nxm_rd_init(nxm_rd *r, const uint8_t *p, size_t len) {
    r->p = p; r->len = len; r->pos = 0; r->err = 0;
}
static inline size_t nxm_rd_left(const nxm_rd *r) { return r->err ? 0 : r->len - r->pos; }
static inline const uint8_t *nxm_rd_bytes(nxm_rd *r, size_t n) {
    if (r->err || n > r->len - r->pos) { r->err = 1; return NULL; }
    const uint8_t *q = r->p + r->pos;
    r->pos += n;
    return q;
}
static inline void nxm_rd_copy(nxm_rd *r, void *out, size_t n) {
    const uint8_t *q = nxm_rd_bytes(r, n);
    if (q) memcpy(out, q, n); else memset(out, 0, n);
}
static inline uint8_t nxm_rd_u8(nxm_rd *r) {
    const uint8_t *q = nxm_rd_bytes(r, 1);
    return q ? q[0] : 0;
}
static inline uint16_t nxm_rd_u16(nxm_rd *r) {
    const uint8_t *q = nxm_rd_bytes(r, 2);
    return q ? (uint16_t)(q[0] | (q[1] << 8)) : 0;
}
static inline uint32_t nxm_rd_u32(nxm_rd *r) {
    const uint8_t *q = nxm_rd_bytes(r, 4);
    return q ? ((uint32_t)q[0] | ((uint32_t)q[1] << 8) | ((uint32_t)q[2] << 16) | ((uint32_t)q[3] << 24)) : 0;
}
static inline uint64_t nxm_rd_u64(nxm_rd *r) {
    uint64_t lo = nxm_rd_u32(r);
    uint64_t hi = nxm_rd_u32(r);
    return lo | (hi << 32);
}

/* ---- bounds-checked writer ---- */
typedef struct {
    uint8_t *p;
    size_t cap, pos;
    int err;
} nxm_wr;

static inline void nxm_wr_init(nxm_wr *w, uint8_t *p, size_t cap) {
    w->p = p; w->cap = cap; w->pos = 0; w->err = 0;
}
static inline void nxm_wr_bytes(nxm_wr *w, const void *src, size_t n) {
    if (w->err || n > w->cap - w->pos) { w->err = 1; return; }
    if (n) memcpy(w->p + w->pos, src, n);
    w->pos += n;
}
static inline void nxm_wr_zero(nxm_wr *w, size_t n) {
    if (w->err || n > w->cap - w->pos) { w->err = 1; return; }
    memset(w->p + w->pos, 0, n);
    w->pos += n;
}
static inline void nxm_wr_u8(nxm_wr *w, uint8_t v) { nxm_wr_bytes(w, &v, 1); }
static inline void nxm_wr_u16(nxm_wr *w, uint16_t v) {
    uint8_t b[2] = {(uint8_t)v, (uint8_t)(v >> 8)};
    nxm_wr_bytes(w, b, 2);
}
static inline void nxm_wr_u32(nxm_wr *w, uint32_t v) {
    uint8_t b[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)};
    nxm_wr_bytes(w, b, 4);
}
static inline void nxm_wr_u64(nxm_wr *w, uint64_t v) {
    nxm_wr_u32(w, (uint32_t)v);
    nxm_wr_u32(w, (uint32_t)(v >> 32));
}

/* Common header: magic(2) version(1) type(1) session(4).
 * session is the client id for client<->server packets and the room key for
 * PUNCH/DATA. */
static inline void nxm_wr_hdr(nxm_wr *w, uint8_t type, uint32_t session) {
    nxm_wr_u8(w, NXM_MAGIC0);
    nxm_wr_u8(w, NXM_MAGIC1);
    nxm_wr_u8(w, NXM_VERSION);
    nxm_wr_u8(w, type);
    nxm_wr_u32(w, session);
}

/* Returns the packet type, or -1 if this is not one of ours. A version
 * mismatch is reported through *version so callers can answer it. */
static inline int nxm_rd_hdr(nxm_rd *r, uint32_t *session, uint8_t *version) {
    uint8_t m0 = nxm_rd_u8(r), m1 = nxm_rd_u8(r);
    uint8_t ver = nxm_rd_u8(r);
    uint8_t type = nxm_rd_u8(r);
    uint32_t s = nxm_rd_u32(r);
    if (r->err || m0 != NXM_MAGIC0 || m1 != NXM_MAGIC1) return -1;
    if (session) *session = s;
    if (version) *version = ver;
    return type;
}

/* splitmix64: small deterministic PRNG for ids/keys. Not cryptographic; callers
 * seed it from the platform's entropy source. */
static inline uint64_t nxm_rand64(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

#ifdef __cplusplus
}
#endif
#endif
