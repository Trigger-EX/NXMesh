/*
 * nxmesh client core: the session with the room server, the peer mesh (NAT
 * hole punching, relay fallback) and the game-data transport with redundancy.
 *
 * Sans-IO and single-threaded: the embedder serialises calls, feeds datagrams
 * and a monotonic clock in, and gets datagrams out through callbacks.
 */
#ifndef NXM_CLIENT_H
#define NXM_CLIENT_H

#include "ldn.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NXM_CLI_MAX_SCAN 24

/* timing (microseconds) */
#define NXM_HELLO_INTERVAL_US (500 * 1000ull)
#define NXM_PING_INTERVAL_US (1000 * 1000ull)
#define NXM_SERVER_SILENT_US (4000 * 1000ull)
#define NXM_REQ_RETRY_US (250 * 1000ull)
#define NXM_REQ_TIMEOUT_US (3000 * 1000ull)
/* A join into a bridged room waits for the host to admit us over the radio. */
#define NXM_JOIN_TIMEOUT_US (8000 * 1000ull)
#define NXM_SCAN_TIMEOUT_US (1200 * 1000ull)
#define NXM_PUNCH_FAST_US (100 * 1000ull)
#define NXM_PUNCH_FAST_PERIOD_US (3000 * 1000ull)
#define NXM_PUNCH_SLOW_US (500 * 1000ull)
#define NXM_PATH_DEAD_US (3000 * 1000ull)
#define NXM_PATH_STALE_US (700 * 1000ull)
#define NXM_ROOM_ORPHAN_US (10000 * 1000ull)

enum nxm_conn_state {
    NXM_CONN_IDLE = 0,
    NXM_CONN_HELLO,
    NXM_CONN_ONLINE,
    NXM_CONN_VERSION_MISMATCH,
};

enum nxm_event {
    NXM_EV_ONLINE = 1,
    NXM_EV_OFFLINE,
    NXM_EV_ROOM_UPDATED,
    NXM_EV_ROOM_CLOSED, /* arg = nxm_close_reason */
};

enum { NXM_CAND_LAN = 0, NXM_CAND_PUB, NXM_CAND_RFX, NXM_CAND_COUNT };

enum nxm_path { NXM_PATH_NONE = 0, NXM_PATH_DIRECT, NXM_PATH_RELAY };

#define NXM_REDUNDANCY_AUTO 0xFF

typedef struct {
    nxm_addr server;
    nxm_addr lan;                 /* our own LAN endpoint, for same-NAT peers */
    char lobby[NXM_LOBBY_SIZE];
    uint8_t redundancy;           /* 0..3, or NXM_REDUNDANCY_AUTO */
    bool force_relay;             /* testing/diagnostics: never use direct paths */
    uint64_t seed;
} nxm_client_cfg;

typedef struct {
    void *user;
    void (*send)(void *user, nxm_addr to, const uint8_t *data, size_t len);
    /* a game datagram arrived from the node in src_slot */
    void (*deliver)(void *user, int src_slot, uint16_t src_port, uint16_t dst_port, bool broadcast,
                    const uint8_t *data, size_t len);
    void (*event)(void *user, int ev, int arg);
    /* Bridged-room hosts only (may be NULL otherwise): a player wants in. Answer
     * with nxm_client_join_answer(ask_id, ...), now or later; ask_id names this
     * one admission (a joiner that tries again gets a new one); repeats are
     * not reported again. name is NUL-terminated. */
    void (*join_ask)(void *user, uint32_t ask_id, int slot, const char *name, uint16_t lcv,
                     const uint8_t *pass, size_t pass_len);
} nxm_client_cbs;

typedef struct {
    nxm_addr addr;
    bool valid, confirmed;
    uint64_t last_rx_us;
    uint64_t added_us;
    uint32_t rtt_us;
} nxm_cand;

typedef struct {
    uint16_t len, sport, dport;
    uint8_t flags;
    uint8_t data[NXM_MAX_PAYLOAD];
} nxm_frame;

typedef struct {
    bool present;
    uint32_t client_id;
    nxm_cand cand[NXM_CAND_COUNT];
    uint64_t last_punch_us, last_relay_punch_us;
    uint32_t relay_rtt_us;
    /* tx */
    uint16_t tx_seq;
    uint8_t hist_count, hist_head;
    nxm_frame hist[NXM_MAX_REDUNDANCY];
    uint16_t peer_loss_permille; /* loss the peer sees on our stream */
    /* rx */
    bool rx_any;
    uint16_t rx_hi;
    uint64_t rx_mask;
    uint16_t win_base;
    uint32_t win_primary, win_delivered;
    uint64_t win_start_us;
    uint16_t loss_permille;     /* before redundancy */
    uint16_t residual_permille; /* after redundancy: what the game sees */
    /* one half of a split datagram, waiting for the other (either may come
     * first: jitter reorders two packets sent back to back) */
    bool part_valid, part_is2;
    uint16_t part_seq, part_len, part_sport, part_dport;
    uint8_t part_data[NXM_MAX_PAYLOAD];
    /* counters */
    uint64_t tx_frames, tx_relayed, rx_frames, rx_recovered, rx_dup;
} nxm_peer;

typedef struct {
    bool present;
    uint8_t path; /* nxm_path */
    uint8_t cand; /* which candidate carries the direct path */
    uint8_t redundancy;
    uint32_t rtt_us;
    uint16_t loss_permille, residual_permille, peer_loss_permille;
    uint64_t tx_frames, tx_relayed, rx_frames, rx_recovered;
} nxm_peer_stats;

typedef struct {
    uint8_t conn; /* nxm_conn_state */
    bool in_room, orphaned;
    int my_slot;
    uint32_t server_rtt_us;
    nxm_addr public_addr;
    nxm_peer_stats peers[NXM_MAX_NODES];
} nxm_stats;

typedef struct nxm_client {
    nxm_client_cfg cfg;
    nxm_client_cbs cb;
    uint64_t rng;

    /* server session */
    uint8_t conn;
    uint32_t client_id;
    uint64_t token;
    nxm_addr public_addr;
    uint64_t last_hello_us, last_ping_us, last_server_rx_us;
    uint32_t server_rtt_us;

    /* one outstanding request */
    uint8_t req_type; /* 0 = none */
    uint16_t req_id;
    bool req_done;
    uint8_t req_status;
    uint32_t req_value;
    uint64_t req_first_us, req_last_us;
    size_t req_len;
    uint8_t req_buf[NXM_MAX_PACKET];

    /* scan */
    int scan_total; /* -1 until the first item arrives */
    uint32_t scan_got;
    uint8_t scan_items[NXM_CLI_MAX_SCAN][NXM_NETINFO_SIZE];

    /* room */
    bool want_room; /* a create/join is in flight or succeeded; cleared by leave */
    uint64_t room_joined_us;
    bool in_room;
    bool orphaned; /* the server lost the room but our peer links still work */
    uint32_t room_key;
    int my_slot;
    uint32_t state_version;
    bool have_state_version;
    uint8_t netinfo[NXM_NETINFO_SIZE];
    nxm_peer peers[NXM_MAX_NODES];
    uint64_t last_peer_rx_us;

    /* bridged-room host: asks seen and answers given, so repeats from the
     * server are answered the same way without asking the embedder again */
    struct {
        uint32_t id;
        bool answered;
        uint8_t status;
        uint32_t ip;
        bool has_mac;
        uint8_t mac[6];
    } asks[2 * NXM_MAX_NODES];
    uint8_t asks_next;
} nxm_client;

void nxm_client_init(nxm_client *c, const nxm_client_cfg *cfg, const nxm_client_cbs *cb);
/* (Re)start talking to the server. */
void nxm_client_start(nxm_client *c, uint64_t now_us);
void nxm_client_on_packet(nxm_client *c, nxm_addr from, const uint8_t *data, size_t len, uint64_t now_us);
/* Call every few milliseconds. */
void nxm_client_tick(nxm_client *c, uint64_t now_us);

/* Requests. One at a time; each returns NXM_OK when started. Poll
 * nxm_client_req_done() while ticking. */
int nxm_client_scan(nxm_client *c, const uint8_t filter[NXM_SCANFILTER_SIZE], uint64_t now_us);
int nxm_client_create(nxm_client *c, const uint8_t netinfo[NXM_NETINFO_SIZE], uint64_t now_us);
/* flags: NXM_CREATE_F_*. A bridged room takes node 0's address from netinfo. */
int nxm_client_create_ex(nxm_client *c, const uint8_t netinfo[NXM_NETINFO_SIZE], uint8_t flags, uint64_t now_us);
int nxm_client_update(nxm_client *c, uint8_t policy, bool has_adv, const uint8_t *adv, uint16_t adv_len, uint64_t now_us);
int nxm_client_join(nxm_client *c, const uint8_t session_id[NXM_SESSION_ID_SIZE], uint16_t lcv,
                    const char *username, uint64_t now_us);
/* Same, also handing over the game's local wireless passphrase (a bridged
 * room's host needs it to join the real console's network for us). */
int nxm_client_join_ex(nxm_client *c, const uint8_t session_id[NXM_SESSION_ID_SIZE], uint16_t lcv,
                       const char *username, const uint8_t *pass, size_t pass_len, uint64_t now_us);
/* Bridged-room host: admit (NXM_OK, with the joiner's address on the real
 * network, host byte order, and the MAC address it has there, or NULL) or
 * turn away (any other status) a player. */
void nxm_client_join_answer(nxm_client *c, uint32_t ask_id, uint8_t status, uint32_t ip, const uint8_t *mac,
                            uint64_t now_us);
int nxm_client_leave(nxm_client *c, uint64_t now_us);
bool nxm_client_req_done(const nxm_client *c, uint8_t *status, uint32_t *value);
int nxm_client_scan_count(const nxm_client *c);
const uint8_t *nxm_client_scan_item(const nxm_client *c, int i);

/* Drop the room locally without telling anyone (used after a failed request). */
void nxm_client_forget_room(nxm_client *c);

/* Send a game datagram to a node (or NXM_SLOT_BROADCAST). Returns the number
 * of peers it was sent to. */
int nxm_client_send(nxm_client *c, int dst_slot, uint16_t src_port, uint16_t dst_port, const uint8_t *data,
                    size_t len, uint64_t now_us);

void nxm_client_get_stats(const nxm_client *c, uint64_t now_us, nxm_stats *out);

#ifdef __cplusplus
}
#endif
#endif
