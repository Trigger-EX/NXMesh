/*
 * nxmesh room server core. Game-agnostic: it only understands the LDN
 * NetworkInfo container, never the game's own data.
 *
 * Sans-IO: the embedder feeds it datagrams and a clock and supplies a send
 * callback, which is what lets the tests run it against a simulated network.
 */
#ifndef NXM_SERVER_H
#define NXM_SERVER_H

#include "ldn.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NXM_SRV_MAX_CLIENTS 1024
#define NXM_SRV_MAX_ROOMS 256
#define NXM_SRV_MAX_SCAN 24
#define NXM_SRV_MAX_PER_IP 16

#define NXM_SRV_CLIENT_TIMEOUT_US (10 * 1000000ull)
#define NXM_SRV_PUSH_INTERVAL_US (300 * 1000ull)

typedef void (*nxm_srv_send_fn)(void *user, nxm_addr to, const uint8_t *data, size_t len);
typedef void (*nxm_srv_log_fn)(void *user, const char *msg);

/* Structured events for an operator's live log. The core only reports them;
 * the embedder decides how to print and rate-limit them. */
typedef enum {
    NXM_SEV_HELLO,          /* new client registered */
    NXM_SEV_RESUME,         /* known client came back (new address or session resume) */
    NXM_SEV_REFUSED,        /* new client refused: server full or too many from that IP */
    NXM_SEV_HANDSHAKE_OK,   /* secure session established (encrypted protocol) */
    NXM_SEV_HANDSHAKE_FAIL, /* handshake rejected; what = reason */
    NXM_SEV_VERSION,        /* client speaks another protocol version; code = its version */
    NXM_SEV_NEED_HELLO,     /* packet for an unknown session; client = the session it named */
    NXM_SEV_BAD,            /* malformed or unexpected packet; what = reason */
    NXM_SEV_SCAN,           /* code = rooms found */
    NXM_SEV_CREATE,         /* room created; room = key */
    NXM_SEV_CREATE_FAIL,    /* code = nxm_status */
    NXM_SEV_JOIN,           /* room, slot, code = members now */
    NXM_SEV_JOIN_FAIL,      /* code = nxm_status */
    NXM_SEV_LEAVE,          /* client left room/slot */
    NXM_SEV_ROOM_CLOSED,    /* code = close reason */
    NXM_SEV_RELAY,          /* first relayed packet since the client joined; slot = destination */
    NXM_SEV_TIMEOUT,        /* client went silent and was dropped */
    NXM_SEV_COUNT
} nxm_srv_event_kind;

typedef struct {
    nxm_srv_event_kind kind;
    nxm_addr from;       /* source endpoint (the client's, for client events) */
    uint32_t client;     /* client id, 0 if none */
    uint32_t room;       /* room key, 0 if none */
    int slot;            /* -1 if none */
    int code;            /* see the kind */
    const char *lobby;   /* NULL if none */
    const char *what;    /* short reason text, NULL if none */
} nxm_srv_event;

typedef void (*nxm_srv_event_fn)(void *user, const nxm_srv_event *ev);

typedef struct {
    bool used;
    uint32_t id;
    uint64_t token;
    nxm_addr addr; /* as seen by us: the client's public endpoint */
    nxm_addr lan;  /* as reported by the client */
    uint64_t last_rx_us;
    char lobby[NXM_LOBBY_SIZE];
    int room; /* index or -1 */
    int slot;
    /* last request, so a retransmitted request gets the same answer */
    bool have_resp;
    uint16_t resp_req_id;
    uint8_t resp_type;
    uint8_t resp_status;
    uint32_t resp_value;
    /* state push (only the newest matters) */
    uint32_t push_version;
    uint32_t acked_version;
    bool push_closed;
    uint8_t closed_reason;
    uint32_t closed_key;
    uint64_t last_push_us;
    /* relay use since this client last joined a room (for the operator) */
    uint64_t relayed_pkts;
    uint64_t last_relay_us;
} nxm_srv_client;

typedef struct {
    bool used;
    uint32_t key;
    char lobby[NXM_LOBBY_SIZE];
    uint8_t netinfo[NXM_NETINFO_SIZE];
    int members[NXM_MAX_NODES]; /* client index or -1; slot 0 is the host */
} nxm_srv_room;

typedef struct {
    uint64_t packets_in, packets_bad, relayed_packets, relayed_bytes;
    uint32_t clients, rooms;
} nxm_srv_stats;

typedef struct nxm_server {
    nxm_srv_send_fn send;
    nxm_srv_log_fn log;
    void *user;
    uint64_t rng;
    uint64_t last_tick_us;
    nxm_srv_stats stats;
    nxm_srv_event_fn event; /* optional, see nxm_server_set_event_fn */
    nxm_srv_client clients[NXM_SRV_MAX_CLIENTS];
    nxm_srv_room rooms[NXM_SRV_MAX_ROOMS];
} nxm_server;

void nxm_server_init(nxm_server *s, uint64_t seed, nxm_srv_send_fn send, nxm_srv_log_fn log, void *user);
void nxm_server_on_packet(nxm_server *s, nxm_addr from, const uint8_t *data, size_t len, uint64_t now_us);
/* Call at least every ~50 ms. */
void nxm_server_tick(nxm_server *s, uint64_t now_us);
/* Report structured events (to the same user pointer as the other callbacks). */
void nxm_server_set_event_fn(nxm_server *s, nxm_srv_event_fn fn);

#ifdef __cplusplus
}
#endif
#endif
