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
/* How long a bridged room's host may take to admit a joiner over the radio.
 * Under the joiner's own join timeout (NXM_JOIN_TIMEOUT_US). */
#define NXM_SRV_JOIN_WAIT_US (6000 * 1000ull)

typedef void (*nxm_srv_send_fn)(void *user, nxm_addr to, const uint8_t *data, size_t len);
typedef void (*nxm_srv_log_fn)(void *user, const char *msg);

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
    /* a join into a bridged room, waiting for the host's answer */
    bool join_pending;
    int pend_room, pend_slot;
    uint16_t pend_req_id;
    uint32_t pend_ask; /* token naming this admission in JOIN_ASK / JOIN_ANSWER */
    uint64_t pend_since_us, pend_last_ask_us;
    uint16_t pend_lcv;
    uint8_t pend_name[NXM_USERNAME_SIZE];
    uint8_t pend_pass_len;
    uint8_t pend_pass[NXM_PASSPHRASE_MAX];
} nxm_srv_client;

typedef struct {
    bool used;
    uint32_t key;
    char lobby[NXM_LOBBY_SIZE];
    uint8_t netinfo[NXM_NETINFO_SIZE];
    int members[NXM_MAX_NODES]; /* client index or -1; slot 0 is the host */
    int pending[NXM_MAX_NODES]; /* bridged rooms: slot held for a joiner the host has not admitted yet */
    bool bridged;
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
    uint32_t ask_seq;
    nxm_srv_client clients[NXM_SRV_MAX_CLIENTS];
    nxm_srv_room rooms[NXM_SRV_MAX_ROOMS];
} nxm_server;

void nxm_server_init(nxm_server *s, uint64_t seed, nxm_srv_send_fn send, nxm_srv_log_fn log, void *user);
void nxm_server_on_packet(nxm_server *s, nxm_addr from, const uint8_t *data, size_t len, uint64_t now_us);
/* Call at least every ~50 ms. */
void nxm_server_tick(nxm_server *s, uint64_t now_us);

#ifdef __cplusplus
}
#endif
#endif
