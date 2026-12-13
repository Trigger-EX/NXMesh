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
    nxm_srv_client clients[NXM_SRV_MAX_CLIENTS];
    nxm_srv_room rooms[NXM_SRV_MAX_ROOMS];
} nxm_server;

void nxm_server_init(nxm_server *s, uint64_t seed, nxm_srv_send_fn send, nxm_srv_log_fn log, void *user);
void nxm_server_on_packet(nxm_server *s, nxm_addr from, const uint8_t *data, size_t len, uint64_t now_us);
/* Call at least every ~50 ms, unless nxm_server_idle() says there is nothing
 * to do. */
void nxm_server_tick(nxm_server *s, uint64_t now_us);
/* True when no timer is pending: nobody to time out or retransmit to. The
 * embedder may then block until the next datagram without calling tick. Any
 * state that adds a timer must make this return false while it is live. */
bool nxm_server_idle(const nxm_server *s);

#ifdef __cplusplus
}
#endif
#endif
