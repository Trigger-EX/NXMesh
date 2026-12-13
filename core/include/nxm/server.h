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
#include "admin.h"
#include "noise.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NXM_SRV_MAX_CLIENTS 1024
#define NXM_SRV_MAX_ROOMS 256
#define NXM_SRV_MAX_SCAN 24
/* every console holds two sessions while a game is open (game + admin link),
 * and a LAN party sits behind one address */
#define NXM_SRV_MAX_PER_IP 32

#define NXM_SRV_CLIENT_TIMEOUT_US (10 * 1000000ull)
#define NXM_SRV_PUSH_INTERVAL_US (300 * 1000ull)
/* main loop tick while a game session needs it, and while only admin links
 * (one hello per 25 s each) are connected */
#define NXM_SRV_TICK_US (20 * 1000ull)
#define NXM_SRV_SLOW_TICK_US (1000 * 1000ull)

typedef void (*nxm_srv_send_fn)(void *user, nxm_addr to, const uint8_t *data, size_t len);
typedef void (*nxm_srv_log_fn)(void *user, const char *msg);
/* A console answered an admin request (nxm_server_adm_request). */
typedef void (*nxm_srv_adm_fn)(void *user, uint32_t client_id, uint32_t req_id, uint8_t status, const uint8_t *data,
                               size_t len);

typedef struct {
    bool used;
    uint32_t id;
    uint8_t pub[32];  /* the client's static key: its identity for this boot */
    bool hello;       /* has sent HELLO in this session */
    nxm_addr addr; /* as seen by us: the client's public endpoint (follows roaming) */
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
    /* remote admin link (nxm/admin.h): a console's second session, not a player */
    bool adm;
    uint8_t adm_flags;
    uint32_t adm_uptime_s;
    char adm_name[32];
    char adm_version[32];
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
    uint32_t adm_clients; /* of clients: admin links (consoles at the HOME menu or in any game) */
} nxm_srv_stats;

typedef struct {
    uint8_t private_key[32]; /* the server's static key; clients pin its public half */
    uint64_t seed;           /* for room keys and ids (not secrets) */
    nxm_srv_send_fn send;
    nxm_srv_log_fn log;
    nxm_srv_adm_fn adm_resp; /* may be NULL */
    void (*random)(void *user, uint8_t *out, size_t len); /* CSPRNG */
    void (*tai64n)(void *user, uint8_t out[12]);           /* wall clock */
    void *user;
} nxm_srv_cfg;

typedef struct nxm_server {
    nxm_srv_send_fn send;
    nxm_srv_log_fn log;
    nxm_srv_adm_fn adm_resp;
    void (*random)(void *user, uint8_t *out, size_t len);
    void (*tai64n)(void *user, uint8_t out[12]);
    void *user;
    uint64_t now_us;
    uint64_t rng;
    uint64_t last_tick_us;
    nxm_srv_stats stats;
    nxm_srv_client clients[NXM_SRV_MAX_CLIENTS];
    nxm_srv_room rooms[NXM_SRV_MAX_ROOMS];
    /* one session engine; peer number = client table index */
    nxm_ns ns;
    nxm_ns_peer ns_peers[NXM_SRV_MAX_CLIENTS];
    uint8_t rxbuf[NXM_NS_MAX_WIRE];
} nxm_server;

void nxm_server_init(nxm_server *s, const nxm_srv_cfg *cfg);
/* The server's public key, which every client needs in its config. */
const uint8_t *nxm_server_pubkey(const nxm_server *s);
void nxm_server_on_packet(nxm_server *s, nxm_addr from, const uint8_t *data, size_t len, uint64_t now_us);
/* Call at least every ~50 ms while nxm_server_poll_hint_us() asks for it. */
void nxm_server_tick(nxm_server *s, uint64_t now_us);
/* How often the embedder needs to call nxm_server_tick right now:
 *   0                     nobody is connected, no timers: sleep until a packet
 *   NXM_SRV_SLOW_TICK_US  only admin links: their timeouts are 90 s, and
 *                         WireGuard's timers are seconds
 *   NXM_SRV_TICK_US       a game session (or a handshake that may become one)
 * A packet always wakes the embedder at once, whatever this says. */
uint64_t nxm_server_poll_hint_us(const nxm_server *s);

/* Send a remote admin request (op + arguments, see nxm/admin.h) to a console
 * that has its admin link up. The caller retransmits until the answer comes
 * back through cfg.adm_resp. Returns 0 when sent, -1 if there is no such
 * console. */
int nxm_server_adm_request(nxm_server *s, uint32_t client_id, uint32_t req_id, const uint8_t *body, size_t len);
/* The admin console with this id, or NULL. */
const nxm_srv_client *nxm_server_adm_client(const nxm_server *s, uint32_t client_id);

#ifdef __cplusplus
}
#endif
#endif
