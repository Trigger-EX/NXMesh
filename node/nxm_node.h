/*
 * nxmesh node runtime: owns the real UDP sockets around the client core.
 *
 *   tunnel socket  - one UDP socket to the room server and to every peer
 *   proxy sockets  - one loopback UDP socket per remote (virtual IP, port)
 *
 * The game never talks to the tunnel. Its datagrams for a virtual address are
 * redirected (by the bsd:u mitm on the Switch) to the matching proxy socket on
 * loopback; datagrams from a peer are sent to the game *from* that same proxy
 * socket, and the mitm rewrites the source back to the virtual address. So a
 * proxy socket simply stands in for one remote endpoint, like a NAT binding.
 *
 * Plain BSD sockets only, so the same file runs on Linux (tests, nxmesh-peer)
 * and inside the Switch sysmodule.
 */
#ifndef NXM_NODE_H
#define NXM_NODE_H

#include "nxm/client.h"

#ifdef __SWITCH__
#include <switch.h>
typedef Mutex nxm_mutex;
#else
#include <pthread.h>
typedef pthread_mutex_t nxm_mutex;
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define NXM_NODE_MAX_PROXIES 32
#define NXM_DEFAULT_PORT 11453

typedef struct {
    char server_host[128];
    uint16_t server_port;
    char lobby[NXM_LOBBY_SIZE];
    uint8_t redundancy; /* 0..3 or NXM_REDUNDANCY_AUTO */
    bool force_relay;
    uint32_t local_ip;  /* where the game's sockets live; 127.0.0.1 on a console */
    uint32_t lan_ip;    /* our real LAN address, 0 if unknown */
    uint16_t bind_port; /* tunnel port, 0 = any */
    uint16_t test_drop_permille; /* test hook: drop this share of tunnel packets, both ways */
    void *user;
    void (*log)(void *user, const char *msg);
    /* called from the pump with the node locked: do not call back into the node */
    void (*on_event)(void *user, int ev, int arg);
} nxm_node_cfg;

typedef struct {
    bool used;
    uint32_t vip;
    uint16_t vport;
    int fd;
    uint16_t lo_port;
    uint64_t last_used_us;
} nxm_proxy;

typedef struct nxm_node {
    nxm_node_cfg cfg;
    nxm_mutex lock;
    nxm_client cli;
    int tunnel_fd;
    uint16_t tunnel_port;
    bool server_resolved;
    uint64_t last_resolve_us;
    uint64_t drop_rng;
    nxm_proxy proxies[NXM_NODE_MAX_PROXIES];
    uint64_t dropped_oversize, proxy_errors;
    /* tunnel socket broken (Wi-Fi changed or dropped): reopened, rate-limited */
    uint64_t last_reopen_us, tunnel_reopens;
    uint8_t rxbuf[NXM_MAX_PACKET + 64];
} nxm_node;

uint64_t nxm_now_us(void);
void nxm_sleep_ms(unsigned ms);

int nxm_node_init(nxm_node *n, const nxm_node_cfg *cfg);
void nxm_node_fini(nxm_node *n);
/* One pump iteration: wait up to timeout_ms for traffic, process it, run timers.
 * Call in a loop from one dedicated thread. */
void nxm_node_poll(nxm_node *n, int timeout_ms);

/* Blocking operations; call from any thread except the pump. Return an
 * nxm_status. */
int nxm_node_wait_online(nxm_node *n, unsigned timeout_ms);
int nxm_node_scan(nxm_node *n, const uint8_t filter[NXM_SCANFILTER_SIZE], uint8_t (*out)[NXM_NETINFO_SIZE], int max,
                  int *count);
int nxm_node_create(nxm_node *n, const uint8_t netinfo[NXM_NETINFO_SIZE]);
int nxm_node_update(nxm_node *n, uint8_t policy, bool has_adv, const uint8_t *adv, uint16_t adv_len);
int nxm_node_join(nxm_node *n, const uint8_t session_id[NXM_SESSION_ID_SIZE], uint16_t lcv, const char *username);
/* As above, passing the game's LDN passphrase along (a bridged room's host
 * needs it to bring us onto a real console's network). */
int nxm_node_join_ex(nxm_node *n, const uint8_t session_id[NXM_SESSION_ID_SIZE], uint16_t lcv, const char *username,
                     const uint8_t *pass, size_t pass_len);
void nxm_node_leave(nxm_node *n);

/* Snapshot of the room; false when not in one. */
bool nxm_node_room(nxm_node *n, uint8_t netinfo[NXM_NETINFO_SIZE], int *my_slot);
void nxm_node_stats(nxm_node *n, nxm_stats *out);

/* Address translation for the socket interposer. Both are cheap and
 * thread-safe, and both return false (leave the address alone) when it is not
 * one of ours.
 *   out: the game is sending/connecting to *ip:*port
 *   in:  the game received from, or asks for the peer name, *ip:*port */
bool nxm_node_nat_out(nxm_node *n, uint32_t *ip, uint16_t *port);
bool nxm_node_nat_in(nxm_node *n, uint32_t *ip, uint16_t *port);
/* Is this the address the game was told is its own? (bind() must not see it.) */
bool nxm_node_is_own_vip(nxm_node *n, uint32_t ip);
/* Is ip one of the room's addresses (the virtual LAN, or a bridged room's
 * real network)? */
bool nxm_node_ip_is_virtual(nxm_node *n, uint32_t ip);
/* Our address in the room and its netmask; false when not in one. */
bool nxm_node_my_ip(nxm_node *n, uint32_t *ip, uint32_t *mask);

#ifdef __cplusplus
}
#endif
#endif
