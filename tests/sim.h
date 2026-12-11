/*
 * Deterministic in-process network simulator for the nxmesh cores: one server
 * and up to 8 clients, each behind its own (or a shared) NAT, with per-link
 * latency, jitter and bursty loss. No sockets, no wall clock.
 */
#ifndef NXM_SIM_H
#define NXM_SIM_H

#include "nxm/client.h"
#include "nxm/server.h"

enum sim_nat {
    SIM_NAT_NONE = 0,  /* public address */
    SIM_NAT_CONE,      /* endpoint-independent mapping, port-restricted filtering */
    SIM_NAT_SYMMETRIC, /* a new mapping per destination */
};

#define SIM_MAX_CLIENTS 8
#define SIM_MAX_MAPPINGS 64
#define SIM_MAX_EVENTS 16384
#define SIM_MAX_RX 4096

typedef struct {
    uint32_t delay_us, jitter_us;
    double loss;       /* chance a packet starts a loss burst */
    double burst_stay; /* chance the burst continues with the next packet */
    bool in_burst;
} sim_link;

typedef struct {
    bool used;
    nxm_addr priv, pub, dst; /* dst only matters for symmetric NATs */
    nxm_addr allowed[16];
    int n_allowed;
} sim_mapping;

typedef struct {
    int src_slot;
    uint16_t sport, dport;
    bool broadcast;
    uint16_t len;
    uint32_t tag; /* first 4 payload bytes */
    uint32_t tail; /* last 4 payload bytes */
    uint64_t at_us;
} sim_rx;

typedef struct sim_node {
    struct sim *sim;
    int index;
    nxm_client cli;
    nxm_addr priv;
    int nat_id; /* clients with the same nat_id share one NAT and LAN */
    enum sim_nat nat;
    sim_link link; /* this node's access link, applied in both directions */
    bool down;
    int events[8];
    int n_closed, last_close_reason, n_updated;
    sim_rx rx[SIM_MAX_RX];
    int n_rx;
    uint64_t rng; /* deterministic "CSPRNG" for the node's keys */
} sim_node;

typedef struct {
    uint64_t at_us, order;
    nxm_addr from, to; /* public-side addresses */
    int to_node;       /* -1 = server, -2 = resolve through NAT at delivery */
    uint16_t len;
    uint8_t data[NXM_MAX_PACKET + 64];
} sim_event;

typedef struct sim {
    uint64_t now_us, order, rng;
    nxm_server *srv;
    nxm_addr srv_addr;
    bool srv_down;
    sim_node nodes[SIM_MAX_CLIENTS];
    int n_nodes;
    sim_mapping maps[SIM_MAX_MAPPINGS];
    uint16_t next_port;
    sim_event *events;
    int n_events;
    uint64_t pkts_sent, pkts_lost, pkts_filtered;
    const uint8_t *client_server_key; /* if set, the next clients are given this server key instead */
    uint8_t srv_key[32]; /* the server's private key: kept across restarts, like its key file */
    /* eavesdropper: counts datagrams on the wire that contain this pattern */
    uint8_t watch[16];
    size_t watch_len;
    uint64_t watch_hits, wire_pkts;
    /* optional tap on every datagram put on the wire */
    void (*tap)(struct sim *s, nxm_addr from, nxm_addr to, const uint8_t *data, size_t len);
    size_t max_client_tx; /* largest datagram a client put on the wire */
} sim;

void sim_init(sim *s, uint64_t seed);
void sim_free(sim *s);
/* (Re)start the server with its usual key; send/user as for nxm_srv_cfg. */
void sim_server_restart(sim *s, uint64_t seed, nxm_srv_send_fn send, void *user);
void sim_random(void *user, uint8_t *out, size_t len); /* user: a uint64_t state */
sim_node *sim_add_client(sim *s, enum sim_nat nat, int nat_id, const char *lobby, uint8_t redundancy);
void sim_run(sim *s, uint64_t duration_us);
/* An attacker on the path puts a datagram on the wire (not tapped). */
void sim_inject(sim *s, nxm_addr from, nxm_addr to, const uint8_t *data, size_t len);
double sim_frand(sim *s);

#endif
