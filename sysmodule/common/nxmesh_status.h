/*
 * nxmesh status snapshot, shared by the sysmodule (ILdnConfig command 65006)
 * and the Tesla overlay. Plain C, fixed layout: the overlay passes a buffer of
 * sizeof(NxMeshStatus) and checks `version` before reading anything else, so
 * an overlay and sysmodule from different builds fail cleanly instead of
 * showing garbage.
 */
#ifndef NXMESH_STATUS_H
#define NXMESH_STATUS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NXMESH_STATUS_VERSION 1
#define NXMESH_STATUS_CMD 65006
#define NXMESH_STATUS_MAX_PEERS 8

enum {
    NXMESH_MODE_LAN = 0,      /* stock ldn_mitm LAN play */
    NXMESH_MODE_INTERNET = 1,
    NXMESH_MODE_OBSERVE = 2,
};

/* Mirrors nxm_conn_state. */
enum {
    NXMESH_CONN_IDLE = 0,
    NXMESH_CONN_HELLO = 1,    /* trying to reach the room server */
    NXMESH_CONN_ONLINE = 2,
    NXMESH_CONN_VERSION_MISMATCH = 3,
};

/* Mirrors nxm_path. */
enum {
    NXMESH_PATH_NONE = 0,
    NXMESH_PATH_DIRECT = 1,
    NXMESH_PATH_RELAY = 2,
};

typedef struct {
    uint8_t present;
    uint8_t path;       /* NXMESH_PATH_* */
    uint8_t lan;        /* direct path is over the local network */
    uint8_t redundancy; /* copies of earlier packets carried, 0..3 */
    uint32_t rtt_us;
    uint16_t loss_permille;     /* before redundancy */
    uint16_t residual_permille; /* after redundancy: what the game sees */
    uint32_t reserved;
} NxMeshPeerStatus;

typedef struct {
    uint32_t version; /* NXMESH_STATUS_VERSION */
    uint8_t mode;     /* NXMESH_MODE_* from config.ini */
    uint8_t enabled;  /* the overlay's Enabled toggle */
    uint8_t active;   /* a game has local wireless open and the node is running */
    uint8_t conn;     /* NXMESH_CONN_* (only meaningful when active) */
    uint8_t in_room;
    uint8_t orphaned; /* the server lost the room, peer links still up */
    int8_t my_slot;   /* 0 = host */
    uint8_t peer_count;
    uint16_t server_port;
    uint16_t tunnel_port;
    uint32_t server_rtt_us;
    uint32_t public_ip;     /* host order, as the server sees us */
    uint16_t public_port;
    uint16_t last_offline;  /* 1 + reason of the last server loss, 0 = none */
    uint32_t sessions;      /* local wireless sessions since boot */
    uint32_t session_secs;  /* age of the current session */
    uint32_t online_secs;   /* time since the server last came online, 0 if not online */
    uint32_t last_closed;   /* 1 + reason the last room closed, 0 = none */
    char server[64];
    char lobby[32];
    NxMeshPeerStatus peers[NXMESH_STATUS_MAX_PEERS];
} NxMeshStatus;

#ifdef __cplusplus
}
#endif
#endif
