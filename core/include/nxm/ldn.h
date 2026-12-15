/*
 * Layout of nn::ldn::NetworkInfo / ScanFilter as raw byte offsets, so the
 * portable code can read and stamp the few fields it needs without depending on
 * the Switch headers. The sysmodule static_asserts these against its structs.
 */
#ifndef NXM_LDN_H
#define NXM_LDN_H

#include "proto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* NetworkInfo */
#define NXM_NI_LCID 0           /* u64 localCommunicationId */
#define NXM_NI_SCENE_ID 10      /* u16 */
#define NXM_NI_SESSION_ID 16    /* 16 bytes */
#define NXM_NI_BSSID 32         /* 6 bytes */
#define NXM_NI_SSID 38          /* u8 length + char[33] */
#define NXM_NI_SSID_SIZE 34
#define NXM_NI_NETWORK_TYPE 75  /* u8 */
#define NXM_NI_ACCEPT_POLICY 98 /* u8 */
#define NXM_NI_NODE_COUNT_MAX 102
#define NXM_NI_NODE_COUNT 103
#define NXM_NI_NODES 104
#define NXM_NI_ADV_SIZE 618 /* u16 */
#define NXM_NI_ADV_DATA 620

/* NodeInfo (64 bytes each) */
#define NXM_NODE_SIZE 64
#define NXM_NODE_IP 0  /* u32, host order */
#define NXM_NODE_MAC 4 /* 6 bytes */
#define NXM_NODE_ID 10
#define NXM_NODE_CONNECTED 11
#define NXM_NODE_USERNAME 12 /* 33 bytes */
#define NXM_NODE_LCV 46      /* s16 localCommunicationVersion */

/* ScanFilter */
#define NXM_SF_LCID 0
#define NXM_SF_SCENE_ID 10
#define NXM_SF_SESSION_ID 16
#define NXM_SF_NETWORK_TYPE 32 /* u32 */
#define NXM_SF_SSID 42
#define NXM_SF_FLAG 92 /* u32 */

#define NXM_SFF_LCID (1u << 0)
#define NXM_SFF_SESSION_ID (1u << 1)
#define NXM_SFF_NETWORK_TYPE (1u << 2)
#define NXM_SFF_SSID (1u << 4)
#define NXM_SFF_SCENE_ID (1u << 5)

/* nn::ldn::AcceptPolicy */
#define NXM_POLICY_ACCEPT_ALL 0
#define NXM_POLICY_REJECT_ALL 1

/* The virtual LAN every room lives on: 10.13.0.0/24, node N is 10.13.0.(N+1).
 * These addresses never reach a real network; the sysmodule rewrites them. */
#define NXM_VNET_BASE 0x0A0D0000u
#define NXM_VNET_MASK 0xFFFFFF00u
#define NXM_VNET_BROADCAST (NXM_VNET_BASE | 0xFFu)

static inline uint32_t nxm_slot_ip(int slot) { return NXM_VNET_BASE + 1u + (uint32_t)slot; }
static inline bool nxm_ip_is_virtual(uint32_t ip) { return (ip & NXM_VNET_MASK) == NXM_VNET_BASE; }
/* Slot for a virtual unicast address, or -1. */
static inline int nxm_ip_slot(uint32_t ip) {
    uint32_t host = ip & ~NXM_VNET_MASK;
    if (!nxm_ip_is_virtual(ip) || host < 1 || host > NXM_MAX_NODES) return -1;
    return (int)host - 1;
}

static inline uint16_t nxm_get16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static inline uint32_t nxm_get32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t nxm_get64(const uint8_t *p) {
    return (uint64_t)nxm_get32(p) | ((uint64_t)nxm_get32(p + 4) << 32);
}
static inline void nxm_put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static inline void nxm_put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static inline uint8_t *nxm_ni_node(uint8_t *ni, int slot) { return ni + NXM_NI_NODES + slot * NXM_NODE_SIZE; }
static inline const uint8_t *nxm_ni_cnode(const uint8_t *ni, int slot) {
    return ni + NXM_NI_NODES + slot * NXM_NODE_SIZE;
}

/* A room's addresses, read from its NetworkInfo. Ordinary rooms use the
 * virtual LAN above. A bridged room uses the addresses of the real console's
 * local network (169.254.x.0/24), so every player, real or bridged, sees the
 * same address for the same node. Node 0's address names the subnet. */
static inline uint32_t nxm_ni_subnet(const uint8_t *ni) {
    uint32_t ip0 = nxm_get32(ni + NXM_NI_NODES + NXM_NODE_IP);
    return ip0 ? (ip0 & NXM_VNET_MASK) : NXM_VNET_BASE;
}
static inline uint32_t nxm_ni_broadcast(const uint8_t *ni) { return nxm_ni_subnet(ni) | 0xFFu; }
static inline bool nxm_ni_in_subnet(const uint8_t *ni, uint32_t ip) {
    return (ip & NXM_VNET_MASK) == nxm_ni_subnet(ni);
}
static inline uint32_t nxm_ni_slot_ip(const uint8_t *ni, int slot) {
    uint32_t ip = (slot >= 0 && slot < NXM_MAX_NODES) ? nxm_get32(ni + NXM_NI_NODES + slot * NXM_NODE_SIZE + NXM_NODE_IP) : 0;
    return ip ? ip : nxm_slot_ip(slot);
}
/* Slot of a unicast address in this room, or -1. */
static inline int nxm_ni_ip_slot(const uint8_t *ni, uint32_t ip) {
    if (!ip) return -1;
    for (int i = 0; i < NXM_MAX_NODES; i++)
        if (nxm_get32(ni + NXM_NI_NODES + i * NXM_NODE_SIZE + NXM_NODE_IP) == ip) return i;
    return nxm_ni_subnet(ni) == NXM_VNET_BASE ? nxm_ip_slot(ip) : -1;
}

/* Fake locally-administered MAC derived from a client id. */
static inline void nxm_fake_mac(uint8_t mac[6], uint32_t client_id) {
    mac[0] = 0x02; mac[1] = 0x00;
    mac[2] = (uint8_t)(client_id >> 24); mac[3] = (uint8_t)(client_id >> 16);
    mac[4] = (uint8_t)(client_id >> 8); mac[5] = (uint8_t)client_id;
}

/* Does a NetworkInfo match a ScanFilter? Same rules ldn_mitm applies. */
static inline bool nxm_scan_match(const uint8_t *filter, const uint8_t *ni) {
    uint32_t flag = nxm_get32(filter + NXM_SF_FLAG);
    if ((flag & NXM_SFF_LCID) && nxm_get64(filter + NXM_SF_LCID) != nxm_get64(ni + NXM_NI_LCID)) return false;
    if ((flag & NXM_SFF_SESSION_ID) &&
        memcmp(filter + NXM_SF_SESSION_ID, ni + NXM_NI_SESSION_ID, NXM_SESSION_ID_SIZE) != 0) return false;
    if ((flag & NXM_SFF_NETWORK_TYPE) && nxm_get32(filter + NXM_SF_NETWORK_TYPE) != ni[NXM_NI_NETWORK_TYPE]) return false;
    if (flag & NXM_SFF_SSID) {
        uint8_t fl = filter[NXM_SF_SSID], nl = ni[NXM_NI_SSID];
        if (fl != nl || fl > 32 || memcmp(filter + NXM_SF_SSID + 1, ni + NXM_NI_SSID + 1, fl) != 0) return false;
    }
    if ((flag & NXM_SFF_SCENE_ID) && nxm_get16(filter + NXM_SF_SCENE_ID) != nxm_get16(ni + NXM_NI_SCENE_ID)) return false;
    return true;
}

#ifdef __cplusplus
}
#endif
#endif
