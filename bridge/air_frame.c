#include "air_frame.h"

#include <string.h>

static void put16be(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static uint16_t get16be(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t get32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* Internet checksum over data, continuing from sum (pass 0 to start). */
static uint32_t csum_add(const void *data, size_t len, uint32_t sum) {
    const uint8_t *p = data;
    for (; len > 1; p += 2, len -= 2) sum += (uint32_t)((p[0] << 8) | p[1]);
    if (len) sum += (uint32_t)(p[0] << 8);
    return sum;
}

static uint16_t csum_fold(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)~sum;
}

uint16_t air_csum(const void *data, size_t len, uint32_t sum) { return csum_fold(csum_add(data, len, sum)); }

static uint16_t udp_csum(uint32_t src, uint32_t dst, const uint8_t *udp, size_t udp_len) {
    uint8_t pseudo[12];
    put32be(pseudo, src);
    put32be(pseudo + 4, dst);
    pseudo[8] = 0;
    pseudo[9] = 17;
    put16be(pseudo + 10, (uint16_t)udp_len);
    uint16_t c = csum_fold(csum_add(udp, udp_len, csum_add(pseudo, sizeof(pseudo), 0)));
    return c ? c : 0xFFFF; /* 0 means "no checksum" in UDP */
}

int air_build_udp(const air_udp *u, uint16_t ip_id, uint8_t out[][AIR_FRAME_MAX], size_t *lens) {
    const size_t udp_len = AIR_UDP_HDR + u->len;
    if (udp_len + AIR_IP_HDR > 0xFFFF) return 0;
    /* the UDP header and payload, laid out once; fragments slice it */
    static uint8_t dgram[0x10000]; /* single-threaded daemon */
    put16be(dgram, u->src_port);
    put16be(dgram + 2, u->dst_port);
    put16be(dgram + 4, (uint16_t)udp_len);
    put16be(dgram + 6, 0);
    if (u->len) memcpy(dgram + AIR_UDP_HDR, u->data, u->len);
    put16be(dgram + 6, udp_csum(u->src_ip, u->dst_ip, dgram, udp_len));

    const size_t per = (AIR_MTU - AIR_IP_HDR) & ~(size_t)7; /* fragment payloads: multiples of 8 */
    int n = 0;
    for (size_t off = 0; off < udp_len; off += per, n++) {
        if (n >= AIR_MAX_FRAGS) return 0;
        size_t chunk = udp_len - off < per ? udp_len - off : per;
        bool more = off + chunk < udp_len;
        uint8_t *f = out[n];
        memcpy(f, u->dst_mac, 6);
        memcpy(f + 6, u->src_mac, 6);
        put16be(f + 12, 0x0800);
        uint8_t *ip = f + AIR_ETH_HDR;
        ip[0] = 0x45;
        ip[1] = 0;
        put16be(ip + 2, (uint16_t)(AIR_IP_HDR + chunk));
        put16be(ip + 4, ip_id);
        put16be(ip + 6, (uint16_t)((more ? 0x2000u : 0) | (off / 8)));
        ip[8] = 64;
        ip[9] = 17;
        put16be(ip + 10, 0);
        put32be(ip + 12, u->src_ip);
        put32be(ip + 16, u->dst_ip);
        put16be(ip + 10, air_csum(ip, AIR_IP_HDR, 0));
        memcpy(ip + AIR_IP_HDR, dgram + off, chunk);
        lens[n] = AIR_ETH_HDR + AIR_IP_HDR + chunk;
    }
    return n;
}

int air_parse_udp(const uint8_t *frame, size_t len, air_udp *u) {
    if (len < AIR_ETH_HDR) return AIR_MALFORMED;
    if (get16be(frame + 12) != 0x0800) return AIR_NOT_IPV4;
    const uint8_t *ip = frame + AIR_ETH_HDR;
    size_t avail = len - AIR_ETH_HDR;
    if (avail < AIR_IP_HDR || (ip[0] >> 4) != 4) return AIR_MALFORMED;
    size_t ihl = (size_t)(ip[0] & 0xF) * 4;
    size_t total = get16be(ip + 2);
    /* Ethernet pads short frames: trust the IP length, not the frame's */
    if (ihl < AIR_IP_HDR || total < ihl || total > avail) return AIR_MALFORMED;
    if (air_csum(ip, ihl, 0) != 0) return AIR_MALFORMED;
    if (ip[9] != 17) return AIR_NOT_UDP;
    if (get16be(ip + 6) & 0x3FFFu) return AIR_FRAGMENT; /* MF set or offset != 0 */
    const uint8_t *udp = ip + ihl;
    size_t udp_len = total - ihl;
    if (udp_len < AIR_UDP_HDR || get16be(udp + 4) != udp_len) return AIR_MALFORMED;
    memcpy(u->dst_mac, frame, 6);
    memcpy(u->src_mac, frame + 6, 6);
    u->src_ip = get32be(ip + 12);
    u->dst_ip = get32be(ip + 16);
    if (get16be(udp + 6) != 0) {
        /* the checksum over the segment, pseudo header included, folds to 0 */
        uint8_t pseudo[12];
        put32be(pseudo, u->src_ip);
        put32be(pseudo + 4, u->dst_ip);
        pseudo[8] = 0;
        pseudo[9] = 17;
        put16be(pseudo + 10, (uint16_t)udp_len);
        if (csum_fold(csum_add(udp, udp_len, csum_add(pseudo, sizeof(pseudo), 0))) != 0) return AIR_MALFORMED;
    }
    u->src_port = get16be(udp);
    u->dst_port = get16be(udp + 2);
    u->data = udp + AIR_UDP_HDR;
    u->len = udp_len - AIR_UDP_HDR;
    return AIR_OK;
}
