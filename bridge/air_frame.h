/*
 * Ethernet/IPv4/UDP frames for the air bridge's raw (AF_PACKET) data path.
 *
 * The bridge speaks for remote players on a real console's local network, so
 * it builds their UDP datagrams itself, with the remote player's address as
 * the source, and reads the console's replies straight off each station
 * interface. Pure functions, no sockets: tests/air_test.c covers them.
 */
#ifndef NXM_AIR_FRAME_H
#define NXM_AIR_FRAME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AIR_ETH_HDR 14
#define AIR_IP_HDR 20
#define AIR_UDP_HDR 8
#define AIR_MTU 1500
#define AIR_FRAME_MAX (AIR_ETH_HDR + AIR_MTU)
/* the largest UDP payload we build: an IPv4 datagram of 64 KiB, fragmented */
#define AIR_MAX_FRAGS 45

typedef struct {
    uint8_t dst_mac[6], src_mac[6];
    uint32_t src_ip, dst_ip; /* host byte order */
    uint16_t src_port, dst_port;
    const uint8_t *data;
    size_t len;
} air_udp;

uint16_t air_csum(const void *data, size_t len, uint32_t sum);

/* Build the frames carrying one UDP datagram, fragmenting at AIR_MTU.
 * out must hold AIR_MAX_FRAGS frames of AIR_FRAME_MAX bytes; lens gets each
 * frame's length. Returns the frame count, or 0 if the datagram is too big. */
int air_build_udp(const air_udp *u, uint16_t ip_id, uint8_t out[][AIR_FRAME_MAX], size_t *lens);

enum {
    AIR_OK = 0,
    AIR_NOT_IPV4,  /* not IPv4 (ARP, IPv6, ...) */
    AIR_NOT_UDP,
    AIR_FRAGMENT,  /* part of a fragmented datagram: not reassembled */
    AIR_MALFORMED, /* truncated, bad lengths or bad checksum */
};

/* Parse an Ethernet frame. On AIR_OK, u->data points into frame. */
int air_parse_udp(const uint8_t *frame, size_t len, air_udp *u);

#endif
