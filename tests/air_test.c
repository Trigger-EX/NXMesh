/* Frame building and parsing for the air bridge (bridge/air_frame.c). */
#include "air_frame.h"

#include <stdio.h>
#include <string.h>

static int g_fail, g_checks;
#define CHECK(cond, ...)                                                  \
    do {                                                                  \
        g_checks++;                                                       \
        if (!(cond)) {                                                    \
            g_fail++;                                                     \
            printf("  FAIL %s:%d: %s -- ", __FILE__, __LINE__, #cond);    \
            printf(__VA_ARGS__);                                          \
            printf("\n");                                                 \
        }                                                                 \
    } while (0)

static uint8_t frames[AIR_MAX_FRAGS][AIR_FRAME_MAX];
static size_t lens[AIR_MAX_FRAGS];

static air_udp sample(const uint8_t *data, size_t len) {
    air_udp u;
    memset(&u, 0, sizeof(u));
    memcpy(u.dst_mac, "\xff\xff\xff\xff\xff\xff", 6);
    memcpy(u.src_mac, "\x02\x11\x22\x33\x44\x55", 6);
    u.src_ip = 0xA9FE5504u; /* 169.254.85.4 */
    u.dst_ip = 0xA9FE55FFu;
    u.src_port = 12345;
    u.dst_port = 12345;
    u.data = data;
    u.len = len;
    return u;
}

static void t_checksum(void) {
    /* RFC 1071 example: 0001 f203 f4f5 f6f7 sums to ddf2, checksum 220d */
    static const uint8_t v[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
    CHECK(air_csum(v, sizeof(v), 0) == 0x220d, "got %04x", air_csum(v, sizeof(v), 0));
    /* odd length pads with a zero byte */
    static const uint8_t o[] = {0x01};
    CHECK(air_csum(o, 1, 0) == (uint16_t)~0x0100, "odd length");
}

static void t_roundtrip(void) {
    uint8_t payload[192];
    for (size_t i = 0; i < sizeof(payload); i++) payload[i] = (uint8_t)(i * 7);
    air_udp u = sample(payload, sizeof(payload));
    int n = air_build_udp(&u, 0x1234, frames, lens);
    CHECK(n == 1 && lens[0] == 14 + 20 + 8 + 192, "one frame of the right size (%d, %zu)", n, lens[0]);
    const uint8_t *ip = frames[0] + 14;
    CHECK(ip[0] == 0x45 && ip[9] == 17 && ip[8] == 64, "IPv4/UDP header");
    CHECK(memcmp(ip + 12, "\xa9\xfe\x55\x04\xa9\xfe\x55\xff", 8) == 0, "addresses in network order");
    CHECK(air_csum(ip, 20, 0) == 0, "IP header checksum verifies");
    CHECK((ip[6] & 0x3F) == 0 && ip[7] == 0, "not fragmented");

    air_udp r;
    CHECK(air_parse_udp(frames[0], lens[0], &r) == AIR_OK, "parses");
    CHECK(r.src_ip == u.src_ip && r.dst_ip == u.dst_ip && r.src_port == 12345 && r.dst_port == 12345, "fields");
    CHECK(r.len == sizeof(payload) && memcmp(r.data, payload, sizeof(payload)) == 0, "payload");
    CHECK(memcmp(r.src_mac, u.src_mac, 6) == 0 && memcmp(r.dst_mac, u.dst_mac, 6) == 0, "MACs");

    /* Ethernet padding after a short datagram is ignored */
    uint8_t tiny[1] = {42};
    air_udp t = sample(tiny, 1);
    n = air_build_udp(&t, 1, frames, lens);
    memset(frames[0] + lens[0], 0, 60 - lens[0] > 0 ? 60 - lens[0] : 0);
    CHECK(air_parse_udp(frames[0], 60, &r) == AIR_OK && r.len == 1 && r.data[0] == 42, "padded short frame");

    /* corruption is caught */
    n = air_build_udp(&u, 2, frames, lens);
    frames[0][14 + 20 + 8 + 5] ^= 0x40;
    CHECK(air_parse_udp(frames[0], lens[0], &r) == AIR_MALFORMED, "bad UDP checksum refused");
    n = air_build_udp(&u, 3, frames, lens);
    frames[0][14 + 8] ^= 1;
    CHECK(air_parse_udp(frames[0], lens[0], &r) == AIR_MALFORMED, "bad IP checksum refused");
    CHECK(air_parse_udp(frames[0], 30, &r) == AIR_MALFORMED, "truncated refused");

    /* a zero UDP checksum means none */
    n = air_build_udp(&u, 4, frames, lens);
    frames[0][14 + 20 + 6] = frames[0][14 + 20 + 7] = 0;
    CHECK(air_parse_udp(frames[0], lens[0], &r) == AIR_OK, "no UDP checksum accepted");

    /* not ours */
    frames[0][12] = 0x08;
    frames[0][13] = 0x06;
    CHECK(air_parse_udp(frames[0], lens[0], &r) == AIR_NOT_IPV4, "ARP skipped");
    n = air_build_udp(&u, 5, frames, lens);
    frames[0][14 + 9] = 6;
    frames[0][14 + 10] = frames[0][14 + 11] = 0;
    uint16_t c = air_csum(frames[0] + 14, 20, 0);
    frames[0][14 + 10] = (uint8_t)(c >> 8);
    frames[0][14 + 11] = (uint8_t)c;
    CHECK(air_parse_udp(frames[0], lens[0], &r) == AIR_NOT_UDP, "TCP skipped");
}

static void t_fragments(void) {
    static uint8_t big[4000];
    for (size_t i = 0; i < sizeof(big); i++) big[i] = (uint8_t)(i ^ (i >> 8));
    air_udp u = sample(big, sizeof(big));
    int n = air_build_udp(&u, 0xBEEF, frames, lens);
    CHECK(n == 3, "4008-byte datagram in 3 fragments (%d)", n);
    size_t total = 0;
    uint8_t joined[sizeof(big) + 8];
    for (int i = 0; i < n; i++) {
        const uint8_t *ip = frames[i] + 14;
        size_t len = (size_t)(ip[2] << 8 | ip[3]) - 20;
        unsigned flags_off = (unsigned)(ip[6] << 8 | ip[7]);
        bool more = flags_off & 0x2000;
        size_t off = (flags_off & 0x1FFF) * 8u;
        CHECK(lens[i] <= 14 + AIR_MTU, "fragment %d fits the MTU", i);
        CHECK(more == (i < n - 1), "MF flag on all but the last (%d)", i);
        CHECK(off == total, "fragment %d at offset %zu (want %zu)", i, off, total);
        CHECK(i == n - 1 || len % 8 == 0, "fragment %d length a multiple of 8", i);
        CHECK(ip[4] == 0xBE && ip[5] == 0xEF, "same IP id");
        CHECK(air_csum(ip, 20, 0) == 0, "fragment %d header checksum", i);
        memcpy(joined + off, ip + 20, len);
        total += len;
        air_udp r;
        CHECK(air_parse_udp(frames[i], lens[i], &r) == AIR_FRAGMENT, "fragments are reported, not parsed");
    }
    CHECK(total == sizeof(big) + 8 && memcmp(joined + 8, big, sizeof(big)) == 0, "fragments reassemble the datagram");
    static uint8_t huge[70000];
    u = sample(huge, sizeof(huge));
    CHECK(air_build_udp(&u, 1, frames, lens) == 0, "oversized datagram refused");
}

int main(void) {
    printf("air bridge frames\n");
    t_checksum();
    t_roundtrip();
    t_fragments();
    printf("%d checks, %d failed\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
