/*
 * nxm_wg: a minimal WireGuard client for one peer (the "hub").
 *
 * PROTOTYPE. It exists to measure what WireGuard would cost inside the Switch
 * sysmodule, not to ship. See docs/wireguard.md.
 *
 * Shape: the console holds one WireGuard tunnel to a hub (a Linux box with a
 * forwarded UDP port running kernel WireGuard or wireguard-go). The hub routes
 * between the players' VPN addresses, so every nxmesh datagram - to the room
 * server and to other players - becomes one IPv4/UDP packet inside the tunnel.
 *
 * Like the nxmesh core it does no I/O and no allocation: the caller feeds it
 * received datagrams and a clock, and it calls back to send. Implements the
 * initiator side of Noise_IKpsk2 (handshake, cookie reply, transport, replay
 * window, rekey and keepalive timers). Not implemented: acting as responder
 * (the hub never needs to start a handshake while we keep the session fresh),
 * more than one peer, IPv6.
 */
#ifndef NXM_WG_H
#define NXM_WG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NXM_WG_KEY_SIZE 32
/* transport header 16 + AEAD tag 16 + inner IPv4 20 + UDP 8, before padding */
#define NXM_WG_OVERHEAD 60
/* plaintext is padded to a multiple of 16 */
#define NXM_WG_MAX_OVERHEAD (NXM_WG_OVERHEAD + 15)
/* largest inner IP packet we build or accept */
#define NXM_WG_MTU 1420
#define NXM_WG_QUEUE 4

typedef struct {
    uint8_t private_key[NXM_WG_KEY_SIZE];
    uint8_t hub_public_key[NXM_WG_KEY_SIZE];
    uint8_t preshared_key[NXM_WG_KEY_SIZE]; /* all zero = none */
    uint32_t address;                       /* our VPN address, host order */
    uint32_t allowed_net, allowed_mask;     /* sources we accept from the hub */
    uint16_t persistent_keepalive_s;        /* 0 = off */
} nxm_wg_cfg;

typedef struct {
    void *user;
    /* send one datagram to the hub's endpoint */
    void (*send)(void *user, const uint8_t *data, size_t len);
    /* cryptographically secure random bytes */
    void (*random)(void *user, uint8_t *out, size_t len);
    /* TAI64N wall clock; must increase across reboots or the hub drops our
     * handshakes as replays */
    void (*tai64n)(void *user, uint8_t out[12]);
} nxm_wg_env;

typedef struct {
    bool valid;
    bool initiator;
    uint32_t local_index, remote_index;
    uint8_t send_key[32], recv_key[32];
    uint64_t send_counter;
    uint64_t birth_us;
    /* replay window (RFC 6479 style, 2048 bits) */
    uint64_t rx_top;
    uint64_t rx_bitmap[32];
} nxm_wg_keypair;

typedef struct {
    uint64_t tx_packets, rx_packets, tx_bytes, rx_bytes;
    uint64_t handshakes_sent, handshakes_done, cookies;
    uint64_t rx_bad_auth, rx_replay, rx_bad_inner, rx_unknown, tx_queued_drop;
    uint32_t last_handshake_us; /* time for the last initiation->response round */
} nxm_wg_stats;

typedef struct nxm_wg {
    nxm_wg_cfg cfg;
    nxm_wg_env env;
    uint8_t public_key[32];
    uint8_t static_static[32]; /* DH(our private, hub public), precomputed */
    uint8_t mac1_key_hub[32];  /* HASH("mac1----" || hub public) */
    uint8_t mac1_key_ours[32]; /* HASH("mac1----" || our public) */
    uint8_t cookie_key_hub[32];

    /* handshake in progress */
    bool hs_pending;
    uint32_t hs_index;
    uint8_t hs_eph_priv[32];
    uint8_t hs_hash[32], hs_chain[32];
    uint8_t hs_last_mac1[16];
    uint64_t hs_sent_us, hs_first_us;
    uint8_t last_tai64n[12];

    uint8_t cookie[16];
    uint64_t cookie_us;

    nxm_wg_keypair cur, prev;
    uint64_t last_tx_us, last_rx_us, last_data_rx_us, last_data_tx_us;
    uint64_t want_until_us; /* keep trying to handshake until then */
    uint32_t rng;
    uint16_t ip_id;

    /* packets waiting for a session */
    uint16_t q_len[NXM_WG_QUEUE];
    uint8_t q[NXM_WG_QUEUE][NXM_WG_MTU];
    int q_count;

    uint8_t tx[NXM_WG_MTU + 64];
    nxm_wg_stats stats;
} nxm_wg;

/* A UDP datagram that came out of the tunnel. data points into the buffer
 * that was passed to nxm_wg_on_packet. */
typedef struct {
    uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port;
    const uint8_t *data;
    size_t len;
} nxm_wg_udp;

void nxm_wg_init(nxm_wg *wg, const nxm_wg_cfg *cfg, const nxm_wg_env *env);
/* X25519 public key from a private key (both 32 bytes). */
void nxm_wg_pubkey(uint8_t pub[32], const uint8_t priv[32]);

/* Wrap one UDP datagram for dst into the tunnel. Starts a handshake and
 * queues the datagram when there is no session yet. 0 = sent or queued. */
int nxm_wg_send_udp(nxm_wg *wg, uint16_t src_port, uint32_t dst_ip, uint16_t dst_port, const uint8_t *data,
                    size_t len, uint64_t now_us);
/* Feed one datagram that arrived from the hub's endpoint. Decrypts in place.
 * Returns 1 and fills *out when it carried a UDP datagram for us, else 0. */
int nxm_wg_on_packet(nxm_wg *wg, uint8_t *pkt, size_t len, uint64_t now_us, nxm_wg_udp *out);
/* Timers: handshake retries, rekey, keepalives, key expiry. Call often. */
void nxm_wg_tick(nxm_wg *wg, uint64_t now_us);
/* Bring the tunnel up now (otherwise it comes up on first send). */
void nxm_wg_connect(nxm_wg *wg, uint64_t now_us);
bool nxm_wg_up(const nxm_wg *wg, uint64_t now_us);

/* Base64 of a 32-byte key (the format `wg genkey` prints). 0 on success. */
int nxm_wg_key_from_base64(uint8_t key[32], const char *b64);

#ifdef __cplusplus
}
#endif
#endif
