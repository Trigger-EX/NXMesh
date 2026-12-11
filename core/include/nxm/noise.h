/*
 * nxm_ns: the WireGuard protocol (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s) as a
 * sans-IO session engine, used for every nxmesh packet: console <-> server and
 * console <-> console.
 *
 * Messages, key schedule, MACs and timers follow the WireGuard paper and the
 * Linux implementation:
 *   - handshake initiation / response / cookie reply / transport data, the
 *     same byte layout as WireGuard (type, reserved, indices, mac1, mac2);
 *   - mac1 on every handshake message (only someone who knows our public key
 *     gets a DH computed), mac2 + cookie replies + a per-IP rate limit while
 *     under load;
 *   - TAI64N timestamps that must increase per initiator, and at most 50
 *     initiations per second per peer;
 *   - ChaCha20-Poly1305 transport with 64-bit counters, a 2048-bit replay
 *     window, padding to 16 bytes;
 *   - current / previous / next keypairs, the responder may not send until the
 *     initiator confirms; rekey after 120 s or 2^60 messages, keys refused after
 *     180 s or 2^64-2^13-1 messages and erased after 540 s; handshake retry every
 *     5 s (+ jitter) for 90 s; passive keepalive after 10 s; new handshake when
 *     sending without hearing back for 15 s.
 *
 * Deviations, both about liveness, none about security: when both sides start
 * a handshake at the same moment (every room start does this), the side with
 * the lower public key keeps its own initiation and ignores the other one; and
 * a side that has just answered an initiation waits for its confirmation
 * instead of starting a competing one. The pair then converges in one round
 * trip instead of waiting for a 5 s retry.
 *
 * Transport plaintext carries a 2-byte length before the nxmesh packet, since
 * WireGuard's padding relies on the inner IP header for the real length.
 *
 * The engine knows peers by small integers chosen by the embedder. It does not
 * know addresses: sends go out through a callback with the peer number, and
 * the embedder routes them (directly, or through the relay).
 */
#ifndef NXM_NOISE_H
#define NXM_NOISE_H

#include "proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NXM_NS_KEY_SIZE 32
#define NXM_NS_MSG_INIT 1
#define NXM_NS_MSG_RESP 2
#define NXM_NS_MSG_COOKIE 3
#define NXM_NS_MSG_DATA 4
#define NXM_NS_INIT_LEN 148
#define NXM_NS_RESP_LEN 92
#define NXM_NS_COOKIE_LEN 64
#define NXM_NS_DATA_HDR 16
#define NXM_NS_TAG 16
/* largest plaintext we carry, and the datagram it becomes */
#define NXM_NS_MAX_PLAIN NXM_MAX_PACKET
#define NXM_NS_MAX_WIRE (NXM_MAX_PACKET + NXM_NS_DATA_HDR + NXM_NS_TAG)
/* packets waiting for a handshake, shared by all peers */
#define NXM_NS_QUEUE 16
#define NXM_NS_QUEUE_PER_PEER 4
#define NXM_NS_RATELIMIT_SLOTS 256

typedef struct {
    bool valid;
    bool initiator;
    uint32_t local_index, remote_index;
    uint8_t send_key[32], recv_key[32];
    uint64_t send_counter;
    uint64_t birth_us;
    uint64_t rx_top;
    uint64_t rx_bitmap[32];
} nxm_ns_keypair;

enum { NXM_NS_HS_NONE = 0, NXM_NS_HS_CREATED_INIT, NXM_NS_HS_CONSUMED_INIT };

typedef struct {
    bool used; /* has a remote static key */
    uint8_t remote_pub[32];
    uint8_t ss[32];         /* DH(our static, their static), precomputed */
    uint8_t mac1_key[32];   /* HASH("mac1----" || their static) */
    uint8_t cookie_key[32]; /* HASH("cookie--" || their static) */
    uint8_t gen;            /* bumps on every reset, keeps indices unique */

    /* handshake */
    uint8_t hs_state;
    uint32_t hs_local_index, hs_remote_index;
    uint8_t hs_eph_priv[32], hs_remote_eph[32];
    uint8_t hs_hash[32], hs_chain[32];
    uint8_t last_ts[12];         /* greatest timestamp they sent us */
    uint64_t last_init_rx_us;    /* flood limit on their initiations */
    uint64_t hs_sent_us;         /* our last initiation */
    uint64_t tie_resend_us;      /* simultaneous start seen (limits early re-sends to 1/s) */
    uint64_t tie_resend_at_us;   /* when to re-send early if still unanswered; 0 = not armed */
    uint32_t hs_attempts;
    uint32_t hs_jitter_us;
    uint8_t last_mac1[16];       /* mac1 of our last handshake message */
    uint8_t cookie[16];
    uint64_t cookie_us;          /* 0 = no cookie */

    nxm_ns_keypair cur, prev, next;
    uint64_t session_us;         /* last session derived; 0 = never */
    bool lastminute_rekey;

    uint64_t last_tx_us, last_rx_us;           /* any authenticated packet */
    uint64_t last_data_tx_us, last_data_rx_us; /* non-keepalive */
    uint64_t unanswered_tx_us;                 /* first data sent since we last heard from them */
    uint32_t queued;
} nxm_ns_peer;

typedef struct {
    void *user;
    /* Send one datagram for this peer. `to` is NULL for a normal send (route
     * it to the peer however you like) or the address a packet came from /
     * the caller asked for. `handshake` tells routing that this is a
     * handshake message (it may be worth sending on every path). */
    void (*send)(void *user, int peer, const nxm_addr *to, const uint8_t *data, size_t len, bool handshake);
    /* An initiation names this static key: return its peer number, or -1.
     * Called with create=false first; only after the initiator proved it
     * holds the private key again with create=true, when the embedder may
     * set up a new peer with nxm_ns_peer_set (or refuse with -1). */
    int (*lookup)(void *user, const uint8_t static_pub[32], nxm_addr from, bool create);
    /* cryptographically secure random bytes */
    void (*random)(void *user, uint8_t *out, size_t len);
    /* TAI64N wall clock. The engine keeps it increasing on its own. */
    void (*tai64n)(void *user, uint8_t out[12]);
} nxm_ns_cbs;

typedef struct {
    uint64_t handshakes_init, handshakes_resp, handshakes_done;
    uint64_t cookies_sent, cookies_rx;
    uint64_t rx_bad_mac, rx_bad_auth, rx_replay, rx_stale_ts, rx_flood, rx_ratelimited, rx_unknown_index, rx_malformed, rx_refused;
    uint64_t tx_packets, rx_packets, queue_drop;
} nxm_ns_stats;

typedef struct {
    int peer;
    uint16_t len;
    uint8_t data[NXM_NS_MAX_PLAIN];
} nxm_ns_qent;

typedef struct {
    uint32_t ip;
    uint32_t tokens; /* in 1/1000 packets */
    uint64_t last_us;
} nxm_ns_rl;

typedef struct nxm_ns {
    nxm_ns_cbs cb;
    uint8_t priv[32], pub[32];
    uint8_t mac1_key[32];   /* for messages sent to us */
    uint8_t cookie_key[32]; /* for cookie replies we send */
    uint8_t cookie_secret[32];
    uint64_t cookie_secret_us;
    uint8_t last_tai[12];
    uint32_t jitter;
    /* load: handshake messages seen in the current second */
    uint64_t load_window_us, under_load_until_us;
    uint32_t load_count;
    uint32_t load_threshold;
    bool raw; /* plain WireGuard transport (no length prefix), for interop tests */
    nxm_ns_rl rl[NXM_NS_RATELIMIT_SLOTS];
    nxm_ns_peer *peers;
    int n_peers;
    nxm_ns_qent queue[NXM_NS_QUEUE];
    int q_count;
    uint8_t buf[NXM_NS_MAX_WIRE + 16];
    nxm_ns_stats stats;
} nxm_ns;

/* peers: an array of n_peers the embedder owns (n_peers <= 2048). */
void nxm_ns_init(nxm_ns *ns, const uint8_t private_key[32], nxm_ns_peer *peers, int n_peers, const nxm_ns_cbs *cb);
/* X25519 public key for a private key; also clamps a new private key. */
void nxm_ns_pubkey(uint8_t pub[32], const uint8_t priv[32]);
void nxm_ns_clamp(uint8_t key[32]);
/* Give a peer number a static key (a new key wipes its sessions). */
void nxm_ns_peer_set(nxm_ns *ns, int peer, const uint8_t remote_pub[32]);
/* Forget a peer: sessions, handshake, queued packets. */
void nxm_ns_peer_clear(nxm_ns *ns, int peer);
/* Drop the peer's sessions but keep its key (e.g. the other side restarted). */
void nxm_ns_peer_reset(nxm_ns *ns, int peer);
bool nxm_ns_peer_up(const nxm_ns *ns, int peer, uint64_t now_us);

/* Encrypt and send. Without a session the packet waits (queue_ok) and a
 * handshake starts. to: see nxm_ns_cbs.send. Returns 0 sent, 1 queued or
 * waiting for a handshake, -1 refused. */
int nxm_ns_send(nxm_ns *ns, int peer, const uint8_t *data, size_t len, const nxm_addr *to, bool queue_ok,
                uint64_t now_us);

/* One datagram in. Decrypts in place. Returns the peer number and sets
 * *plain / *plain_len when it carried data (keepalives give 0 length);
 * returns -1 when there is nothing for the caller. *was_data is true for any
 * authenticated transport packet (the caller may update the peer's address). */
int nxm_ns_recv(nxm_ns *ns, nxm_addr from, uint8_t *data, size_t len, uint64_t now_us, const uint8_t **plain,
                size_t *plain_len, bool *was_data);

/* Does this look like one of our datagrams (type 1-4, reserved zero)? */
bool nxm_ns_is_msg(const uint8_t *data, size_t len);

/* Timers: handshake retries, keepalives, key expiry. Call every few ms. */
void nxm_ns_tick(nxm_ns *ns, uint64_t now_us);

/* Keys in the text form WireGuard uses (base64 of 32 bytes). */
int nxm_ns_key_from_base64(uint8_t key[32], const char *b64);
void nxm_ns_key_to_base64(char out[45], const uint8_t key[32]);

#ifdef __cplusplus
}
#endif
#endif
