/*
 * nxmesh remote admin: lets the server operator pull files (logs) from a
 * console and push an nxmesh update to it, with nobody at the console.
 *
 * A console in internet mode keeps a small second session with the room
 * server open from boot, whenever it is on and online, separate from the game
 * session (which only exists while a game has local wireless open). So the
 * operator sees it at the HOME menu, not only inside a game's local wireless
 * menu. It is the same WireGuard-protocol session as everything else
 * (nxm/noise.h): the console only accepts the server whose key is in its
 * config, so only that server can send it requests. Requests that touch the
 * card or restart the console are refused unless the owner set
 * `remote_admin = yes` (cfg.allow_ops); INFO always works.
 *
 * The link is cheap on purpose: one ADM_HELLO every 25 s while it is up (the
 * same interval as WireGuard's persistent keepalive, short enough to keep a
 * home router's UDP mapping open), and backing off from 2 s to 60 s while the
 * server does not answer. The embedder pauses it while the console has no
 * network (nxm_admin_pause) and sleeps in poll() until nxm_admin_next_us().
 *
 * Messages (inside the session, after the usual 8-byte header):
 *   ADM_HELLO  console -> server: who it is and how it is doing. The server
 *              answers each one with WELCOME, so it doubles as the
 *              keepalive.
 *   ADM_REQ    server -> console: u32 req_id, u8 op, op arguments
 *   ADM_RESP   console -> server: u32 req_id, u8 status, op results
 *
 * The server retransmits a request until it gets the answer. Reads and writes
 * at an offset are idempotent; for the other ops the console remembers its
 * last answers, so a retransmit gets the same answer instead of running twice.
 *
 * Updates are staged, verified and swapped in with a journal (see admin.c):
 *   PUT_BEGIN / PUT    write a file into config/nxmesh/update/stage/
 *   INSTALL            check every staged file's size and BLAKE2s-256 against
 *                      what the operator sent, move the current files to
 *                      config/nxmesh/update/backup/ and the staged ones into
 *                      place. The new version runs after a reboot.
 *   The first start of a new version must reach the server (this link coming
 *   up) to keep it. If the console starts again before that (the new version
 *   crashed and someone restarted it), or 15 minutes pass without contact,
 *   the old files are put back and the console restarts.
 *   ROLLBACK does the same on request.
 *
 * Sans-IO like the rest of the core: the embedder supplies sockets, clock and
 * the file system (nxm_adm_fs), so it runs in the sysmodule (SD card through
 * ams::fs) and on Linux (a directory, for the tests).
 */
#ifndef NXM_ADMIN_H
#define NXM_ADMIN_H

#include "noise.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NXM_ADM_VERSION 1
#define NXM_ADM_NAME_SIZE 32
#define NXM_ADM_VER_SIZE 32
#define NXM_ADM_PATH_MAX 200
/* largest data in one READ answer / PUT request: keeps every datagram,
 * encrypted and possibly relayed, well under the console's ~1400 byte MTU */
#define NXM_ADM_CHUNK 1024
#define NXM_ADM_MAX_PAYLOAD 1200
#define NXM_ADM_HASH_SIZE 32
#define NXM_ADM_MAX_INSTALL 16

/* hello while the link is up (keepalive) */
#define NXM_ADM_HELLO_INTERVAL_US (25 * 1000000ull)
/* hello while the server does not answer: from MIN, doubling up to MAX */
#define NXM_ADM_RETRY_MIN_US (2 * 1000000ull)
#define NXM_ADM_RETRY_MAX_US (60 * 1000000ull)
/* no WELCOME for this long: the link is down, start a new session. Two lost
 * keepalives in a row are not enough. */
#define NXM_ADM_SILENT_US (70 * 1000000ull)
/* the server drops an admin link it has not heard from for this long */
#define NXM_ADM_SERVER_TIMEOUT_US (90 * 1000000ull)
/* the answer to REBOOT gets this long to leave before the console restarts */
#define NXM_ADM_REBOOT_DELAY_US (1500 * 1000ull)
/* starts a new version gets to reach the server; the next start rolls it back */
#define NXM_ADM_MAX_UNCONFIRMED_BOOTS 1

enum nxm_adm_op {
    NXM_ADM_OP_INFO = 1,      /* -> text */
    NXM_ADM_OP_LIST = 2,      /* str path, u32 start -> u8 count, u8 more, count x (u8 is_dir, u64 size, str name) */
    NXM_ADM_OP_STAT = 3,      /* str path, u8 want_hash -> u8 is_dir, u64 size, [hash] */
    NXM_ADM_OP_READ = 4,      /* str path, u64 offset, u16 len -> u64 file size, data */
    NXM_ADM_OP_PUT_BEGIN = 5, /* str dest -> (empty); creates an empty staged file */
    NXM_ADM_OP_PUT = 6,       /* str dest, u64 offset, data -> (empty) */
    NXM_ADM_OP_INSTALL = 7,   /* u8 n, n x (str dest, u64 size, hash) -> u8 index of the failing file on error */
    NXM_ADM_OP_ROLLBACK = 8,  /* -> (empty) */
    NXM_ADM_OP_DELETE = 9,    /* str path -> (empty) */
    NXM_ADM_OP_REBOOT = 10,   /* u8 force -> (empty) */
};

enum nxm_adm_status {
    NXM_ADM_OK = 0,
    NXM_ADM_E_NOENT = 1,
    NXM_ADM_E_IO = 2,
    NXM_ADM_E_DENIED = 3,    /* path outside what this op may touch */
    NXM_ADM_E_BADREQ = 4,
    NXM_ADM_E_HASH = 5,      /* staged file does not match the size/hash sent */
    NXM_ADM_E_BUSY = 6,      /* a game is running (REBOOT without force) */
    NXM_ADM_E_NOSTATE = 7,   /* nothing to roll back */
    NXM_ADM_E_UNSUPPORTED = 8,
    /* only produced by the server for its admin socket */
    NXM_ADM_E_OFFLINE = 0xFD, /* no such console online */
    NXM_ADM_E_TIMEOUT = 0xFE, /* the console did not answer */
};

/* ADM_HELLO flags */
#define NXM_ADM_F_IN_GAME 0x01       /* a game has a room open right now */
#define NXM_ADM_F_PENDING 0x02       /* running an update that is not confirmed yet */
#define NXM_ADM_F_ROLLED_BACK 0x04   /* the last update was rolled back */
#define NXM_ADM_F_REBOOT_NEEDED 0x08 /* installed or rolled back; runs after a restart */
#define NXM_ADM_F_OPS_OFF 0x10       /* remote_admin is off: only INFO is answered */

/* Where updates live on the card. */
#define NXM_ADM_DIR "config/nxmesh/update"
#define NXM_ADM_STAGE_DIR NXM_ADM_DIR "/stage"
#define NXM_ADM_BACKUP_DIR NXM_ADM_DIR "/backup"
#define NXM_ADM_JOURNAL NXM_ADM_DIR "/journal.txt"

/* The file system, with paths relative to the card's root ("a/b.txt", never a
 * leading slash, never ".."). Every function returns an nxm_adm_status. */
typedef struct {
    void *user;
    int (*stat)(void *user, const char *path, bool *is_dir, uint64_t *size);
    int (*read)(void *user, const char *path, uint64_t offset, uint8_t *buf, size_t len, size_t *got);
    /* write into an existing file; may extend it */
    int (*write)(void *user, const char *path, uint64_t offset, const uint8_t *buf, size_t len);
    /* create an empty file (truncate if it exists), making parent directories */
    int (*create)(void *user, const char *path);
    int (*remove)(void *user, const char *path);
    /* `to` must not exist; makes its parent directories */
    int (*rename)(void *user, const char *from, const char *to);
    /* the index-th entry of a directory, NXM_ADM_E_NOENT past the end */
    int (*list)(void *user, const char *path, uint32_t index, char *name, size_t name_cap, bool *is_dir,
                uint64_t *size);
} nxm_adm_fs;

typedef struct {
    nxm_addr server;
    uint8_t server_key[32];
    char name[NXM_ADM_NAME_SIZE];     /* how the operator tells consoles apart */
    char version[NXM_ADM_VER_SIZE];   /* build of the running sysmodule */
    uint64_t seed;
    bool allow_ops;                   /* remote_admin = yes: files, updates, restart */
    /* 0 = the defaults above; tests shorten them */
    uint64_t keepalive_us, retry_max_us, silent_us;
} nxm_adm_cfg;

typedef struct {
    void *user;
    void (*send)(void *user, nxm_addr to, const uint8_t *data, size_t len);
    void (*random)(void *user, uint8_t *out, size_t len);
    void (*tai64n)(void *user, uint8_t out[12]);
    bool (*in_game)(void *user);   /* may be NULL */
    void (*reboot)(void *user);    /* restart the console; may return if it cannot */
    void (*log)(void *user, const char *msg); /* may be NULL */
    nxm_adm_fs fs;
} nxm_adm_cbs;

#define NXM_ADM_CACHE 8

typedef struct {
    uint32_t req_id;
    uint8_t status;
    uint8_t op;
    uint16_t len;
    uint8_t data[8];
} nxm_adm_cached;

typedef struct nxm_admin {
    nxm_adm_cfg cfg;
    nxm_adm_cbs cb;
    bool started;
    bool paused; /* no network: send nothing until nxm_admin_start */
    bool online;
    bool confirmed_this_boot;
    uint8_t flags; /* NXM_ADM_F_* other than IN_GAME */
    uint32_t client_id;
    uint64_t start_us, last_hello_us, last_welcome_us;
    uint64_t retry_us; /* current hello interval while offline */
    uint64_t reboot_at_us; /* 0 = none */
    uint64_t requests, online_count;
    nxm_adm_cached cache[NXM_ADM_CACHE];
    int cache_next;
    nxm_ns ns;
    nxm_ns_peer ns_peer[1];
    uint8_t rxbuf[NXM_NS_MAX_WIRE];
    uint8_t txbuf[NXM_MAX_PACKET];
    uint8_t work[4096]; /* hashing and copying */
} nxm_admin;

/* Run once at boot, before anything else that could crash: finishes an
 * install that was interrupted, counts starts of an unconfirmed update and
 * rolls it back when it keeps failing. Returns true when files were put back
 * and the console should restart now to run them. */
bool nxm_admin_boot_check(const nxm_adm_fs *fs, void (*log)(void *user, const char *msg), void *log_user);

void nxm_admin_init(nxm_admin *a, const nxm_adm_cfg *cfg, const nxm_adm_cbs *cb);
/* The server's address is known (resolved) and the network is up: start
 * talking, or start again after nxm_admin_pause. Sends a hello at once. */
void nxm_admin_start(nxm_admin *a, nxm_addr server, uint64_t now_us);
/* The network went away (or the console slept): drop the session, send
 * nothing until nxm_admin_start. The update-confirm timer keeps running. */
void nxm_admin_pause(nxm_admin *a, uint64_t now_us);
void nxm_admin_on_packet(nxm_admin *a, nxm_addr from, const uint8_t *data, size_t len, uint64_t now_us);
/* Timers. Call when nxm_admin_next_us() says, or more often. */
void nxm_admin_tick(nxm_admin *a, uint64_t now_us);
/* Microseconds until the next timer needs nxm_admin_tick (capped at max_us),
 * so the embedder can sleep in poll() instead of waking up every few ms. */
uint64_t nxm_admin_next_us(const nxm_admin *a, uint64_t now_us, uint64_t max_us);

/* Path rules, shared with the tests. Normalise `in` (drop leading '/' and
 * "sdmc:/", collapse "//"), refusing "..", "." components, '\\' and ':'.
 * Returns false when the path is not acceptable. "" is the root. */
bool nxm_adm_norm_path(const char *in, size_t in_len, char *out, size_t cap);
/* May an update write or delete this (normalised) path? */
bool nxm_adm_may_write(const char *path);
bool nxm_adm_may_delete(const char *path);

/* BLAKE2s-256 of a file. */
int nxm_adm_hash_file(const nxm_adm_fs *fs, const char *path, uint8_t *work, size_t work_len, uint64_t *size,
                      uint8_t hash[NXM_ADM_HASH_SIZE]);

#ifdef __cplusplus
}
#endif
#endif
