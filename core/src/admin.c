#include "nxm/admin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "../crypto/wg_crypto.h"

/* staged files are capped so a bad upload cannot fill the card */
#define MAX_STAGED_FILE (64ull * 1024 * 1024)
/* a pending update that has not reached the server after this long is taken
 * back (only while no game is running) */
#define CONFIRM_TIMEOUT_US (15ull * 60 * 1000000)

/* ------------------------------------------------------------------ */
/* paths                                                               */

bool nxm_adm_norm_path(const char *in, size_t in_len, char *out, size_t cap) {
    size_t i = 0, o = 0;
    if (cap == 0) return false;
    if (in_len >= 5 && memcmp(in, "sdmc:", 5) == 0) i = 5;
    while (i < in_len) {
        while (i < in_len && in[i] == '/') i++;
        if (i >= in_len) break;
        size_t start = i;
        while (i < in_len && in[i] != '/') {
            unsigned char ch = (unsigned char)in[i];
            if (ch < 0x20 || ch == 0x7F || ch == '\\' || ch == ':') return false;
            i++;
        }
        size_t n = i - start;
        if ((n == 1 && in[start] == '.') || (n == 2 && in[start] == '.' && in[start + 1] == '.')) return false;
        if (o && o + 1 < cap) out[o++] = '/';
        else if (o) return false;
        if (o + n >= cap) return false;
        memcpy(out + o, in + start, n);
        o += n;
    }
    out[o] = 0;
    return true;
}

static bool has_prefix(const char *s, const char *p) { return strncmp(s, p, strlen(p)) == 0; }

/* strictly inside the directory `dir` (given with its trailing slash) */
static bool inside(const char *path, const char *dir) { return has_prefix(path, dir) && path[strlen(dir)] != 0; }

bool nxm_adm_may_write(const char *path) {
    if (inside(path, "config/nxmesh/update/") || strcmp(path, "config/nxmesh/update") == 0) return false;
    return inside(path, "atmosphere/contents/4200000000000010/") || inside(path, "switch/ldnmitm_config/") ||
           strcmp(path, "switch/.overlays/ldnmitm_config.ovl") == 0 || inside(path, "config/nxmesh/");
}

bool nxm_adm_may_delete(const char *path) {
    /* our own logs at the card's root, and crash reports */
    if (!strchr(path, '/') && has_prefix(path, "nxmesh")) return true;
    if (inside(path, "atmosphere/crash_reports/")) return true;
    return nxm_adm_may_write(path);
}

/* Reading is limited to what is about nxmesh or about crashes: nxmesh's logs
 * at the card's root, crash reports, nxmesh's own files. Not the rest of the card
 * (keys, NAND backups, other homebrew). */
static bool may_read(const char *path, bool is_dir_listing) {
    if (is_dir_listing) {
        static const char *const walk[] = {"", "atmosphere", "atmosphere/contents", "switch", "switch/.overlays",
                                           "config"};
        for (size_t i = 0; i < sizeof(walk) / sizeof(walk[0]); i++)
            if (strcmp(path, walk[i]) == 0) return true;
    } else if (!strchr(path, '/')) {
        return has_prefix(path, "nxmesh"); /* our logs at the root */
    }
    static const char *const dirs[] = {"atmosphere/crash_reports", "atmosphere/fatal_reports",
                                       "atmosphere/erpt_reports", "atmosphere/contents/4200000000000010",
                                       "switch/ldnmitm_config", "config/nxmesh"};
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        size_t n = strlen(dirs[i]);
        if (strncmp(path, dirs[i], n) == 0 && (path[n] == 0 || path[n] == '/')) return true;
    }
    return has_prefix(path, "switch/.overlays/ldnmitm_config");
}

/* "a/b/c" -> prefix + "a!b!c": one flat directory for staged and backup files */
static bool flat_path(char *out, size_t cap, const char *dir, const char *path) {
    int n = snprintf(out, cap, "%s/%s", dir, path);
    if (n < 0 || (size_t)n >= cap) return false;
    for (char *p = out + strlen(dir) + 1; *p; p++)
        if (*p == '/') *p = '!';
    return true;
}

/* ------------------------------------------------------------------ */
/* hashing                                                             */

int nxm_adm_hash_file(const nxm_adm_fs *fs, const char *path, uint8_t *work, size_t work_len, uint64_t *size,
                      uint8_t hash[NXM_ADM_HASH_SIZE]) {
    bool is_dir = false;
    uint64_t total = 0;
    int rc = fs->stat(fs->user, path, &is_dir, &total);
    if (rc) return rc;
    if (is_dir) return NXM_ADM_E_BADREQ;
    blake2s_ctx ctx;
    blake2s_init(&ctx, NXM_ADM_HASH_SIZE, NULL, 0);
    uint64_t off = 0;
    while (off < total) {
        size_t want = work_len;
        if (total - off < want) want = (size_t)(total - off);
        size_t got = 0;
        rc = fs->read(fs->user, path, off, work, want, &got);
        if (rc) return rc;
        if (got == 0) return NXM_ADM_E_IO;
        blake2s_update(&ctx, work, got);
        off += got;
    }
    blake2s_final(&ctx, hash);
    if (size) *size = total;
    return NXM_ADM_OK;
}

/* ------------------------------------------------------------------ */
/* the update journal                                                  */

enum { J_NONE = 0, J_INSTALLING, J_PENDING, J_COMMITTED, J_ROLLEDBACK };
static const char *const j_names[] = {"none", "installing", "pending", "committed", "rolledback"};

typedef struct {
    int state;
    unsigned boots;
    int n;
    struct {
        bool had_old;
        char path[NXM_ADM_PATH_MAX + 1];
    } files[NXM_ADM_MAX_INSTALL];
} journal;

static int read_small(const nxm_adm_fs *fs, const char *path, char *buf, size_t cap, size_t *len) {
    bool is_dir;
    uint64_t size;
    int rc = fs->stat(fs->user, path, &is_dir, &size);
    if (rc) return rc;
    if (is_dir || size >= cap) return NXM_ADM_E_IO;
    size_t got = 0;
    rc = fs->read(fs->user, path, 0, (uint8_t *)buf, (size_t)size, &got);
    if (rc) return rc;
    buf[got] = 0;
    *len = got;
    return NXM_ADM_OK;
}

static void journal_read(const nxm_adm_fs *fs, journal *j) {
    memset(j, 0, sizeof(*j));
    char text[sizeof(j->files) + 256];
    size_t len = 0;
    if (read_small(fs, NXM_ADM_JOURNAL, text, sizeof(text), &len) != NXM_ADM_OK &&
        /* the journal is replaced through journal.tmp: a crash in between leaves only that */
        read_small(fs, NXM_ADM_JOURNAL ".tmp", text, sizeof(text), &len) != NXM_ADM_OK)
        return;
    char *line = text;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        if (has_prefix(line, "state ")) {
            for (int i = 1; i < (int)(sizeof(j_names) / sizeof(j_names[0])); i++)
                if (strcmp(line + 6, j_names[i]) == 0) j->state = i;
        } else if (has_prefix(line, "boots ")) {
            j->boots = (unsigned)strtoul(line + 6, NULL, 10);
        } else if (has_prefix(line, "file ") && (line[5] == '0' || line[5] == '1') && line[6] == ' ' &&
                   j->n < NXM_ADM_MAX_INSTALL) {
            char norm[NXM_ADM_PATH_MAX + 1];
            if (nxm_adm_norm_path(line + 7, strlen(line + 7), norm, sizeof(norm)) && nxm_adm_may_write(norm)) {
                j->files[j->n].had_old = line[5] == '1';
                strcpy(j->files[j->n].path, norm);
                j->n++;
            }
        }
        line = nl ? nl + 1 : NULL;
    }
}

static int journal_write(const nxm_adm_fs *fs, const journal *j) {
    char text[sizeof(j->files) + 256];
    int o = snprintf(text, sizeof(text), "state %s\nboots %u\n", j_names[j->state], j->boots);
    for (int i = 0; i < j->n && o > 0 && (size_t)o < sizeof(text); i++)
        o += snprintf(text + o, sizeof(text) - (size_t)o, "file %d %s\n", j->files[i].had_old ? 1 : 0, j->files[i].path);
    if (o < 0 || (size_t)o >= sizeof(text)) return NXM_ADM_E_IO;
    const char *tmp = NXM_ADM_JOURNAL ".tmp";
    int rc = fs->create(fs->user, tmp);
    if (!rc) rc = fs->write(fs->user, tmp, 0, (const uint8_t *)text, (size_t)o);
    if (rc) return rc;
    bool is_dir;
    uint64_t size;
    if (fs->stat(fs->user, NXM_ADM_JOURNAL, &is_dir, &size) == NXM_ADM_OK) {
        rc = fs->remove(fs->user, NXM_ADM_JOURNAL);
        if (rc) return rc;
    }
    return fs->rename(fs->user, tmp, NXM_ADM_JOURNAL);
}

static bool exists(const nxm_adm_fs *fs, const char *path) {
    bool is_dir;
    uint64_t size;
    return fs->stat(fs->user, path, &is_dir, &size) == NXM_ADM_OK;
}

typedef struct {
    void (*fn)(void *user, const char *msg);
    void *user;
} logger;

static void lg(const logger *l, const char *fmt, ...) {
    if (!l || !l->fn) return;
    char buf[320];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    l->fn(l->user, buf);
}

/* Put the backed-up files back (newest first). Returns how many files it
 * changed; *err is set if anything could not be restored. */
static int restore_files(const nxm_adm_fs *fs, const journal *j, const logger *l, bool *err) {
    int changed = 0;
    *err = false;
    for (int i = j->n - 1; i >= 0; i--) {
        const char *dest = j->files[i].path;
        char bak[NXM_ADM_PATH_MAX + 64];
        if (!flat_path(bak, sizeof(bak), NXM_ADM_BACKUP_DIR, dest)) { *err = true; continue; }
        if (j->files[i].had_old) {
            /* no backup: the install never got to this file, it is still the old one */
            if (!exists(fs, bak)) continue;
            if (exists(fs, dest) && fs->remove(fs->user, dest) != NXM_ADM_OK) {
                lg(l, "update: cannot remove %s to restore it", dest);
                *err = true;
                continue;
            }
            if (fs->rename(fs->user, bak, dest) != NXM_ADM_OK) {
                lg(l, "update: cannot restore %s", dest);
                *err = true;
                continue;
            }
            changed++;
        } else if (exists(fs, dest)) {
            /* the update added this file: take it away again */
            if (fs->remove(fs->user, dest) != NXM_ADM_OK) { *err = true; continue; }
            changed++;
        }
    }
    return changed;
}

static int do_rollback(const nxm_adm_fs *fs, journal *j, const logger *l, int *changed) {
    bool err = false;
    int n = restore_files(fs, j, l, &err);
    if (changed) *changed = n;
    j->state = J_ROLLEDBACK;
    j->boots = 0;
    int rc = journal_write(fs, j);
    lg(l, "update: rolled back (%d file(s) restored%s)", n, err ? ", some could not be" : "");
    if (err) return NXM_ADM_E_IO;
    return rc;
}

bool nxm_admin_boot_check(const nxm_adm_fs *fs, void (*log)(void *user, const char *msg), void *log_user) {
    logger l = {log, log_user};
    journal j;
    journal_read(fs, &j);
    if (j.state == J_INSTALLING) {
        /* the console went off in the middle of an install */
        lg(&l, "update: an install was interrupted, putting the previous files back");
        int changed = 0;
        do_rollback(fs, &j, &l, &changed);
        return changed > 0;
    }
    if (j.state != J_PENDING) return false;
    j.boots++;
    if (j.boots > NXM_ADM_MAX_UNCONFIRMED_BOOTS) {
        lg(&l, "update: the new version never reached the server (%u start(s)), rolling back", j.boots - 1);
        int changed = 0;
        do_rollback(fs, &j, &l, &changed);
        return changed > 0;
    }
    lg(&l, "update: first start of a new version (start %u); it is kept once it reaches the server", j.boots);
    journal_write(fs, &j);
    return false;
}

/* ------------------------------------------------------------------ */
/* the link                                                            */

static void alog(nxm_admin *a, const char *fmt, ...) {
    if (!a->cb.log) return;
    char buf[320];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    a->cb.log(a->cb.user, buf);
}

static void ns_send_cb(void *user, int peer, const nxm_addr *to, const uint8_t *data, size_t len, bool handshake) {
    nxm_admin *a = user;
    (void)peer;
    (void)handshake;
    nxm_addr dst = to ? *to : a->cfg.server;
    if (nxm_addr_valid(dst)) a->cb.send(a->cb.user, dst, data, len);
}

/* we only ever talk to the server whose key is in the config */
static int ns_lookup_cb(void *user, const uint8_t pub[32], nxm_addr from, bool create) {
    nxm_admin *a = user;
    (void)from;
    (void)create;
    return memcmp(pub, a->cfg.server_key, 32) == 0 ? 0 : -1;
}

static void ns_random_cb(void *user, uint8_t *out, size_t len) {
    nxm_admin *a = user;
    a->cb.random(a->cb.user, out, len);
}

static void ns_tai64n_cb(void *user, uint8_t out[12]) {
    nxm_admin *a = user;
    a->cb.tai64n(a->cb.user, out);
}

static void refresh_flags(nxm_admin *a) {
    journal j;
    journal_read(&a->cb.fs, &j);
    a->flags &= NXM_ADM_F_REBOOT_NEEDED;
    if (j.state == J_PENDING) a->flags |= NXM_ADM_F_PENDING;
    if (j.state == J_ROLLEDBACK) a->flags |= NXM_ADM_F_ROLLED_BACK;
}

void nxm_admin_init(nxm_admin *a, const nxm_adm_cfg *cfg, const nxm_adm_cbs *cb) {
    memset(a, 0, sizeof(*a));
    a->cfg = *cfg;
    a->cfg.name[NXM_ADM_NAME_SIZE - 1] = 0;
    a->cfg.version[NXM_ADM_VER_SIZE - 1] = 0;
    a->cb = *cb;
    if (!a->cfg.keepalive_us) a->cfg.keepalive_us = NXM_ADM_HELLO_INTERVAL_US;
    if (!a->cfg.retry_max_us) a->cfg.retry_max_us = NXM_ADM_RETRY_MAX_US;
    if (!a->cfg.silent_us) a->cfg.silent_us = NXM_ADM_SILENT_US;
    a->retry_us = NXM_ADM_RETRY_MIN_US;
    /* a fresh key every boot, like the game session */
    uint8_t priv[32];
    a->cb.random(a->cb.user, priv, 32);
    nxm_ns_cbs ncb = {a, ns_send_cb, ns_lookup_cb, ns_random_cb, ns_tai64n_cb};
    nxm_ns_init(&a->ns, priv, a->ns_peer, 1, &ncb);
    memset(priv, 0, sizeof(priv));
    nxm_ns_peer_set(&a->ns, 0, a->cfg.server_key);
    refresh_flags(a);
}

static void send_plain(nxm_admin *a, const uint8_t *buf, size_t len, uint64_t now_us) {
    nxm_ns_send(&a->ns, 0, buf, len, NULL, true, now_us);
}

static uint8_t hello_flags(nxm_admin *a) {
    uint8_t f = a->flags;
    if (!a->cfg.allow_ops) f |= NXM_ADM_F_OPS_OFF;
    if (a->cb.in_game && a->cb.in_game(a->cb.user)) f |= NXM_ADM_F_IN_GAME;
    return f;
}

static void send_hello(nxm_admin *a, uint64_t now_us) {
    nxm_wr w;
    nxm_wr_init(&w, a->txbuf, sizeof(a->txbuf));
    nxm_wr_hdr(&w, NXM_T_ADM_HELLO, a->client_id);
    nxm_wr_u16(&w, NXM_ADM_VERSION);
    nxm_wr_u8(&w, hello_flags(a));
    nxm_wr_u32(&w, (uint32_t)((now_us - a->start_us) / 1000000ull));
    nxm_wr_bytes(&w, a->cfg.name, NXM_ADM_NAME_SIZE);
    nxm_wr_bytes(&w, a->cfg.version, NXM_ADM_VER_SIZE);
    a->last_hello_us = now_us;
    if (!w.err) send_plain(a, a->txbuf, w.pos, now_us);
}

static uint64_t hello_interval(const nxm_admin *a) { return a->online ? a->cfg.keepalive_us : a->retry_us; }

void nxm_admin_start(nxm_admin *a, nxm_addr server, uint64_t now_us) {
    if (a->started && !nxm_addr_eq(a->cfg.server, server)) {
        /* the name now points somewhere else: whatever session we had was
         * with the old address */
        a->online = false;
        nxm_ns_peer_reset(&a->ns, 0);
    }
    a->cfg.server = server;
    if (!a->started) {
        a->started = true;
        a->start_us = now_us;
    }
    if (a->paused) alog(a, "network is back, reconnecting");
    a->paused = false;
    a->retry_us = NXM_ADM_RETRY_MIN_US;
    send_hello(a, now_us);
}

void nxm_admin_pause(nxm_admin *a, uint64_t now_us) {
    (void)now_us;
    if (a->paused) return;
    a->paused = true;
    if (a->online) alog(a, "link paused: no network");
    a->online = false;
    /* drops the session and anything queued for it; a new handshake follows
     * nxm_admin_start */
    nxm_ns_peer_reset(&a->ns, 0);
}

uint64_t nxm_admin_next_us(const nxm_admin *a, uint64_t now_us, uint64_t max_us) {
    uint64_t next = max_us;
#define AT(t)                                             \
    do {                                                  \
        uint64_t d_ = (t) > now_us ? (t) - now_us : 0;    \
        if (d_ < next) next = d_;                         \
    } while (0)
    if (a->reboot_at_us) AT(a->reboot_at_us);
    if (a->started && !a->paused) {
        AT(a->last_hello_us + hello_interval(a));
        if (a->online) AT(a->last_welcome_us + a->cfg.silent_us + 1);
        /* the session's own timers (handshake retry every 5 s, keepalive
         * after 10 s, rekey after 120 s) are fine at 1 s resolution */
        if (next > 1000000ull) next = 1000000ull;
    }
#undef AT
    return next;
}

static void confirm_update(nxm_admin *a) {
    if (a->confirmed_this_boot) return;
    a->confirmed_this_boot = true;
    journal j;
    journal_read(&a->cb.fs, &j);
    if (j.state != J_PENDING) return;
    j.state = J_COMMITTED;
    j.boots = 0;
    if (journal_write(&a->cb.fs, &j) == NXM_ADM_OK) alog(a, "update: this version reached the server, keeping it");
    refresh_flags(a);
    a->last_hello_us = 0; /* tell the server at once, not at the next keepalive */
}

/* ---- requests ---- */

static void rd_str(nxm_rd *r, char *out, size_t cap, bool *ok) {
    uint8_t n = nxm_rd_u8(r);
    const uint8_t *p = nxm_rd_bytes(r, n);
    *ok = p && nxm_adm_norm_path((const char *)p, n, out, cap);
}

static void wr_str(nxm_wr *w, const char *s) {
    size_t n = strlen(s);
    if (n > 255) n = 255;
    nxm_wr_u8(w, (uint8_t)n);
    nxm_wr_bytes(w, s, n);
}

static int op_info(nxm_admin *a, nxm_wr *w, uint64_t now_us) {
    journal j;
    journal_read(&a->cb.fs, &j);
    char text[NXM_ADM_MAX_PAYLOAD];
    int o = snprintf(text, sizeof(text),
                     "name: %s\nversion: %s\nuptime: %llu s\nin game: %s\nremote admin: %s\nlink up: %llu time%s\nupdate: %s%s\n",
                     a->cfg.name, a->cfg.version, (unsigned long long)((now_us - a->start_us) / 1000000ull),
                     (hello_flags(a) & NXM_ADM_F_IN_GAME) ? "yes" : "no",
                     a->cfg.allow_ops ? "on" : "off (set remote_admin = yes in config.ini to allow files and updates)",
                     (unsigned long long)a->online_count, a->online_count == 1 ? "" : "s", j_names[j.state], (a->flags & NXM_ADM_F_REBOOT_NEEDED) ? " (restart needed to apply)" : "");
    for (int i = 0; i < j.n && o > 0 && (size_t)o < sizeof(text); i++)
        o += snprintf(text + o, sizeof(text) - (size_t)o, "  %s%s\n", j.files[i].path, j.files[i].had_old ? "" : " (new)");
    if (o < 0) return NXM_ADM_E_IO;
    if ((size_t)o >= sizeof(text)) o = (int)sizeof(text) - 1;
    nxm_wr_bytes(w, text, (size_t)o);
    return NXM_ADM_OK;
}

static int op_list(nxm_admin *a, nxm_rd *r, nxm_wr *w) {
    char path[NXM_ADM_PATH_MAX + 1];
    bool ok;
    rd_str(r, path, sizeof(path), &ok);
    uint32_t start = nxm_rd_u32(r);
    if (!ok || r->err) return NXM_ADM_E_BADREQ;
    if (!may_read(path, true)) return NXM_ADM_E_DENIED;
    size_t count_pos = w->pos;
    nxm_wr_u8(w, 0);
    nxm_wr_u8(w, 0);
    uint8_t count = 0, more = 0;
    for (uint32_t i = start;; i++) {
        char name[256];
        bool is_dir = false;
        uint64_t size = 0;
        int rc = a->cb.fs.list(a->cb.fs.user, path, i, name, sizeof(name), &is_dir, &size);
        if (rc == NXM_ADM_E_NOENT) break;
        if (rc) {
            if (count == 0) return rc;
            break;
        }
        size_t need = 1 + 8 + 1 + strlen(name);
        if (w->pos + need > NXM_ADM_MAX_PAYLOAD || count == 255) {
            more = 1;
            break;
        }
        nxm_wr_u8(w, is_dir ? 1 : 0);
        nxm_wr_u64(w, size);
        wr_str(w, name);
        count++;
    }
    w->p[count_pos] = count;
    w->p[count_pos + 1] = more;
    return NXM_ADM_OK;
}

static int op_stat(nxm_admin *a, nxm_rd *r, nxm_wr *w) {
    char path[NXM_ADM_PATH_MAX + 1];
    bool ok;
    rd_str(r, path, sizeof(path), &ok);
    uint8_t want_hash = nxm_rd_u8(r);
    if (!ok || r->err) return NXM_ADM_E_BADREQ;
    if (!may_read(path, false) && !may_read(path, true)) return NXM_ADM_E_DENIED;
    bool is_dir = false;
    uint64_t size = 0;
    int rc = a->cb.fs.stat(a->cb.fs.user, path, &is_dir, &size);
    if (rc) return rc;
    nxm_wr_u8(w, is_dir ? 1 : 0);
    nxm_wr_u64(w, size);
    if (want_hash && !is_dir) {
        uint8_t hash[NXM_ADM_HASH_SIZE];
        rc = nxm_adm_hash_file(&a->cb.fs, path, a->work, sizeof(a->work), &size, hash);
        if (rc) return rc;
        /* the file may have grown between the two calls (a live log) */
        w->pos -= 8;
        nxm_wr_u64(w, size);
        nxm_wr_bytes(w, hash, sizeof(hash));
    }
    return NXM_ADM_OK;
}

static int op_read(nxm_admin *a, nxm_rd *r, nxm_wr *w) {
    char path[NXM_ADM_PATH_MAX + 1];
    bool ok;
    rd_str(r, path, sizeof(path), &ok);
    uint64_t off = nxm_rd_u64(r);
    uint16_t len = nxm_rd_u16(r);
    if (!ok || r->err) return NXM_ADM_E_BADREQ;
    if (!may_read(path, false)) return NXM_ADM_E_DENIED;
    if (len > NXM_ADM_CHUNK) len = NXM_ADM_CHUNK;
    bool is_dir = false;
    uint64_t size = 0;
    int rc = a->cb.fs.stat(a->cb.fs.user, path, &is_dir, &size);
    if (rc) return rc;
    if (is_dir) return NXM_ADM_E_BADREQ;
    nxm_wr_u64(w, size);
    if (off >= size) return NXM_ADM_OK;
    if (size - off < len) len = (uint16_t)(size - off);
    size_t got = 0;
    rc = a->cb.fs.read(a->cb.fs.user, path, off, a->work, len, &got);
    if (rc) return rc;
    nxm_wr_bytes(w, a->work, got);
    return NXM_ADM_OK;
}

static int op_put_begin(nxm_admin *a, nxm_rd *r) {
    char dest[NXM_ADM_PATH_MAX + 1], stage[NXM_ADM_PATH_MAX + 64];
    bool ok;
    rd_str(r, dest, sizeof(dest), &ok);
    if (!ok || r->err) return NXM_ADM_E_BADREQ;
    if (!nxm_adm_may_write(dest)) return NXM_ADM_E_DENIED;
    if (!flat_path(stage, sizeof(stage), NXM_ADM_STAGE_DIR, dest)) return NXM_ADM_E_BADREQ;
    return a->cb.fs.create(a->cb.fs.user, stage);
}

static int op_put(nxm_admin *a, nxm_rd *r) {
    char dest[NXM_ADM_PATH_MAX + 1], stage[NXM_ADM_PATH_MAX + 64];
    bool ok;
    rd_str(r, dest, sizeof(dest), &ok);
    uint64_t off = nxm_rd_u64(r);
    size_t len = nxm_rd_left(r);
    const uint8_t *data = nxm_rd_bytes(r, len);
    if (!ok || r->err || len > NXM_ADM_CHUNK) return NXM_ADM_E_BADREQ;
    if (!nxm_adm_may_write(dest)) return NXM_ADM_E_DENIED;
    if (off > MAX_STAGED_FILE || len > MAX_STAGED_FILE - off) return NXM_ADM_E_BADREQ;
    if (!flat_path(stage, sizeof(stage), NXM_ADM_STAGE_DIR, dest)) return NXM_ADM_E_BADREQ;
    if (!exists(&a->cb.fs, stage)) return NXM_ADM_E_NOENT; /* PUT_BEGIN first */
    return a->cb.fs.write(a->cb.fs.user, stage, off, data, len);
}

static void clear_dir(const nxm_adm_fs *fs, const char *dir) {
    for (int guard = 0; guard < 256; guard++) {
        char name[256], path[NXM_ADM_PATH_MAX + 300];
        bool is_dir = false;
        uint64_t size = 0;
        if (fs->list(fs->user, dir, 0, name, sizeof(name), &is_dir, &size) != NXM_ADM_OK) return;
        snprintf(path, sizeof(path), "%s/%s", dir, name);
        if (is_dir || fs->remove(fs->user, path) != NXM_ADM_OK) return;
    }
}

static int op_install(nxm_admin *a, nxm_rd *r, nxm_wr *w) {
    struct {
        char dest[NXM_ADM_PATH_MAX + 1];
        uint64_t size;
        uint8_t hash[NXM_ADM_HASH_SIZE];
    } f[NXM_ADM_MAX_INSTALL];
    uint8_t n = nxm_rd_u8(r);
    if (r->err || n == 0 || n > NXM_ADM_MAX_INSTALL) return NXM_ADM_E_BADREQ;
    for (int i = 0; i < n; i++) {
        bool ok;
        rd_str(r, f[i].dest, sizeof(f[i].dest), &ok);
        f[i].size = nxm_rd_u64(r);
        nxm_rd_copy(r, f[i].hash, NXM_ADM_HASH_SIZE);
        if (!ok || r->err) return NXM_ADM_E_BADREQ;
        if (!nxm_adm_may_write(f[i].dest)) {
            nxm_wr_u8(w, (uint8_t)i);
            return NXM_ADM_E_DENIED;
        }
        for (int k = 0; k < i; k++)
            if (strcmp(f[k].dest, f[i].dest) == 0) return NXM_ADM_E_BADREQ;
    }
    /* 1. every staged file must be exactly what the operator sent */
    for (int i = 0; i < n; i++) {
        char stage[NXM_ADM_PATH_MAX + 64];
        uint8_t hash[NXM_ADM_HASH_SIZE];
        uint64_t size = 0;
        flat_path(stage, sizeof(stage), NXM_ADM_STAGE_DIR, f[i].dest);
        int rc = nxm_adm_hash_file(&a->cb.fs, stage, a->work, sizeof(a->work), &size, hash);
        if (rc == NXM_ADM_OK && (size != f[i].size || memcmp(hash, f[i].hash, NXM_ADM_HASH_SIZE) != 0)) rc = NXM_ADM_E_HASH;
        if (rc) {
            alog(a, "update: staged %s does not check out (%d), nothing installed", f[i].dest, rc);
            nxm_wr_u8(w, (uint8_t)i);
            return rc;
        }
    }
    journal j;
    journal_read(&a->cb.fs, &j);
    if (j.state == J_INSTALLING || j.state == J_PENDING) return NXM_ADM_E_BUSY;
    /* 2. the previous update's backups give way to this one's */
    clear_dir(&a->cb.fs, NXM_ADM_BACKUP_DIR);
    memset(&j, 0, sizeof(j));
    j.state = J_INSTALLING;
    j.n = n;
    for (int i = 0; i < n; i++) {
        strcpy(j.files[i].path, f[i].dest);
        j.files[i].had_old = exists(&a->cb.fs, f[i].dest);
    }
    int rc = journal_write(&a->cb.fs, &j);
    if (rc) return rc;
    /* 3. current -> backup, staged -> current. A failure (or the power going
     * off, see nxm_admin_boot_check) puts everything back. */
    logger l = {a->cb.log, a->cb.user};
    for (int i = 0; i < n; i++) {
        char stage[NXM_ADM_PATH_MAX + 64], bak[NXM_ADM_PATH_MAX + 64];
        flat_path(stage, sizeof(stage), NXM_ADM_STAGE_DIR, f[i].dest);
        flat_path(bak, sizeof(bak), NXM_ADM_BACKUP_DIR, f[i].dest);
        rc = NXM_ADM_OK;
        if (j.files[i].had_old) rc = a->cb.fs.rename(a->cb.fs.user, f[i].dest, bak);
        if (!rc) rc = a->cb.fs.rename(a->cb.fs.user, stage, f[i].dest);
        if (rc) {
            alog(a, "update: could not move %s into place (%d), undoing", f[i].dest, rc);
            do_rollback(&a->cb.fs, &j, &l, NULL);
            refresh_flags(a);
            nxm_wr_u8(w, (uint8_t)i);
            return rc;
        }
    }
    j.state = J_PENDING;
    rc = journal_write(&a->cb.fs, &j);
    if (rc) return rc;
    clear_dir(&a->cb.fs, NXM_ADM_STAGE_DIR);
    a->flags |= NXM_ADM_F_REBOOT_NEEDED;
    refresh_flags(a);
    a->last_hello_us = 0; /* tell the server the new state now */
    alog(a, "update: installed %d file(s); the new version runs after a restart", n);
    return NXM_ADM_OK;
}

static int op_rollback(nxm_admin *a) {
    journal j;
    journal_read(&a->cb.fs, &j);
    if (j.state != J_PENDING && j.state != J_COMMITTED) return NXM_ADM_E_NOSTATE;
    logger l = {a->cb.log, a->cb.user};
    int rc = do_rollback(&a->cb.fs, &j, &l, NULL);
    a->flags |= NXM_ADM_F_REBOOT_NEEDED;
    refresh_flags(a);
    a->last_hello_us = 0;
    return rc;
}

static int op_delete(nxm_admin *a, nxm_rd *r) {
    char path[NXM_ADM_PATH_MAX + 1];
    bool ok;
    rd_str(r, path, sizeof(path), &ok);
    if (!ok || r->err) return NXM_ADM_E_BADREQ;
    if (!nxm_adm_may_delete(path)) return NXM_ADM_E_DENIED;
    bool is_dir = false;
    uint64_t size = 0;
    int rc = a->cb.fs.stat(a->cb.fs.user, path, &is_dir, &size);
    if (rc) return rc;
    if (is_dir) return NXM_ADM_E_BADREQ;
    return a->cb.fs.remove(a->cb.fs.user, path);
}

static int op_reboot(nxm_admin *a, nxm_rd *r, uint64_t now_us) {
    uint8_t force = nxm_rd_u8(r);
    if (r->err) return NXM_ADM_E_BADREQ;
    if (!a->cb.reboot) return NXM_ADM_E_UNSUPPORTED;
    if (!force && (hello_flags(a) & NXM_ADM_F_IN_GAME)) return NXM_ADM_E_BUSY;
    a->reboot_at_us = now_us + NXM_ADM_REBOOT_DELAY_US;
    alog(a, "restart requested by the server operator");
    return NXM_ADM_OK;
}

static bool op_cached(uint8_t op) {
    return op == NXM_ADM_OP_PUT_BEGIN || op == NXM_ADM_OP_INSTALL || op == NXM_ADM_OP_ROLLBACK ||
           op == NXM_ADM_OP_DELETE || op == NXM_ADM_OP_REBOOT;
}

static void send_resp(nxm_admin *a, uint32_t req_id, uint8_t status, const uint8_t *data, size_t len, uint64_t now_us) {
    nxm_wr w;
    nxm_wr_init(&w, a->txbuf, sizeof(a->txbuf));
    nxm_wr_hdr(&w, NXM_T_ADM_RESP, a->client_id);
    nxm_wr_u32(&w, req_id);
    nxm_wr_u8(&w, status);
    nxm_wr_bytes(&w, data, len);
    if (!w.err) send_plain(a, a->txbuf, w.pos, now_us);
}

static void on_request(nxm_admin *a, nxm_rd *r, uint64_t now_us) {
    uint32_t req_id = nxm_rd_u32(r);
    uint8_t op = nxm_rd_u8(r);
    if (r->err) return;
    a->requests++;
    /* the link is on for every console in internet mode, but only an owner
     * who asked for remote admin lets the operator touch the card */
    if (!a->cfg.allow_ops && op != NXM_ADM_OP_INFO) {
        send_resp(a, req_id, NXM_ADM_E_DENIED, NULL, 0, now_us);
        return;
    }
    if (op_cached(op)) {
        for (int i = 0; i < NXM_ADM_CACHE; i++) {
            const nxm_adm_cached *k = &a->cache[i];
            if (k->op == op && k->req_id == req_id) {
                send_resp(a, req_id, k->status, k->data, k->len, now_us);
                return;
            }
        }
    }
    uint8_t out[NXM_ADM_MAX_PAYLOAD];
    nxm_wr w;
    nxm_wr_init(&w, out, sizeof(out));
    int st;
    switch (op) {
        case NXM_ADM_OP_INFO: st = op_info(a, &w, now_us); break;
        case NXM_ADM_OP_LIST: st = op_list(a, r, &w); break;
        case NXM_ADM_OP_STAT: st = op_stat(a, r, &w); break;
        case NXM_ADM_OP_READ: st = op_read(a, r, &w); break;
        case NXM_ADM_OP_PUT_BEGIN: st = op_put_begin(a, r); break;
        case NXM_ADM_OP_PUT: st = op_put(a, r); break;
        case NXM_ADM_OP_INSTALL: st = op_install(a, r, &w); break;
        case NXM_ADM_OP_ROLLBACK: st = op_rollback(a); break;
        case NXM_ADM_OP_DELETE: st = op_delete(a, r); break;
        case NXM_ADM_OP_REBOOT: st = op_reboot(a, r, now_us); break;
        default: st = NXM_ADM_E_UNSUPPORTED; break;
    }
    if (w.err) st = NXM_ADM_E_IO;
    size_t len = st == NXM_ADM_OK || op == NXM_ADM_OP_INSTALL ? w.pos : 0;
    if (w.err) len = 0;
    if (op_cached(op)) {
        nxm_adm_cached *k = &a->cache[a->cache_next];
        a->cache_next = (a->cache_next + 1) % NXM_ADM_CACHE;
        k->req_id = req_id;
        k->op = op;
        k->status = (uint8_t)st;
        k->len = (uint16_t)(len < sizeof(k->data) ? len : sizeof(k->data));
        memcpy(k->data, out, k->len);
        len = k->len;
    }
    send_resp(a, req_id, (uint8_t)st, out, len, now_us);
}

void nxm_admin_on_packet(nxm_admin *a, nxm_addr from, const uint8_t *data, size_t len, uint64_t now_us) {
    if (len > sizeof(a->rxbuf)) return;
    memcpy(a->rxbuf, data, len);
    const uint8_t *plain;
    size_t plain_len;
    bool authenticated = false;
    int peer = nxm_ns_recv(&a->ns, from, a->rxbuf, len, now_us, &plain, &plain_len, &authenticated);
    if (peer != 0 || !authenticated || !plain) return;
    nxm_rd r;
    nxm_rd_init(&r, plain, plain_len);
    uint32_t session = 0;
    uint8_t ver = 0;
    int type = nxm_rd_hdr(&r, &session, &ver);
    if (type < 0 || ver != NXM_VERSION) return;
    if (type == NXM_T_WELCOME) {
        a->client_id = session;
        a->last_welcome_us = now_us;
        if (!a->online) {
            a->online = true;
            a->online_count++;
            alog(a, "link to the server is up%s", a->cfg.allow_ops ? "" : " (remote admin off: info only)");
        }
        a->retry_us = NXM_ADM_RETRY_MIN_US;
        confirm_update(a);
    } else if (type == NXM_T_ADM_REQ) {
        on_request(a, &r, now_us);
    }
}

void nxm_admin_tick(nxm_admin *a, uint64_t now_us) {
    if (!a->paused) nxm_ns_tick(&a->ns, now_us);
    if (a->reboot_at_us && now_us >= a->reboot_at_us) {
        a->reboot_at_us = 0;
        alog(a, "restarting the console");
        a->cb.reboot(a->cb.user);
    }
    if (a->started && !a->paused) {
        if (a->online && now_us - a->last_welcome_us > a->cfg.silent_us) {
            /* the server restarted or the network went away: new session */
            a->online = false;
            a->retry_us = NXM_ADM_RETRY_MIN_US;
            alog(a, "link to the server lost, reconnecting");
            nxm_ns_peer_reset(&a->ns, 0);
        }
        if (now_us - a->last_hello_us >= hello_interval(a)) {
            bool was_online = a->online;
            send_hello(a, now_us);
            /* unanswered: wait longer each time, up to a minute */
            if (!was_online) {
                a->retry_us *= 2;
                if (a->retry_us > a->cfg.retry_max_us) a->retry_us = a->cfg.retry_max_us;
            }
        }
    }
    /* a new version that cannot reach the server would leave nobody able to
     * fix it remotely: go back to the one that could */
    if (a->started && (a->flags & NXM_ADM_F_PENDING) && !a->confirmed_this_boot && a->cb.reboot && !a->reboot_at_us &&
        now_us - a->start_us > CONFIRM_TIMEOUT_US && !(hello_flags(a) & NXM_ADM_F_IN_GAME)) {
        journal j;
        journal_read(&a->cb.fs, &j);
        logger l = {a->cb.log, a->cb.user};
        alog(a, "update: no contact with the server for %llu minutes on the new version",
             (unsigned long long)(CONFIRM_TIMEOUT_US / 60000000ull));
        if (j.state == J_PENDING) do_rollback(&a->cb.fs, &j, &l, NULL);
        refresh_flags(a);
        a->reboot_at_us = now_us + NXM_ADM_REBOOT_DELAY_US;
    }
}
