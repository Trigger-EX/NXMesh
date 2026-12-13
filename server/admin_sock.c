#include "admin_sock.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "nxm/admin.h"

#define MAX_CONNS (ADM_SOCK_MAX_FDS - 1)
#define MAX_FRAME 4096
#define MAX_PENDING 256
/* retransmit an unanswered request this often, and give up after this long */
#define RETRY_US (600 * 1000ull)
#define GIVE_UP_US (20 * 1000000ull)

#define CMD_LIST 1
#define CMD_RPC 2

typedef struct {
    int fd; /* -1 = free */
    uint32_t gen;
    size_t in_len;
    uint8_t in[MAX_FRAME + 4];
} conn;

typedef struct {
    bool used;
    int conn;
    uint32_t conn_gen;
    uint32_t tag;
    uint32_t client_id;
    uint32_t req_id;
    uint64_t first_us, last_us;
    uint16_t len;
    uint8_t body[NXM_ADM_MAX_PAYLOAD + 64];
} pending;

static int g_listen = -1;
static char g_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
static conn g_conns[MAX_CONNS];
static pending g_pending[MAX_PENDING];
static uint32_t g_next_req = 1, g_next_gen = 1;

int adm_sock_open(const char *path) {
    for (int i = 0; i < MAX_CONNS; i++) g_conns[i].fd = -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sa.sun_path)) {
        fprintf(stderr, "admin socket path too long: %s\n", path);
        return -1;
    }
    strcpy(sa.sun_path, path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { perror("admin socket"); return -1; }
    /* a stale socket from a previous run (bind refuses to reuse it) */
    struct stat st;
    if (lstat(path, &st) == 0 && S_ISSOCK(st.st_mode)) unlink(path);
    mode_t old = umask(077);
    int rc = bind(fd, (struct sockaddr *)&sa, sizeof(sa));
    umask(old);
    if (rc != 0 || listen(fd, 4) != 0) {
        fprintf(stderr, "admin socket %s: %s\n", path, strerror(errno));
        close(fd);
        return -1;
    }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    g_listen = fd;
    strcpy(g_path, path);
    return 0;
}

void adm_sock_close(void) {
    for (int i = 0; i < MAX_CONNS; i++)
        if (g_conns[i].fd >= 0) close(g_conns[i].fd);
    if (g_listen >= 0) {
        close(g_listen);
        unlink(g_path);
    }
    g_listen = -1;
}

int adm_sock_pollfds(struct pollfd *fds) {
    if (g_listen < 0) return 0;
    int n = 0;
    fds[n].fd = g_listen;
    fds[n].events = POLLIN;
    fds[n++].revents = 0;
    for (int i = 0; i < MAX_CONNS; i++) {
        if (g_conns[i].fd < 0) continue;
        fds[n].fd = g_conns[i].fd;
        fds[n].events = POLLIN;
        fds[n++].revents = 0;
    }
    return n;
}

static void conn_close(int ci) {
    conn *k = &g_conns[ci];
    if (k->fd >= 0) close(k->fd);
    k->fd = -1;
    k->in_len = 0;
    for (int i = 0; i < MAX_PENDING; i++)
        if (g_pending[i].used && g_pending[i].conn == ci) g_pending[i].used = false;
}

/* Answers are small and the tool reads them as they come; one that does not
 * (stopped with ^Z, say) is dropped rather than allowed to stall the server. */
static void reply(int ci, uint32_t tag, uint8_t status, const void *data, size_t len) {
    conn *k = &g_conns[ci];
    if (k->fd < 0) return;
    uint8_t buf[MAX_FRAME + 16];
    size_t body = 5 + len;
    if (body > MAX_FRAME) { len = 0; body = 5; status = NXM_ADM_E_BADREQ; }
    nxm_wr w;
    nxm_wr_init(&w, buf, sizeof(buf));
    nxm_wr_u32(&w, (uint32_t)body);
    nxm_wr_u32(&w, tag);
    nxm_wr_u8(&w, status);
    nxm_wr_bytes(&w, data, len);
    size_t off = 0;
    while (off < w.pos) {
        ssize_t n = send(k->fd, buf + off, w.pos - off, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { conn_close(ci); return; }
        off += (size_t)n;
    }
}

static void cmd_list(nxm_server *srv, int ci, uint32_t tag, uint64_t now_us) {
    char text[MAX_FRAME - 16];
    size_t o = 0;
    for (int i = 0; i < NXM_SRV_MAX_CLIENTS; i++) {
        const nxm_srv_client *c = &srv->clients[i];
        if (!c->used || !c->adm) continue;
        int n = snprintf(text + o, sizeof(text) - o, "%08x\t%s\t%s\t%u.%u.%u.%u:%u\t%u\t%u\t%llu\n", c->id, c->adm_name,
                         c->adm_version, c->addr.ip >> 24, (c->addr.ip >> 16) & 255, (c->addr.ip >> 8) & 255,
                         c->addr.ip & 255, c->addr.port, c->adm_flags, c->adm_uptime_s,
                         (unsigned long long)((now_us - c->last_rx_us) / 1000ull));
        if (n < 0 || (size_t)n >= sizeof(text) - o) break;
        o += (size_t)n;
    }
    reply(ci, tag, NXM_ADM_OK, text, o);
}

static void cmd_rpc(nxm_server *srv, int ci, uint32_t tag, nxm_rd *r, uint64_t now_us) {
    uint32_t client_id = nxm_rd_u32(r);
    size_t len = nxm_rd_left(r);
    const uint8_t *body = nxm_rd_bytes(r, len);
    if (r->err || len == 0 || len > NXM_ADM_MAX_PAYLOAD + 64) { reply(ci, tag, NXM_ADM_E_BADREQ, NULL, 0); return; }
    if (!nxm_server_adm_client(srv, client_id)) { reply(ci, tag, NXM_ADM_E_OFFLINE, NULL, 0); return; }
    pending *p = NULL;
    for (int i = 0; i < MAX_PENDING; i++)
        if (!g_pending[i].used) { p = &g_pending[i]; break; }
    if (!p) { reply(ci, tag, NXM_ADM_E_BUSY, NULL, 0); return; }
    memset(p, 0, sizeof(*p));
    p->used = true;
    p->conn = ci;
    p->conn_gen = g_conns[ci].gen;
    p->tag = tag;
    p->client_id = client_id;
    p->req_id = g_next_req++;
    p->first_us = p->last_us = now_us;
    p->len = (uint16_t)len;
    memcpy(p->body, body, len);
    nxm_server_adm_request(srv, client_id, p->req_id, p->body, p->len);
}

static void on_frame(nxm_server *srv, int ci, const uint8_t *body, size_t len, uint64_t now_us) {
    nxm_rd r;
    nxm_rd_init(&r, body, len);
    uint32_t tag = nxm_rd_u32(&r);
    uint8_t cmd = nxm_rd_u8(&r);
    if (r.err) { conn_close(ci); return; }
    if (cmd == CMD_LIST) cmd_list(srv, ci, tag, now_us);
    else if (cmd == CMD_RPC) cmd_rpc(srv, ci, tag, &r, now_us);
    else reply(ci, tag, NXM_ADM_E_UNSUPPORTED, NULL, 0);
}

static void conn_read(nxm_server *srv, int ci, uint64_t now_us) {
    conn *k = &g_conns[ci];
    for (;;) {
        ssize_t n = recv(k->fd, k->in + k->in_len, sizeof(k->in) - k->in_len, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        if (n <= 0) { conn_close(ci); return; }
        k->in_len += (size_t)n;
        size_t off = 0;
        while (k->fd >= 0 && k->in_len - off >= 4) {
            const uint8_t *q = k->in + off;
            uint32_t flen = (uint32_t)q[0] | ((uint32_t)q[1] << 8) | ((uint32_t)q[2] << 16) | ((uint32_t)q[3] << 24);
            if (flen > MAX_FRAME) { conn_close(ci); return; }
            if (k->in_len - off < 4 + flen) break;
            on_frame(srv, ci, q + 4, flen, now_us);
            off += 4 + flen;
        }
        if (k->fd < 0) return;
        memmove(k->in, k->in + off, k->in_len - off);
        k->in_len -= off;
    }
}

void adm_sock_handle(nxm_server *srv, const struct pollfd *fds, int n, uint64_t now_us) {
    if (g_listen < 0 || n <= 0) return;
    for (int f = 1; f < n; f++) {
        if (!(fds[f].revents & (POLLIN | POLLHUP | POLLERR))) continue;
        for (int ci = 0; ci < MAX_CONNS; ci++)
            if (g_conns[ci].fd == fds[f].fd) { conn_read(srv, ci, now_us); break; }
    }
    if (fds[0].revents & POLLIN) {
        for (;;) {
            int fd = accept(g_listen, NULL, NULL);
            if (fd < 0) break;
            int ci = -1;
            for (int i = 0; i < MAX_CONNS; i++)
                if (g_conns[i].fd < 0) { ci = i; break; }
            if (ci < 0) { close(fd); continue; }
            fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
            g_conns[ci].fd = fd;
            g_conns[ci].gen = g_next_gen++;
            g_conns[ci].in_len = 0;
        }
    }
}

bool adm_sock_busy(void) {
    for (int i = 0; i < MAX_PENDING; i++)
        if (g_pending[i].used) return true;
    return false;
}

void adm_sock_tick(nxm_server *srv, uint64_t now_us) {
    for (int i = 0; i < MAX_PENDING; i++) {
        pending *p = &g_pending[i];
        if (!p->used) continue;
        if (g_conns[p->conn].fd < 0 || g_conns[p->conn].gen != p->conn_gen) { p->used = false; continue; }
        if (now_us - p->first_us > GIVE_UP_US) {
            p->used = false;
            reply(p->conn, p->tag, NXM_ADM_E_TIMEOUT, NULL, 0);
            continue;
        }
        if (now_us - p->last_us >= RETRY_US) {
            p->last_us = now_us;
            if (nxm_server_adm_request(srv, p->client_id, p->req_id, p->body, p->len) != 0) {
                p->used = false;
                reply(p->conn, p->tag, NXM_ADM_E_OFFLINE, NULL, 0);
            }
        }
    }
}

void adm_sock_on_resp(void *user, uint32_t client_id, uint32_t req_id, uint8_t status, const uint8_t *data, size_t len) {
    (void)user;
    for (int i = 0; i < MAX_PENDING; i++) {
        pending *p = &g_pending[i];
        if (!p->used || p->req_id != req_id || p->client_id != client_id) continue;
        p->used = false;
        reply(p->conn, p->tag, status, data, len);
        return;
    }
    /* an answer to a retransmit we already have the answer to */
}
