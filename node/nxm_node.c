#include "nxm_node.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef __SWITCH__
#include <sys/random.h>
#endif

#ifdef __SWITCH__
static void lock_init(nxm_mutex *m) { mutexInit(m); }
static void lock(nxm_mutex *m) { mutexLock(m); }
static void unlock(nxm_mutex *m) { mutexUnlock(m); }
uint64_t nxm_now_us(void) { return armTicksToNs(armGetSystemTick()) / 1000ull; }
void nxm_sleep_ms(unsigned ms) { svcSleepThread((s64)ms * 1000000ll); }
#else
static void lock_init(nxm_mutex *m) { pthread_mutex_init(m, NULL); }
static void lock(nxm_mutex *m) { pthread_mutex_lock(m); }
static void unlock(nxm_mutex *m) { pthread_mutex_unlock(m); }
uint64_t nxm_now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
}
void nxm_sleep_ms(unsigned ms) {
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000l};
    nanosleep(&ts, NULL);
}
#endif

static void nlog(nxm_node *n, const char *fmt, ...) {
    if (!n->cfg.log) return;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    n->cfg.log(n->cfg.user, buf);
}

static struct sockaddr_in to_sockaddr(uint32_t ip, uint16_t port) {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(ip);
    sa.sin_port = htons(port);
    return sa;
}

static int udp_socket(uint32_t ip, uint16_t port, uint16_t *bound_port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in sa = to_sockaddr(ip, port);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -1; }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) { close(fd); return -1; }
    if (bound_port) {
        socklen_t sl = sizeof(sa);
        if (getsockname(fd, (struct sockaddr *)&sa, &sl) != 0) { close(fd); return -1; }
        *bound_port = ntohs(sa.sin_port);
    }
    return fd;
}

/* ------------------------------------------------------------------ */
/* proxy (virtual NAT) table - caller holds the lock                   */

static void proxy_close(nxm_proxy *p) {
    if (p->used && p->fd >= 0) close(p->fd);
    memset(p, 0, sizeof(*p));
    p->fd = -1;
}

static void proxy_close_all(nxm_node *n) {
    for (int i = 0; i < NXM_NODE_MAX_PROXIES; i++) proxy_close(&n->proxies[i]);
}

static nxm_proxy *proxy_get(nxm_node *n, uint32_t vip, uint16_t vport, bool create) {
    nxm_proxy *free_p = NULL, *oldest = NULL;
    for (int i = 0; i < NXM_NODE_MAX_PROXIES; i++) {
        nxm_proxy *p = &n->proxies[i];
        if (!p->used) {
            if (!free_p) free_p = p;
            continue;
        }
        if (p->vip == vip && p->vport == vport) return p;
        if (!oldest || p->last_used_us < oldest->last_used_us) oldest = p;
    }
    if (!create) return NULL;
    nxm_proxy *p = free_p;
    if (!p) {
        /* table full: recycle the binding that has been idle longest */
        proxy_close(oldest);
        p = oldest;
    }
    uint16_t port = 0;
    int fd = udp_socket(n->cfg.local_ip, 0, &port);
    if (fd < 0) {
        n->proxy_errors++;
        nlog(n, "proxy socket failed: errno %d", errno);
        return NULL;
    }
    p->used = true;
    p->vip = vip;
    p->vport = vport;
    p->fd = fd;
    p->lo_port = port;
    p->last_used_us = nxm_now_us();
    return p;
}

/* ------------------------------------------------------------------ */
/* core callbacks (called with the lock held, from the pump)           */

static bool test_drop(nxm_node *n) {
    if (!n->cfg.test_drop_permille) return false;
    return nxm_rand64(&n->drop_rng) % 1000 < n->cfg.test_drop_permille;
}

static void cb_send(void *user, nxm_addr to, const uint8_t *data, size_t len) {
    nxm_node *n = user;
    if (test_drop(n)) return;
    struct sockaddr_in sa = to_sockaddr(to.ip, to.port);
    sendto(n->tunnel_fd, data, len, 0, (struct sockaddr *)&sa, sizeof(sa));
}

static void cb_deliver(void *user, int src_slot, uint16_t src_port, uint16_t dst_port, bool broadcast,
                       const uint8_t *data, size_t len) {
    nxm_node *n = user;
    (void)broadcast;
    nxm_proxy *p = proxy_get(n, nxm_slot_ip(src_slot), src_port, true);
    if (!p) return;
    p->last_used_us = nxm_now_us();
    struct sockaddr_in sa = to_sockaddr(n->cfg.local_ip, dst_port);
    sendto(p->fd, data, len, 0, (struct sockaddr *)&sa, sizeof(sa));
}

static void cb_event(void *user, int ev, int arg) {
    nxm_node *n = user;
    if (ev == NXM_EV_ROOM_CLOSED) proxy_close_all(n);
    if (n->cfg.on_event) n->cfg.on_event(n->cfg.user, ev, arg);
}

static void cb_random(void *user, uint8_t *out, size_t len) {
    (void)user;
#ifdef __SWITCH__
    randomGet(out, len);
#else
    while (len) {
        ssize_t r = getrandom(out, len, 0);
        if (r <= 0) continue;
        out += r;
        len -= (size_t)r;
    }
#endif
}

/* Handshake timestamps only have to increase for one static key, and ours is
 * new every boot, so a monotonic clock does: no time service needed. */
static void cb_tai64n(void *user, uint8_t out[12]) {
    (void)user;
    uint64_t sec, nsec;
#ifdef __SWITCH__
    uint64_t ns = armTicksToNs(armGetSystemTick());
    sec = ns / 1000000000ull;
    nsec = ns % 1000000000ull;
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    sec = (uint64_t)ts.tv_sec;
    nsec = (uint64_t)ts.tv_nsec;
#endif
    sec += 0x400000000000000aull;
    for (int i = 0; i < 8; i++) out[i] = (uint8_t)(sec >> (56 - 8 * i));
    for (int i = 0; i < 4; i++) out[8 + i] = (uint8_t)(nsec >> (24 - 8 * i));
}

static bool key_set(const uint8_t k[32]) {
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++) acc |= k[i];
    return acc != 0;
}

/* ------------------------------------------------------------------ */

static bool resolve_server(nxm_node *n) {
    if (!key_set(n->cfg.server_key)) {
        nlog(n, "no valid server_key in the config: not connecting (ask the server host for its public key)");
        return false;
    }
    struct in_addr ia;
    uint32_t ip = 0;
    if (inet_aton(n->cfg.server_host, &ia)) {
        ip = ntohl(ia.s_addr);
    } else {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_DGRAM;
        if (getaddrinfo(n->cfg.server_host, NULL, &hints, &res) != 0 || !res) {
            if (res) freeaddrinfo(res);
            return false;
        }
        ip = ntohl(((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr);
        freeaddrinfo(res);
    }
    if (!ip) return false;
    lock(&n->lock);
    n->cli.cfg.server.ip = ip;
    n->cli.cfg.server.port = n->cfg.server_port;
    n->server_resolved = true;
    nxm_client_start(&n->cli, nxm_now_us());
    unlock(&n->lock);
    nlog(n, "server %s -> %u.%u.%u.%u:%u", n->cfg.server_host, ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255,
         n->cfg.server_port);
    return true;
}

int nxm_node_init(nxm_node *n, const nxm_node_cfg *cfg) {
    memset(n, 0, sizeof(*n));
    n->cfg = *cfg;
    if (!n->cfg.local_ip) n->cfg.local_ip = 0x7F000001u;
    if (!n->cfg.server_port) n->cfg.server_port = NXM_DEFAULT_PORT;
    lock_init(&n->lock);
    for (int i = 0; i < NXM_NODE_MAX_PROXIES; i++) n->proxies[i].fd = -1;
    n->drop_rng = nxm_now_us() | 1;

    n->tunnel_fd = udp_socket(0, n->cfg.bind_port, &n->tunnel_port);
    if (n->tunnel_fd < 0) return -1;
    /* Ask for expedited forwarding. Routers and Wi-Fi access points that honour
     * DSCP put these packets in their low-latency queue; the rest ignore it. */
    int tos = 0xB8;
    setsockopt(n->tunnel_fd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
    int buf = 256 * 1024;
    setsockopt(n->tunnel_fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));

    nxm_client_cfg cc;
    memset(&cc, 0, sizeof(cc));
    cc.lan.ip = n->cfg.lan_ip;
    cc.lan.port = n->cfg.lan_ip ? n->tunnel_port : 0;
    memcpy(cc.lobby, n->cfg.lobby, NXM_LOBBY_SIZE);
    cc.redundancy = n->cfg.redundancy;
    cc.force_relay = n->cfg.force_relay;
    cc.seed = nxm_now_us() ^ ((uint64_t)n->tunnel_port << 32) ^ (uint64_t)(uintptr_t)n;
    memcpy(cc.server_key, n->cfg.server_key, 32);
    nxm_client_cbs cb = {n, cb_send, cb_deliver, cb_event, cb_random, cb_tai64n};
    nxm_client_init(&n->cli, &cc, &cb);
    return 0;
}

void nxm_node_fini(nxm_node *n) {
    lock(&n->lock);
    proxy_close_all(n);
    if (n->tunnel_fd >= 0) close(n->tunnel_fd);
    n->tunnel_fd = -1;
    unlock(&n->lock);
}

void nxm_node_poll(nxm_node *n, int timeout_ms) {
    if (!n->server_resolved) {
        uint64_t now = nxm_now_us();
        if (n->last_resolve_us == 0 || now - n->last_resolve_us > 5000000ull) {
            n->last_resolve_us = now ? now : 1;
            if (!resolve_server(n)) nlog(n, "cannot resolve server '%s' yet", n->cfg.server_host);
        }
    }

    struct pollfd fds[1 + NXM_NODE_MAX_PROXIES];
    int idx[1 + NXM_NODE_MAX_PROXIES];
    int nfds = 0;
    lock(&n->lock);
    fds[nfds].fd = n->tunnel_fd;
    fds[nfds].events = POLLIN;
    idx[nfds++] = -1;
    for (int i = 0; i < NXM_NODE_MAX_PROXIES; i++) {
        if (!n->proxies[i].used) continue;
        fds[nfds].fd = n->proxies[i].fd;
        fds[nfds].events = POLLIN;
        idx[nfds++] = i;
    }
    unlock(&n->lock);

    uint64_t poll_start = nxm_now_us();
    int rc = poll(fds, (nfds_t)nfds, timeout_ms);
    bool got_packet = false;
    /* POLLHUP/POLLNVAL or a poll() failure: the tunnel socket is dead (the
     * network under it went away). poll() then returns at once, every time. */
    bool tunnel_broken = fds[0].fd < 0 || rc < 0 || (rc > 0 && (fds[0].revents & (POLLHUP | POLLNVAL)));

    lock(&n->lock);
    uint64_t now = nxm_now_us();
    if (rc > 0) {
        for (int f = 0; f < nfds; f++) {
            if (fds[f].revents & POLLERR) {
                /* A pending socket error (an ICMP "port unreachable" after the
                 * server restarted, or from the game's closed port on a proxy)
                 * makes poll() return at once until someone reads it. Read it. */
                int err = 0;
                socklen_t el = sizeof(err);
                getsockopt(fds[f].fd, SOL_SOCKET, SO_ERROR, &err, &el);
                /* anything but a refused datagram on the tunnel means the
                 * network itself is gone: replace the socket */
                if (idx[f] < 0 && err != 0 && err != ECONNREFUSED) tunnel_broken = true;
            }
            if (!(fds[f].revents & POLLIN)) continue;
            /* drain, but bounded so one busy socket cannot starve the timers */
            for (int burst = 0; burst < 32; burst++) {
                struct sockaddr_in sa;
                socklen_t sl = sizeof(sa);
                if (idx[f] < 0) {
                    ssize_t len = recvfrom(n->tunnel_fd, n->rxbuf, sizeof(n->rxbuf), 0, (struct sockaddr *)&sa, &sl);
                    if (len < 0) {
                        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) tunnel_broken = true;
                        break;
                    }
                    got_packet = true;
                    if (test_drop(n)) continue;
                    nxm_addr from = {ntohl(sa.sin_addr.s_addr), ntohs(sa.sin_port)};
                    nxm_client_on_packet(&n->cli, from, n->rxbuf, (size_t)len, now);
                } else {
                    nxm_proxy *p = &n->proxies[idx[f]];
                    /* the table may have changed while we were unlocked */
                    if (!p->used || p->fd != fds[f].fd) break;
                    ssize_t len = recvfrom(p->fd, n->rxbuf, sizeof(n->rxbuf), 0, (struct sockaddr *)&sa, &sl);
                    if (len < 0) break;
                    got_packet = true;
                    /* only the local game may speak through a proxy socket */
                    if (ntohl(sa.sin_addr.s_addr) != n->cfg.local_ip) continue;
                    if ((size_t)len > NXM_MAX_PAYLOAD) { n->dropped_oversize++; continue; }
                    p->last_used_us = now;
                    int dst = p->vip == NXM_VNET_BROADCAST ? NXM_SLOT_BROADCAST : nxm_ip_slot(p->vip);
                    if (dst < 0) continue;
                    nxm_client_send(&n->cli, dst, ntohs(sa.sin_port), p->vport, n->rxbuf, (size_t)len, now);
                }
            }
        }
    }
    if (tunnel_broken && now - n->last_reopen_us >= 1000000ull) {
        /* Replace the socket rather than keep polling a dead one. Same port if
         * possible, so the server and peers keep recognising us. If the new
         * network takes too long, the server times the room out and the game
         * sees an ordinary disconnect instead of a stuck console. */
        n->last_reopen_us = now;
        if (n->tunnel_fd >= 0) close(n->tunnel_fd);
        n->tunnel_fd = -1;
        uint16_t port = 0;
        int fd = udp_socket(0, n->tunnel_port, &port);
        if (fd < 0) fd = udp_socket(0, 0, &port);
        if (fd >= 0) {
            n->tunnel_fd = fd;
            n->tunnel_port = port;
            n->tunnel_reopens++;
            int tos = 0xB8;
            setsockopt(fd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
            int buf = 256 * 1024;
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
        }
        unlock(&n->lock);
        nlog(n, fd >= 0 ? "tunnel socket broke (network changed?); reopened on port %u" :
                          "tunnel socket broke and cannot be reopened yet (errno %d)", fd >= 0 ? port : errno);
        lock(&n->lock);
    }
    nxm_client_tick(&n->cli, now);
    /* handshakes that never get an answer almost always mean a wrong key */
    if (n->server_resolved && n->cli.conn == NXM_CONN_HELLO && n->cli.ns.stats.handshakes_done == 0 &&
        n->cli.ns.stats.handshakes_init >= 3 && now - n->last_key_hint_us > 30000000ull) {
        n->last_key_hint_us = now;
        nlog(n, "the server does not answer our handshake: check server_key, the address and the port forward");
    }
    unlock(&n->lock);

    /* Fail safe: never spin. The pump runs above the game's and the system's
     * threads, so a poll() that keeps returning at once (a broken socket, an
     * error) would starve the console's display and HOME button. If nothing
     * arrived, wait out the rest of the timeout. */
    if (!got_packet && timeout_ms > 0) {
        uint64_t spent_ms = (nxm_now_us() - poll_start) / 1000ull;
        if (spent_ms < (uint64_t)timeout_ms) nxm_sleep_ms((unsigned)((uint64_t)timeout_ms - spent_ms));
    }
}

/* ------------------------------------------------------------------ */
/* blocking operations                                                 */

static int wait_request(nxm_node *n, uint32_t *value) {
    for (int i = 0; i < 1000; i++) {
        uint8_t st;
        lock(&n->lock);
        bool done = nxm_client_req_done(&n->cli, &st, value);
        unlock(&n->lock);
        if (done) return st;
        nxm_sleep_ms(5);
    }
    return NXM_E_TIMEOUT;
}

int nxm_node_wait_online(nxm_node *n, unsigned timeout_ms) {
    for (unsigned t = 0;; t += 10) {
        lock(&n->lock);
        uint8_t conn = n->cli.conn;
        unlock(&n->lock);
        if (conn == NXM_CONN_ONLINE) return NXM_OK;
        if (conn == NXM_CONN_VERSION_MISMATCH) return NXM_E_VERSION;
        if (t >= timeout_ms) return NXM_E_OFFLINE;
        nxm_sleep_ms(10);
    }
}

int nxm_node_scan(nxm_node *n, const uint8_t filter[NXM_SCANFILTER_SIZE], uint8_t (*out)[NXM_NETINFO_SIZE], int max,
                  int *count) {
    *count = 0;
    lock(&n->lock);
    int rc = nxm_client_scan(&n->cli, filter, nxm_now_us());
    unlock(&n->lock);
    if (rc) return rc;
    rc = wait_request(n, NULL);
    if (rc) return rc;
    lock(&n->lock);
    int total = nxm_client_scan_count(&n->cli);
    if (total > max) total = max;
    for (int i = 0; i < total; i++) memcpy(out[i], nxm_client_scan_item(&n->cli, i), NXM_NETINFO_SIZE);
    unlock(&n->lock);
    *count = total;
    return NXM_OK;
}

/* After the server said yes, the room state follows in its own packet. */
static int wait_room(nxm_node *n) {
    for (int i = 0; i < 400; i++) {
        lock(&n->lock);
        bool in = n->cli.in_room;
        unlock(&n->lock);
        if (in) return NXM_OK;
        nxm_sleep_ms(5);
    }
    nxm_node_leave(n);
    return NXM_E_TIMEOUT;
}

int nxm_node_create(nxm_node *n, const uint8_t netinfo[NXM_NETINFO_SIZE]) {
    lock(&n->lock);
    proxy_close_all(n);
    int rc = nxm_client_create(&n->cli, netinfo, nxm_now_us());
    unlock(&n->lock);
    if (rc) return rc;
    rc = wait_request(n, NULL);
    if (rc) {
        lock(&n->lock);
        nxm_client_forget_room(&n->cli);
        unlock(&n->lock);
        return rc;
    }
    return wait_room(n);
}

int nxm_node_update(nxm_node *n, uint8_t policy, bool has_adv, const uint8_t *adv, uint16_t adv_len) {
    lock(&n->lock);
    int rc = nxm_client_update(&n->cli, policy, has_adv, adv, adv_len, nxm_now_us());
    unlock(&n->lock);
    if (rc) return rc;
    return wait_request(n, NULL);
}

int nxm_node_join(nxm_node *n, const uint8_t session_id[NXM_SESSION_ID_SIZE], uint16_t lcv, const char *username) {
    lock(&n->lock);
    proxy_close_all(n);
    int rc = nxm_client_join(&n->cli, session_id, lcv, username, nxm_now_us());
    unlock(&n->lock);
    if (rc) return rc;
    rc = wait_request(n, NULL);
    if (rc) {
        lock(&n->lock);
        nxm_client_forget_room(&n->cli);
        unlock(&n->lock);
        return rc;
    }
    return wait_room(n);
}

void nxm_node_leave(nxm_node *n) {
    lock(&n->lock);
    bool was = n->cli.want_room || n->cli.in_room;
    if (was) nxm_client_leave(&n->cli, nxm_now_us());
    proxy_close_all(n);
    unlock(&n->lock);
    /* give the LEAVE a moment to get out and be answered, but never hang on it */
    if (was) {
        for (int i = 0; i < 40; i++) {
            lock(&n->lock);
            bool done = nxm_client_req_done(&n->cli, NULL, NULL);
            unlock(&n->lock);
            if (done) break;
            nxm_sleep_ms(5);
        }
    }
}

bool nxm_node_room(nxm_node *n, uint8_t netinfo[NXM_NETINFO_SIZE], int *my_slot) {
    lock(&n->lock);
    bool in = n->cli.in_room;
    if (in) {
        if (netinfo) memcpy(netinfo, n->cli.netinfo, NXM_NETINFO_SIZE);
        if (my_slot) *my_slot = n->cli.my_slot;
    }
    unlock(&n->lock);
    return in;
}

void nxm_node_stats(nxm_node *n, nxm_stats *out) {
    lock(&n->lock);
    nxm_client_get_stats(&n->cli, nxm_now_us(), out);
    unlock(&n->lock);
}

/* ------------------------------------------------------------------ */
/* address translation                                                 */

bool nxm_node_nat_out(nxm_node *n, uint32_t *ip, uint16_t *port) {
    bool limited = *ip == 0xFFFFFFFFu;
    if (!limited && !nxm_ip_is_virtual(*ip)) return false;
    bool ok = false;
    lock(&n->lock);
    if (n->cli.in_room) {
        if (*ip == nxm_slot_ip(n->cli.my_slot)) {
            /* talking to itself */
            *ip = n->cfg.local_ip;
            ok = true;
        } else {
            uint32_t vip = (limited || *ip == NXM_VNET_BROADCAST) ? NXM_VNET_BROADCAST : *ip;
            if (vip == NXM_VNET_BROADCAST || nxm_ip_slot(vip) >= 0) {
                nxm_proxy *p = proxy_get(n, vip, *port, true);
                if (p) {
                    *ip = n->cfg.local_ip;
                    *port = p->lo_port;
                    ok = true;
                }
            }
        }
    }
    unlock(&n->lock);
    return ok;
}

bool nxm_node_nat_in(nxm_node *n, uint32_t *ip, uint16_t *port) {
    if (*ip != n->cfg.local_ip) return false;
    bool ok = false;
    lock(&n->lock);
    for (int i = 0; i < NXM_NODE_MAX_PROXIES; i++) {
        const nxm_proxy *p = &n->proxies[i];
        if (p->used && p->lo_port == *port) {
            *ip = p->vip;
            *port = p->vport;
            ok = true;
            break;
        }
    }
    unlock(&n->lock);
    return ok;
}

bool nxm_node_is_own_vip(nxm_node *n, uint32_t ip) {
    if (!nxm_ip_is_virtual(ip)) return false;
    lock(&n->lock);
    bool own = n->cli.in_room && ip == nxm_slot_ip(n->cli.my_slot);
    unlock(&n->lock);
    return own;
}
