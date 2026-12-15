/*
 * nxmesh-bridge: lets an unmodded Switch play in an nxmesh room.
 *
 * Runs on a Linux box (a Raspberry Pi Zero W) next to the unmodded console,
 * with a Wi-Fi adapter whose driver can run two stations at once (the patched
 * rtw88 RTL8812AU driver, see bridge/README.md). The console hosts a normal
 * local wireless session; the bridge:
 *
 *   - creates a *bridged* nxmesh room that mirrors that session, so modded
 *     players far away see it in their scan, with the console as node 0;
 *   - when one of them joins, joins the console's network over the air in
 *     their name (one station interface each, through the ldn_air.py helper)
 *     and tells the server the address the console gave them;
 *   - carries the game's UDP between the air and the mesh: datagrams the
 *     console sends to a remote player's address are read off that player's
 *     station interface and sent over nxmesh; datagrams from a remote player
 *     are written onto their station interface with their address as source.
 *
 * The station interfaces must not answer anything themselves (no ICMP, no
 * mDNS); bridge/ldn-mode.sh installs the firewall rules for that. ARP is left
 * to the kernel, which knows each station's address.
 *
 *   sudo nxmesh-bridge --server 192.168.10.11:11453 --keys /root/prod.keys \
 *        [--phy phyN] [--lobby NAME] [--max-stations 2]
 */
#include "air_frame.h"
#include "nxm/client.h"
#include "nxm/ldn.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../server/sd_notify.h"

#define MAX_STATIONS 7
#define HELPER_LINE_MAX 4096
#define JOIN_GRACE_US (3 * 1000000ull)   /* answered: time for the room to show the player */
#define ABSENT_LEAVE_US (2 * 1000000ull) /* player gone from the room this long: leave the air */

typedef struct {
    bool used;
    uint32_t ask;
    int slot;
    char ifname[IFNAMSIZ];
    bool joined;       /* on the console's network */
    int fd, ifindex;   /* AF_PACKET socket on the station interface */
    uint32_t ip;
    uint8_t mac[6];
    uint64_t since_us; /* JOIN sent, or answer given */
    uint64_t absent_us;
    uint16_t ip_id;
} station;

static struct {
    /* config */
    const char *server_host;
    uint16_t server_port;
    const char *lobby;
    const char *helper;
    const char *keys, *phy;
    const char *lcid;
    int max_stations;
    bool verbose;
    const char *led_arg; /* --led: auto, off or a name under /sys/class/leds */
    bool led_invert;

    nxm_client cli;
    int tunnel_fd;
    bool req_busy;
    int req_kind; /* 'C' create, 'U' update, 'L' leave */

    /* the helper */
    pid_t helper_pid;
    int to_helper, from_helper;
    char line[HELPER_LINE_MAX];
    size_t line_len;

    /* the real network, as the helper last saw it */
    bool have_net;
    uint8_t net[NXM_NETINFO_SIZE];
    uint32_t host_ip;
    uint8_t host_mac[6];
    uint8_t policy;
    uint8_t adv[384];
    uint16_t adv_len;
    bool room_stale; /* the room's policy/advertisement lag behind the net */

    station sta[MAX_STATIONS];
    uint64_t rx_air, rx_mesh, tx_air, drop_air, drop_mesh;
} g;

static volatile sig_atomic_t g_quit;

static uint64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000u;
}

static void logf_(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    time_t t = time(NULL);
    char ts[16];
    strftime(ts, sizeof(ts), "%H:%M:%S", localtime(&t));
    fprintf(stderr, "%s ", ts);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

/* ------------------------------------------------------------------ */
/* status LED (headless Pi: the ACT LED says "connected to the server")
 *
 * While the bridge is registered with the server it drives the LED itself:
 * ten fast flashes right after connecting, then three short blinks every
 * three seconds for as long as the server is reachable. Offline, or when the
 * bridge stops, the LED gets its normal trigger back (SD card activity).
 * The trigger it found at the first start since boot is kept in /run, so a
 * restart after a crash still restores the right one. */

#define LED_RUN_FILE "/run/nxmesh-bridge.led"
#define LED_STEP_US 100000ull /* pattern resolution */
#define LED_BURST_STEPS 20    /* 2 s of 100 ms on/off right after connecting */
#define LED_CYCLE_STEPS 30    /* then a 3 s cycle: on/off x3, then dark */

static struct {
    char name[64];        /* "" = no LED */
    char trigger[64];     /* to put back */
    char on[16];          /* brightness value for lit */
    bool active;          /* we are driving it */
    uint64_t since_us;
    int last;             /* last written state, -1 none */
} led = {.last = -1};

static bool write_file(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = write(fd, val, strlen(val));
    close(fd);
    return n == (ssize_t)strlen(val);
}

static bool read_file(const char *path, char *buf, size_t size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, size - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = 0;
    return true;
}

static void led_attr(const char *attr, const char *val) {
    char path[160];
    snprintf(path, sizeof(path), "/sys/class/leds/%s/%s", led.name, attr);
    write_file(path, val);
}

/* Looks up the LED and remembers the trigger to restore. Quietly does
 * nothing if there is none (not a Pi) or it is not writable. */
static void led_init(void) {
    const char *want = g.led_arg && g.led_arg[0] ? g.led_arg : "auto";
    if (!strcmp(want, "off") || !strcmp(want, "none")) return;
    /* ACT on current Raspberry Pi kernels, led0 on older ones */
    const char *cands[] = {"ACT", "led0"};
    for (int i = 0; i < 2 && !led.name[0]; i++) {
        const char *n = strcmp(want, "auto") ? want : cands[i];
        char path[160];
        snprintf(path, sizeof(path), "/sys/class/leds/%s/trigger", n);
        if (access(path, W_OK) == 0) snprintf(led.name, sizeof(led.name), "%s", n);
        if (strcmp(want, "auto")) break;
    }
    if (!led.name[0]) {
        if (strcmp(want, "auto")) logf_("led: /sys/class/leds/%s not found or not writable, no status LED", want);
        return;
    }
    char buf[2048], path[160];
    /* first start since boot: save the current trigger (the one in brackets) */
    if (!read_file(LED_RUN_FILE, buf, sizeof(buf)) || sscanf(buf, "%*63s %63s", led.trigger) != 1) {
        snprintf(path, sizeof(path), "/sys/class/leds/%s/trigger", led.name);
        char *open_b = read_file(path, buf, sizeof(buf)) ? strchr(buf, '[') : NULL;
        char *close_b = open_b ? strchr(open_b, ']') : NULL;
        if (open_b && close_b && close_b - open_b - 1 < (int)sizeof(led.trigger)) {
            *close_b = 0;
            snprintf(led.trigger, sizeof(led.trigger), "%s", open_b + 1);
        } else {
            snprintf(led.trigger, sizeof(led.trigger), "mmc0");
        }
        char line[160];
        snprintf(line, sizeof(line), "%s %s\n", led.name, led.trigger);
        int fd = open(LED_RUN_FILE, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0) {
            if (write(fd, line, strlen(line)) < 0) { /* best effort */ }
            close(fd);
        }
    }
    snprintf(path, sizeof(path), "/sys/class/leds/%s/max_brightness", led.name);
    if (!read_file(path, led.on, sizeof(led.on)) || atoi(led.on) <= 0) snprintf(led.on, sizeof(led.on), "1");
    led.on[strcspn(led.on, "\n")] = 0;
    led_attr("trigger", led.trigger); /* a crashed run may have left it dark */
    logf_("led: %s shows the server connection (normal trigger '%s')%s", led.name, led.trigger,
          g.led_invert ? ", inverted" : "");
}

static void led_connected(bool online, uint64_t now) {
    if (!led.name[0] || online == led.active) return;
    led.active = online;
    led.last = -1;
    led.since_us = now;
    led_attr("trigger", online ? "none" : led.trigger);
}

static void led_tick(uint64_t now) {
    if (!led.active) return;
    uint64_t step = (now - led.since_us) / LED_STEP_US;
    int lit;
    if (step < LED_BURST_STEPS) lit = !(step & 1);
    else {
        uint64_t k = (step - LED_BURST_STEPS) % LED_CYCLE_STEPS;
        lit = k < 6 && !(k & 1);
    }
    if (g.led_invert) lit = !lit;
    if (lit == led.last) return;
    led.last = lit;
    led_attr("brightness", lit ? led.on : "0");
}

/* --led-restore, for ExecStopPost: put the saved trigger back after a crash */
static int led_restore(void) {
    char buf[256], name[64], trig[64];
    if (!read_file(LED_RUN_FILE, buf, sizeof(buf)) || sscanf(buf, "%63s %63s", name, trig) != 2) return 0;
    char path[160];
    snprintf(path, sizeof(path), "/sys/class/leds/%s/trigger", name);
    write_file(path, trig);
    return 0;
}

/* The "Status:" line of `systemctl status nxmesh-bridge`. */
static void set_status(const char *fmt, ...) {
    char msg[256];
    int o = snprintf(msg, sizeof(msg), "STATUS=");
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg + o, sizeof(msg) - (size_t)o, fmt, ap);
    va_end(ap);
    nxm_sd_notify(msg);
}

static bool parse_ip(const char *s, uint32_t *ip) {
    struct in_addr ia;
    if (!inet_aton(s, &ia)) return false;
    *ip = ntohl(ia.s_addr);
    return true;
}

static bool parse_mac(const char *s, uint8_t mac[6]) {
    unsigned b[6];
    if (sscanf(s, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) return false;
    for (int i = 0; i < 6; i++) mac[i] = (uint8_t)b[i];
    return true;
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Hex to bytes; "-" is empty. Returns the length, or -1. */
static int parse_hex(const char *s, uint8_t *out, size_t cap) {
    if (strcmp(s, "-") == 0) return 0;
    size_t n = strlen(s);
    if (n % 2 || n / 2 > cap) return -1;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return (int)(n / 2);
}

static void put_hex(char *out, const uint8_t *data, size_t len) {
    static const char d[] = "0123456789abcdef";
    if (!len) { strcpy(out, "-"); return; }
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = d[data[i] >> 4];
        out[2 * i + 1] = d[data[i] & 15];
    }
    out[2 * len] = 0;
}

/* ------------------------------------------------------------------ */
/* helper                                                              */

static void helper_send(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    va_end(ap);
    if (n < 0 || n >= (int)sizeof(buf) - 1) return;
    buf[n++] = '\n';
    if (write(g.to_helper, buf, (size_t)n) != n) logf_("helper: write failed (%s)", strerror(errno));
}

static void helper_start(void) {
    int in[2], out[2];
    if (pipe(in) || pipe(out)) { perror("pipe"); exit(1); }
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); exit(1); }
    if (pid == 0) {
        dup2(in[0], 0);
        dup2(out[1], 1);
        close(in[0]); close(in[1]); close(out[0]); close(out[1]);
        char cmd[1024];
        snprintf(cmd, sizeof(cmd), "exec %s --keys '%s' --phy '%s'%s%s", g.helper, g.keys, g.phy,
                 g.lcid ? " --lcid " : "", g.lcid ? g.lcid : "");
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    close(in[0]);
    close(out[1]);
    g.helper_pid = pid;
    g.to_helper = in[1];
    g.from_helper = out[0];
    fcntl(g.from_helper, F_SETFL, O_NONBLOCK);
}

/* ------------------------------------------------------------------ */
/* stations                                                            */

static station *sta_by_ask(uint32_t ask) {
    for (int i = 0; i < MAX_STATIONS; i++)
        if (g.sta[i].used && g.sta[i].ask == ask) return &g.sta[i];
    return NULL;
}

static station *sta_by_slot(int slot) {
    for (int i = 0; i < MAX_STATIONS; i++)
        if (g.sta[i].used && g.sta[i].joined && g.sta[i].slot == slot) return &g.sta[i];
    return NULL;
}

static int sta_count(void) {
    int n = 0;
    for (int i = 0; i < MAX_STATIONS; i++) n += g.sta[i].used;
    return n;
}

static void sta_close(station *s, const char *why) {
    if (!s->used) return;
    logf_("station %s (slot %d): %s", s->ifname, s->slot, why);
    helper_send("LEAVE %u", s->ask);
    if (s->fd >= 0) close(s->fd);
    memset(s, 0, sizeof(*s));
    s->fd = -1;
}

static void sta_close_all(const char *why) {
    for (int i = 0; i < MAX_STATIONS; i++) sta_close(&g.sta[i], why);
}

static int open_packet_socket(const char *ifname, int *ifindex) {
    *ifindex = (int)if_nametoindex(ifname);
    if (!*ifindex) return -1;
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK, htons(0x0800));
    if (fd < 0) return -1;
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(0x0800);
    sll.sll_ifindex = *ifindex;
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* The station that hears the console's broadcasts for everyone: each
 * station receives them, but they must cross the mesh once. */
static station *broadcast_station(void) {
    for (int i = 0; i < MAX_STATIONS; i++)
        if (g.sta[i].used && g.sta[i].joined && g.sta[i].fd >= 0) return &g.sta[i];
    return NULL;
}

/* air -> mesh */
static void sta_rx(station *s, uint64_t now) {
    uint8_t frame[AIR_FRAME_MAX + 64];
    for (;;) {
        struct sockaddr_ll from;
        socklen_t fl = sizeof(from);
        ssize_t len = recvfrom(s->fd, frame, sizeof(frame), 0, (struct sockaddr *)&from, &fl);
        if (len < 0) return;
        if (from.sll_pkttype == PACKET_OUTGOING) continue; /* our own sends */
        air_udp u;
        if (air_parse_udp(frame, (size_t)len, &u) != AIR_OK) { g.drop_air++; continue; }
        /* only the console speaks for itself on the air; whatever a station
         * hears from another station came from the mesh in the first place */
        if (u.src_ip != g.host_ip) continue;
        uint32_t bcast = nxm_ni_broadcast(g.cli.netinfo);
        int dst;
        if (u.dst_ip == s->ip) {
            dst = s->slot;
        } else if (u.dst_ip == bcast || u.dst_ip == 0xFFFFFFFFu) {
            if (broadcast_station() != s) continue;
            dst = NXM_SLOT_BROADCAST;
        } else {
            continue;
        }
        if (u.len > NXM_MAX_PAYLOAD) { g.drop_air++; continue; }
        g.rx_air++;
        nxm_client_send(&g.cli, dst, u.src_port, u.dst_port, u.data, u.len, now);
    }
}

/* mesh -> air */
static void cb_deliver(void *user, int src_slot, uint16_t src_port, uint16_t dst_port, bool broadcast,
                       const uint8_t *data, size_t len) {
    (void)user;
    g.rx_mesh++;
    station *s = sta_by_slot(src_slot);
    if (!s || s->fd < 0) { g.drop_mesh++; return; }
    air_udp u;
    memset(&u, 0, sizeof(u));
    memcpy(u.src_mac, s->mac, 6);
    if (broadcast) {
        memset(u.dst_mac, 0xFF, 6);
        u.dst_ip = nxm_ni_broadcast(g.cli.netinfo);
    } else {
        memcpy(u.dst_mac, g.host_mac, 6);
        u.dst_ip = g.host_ip;
    }
    u.src_ip = s->ip;
    u.src_port = src_port;
    u.dst_port = dst_port;
    u.data = data;
    u.len = len;
    static uint8_t frames[AIR_MAX_FRAGS][AIR_FRAME_MAX];
    size_t lens[AIR_MAX_FRAGS];
    int n = air_build_udp(&u, s->ip_id++, frames, lens);
    struct sockaddr_ll to;
    memset(&to, 0, sizeof(to));
    to.sll_family = AF_PACKET;
    to.sll_protocol = htons(0x0800);
    to.sll_ifindex = s->ifindex;
    to.sll_halen = 6;
    memcpy(to.sll_addr, u.dst_mac, 6);
    for (int i = 0; i < n; i++) {
        if (sendto(s->fd, frames[i], lens[i], 0, (struct sockaddr *)&to, sizeof(to)) < 0) {
            g.drop_mesh++;
            return;
        }
    }
    if (n) g.tx_air++;
}

/* ------------------------------------------------------------------ */
/* nxmesh client                                                       */

static void cb_send(void *user, nxm_addr to, const uint8_t *data, size_t len) {
    (void)user;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(to.ip);
    sa.sin_port = htons(to.port);
    sendto(g.tunnel_fd, data, len, 0, (struct sockaddr *)&sa, sizeof(sa));
}

static void cb_event(void *user, int ev, int arg) {
    (void)user;
    switch (ev) {
        case NXM_EV_ONLINE:
            logf_("server: online");
            led_connected(true, now_us());
            set_status("connected to %s:%u%s%s", g.server_host, g.server_port, g.lobby ? ", lobby " : "",
                       g.lobby ? g.lobby : "");
            break;
        case NXM_EV_OFFLINE:
            logf_("server: offline");
            led_connected(false, now_us());
            set_status(arg == NXM_E_VERSION ? "server %s:%u runs another protocol version: update one side"
                                            : "lost the server %s:%u, retrying",
                       g.server_host, g.server_port);
            break;
        case NXM_EV_ROOM_CLOSED:
            logf_("room closed (%d)", arg);
            sta_close_all("room closed");
            break;
        default: break;
    }
}

static void cb_join_ask(void *user, uint32_t ask, int slot, const char *name, uint16_t lcv, const uint8_t *pass,
                        size_t pass_len) {
    (void)user;
    uint64_t now = now_us();
    if (sta_by_ask(ask)) return;
    if (!g.have_net) {
        logf_("join %s: the console's session is gone", name);
        nxm_client_join_answer(&g.cli, ask, NXM_E_REJECTED, 0, NULL, now);
        return;
    }
    if (sta_count() >= g.max_stations) {
        logf_("join %s: no free station (max %d)", name, g.max_stations);
        nxm_client_join_answer(&g.cli, ask, NXM_E_REJECTED, 0, NULL, now);
        return;
    }
    station *s = NULL;
    for (int i = 0; i < MAX_STATIONS && !s; i++)
        if (!g.sta[i].used) s = &g.sta[i];
    /* interface names ldn1, ldn2, ...: the lowest one not in use */
    int idx = 1;
    for (bool clash = true; clash; idx++) {
        char want[IFNAMSIZ];
        snprintf(want, sizeof(want), "ldn%d", idx);
        clash = false;
        for (int i = 0; i < MAX_STATIONS; i++)
            if (g.sta[i].used && strcmp(g.sta[i].ifname, want) == 0) clash = true;
        if (!clash) {
            memset(s, 0, sizeof(*s));
            snprintf(s->ifname, sizeof(s->ifname), "%s", want);
        }
    }
    s->used = true;
    s->ask = ask;
    s->slot = slot;
    s->fd = -1;
    s->since_us = now;
    char namehex[2 * NXM_USERNAME_SIZE + 1], passhex[2 * NXM_PASSPHRASE_MAX + 1];
    put_hex(namehex, (const uint8_t *)name, strlen(name));
    put_hex(passhex, pass, pass_len);
    logf_("join %s into slot %d (passphrase %zu bytes): joining the console as %s", name, slot, pass_len, s->ifname);
    helper_send("JOIN %u %s %u %s %s", ask, s->ifname, lcv, namehex, passhex);
}

/* ------------------------------------------------------------------ */
/* helper reports                                                      */

/* NET key=value ...: rebuild the room's NetworkInfo from it */
static void on_net(char **w, int n) {
    uint8_t ni[NXM_NETINFO_SIZE];
    memset(ni, 0, sizeof(ni));
    uint8_t host_mac[6] = {0}, policy = 0, adv[384];
    int adv_len = 0, max = 8, ch = 0;
    uint32_t host_ip = 0;
    for (int i = 1; i < n; i++) {
        char *eq = strchr(w[i], '=');
        if (!eq) continue;
        *eq = 0;
        const char *k = w[i], *v = eq + 1;
        if (!strcmp(k, "mac")) parse_mac(v, host_mac);
        else if (!strcmp(k, "ch")) ch = atoi(v);
        else if (!strcmp(k, "lcid")) {
            uint64_t lcid = strtoull(v, NULL, 0);
            for (int b = 0; b < 8; b++) ni[NXM_NI_LCID + b] = (uint8_t)(lcid >> (8 * b));
        } else if (!strcmp(k, "scene")) nxm_put16(ni + NXM_NI_SCENE_ID, (uint16_t)atoi(v));
        else if (!strcmp(k, "ssid")) {
            /* the 16-byte session id; the SSID is its hex text */
            if (parse_hex(v, ni + NXM_NI_SESSION_ID, 16) == 16) {
                size_t l = strlen(v) < 32 ? strlen(v) : 32;
                ni[NXM_NI_SSID] = (uint8_t)l;
                memcpy(ni + NXM_NI_SSID + 1, v, l);
            }
        } else if (!strcmp(k, "rand")) parse_hex(v, ni + 80, 16);
        else if (!strcmp(k, "sec")) nxm_put16(ni + 96, (uint16_t)atoi(v));
        else if (!strcmp(k, "policy")) policy = (uint8_t)atoi(v);
        else if (!strcmp(k, "max")) max = atoi(v);
        else if (!strcmp(k, "adv")) adv_len = parse_hex(v, adv, sizeof(adv));
        else if (!strcmp(k, "p0")) {
            /* the console itself: ip,mac,app_version,name-hex */
            char *f[4], *save = NULL, *tok = strtok_r((char *)v, ",", &save);
            int nf = 0;
            for (; tok && nf < 4; tok = strtok_r(NULL, ",", &save)) f[nf++] = tok;
            if (nf == 4 && parse_ip(f[0], &host_ip)) {
                uint8_t *node = nxm_ni_node(ni, 0);
                nxm_put32(node + NXM_NODE_IP, host_ip);
                parse_mac(f[1], node + NXM_NODE_MAC);
                node[NXM_NODE_CONNECTED] = 1;
                nxm_put16(node + NXM_NODE_LCV, (uint16_t)atoi(f[2]));
                parse_hex(f[3], node + NXM_NODE_USERNAME, NXM_USERNAME_SIZE - 1);
            }
        }
    }
    if (!host_ip || adv_len < 0) {
        logf_("helper: unusable NET report");
        return;
    }
    memcpy(ni + NXM_NI_BSSID, host_mac, 6);
    nxm_put16(ni + 72, (uint16_t)ch); /* common.channel */
    ni[74] = 3;                       /* linkLevel */
    ni[NXM_NI_NETWORK_TYPE] = 2;      /* local wireless */
    ni[NXM_NI_ACCEPT_POLICY] = policy;
    ni[NXM_NI_NODE_COUNT_MAX] = (uint8_t)(max > 0 && max <= NXM_MAX_NODES ? max : NXM_MAX_NODES);
    ni[NXM_NI_NODE_COUNT] = 1;
    nxm_put16(ni + NXM_NI_ADV_SIZE, (uint16_t)adv_len);
    memcpy(ni + NXM_NI_ADV_DATA, adv, (size_t)adv_len);

    bool same_session = g.have_net && memcmp(ni + NXM_NI_SESSION_ID, g.net + NXM_NI_SESSION_ID, 16) == 0;
    if (!same_session) {
        if (g.have_net) logf_("the console started a new session");
        logf_("console session found on channel %d", ch);
        if (g.cli.in_room || g.cli.want_room) {
            sta_close_all("new session");
            nxm_client_leave(&g.cli, now_us());
        }
    }
    memcpy(g.net, ni, sizeof(ni));
    g.host_ip = host_ip;
    memcpy(g.host_mac, host_mac, 6);
    if (g.policy != policy || g.adv_len != adv_len || memcmp(g.adv, adv, (size_t)adv_len) != 0) g.room_stale = true;
    g.policy = policy;
    g.adv_len = (uint16_t)adv_len;
    memcpy(g.adv, adv, (size_t)adv_len);
    g.have_net = true;
}

static void on_helper_line(char *line) {
    char *w[32];
    int n = 0;
    char *save = NULL;
    for (char *t = strtok_r(line, " ", &save); t && n < 32; t = strtok_r(NULL, " ", &save)) w[n++] = t;
    if (!n) return;
    uint64_t now = now_us();
    if (!strcmp(w[0], "LOG")) {
        fprintf(stderr, "        air: ");
        for (int i = 1; i < n; i++) fprintf(stderr, "%s%s", w[i], i + 1 < n ? " " : "\n");
    } else if (!strcmp(w[0], "NET")) {
        on_net(w, n);
    } else if (!strcmp(w[0], "GONE")) {
        logf_("the console's session is gone");
        g.have_net = false;
        sta_close_all("session gone");
        if (g.cli.in_room || g.cli.want_room) nxm_client_leave(&g.cli, now);
    } else if (!strcmp(w[0], "JOINED") && n >= 5) {
        station *s = sta_by_ask((uint32_t)strtoul(w[1], NULL, 10));
        if (!s) {
            helper_send("LEAVE %s", w[1]);
            return;
        }
        uint32_t ip;
        if (!parse_ip(w[3], &ip) || !parse_mac(w[4], s->mac)) {
            nxm_client_join_answer(&g.cli, s->ask, NXM_E_REJECTED, 0, NULL, now);
            sta_close(s, "bad JOINED report");
            return;
        }
        s->ip = ip;
        /* test hook (tests/bridge_test.py): no radio, control plane only */
        const bool fake_air = getenv("NXM_BRIDGE_FAKE_AIR") != NULL;
        s->fd = fake_air ? -1 : open_packet_socket(s->ifname, &s->ifindex);
        if (s->fd < 0 && !fake_air) {
            logf_("station %s: no packet socket (%s)", s->ifname, strerror(errno));
            nxm_client_join_answer(&g.cli, s->ask, NXM_E_REJECTED, 0, NULL, now);
            sta_close(s, "no packet socket");
            return;
        }
        s->joined = true;
        s->since_us = now;
        logf_("station %s joined the console as %s; admitting slot %d", s->ifname, w[3], s->slot);
        nxm_client_join_answer(&g.cli, s->ask, NXM_OK, ip, s->mac, now);
    } else if (!strcmp(w[0], "FAIL") && n >= 2) {
        station *s = sta_by_ask((uint32_t)strtoul(w[1], NULL, 10));
        if (!s) return;
        logf_("station %s could not join the console (%s)", s->ifname, n > 2 ? w[2] : "?");
        nxm_client_join_answer(&g.cli, s->ask, NXM_E_REJECTED, 0, NULL, now);
        s->ask = 0; /* the helper is already done with it */
        if (s->fd >= 0) close(s->fd);
        memset(s, 0, sizeof(*s));
        s->fd = -1;
    } else if (!strcmp(w[0], "LOST") && n >= 2) {
        station *s = sta_by_ask((uint32_t)strtoul(w[1], NULL, 10));
        if (s) sta_close(s, "dropped by the console");
    }
}

static void helper_read(void) {
    char chunk[1024];
    for (;;) {
        ssize_t r = read(g.from_helper, chunk, sizeof(chunk));
        if (r == 0) {
            logf_("helper exited");
            g_quit = 1;
            return;
        }
        if (r < 0) return;
        for (ssize_t i = 0; i < r; i++) {
            if (chunk[i] != '\n') {
                if (g.line_len < sizeof(g.line) - 1) g.line[g.line_len++] = chunk[i]; /* overlong: cut */
                continue;
            }
            g.line[g.line_len] = 0;
            g.line_len = 0;
            on_helper_line(g.line);
        }
    }
}

/* ------------------------------------------------------------------ */
/* room upkeep                                                         */

static void upkeep(uint64_t now) {
    uint8_t st;
    if (g.req_busy && nxm_client_req_done(&g.cli, &st, NULL)) {
        g.req_busy = false;
        if (st != NXM_OK) logf_("request %c failed (%d)", g.req_kind, st);
        else if (g.req_kind == 'C') logf_("bridged room open");
    }
    if (g.cli.conn != NXM_CONN_ONLINE || g.req_busy) goto stations;
    if (g.have_net && !g.cli.in_room && !g.cli.want_room) {
        if (nxm_client_create_ex(&g.cli, g.net, NXM_CREATE_F_BRIDGED, now) == NXM_OK) {
            g.req_busy = true;
            g.req_kind = 'C';
            g.room_stale = false;
        }
    } else if (g.cli.in_room && g.room_stale) {
        if (nxm_client_update(&g.cli, g.policy, true, g.adv, g.adv_len, now) == NXM_OK) {
            g.req_busy = true;
            g.req_kind = 'U';
            g.room_stale = false;
        }
    }
stations:
    /* leave the air for players who are no longer in the room */
    for (int i = 0; i < MAX_STATIONS; i++) {
        station *s = &g.sta[i];
        if (!s->used || !s->joined || now - s->since_us < JOIN_GRACE_US) continue;
        const uint8_t *node = nxm_ni_cnode(g.cli.netinfo, s->slot);
        bool member = g.cli.in_room && node[NXM_NODE_CONNECTED] && nxm_get32(node + NXM_NODE_IP) == s->ip;
        if (member) {
            s->absent_us = 0;
        } else if (!s->absent_us) {
            s->absent_us = now;
        } else if (now - s->absent_us >= ABSENT_LEAVE_US) {
            sta_close(s, "player left the room");
        }
    }
}

/* ------------------------------------------------------------------ */

static void on_signal(int sig) {
    (void)sig;
    g_quit = 1;
}

static void usage(void) {
    fprintf(stderr,
            "usage: nxmesh-bridge --server HOST[:PORT] --keys PROD_KEYS [options]\n"
            "  --phy PHY            wiphy of the adapter (default: find the RTL8812AU)\n"
            "  --lobby NAME         nxmesh lobby (default: none)\n"
            "  --max-stations N     remote players the adapter carries (default 2)\n"
            "  --lcid ID            game to bridge (default: Super Smash Bros. Ultimate)\n"
            "  --helper CMD         radio helper (default: python3 ldn_air.py next to this binary)\n"
            "  --led NAME           LED that blinks while connected to the server: auto (ACT or led0,\n"
            "                       the Raspberry Pi activity LED; default), off, or a name in /sys/class/leds\n"
            "  --led-invert         for an LED that lights on 0 (dark while connected otherwise)\n"
            "  --led-restore        give the LED its normal trigger back and exit (ExecStopPost)\n");
    exit(2);
}

int main(int argc, char **argv) {
    g.server_port = 11453;
    g.max_stations = 2;
    static char helper_default[1200];
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        const char *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(a, "-v")) { g.verbose = true; continue; }
        if (!strcmp(a, "--led-invert")) { g.led_invert = true; continue; }
        if (!strcmp(a, "--led-restore")) return led_restore();
        if (!v) usage();
        i++;
        if (!strcmp(a, "--server")) {
            static char host[128];
            snprintf(host, sizeof(host), "%s", v);
            char *colon = strrchr(host, ':');
            if (colon) { *colon = 0; g.server_port = (uint16_t)atoi(colon + 1); }
            g.server_host = host;
        } else if (!strcmp(a, "--keys")) g.keys = v;
        else if (!strcmp(a, "--phy")) g.phy = v;
        else if (!strcmp(a, "--lobby")) g.lobby = v;
        else if (!strcmp(a, "--lcid")) g.lcid = v;
        else if (!strcmp(a, "--helper")) g.helper = v;
        else if (!strcmp(a, "--max-stations")) g.max_stations = atoi(v);
        else if (!strcmp(a, "--led")) g.led_arg = v;
        else usage();
    }
    if (!g.phy) g.phy = "auto";
    if (!g.server_host || !g.keys || g.max_stations < 1 || g.max_stations > MAX_STATIONS) usage();
    if (!g.helper) {
        /* ldn_air.py beside the binary, or in bridge/ when run from the build dir */
        char self[1024];
        ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
        self[n > 0 ? n : 0] = 0;
        char *slash = strrchr(self, '/');
        if (slash) *slash = 0;
        snprintf(helper_default, sizeof(helper_default), "%s/ldn_air.py", self);
        if (access(helper_default, R_OK) != 0)
            snprintf(helper_default, sizeof(helper_default), "%s/../bridge/ldn_air.py", self);
        static char cmd[1300];
        snprintf(cmd, sizeof(cmd), "python3 '%s'", helper_default);
        g.helper = cmd;
    }

    uint32_t server_ip = 0;
    if (!parse_ip(g.server_host, &server_ip)) {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_DGRAM;
        if (getaddrinfo(g.server_host, NULL, &hints, &res) != 0 || !res) {
            fprintf(stderr, "cannot resolve %s\n", g.server_host);
            return 1;
        }
        server_ip = ntohl(((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr);
        freeaddrinfo(res);
    }

    g.tunnel_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in any;
    memset(&any, 0, sizeof(any));
    any.sin_family = AF_INET;
    if (g.tunnel_fd < 0 || bind(g.tunnel_fd, (struct sockaddr *)&any, sizeof(any)) < 0) {
        perror("tunnel socket");
        return 1;
    }
    for (int i = 0; i < MAX_STATIONS; i++) g.sta[i].fd = -1;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    nxm_client_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.server.ip = server_ip;
    cfg.server.port = g.server_port;
    if (g.lobby) snprintf(cfg.lobby, sizeof(cfg.lobby), "%s", g.lobby);
    cfg.redundancy = NXM_REDUNDANCY_AUTO;
    cfg.seed = now_us() ^ ((uint64_t)getpid() << 32);
    nxm_client_cbs cbs = {NULL, cb_send, cb_deliver, cb_event, cb_join_ask};
    nxm_client_init(&g.cli, &cfg, &cbs);
    nxm_client_start(&g.cli, now_us());

    helper_start();
    logf_("nxmesh-bridge: server %s:%u, %d station(s) on %s", g.server_host, g.server_port, g.max_stations, g.phy);
    led_init();
    set_status("connecting to %s:%u", g.server_host, g.server_port);

    uint64_t last_upkeep = 0, last_stats = now_us();
    while (!g_quit) {
        struct pollfd fds[2 + MAX_STATIONS];
        station *who[2 + MAX_STATIONS];
        int nf = 0;
        fds[nf].fd = g.tunnel_fd; fds[nf].events = POLLIN; who[nf++] = NULL;
        fds[nf].fd = g.from_helper; fds[nf].events = POLLIN; who[nf++] = NULL;
        for (int i = 0; i < MAX_STATIONS; i++)
            if (g.sta[i].used && g.sta[i].fd >= 0) {
                fds[nf].fd = g.sta[i].fd;
                fds[nf].events = POLLIN;
                who[nf++] = &g.sta[i];
            }
        poll(fds, (nfds_t)nf, 5);
        uint64_t now = now_us();
        if (fds[0].revents & POLLIN) {
            uint8_t buf[NXM_MAX_PACKET + 64];
            for (;;) {
                struct sockaddr_in sa;
                socklen_t sl = sizeof(sa);
                ssize_t len = recvfrom(g.tunnel_fd, buf, sizeof(buf), 0, (struct sockaddr *)&sa, &sl);
                if (len < 0) break;
                nxm_addr from = {ntohl(sa.sin_addr.s_addr), ntohs(sa.sin_port)};
                nxm_client_on_packet(&g.cli, from, buf, (size_t)len, now);
            }
        }
        if (fds[1].revents & (POLLIN | POLLHUP)) helper_read();
        for (int f = 2; f < nf; f++)
            if ((fds[f].revents & POLLIN) && who[f]->used && who[f]->fd == fds[f].fd) sta_rx(who[f], now);
        nxm_client_tick(&g.cli, now);
        led_tick(now);
        if (now - last_upkeep >= 100000) {
            last_upkeep = now;
            upkeep(now);
        }
        if (now - last_stats >= 30 * 1000000ull) {
            last_stats = now;
            logf_("stats: air->mesh %llu, mesh->air %llu/%llu, dropped air %llu mesh %llu, stations %d",
                  (unsigned long long)g.rx_air, (unsigned long long)g.tx_air, (unsigned long long)g.rx_mesh,
                  (unsigned long long)g.drop_air, (unsigned long long)g.drop_mesh, sta_count());
        }
    }

    logf_("shutting down");
    led_connected(false, now_us());
    sta_close_all("shutdown");
    if (g.cli.in_room || g.cli.want_room) {
        nxm_client_leave(&g.cli, now_us());
        for (int i = 0; i < 20; i++) {
            nxm_client_tick(&g.cli, now_us());
            usleep(10000);
        }
    }
    close(g.to_helper); /* the helper leaves the air when its input closes */
    for (int i = 0; i < 50; i++) {
        if (waitpid(g.helper_pid, NULL, WNOHANG) == g.helper_pid) return 0;
        usleep(100000);
    }
    kill(g.helper_pid, SIGTERM);
    waitpid(g.helper_pid, NULL, 0);
    return 0;
}
