#include "nxm_config.h"

#include <stdlib.h>

void nxm_config_defaults(nxm_user_cfg *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->node.server_port = NXM_DEFAULT_PORT;
    cfg->node.redundancy = NXM_REDUNDANCY_AUTO;
    cfg->node.local_ip = 0x7F000001u;
    strcpy(cfg->node.lobby, "public");
    cfg->node.wg.persistent_keepalive_s = 25;
}

static bool is_space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

static char lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

static bool key_is(const char *k, size_t klen, const char *name) {
    size_t n = strlen(name);
    if (klen != n) return false;
    for (size_t i = 0; i < n; i++)
        if (lower(k[i]) != name[i]) return false;
    return true;
}

static bool truthy(const char *v) {
    char c = lower(v[0]);
    return c == '1' || c == 't' || c == 'y' || (c == 'o' && lower(v[1]) == 'n');
}

static bool parse_ip(const char *v, uint32_t *ip, const char **end) {
    uint32_t out = 0;
    for (int i = 0; i < 4; i++) {
        if (*v < '0' || *v > '9') return false;
        unsigned long o = strtoul(v, (char **)&v, 10);
        if (o > 255) return false;
        out = (out << 8) | (uint32_t)o;
        if (i < 3 && *v++ != '.') return false;
    }
    *ip = out;
    if (end) *end = v;
    return true;
}

static void host_port(char *host, size_t size, uint16_t *port, const char *v) {
    size_t n = strlen(v);
    if (n > size - 1) n = size - 1;
    memcpy(host, v, n);
    host[n] = 0;
    char *colon = strrchr(host, ':');
    if (colon) {
        long p = strtol(colon + 1, NULL, 10);
        *colon = 0;
        if (p > 0 && p < 65536) *port = (uint16_t)p;
    }
}

/* WireGuard prototype keys; wg_enabled once key, hub key, endpoint and address are all set */
static void set_wg(nxm_user_cfg *cfg, const char *k, size_t klen, const char *v) {
    nxm_node_cfg *n = &cfg->node;
    if (key_is(k, klen, "wg_private_key")) {
        if (nxm_wg_key_from_base64(n->wg.private_key, v)) memset(n->wg.private_key, 0, 32);
    } else if (key_is(k, klen, "wg_hub_public_key")) {
        if (nxm_wg_key_from_base64(n->wg.hub_public_key, v)) memset(n->wg.hub_public_key, 0, 32);
    } else if (key_is(k, klen, "wg_preshared_key")) {
        if (nxm_wg_key_from_base64(n->wg.preshared_key, v)) memset(n->wg.preshared_key, 0, 32);
    } else if (key_is(k, klen, "wg_endpoint")) {
        n->wg_endpoint_port = 51820;
        host_port(n->wg_endpoint_host, sizeof(n->wg_endpoint_host), &n->wg_endpoint_port, v);
    } else if (key_is(k, klen, "wg_address")) {
        /* 10.77.0.2/24: our address, and the VPN network we accept from the hub */
        const char *e;
        uint32_t ip;
        if (!parse_ip(v, &ip, &e)) return;
        unsigned bits = 32;
        if (*e == '/') bits = (unsigned)strtoul(e + 1, NULL, 10);
        if (bits < 1 || bits > 32) bits = 32;
        n->wg.address = ip;
        n->wg.allowed_mask = bits == 32 ? 0xFFFFFFFFu : ~(0xFFFFFFFFu >> bits);
        n->wg.allowed_net = ip & n->wg.allowed_mask;
    } else if (key_is(k, klen, "wg_keepalive")) {
        long s = strtol(v, NULL, 10);
        n->wg.persistent_keepalive_s = (uint16_t)(s < 0 ? 0 : s > 3600 ? 3600 : s);
    }
}

static bool key_nonzero(const uint8_t *k) {
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++) acc |= k[i];
    return acc != 0;
}

static void set(nxm_user_cfg *cfg, const char *k, size_t klen, const char *v, bool *mode_internet) {
    if (key_is(k, klen, "mode")) {
        *mode_internet = lower(v[0]) == 'i' || lower(v[0]) == 'w'; /* internet / wan */
        cfg->observe = lower(v[0]) == 'o';                         /* observe */
    } else if (key_is(k, klen, "server")) {
        size_t n = strlen(v);
        if (n > sizeof(cfg->node.server_host) - 1) n = sizeof(cfg->node.server_host) - 1;
        memcpy(cfg->node.server_host, v, n);
        cfg->node.server_host[n] = 0;
        char *colon = strrchr(cfg->node.server_host, ':');
        if (colon) {
            long port = strtol(colon + 1, NULL, 10);
            *colon = 0;
            if (port > 0 && port < 65536) cfg->node.server_port = (uint16_t)port;
        }
    } else if (key_is(k, klen, "lobby")) {
        size_t n = strlen(v);
        if (n > NXM_LOBBY_SIZE - 1) n = NXM_LOBBY_SIZE - 1;
        memset(cfg->node.lobby, 0, NXM_LOBBY_SIZE);
        memcpy(cfg->node.lobby, v, n);
    } else if (key_is(k, klen, "redundancy")) {
        if (v[0] >= '0' && v[0] <= '0' + NXM_MAX_REDUNDANCY && v[1] == 0) cfg->node.redundancy = (uint8_t)(v[0] - '0');
        else cfg->node.redundancy = NXM_REDUNDANCY_AUTO;
    } else if (key_is(k, klen, "force_relay")) {
        cfg->node.force_relay = truthy(v);
    } else if (key_is(k, klen, "log")) {
        cfg->log = truthy(v);
    } else if (key_is(k, klen, "trace")) {
        cfg->trace = truthy(v);
    } else if (klen > 3 && lower(k[0]) == 'w' && lower(k[1]) == 'g' && k[2] == '_') {
        set_wg(cfg, k, klen, v);
    }
}

void nxm_config_parse(nxm_user_cfg *cfg, const char *text, size_t len) {
    bool mode_internet = cfg->internet;
    size_t pos = 0;
    while (pos < len) {
        size_t end = pos;
        while (end < len && text[end] != '\n') end++;
        const char *line = text + pos;
        size_t n = end - pos;
        pos = end + 1;
        while (n && is_space(line[0])) { line++; n--; }
        while (n && is_space(line[n - 1])) n--;
        if (!n || line[0] == '#' || line[0] == ';' || line[0] == '[') continue;
        size_t eq = 0;
        while (eq < n && line[eq] != '=') eq++;
        if (eq == n) continue;
        size_t klen = eq;
        while (klen && is_space(line[klen - 1])) klen--;
        const char *v = line + eq + 1;
        size_t vlen = n - eq - 1;
        while (vlen && is_space(v[0])) { v++; vlen--; }
        char val[160];
        if (vlen >= sizeof(val)) vlen = sizeof(val) - 1;
        memcpy(val, v, vlen);
        val[vlen] = 0;
        set(cfg, line, klen, val, &mode_internet);
    }
    nxm_node_cfg *n = &cfg->node;
    n->wg_enabled = key_nonzero(n->wg.private_key) && key_nonzero(n->wg.hub_public_key) && n->wg_endpoint_host[0] &&
                    n->wg.address != 0;
    /* internet mode is meaningless without a server to meet on */
    cfg->internet = mode_internet && cfg->node.server_host[0] != 0;
}
