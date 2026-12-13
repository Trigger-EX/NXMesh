#include "nxm_config.h"

#include <stdlib.h>

void nxm_config_defaults(nxm_user_cfg *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->node.server_port = NXM_DEFAULT_PORT;
    cfg->node.redundancy = NXM_REDUNDANCY_AUTO;
    cfg->node.local_ip = 0x7F000001u;
    strcpy(cfg->node.lobby, "public");
    strcpy(cfg->name, "switch");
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
    } else if (key_is(k, klen, "server_key")) {
        /* base64, as nxmesh-server prints it; anything else leaves it unset */
        if (nxm_ns_key_from_base64(cfg->node.server_key, v) != 0) memset(cfg->node.server_key, 0, 32);
    } else if (key_is(k, klen, "trace")) {
        cfg->trace = truthy(v);
    } else if (key_is(k, klen, "remote_admin")) {
        cfg->remote_admin = truthy(v);
    } else if (key_is(k, klen, "name")) {
        size_t n = strlen(v);
        if (n > sizeof(cfg->name) - 1) n = sizeof(cfg->name) - 1;
        memset(cfg->name, 0, sizeof(cfg->name));
        memcpy(cfg->name, v, n);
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
    /* internet mode is meaningless without a server to meet on */
    cfg->internet = mode_internet && cfg->node.server_host[0] != 0;
}
