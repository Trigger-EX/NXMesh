#include <stdio.h>

#include "nxm_config.h"

static int g_fail;
#define CHECK(c) do { if (!(c)) { g_fail++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

static void parse(nxm_user_cfg *c, const char *s) {
    nxm_config_defaults(c);
    nxm_config_parse(c, s, strlen(s));
}

int main(void) {
    nxm_user_cfg c;
    parse(&c, "");
    CHECK(!c.internet && !c.log && !c.trace && c.node.redundancy == NXM_REDUNDANCY_AUTO && !strcmp(c.node.lobby, "public"));
    parse(&c, "[nxmesh]\r\nmode = internet\r\nserver = play.example.org:7777\r\nlobby = friends \r\nredundancy=2\nlog=1\nforce_relay = yes\ntrace = on\n");
    CHECK(c.internet && c.log && c.trace && c.node.force_relay);
    CHECK(!strcmp(c.node.server_host, "play.example.org") && c.node.server_port == 7777);
    CHECK(!strcmp(c.node.lobby, "friends") && c.node.redundancy == 2);
    parse(&c, "; comment\n# another\nMODE=Internet\nSERVER=10.0.0.5\nredundancy = auto");
    CHECK(c.internet && !strcmp(c.node.server_host, "10.0.0.5") && c.node.server_port == NXM_DEFAULT_PORT);
    CHECK(c.node.redundancy == NXM_REDUNDANCY_AUTO);
    parse(&c, "mode=internet\n"); /* no server: stay in LAN mode */
    CHECK(!c.internet);
    parse(&c, "mode=lan\nserver=x.y\n");
    CHECK(!c.internet && !c.observe);
    parse(&c, "mode = Observe\nserver=x.y\ntrace=yes\n"); /* real radio, recorded */
    CHECK(c.observe && !c.internet && c.trace);
    parse(&c, "mode=observe\nmode=internet\nserver=x.y\n"); /* last mode wins */
    CHECK(!c.observe && c.internet);
    parse(&c, "server=a:99999\nredundancy=9\nlobby=0123456789012345678901234567890123456789\nnonsense\n=\nmode");
    CHECK(c.node.server_port == NXM_DEFAULT_PORT && c.node.redundancy == NXM_REDUNDANCY_AUTO && strlen(c.node.lobby) == NXM_LOBBY_SIZE - 1);
    /* WireGuard prototype keys */
    parse(&c, "mode=internet\nserver=10.77.0.1\nwg_private_key = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
              "wg_hub_public_key=HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\nwg_endpoint=hub.example.org:51000\n"
              "wg_address=10.77.0.2/24\n");
    CHECK(c.internet && c.node.wg_enabled && c.node.wg_endpoint_port == 51000);
    CHECK(!strcmp(c.node.wg_endpoint_host, "hub.example.org"));
    CHECK(c.node.wg.address == 0x0A4D0002u && c.node.wg.allowed_net == 0x0A4D0000u && c.node.wg.allowed_mask == 0xFFFFFF00u);
    CHECK(c.node.wg.private_key[0] == 0xc8 && c.node.wg.hub_public_key[31] == 0x4c && c.node.wg.persistent_keepalive_s == 25);
    parse(&c, "wg_private_key=short\nwg_hub_public_key=HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\nwg_endpoint=h\nwg_address=10.0.0.2\n");
    CHECK(!c.node.wg_enabled && c.node.wg_endpoint_port == 51820 && c.node.wg.allowed_mask == 0xFFFFFFFFu);
    char big[4096];
    memset(big, 'x', sizeof(big));
    nxm_config_defaults(&c);
    nxm_config_parse(&c, big, sizeof(big)); /* no newline, no '=' */
    memcpy(big, "server=", 7);
    nxm_config_parse(&c, big, sizeof(big)); /* over-long value is truncated, not overflowed */
    CHECK(strlen(c.node.server_host) < sizeof(c.node.server_host));
    printf("config: %s\n", g_fail ? "FAILED" : "ok");
    return g_fail ? 1 : 0;
}
