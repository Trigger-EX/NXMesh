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
    parse(&c, "");
    CHECK(!c.remote_admin && !strcmp(c.name, "switch")); /* remote admin is opt-in */
    parse(&c, "remote_admin = yes\nname = Alex's Switch\n");
    CHECK(c.remote_admin && !strcmp(c.name, "Alex's Switch"));
    parse(&c, "remote_admin = no\nname = 0123456789012345678901234567890123456789\n");
    CHECK(!c.remote_admin && strlen(c.name) == sizeof(c.name) - 1);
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
