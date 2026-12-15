#include "sim.h"

#include <stdio.h>
#include <stdlib.h>

static int g_fail, g_checks;
#define CHECK(cond, ...)                                                  \
    do {                                                                  \
        g_checks++;                                                       \
        if (!(cond)) {                                                    \
            g_fail++;                                                     \
            printf("  FAIL %s:%d: %s -- ", __FILE__, __LINE__, #cond);    \
            printf(__VA_ARGS__);                                          \
            printf("\n");                                                 \
        }                                                                 \
    } while (0)

#define MS 1000ull
#define SEC 1000000ull
#define LCID_SMASH 0x01006A800016E000ull

static void make_netinfo(uint8_t *ni, uint64_t lcid, uint16_t scene, const char *host, uint8_t max_nodes, uint64_t sid) {
    memset(ni, 0, NXM_NETINFO_SIZE);
    memcpy(ni + NXM_NI_LCID, &lcid, 8);
    nxm_put16(ni + NXM_NI_SCENE_ID, scene);
    memcpy(ni + NXM_NI_SESSION_ID, &sid, 8);
    memcpy(ni + NXM_NI_SESSION_ID + 8, &sid, 8);
    ni[NXM_NI_NETWORK_TYPE] = 2;
    ni[NXM_NI_NODE_COUNT_MAX] = max_nodes;
    strncpy((char *)ni + NXM_NI_NODES + NXM_NODE_USERNAME, host, NXM_USERNAME_SIZE - 1);
    nxm_put16(ni + NXM_NI_NODES + NXM_NODE_LCV, 7);
    const char adv[] = "arena:battlefield";
    nxm_put16(ni + NXM_NI_ADV_SIZE, sizeof(adv));
    memcpy(ni + NXM_NI_ADV_DATA, adv, sizeof(adv));
}

static void make_filter(uint8_t *f, uint64_t lcid, uint32_t flags) {
    memset(f, 0, NXM_SCANFILTER_SIZE);
    memcpy(f + NXM_SF_LCID, &lcid, 8);
    nxm_put32(f + NXM_SF_FLAG, flags);
}

/* Run a request to completion; returns its status. */
static int wait_req(sim *s, sim_node *n, uint32_t *value) {
    uint8_t st = 0xFF;
    for (int i = 0; i < 1000; i++) {
        if (nxm_client_req_done(&n->cli, &st, value)) return st;
        sim_run(s, 10 * MS);
    }
    return -1;
}

static int do_create(sim *s, sim_node *n, uint64_t lcid, uint8_t max_nodes, uint64_t sid) {
    uint8_t ni[NXM_NETINFO_SIZE];
    make_netinfo(ni, lcid, 1, "host", max_nodes, sid);
    int rc = nxm_client_create(&n->cli, ni, s->now_us);
    if (rc) return rc;
    return wait_req(s, n, NULL);
}

static int do_scan(sim *s, sim_node *n, uint64_t lcid) {
    uint8_t f[NXM_SCANFILTER_SIZE];
    make_filter(f, lcid, NXM_SFF_LCID);
    if (nxm_client_scan(&n->cli, f, s->now_us)) return -1;
    if (wait_req(s, n, NULL) != NXM_OK) return -1;
    return nxm_client_scan_count(&n->cli);
}

static int do_join_first(sim *s, sim_node *n, uint64_t lcid, const char *name) {
    if (do_scan(s, n, lcid) < 1) return -100;
    const uint8_t *ni = nxm_client_scan_item(&n->cli, 0);
    if (nxm_client_join(&n->cli, ni + NXM_NI_SESSION_ID, 7, name, s->now_us)) return -101;
    return wait_req(s, n, NULL);
}

static void wait_online(sim *s) {
    for (int i = 0; i < 300; i++) {
        bool all = true;
        for (int k = 0; k < s->n_nodes; k++)
            if (s->nodes[k].cli.conn != NXM_CONN_ONLINE) all = false;
        if (all) return;
        sim_run(s, 10 * MS);
    }
}

/* Every node sends one tagged datagram to every other node at 60 Hz. */
static uint32_t g_tag;
static void pump_traffic(sim *s, uint64_t duration_us, size_t payload) {
    uint64_t end = s->now_us + duration_us;
    uint8_t buf[NXM_MAX_PAYLOAD];
    memset(buf, 0xAB, sizeof(buf));
    while (s->now_us < end) {
        for (int i = 0; i < s->n_nodes; i++) {
            sim_node *n = &s->nodes[i];
            if (n->down || !n->cli.in_room) continue;
            for (int d = 0; d < NXM_MAX_NODES; d++) {
                if (d == n->cli.my_slot || !n->cli.peers[d].present) continue;
                nxm_put32(buf, g_tag);
                nxm_client_send(&n->cli, d, (uint16_t)(30000 + i), 30000, buf, payload, s->now_us);
            }
        }
        g_tag++;
        sim_run(s, 16667);
    }
}

static void clear_rx(sim *s) {
    for (int i = 0; i < s->n_nodes; i++) s->nodes[i].n_rx = 0;
}

/* Datagrams node `to` got from slot `from_slot`; also checks order/uniqueness. */
static int count_rx(sim_node *to, int from_slot, bool *ordered) {
    int n = 0;
    uint32_t last = 0;
    bool ok = true;
    for (int i = 0; i < to->n_rx; i++) {
        if (to->rx[i].src_slot != from_slot) continue;
        if (n && (int32_t)(to->rx[i].tag - last) <= 0) ok = false;
        last = to->rx[i].tag;
        n++;
    }
    if (ordered) *ordered = ok;
    return n;
}

static void t_basic(void) {
    printf("basic room lifecycle\n");
    sim s;
    sim_init(&s, 1);
    sim_node *h = sim_add_client(&s, SIM_NAT_NONE, 1, "public", NXM_REDUNDANCY_AUTO);
    sim_node *a = sim_add_client(&s, SIM_NAT_NONE, 2, "public", NXM_REDUNDANCY_AUTO);
    sim_node *b = sim_add_client(&s, SIM_NAT_NONE, 3, "public", NXM_REDUNDANCY_AUTO);
    sim_node *other = sim_add_client(&s, SIM_NAT_NONE, 4, "friends", NXM_REDUNDANCY_AUTO);
    wait_online(&s);
    CHECK(h->cli.conn == NXM_CONN_ONLINE && other->cli.conn == NXM_CONN_ONLINE, "clients online");
    CHECK(h->cli.public_addr.ip == h->priv.ip, "server reflects public addr");

    CHECK(do_scan(&s, a, LCID_SMASH) == 0, "empty scan");
    CHECK(do_create(&s, h, LCID_SMASH, 8, 0x1111) == NXM_OK, "create");
    sim_run(&s, 100 * MS);
    CHECK(h->cli.in_room && h->cli.my_slot == 0, "host in room slot 0");
    CHECK(do_scan(&s, a, LCID_SMASH) == 1, "scan finds room");
    CHECK(do_scan(&s, a, 0x0100000000001234ull) == 0, "scan filters by game");
    CHECK(do_scan(&s, other, LCID_SMASH) == 0, "other lobby cannot see room");
    const uint8_t *found = NULL;
    do_scan(&s, a, LCID_SMASH);
    found = nxm_client_scan_item(&a->cli, 0);
    CHECK(found && nxm_get32(nxm_ni_cnode(found, 0) + NXM_NODE_IP) == 0x0A0D0001u, "host has 10.13.0.1");
    CHECK(found && strcmp((const char *)nxm_ni_cnode(found, 0) + NXM_NODE_USERNAME, "host") == 0, "host name kept");
    CHECK(found && nxm_get16(found + NXM_NI_ADV_SIZE) == 18, "advertise data kept");

    CHECK(do_join_first(&s, a, LCID_SMASH, "alice") == NXM_OK, "a joins");
    CHECK(do_join_first(&s, b, LCID_SMASH, "bob") == NXM_OK, "b joins");
    sim_run(&s, 500 * MS);
    CHECK(a->cli.in_room && a->cli.my_slot == 1, "a slot 1");
    CHECK(b->cli.in_room && b->cli.my_slot == 2, "b slot 2");
    for (int i = 0; i < 3; i++) {
        const uint8_t *ni = s.nodes[i].cli.netinfo;
        CHECK(ni[NXM_NI_NODE_COUNT] == 3, "node %d sees 3 nodes, got %d", i, ni[NXM_NI_NODE_COUNT]);
        CHECK(nxm_ni_cnode(ni, 2)[NXM_NODE_CONNECTED] == 1 && nxm_ni_cnode(ni, 3)[NXM_NODE_CONNECTED] == 0, "connected flags");
        CHECK(strcmp((const char *)nxm_ni_cnode(ni, 2) + NXM_NODE_USERNAME, "bob") == 0, "bob's name");
        CHECK(nxm_get32(nxm_ni_cnode(ni, 2) + NXM_NODE_IP) == 0x0A0D0003u, "bob's ip");
    }

    /* host changes its advertise data; everyone sees it */
    CHECK(nxm_client_update(&h->cli, 0, true, (const uint8_t *)"stage2", 7, s.now_us) == NXM_OK, "update");
    CHECK(wait_req(&s, h, NULL) == NXM_OK, "update ok");
    sim_run(&s, 200 * MS);
    CHECK(memcmp(b->cli.netinfo + NXM_NI_ADV_DATA, "stage2", 7) == 0, "adv propagated");
    CHECK(nxm_client_update(&a->cli, 0, false, NULL, 0, s.now_us) == NXM_OK && wait_req(&s, a, NULL) == NXM_E_NOT_HOST,
          "non-host cannot update");

    /* data: unicast and broadcast, ports preserved, direct paths */
    sim_run(&s, 1 * SEC);
    clear_rx(&s);
    pump_traffic(&s, 2 * SEC, 120);
    uint8_t bc[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    CHECK(nxm_client_send(&a->cli, NXM_SLOT_BROADCAST, 1111, 2222, bc, 8, s.now_us) == 2, "broadcast fan-out");
    sim_run(&s, 200 * MS);
    bool ord;
    CHECK(count_rx(h, 1, &ord) >= 119 && ord, "host got a's stream in order (%d)", count_rx(h, 1, NULL));
    CHECK(count_rx(b, 1, NULL) >= 119, "b got a's stream");
    CHECK(count_rx(a, 2, NULL) >= 118, "a got b's stream");
    sim_rx *last = &h->rx[h->n_rx - 1];
    CHECK(last->broadcast && last->sport == 1111 && last->dport == 2222 && last->len == 8, "broadcast frame intact");
    CHECK(h->rx[0].sport == 30001 || h->rx[0].sport == 30002, "source port preserved");

    /* a big datagram (SSBU unicasts up to ~1456 B in the lobby) is split on
     * the wire and arrives whole; nothing near 1500 bytes is ever sent */
    {
        static uint8_t big[1456];
        for (size_t i = 0; i < sizeof(big); i++) big[i] = (uint8_t)(i * 7 + 3);
        nxm_put32(big, 0xB16B00B5u);
        nxm_put32(big + sizeof(big) - 4, 0x7A11E4D5u);
        s.max_client_tx = 0;
        int before = h->n_rx;
        CHECK(nxm_client_send(&a->cli, 0, 4444, 5555, big, sizeof(big), s.now_us) == 1, "big send");
        sim_run(&s, 200 * MS);
        bool got = false;
        for (int i = before; i < h->n_rx; i++)
            if (h->rx[i].len == sizeof(big) && h->rx[i].tag == 0xB16B00B5u && h->rx[i].tail == 0x7A11E4D5u && h->rx[i].sport == 4444)
                got = true;
        CHECK(got, "big datagram reassembled whole");
        CHECK(s.max_client_tx <= 1240, "largest packet on the wire %zu bytes", s.max_client_tx);
    }
    nxm_stats st;
    nxm_client_get_stats(&a->cli, s.now_us, &st);
    CHECK(st.peers[0].path == NXM_PATH_DIRECT && st.peers[2].path == NXM_PATH_DIRECT, "direct paths");
    CHECK(st.peers[0].rtt_us > 36000 && st.peers[0].rtt_us < 46000, "rtt ~40ms (4 x 10ms access links), got %u", st.peers[0].rtt_us);
    CHECK(s.srv->stats.relayed_packets < 20, "almost nothing relayed (%llu)", (unsigned long long)s.srv->stats.relayed_packets);

    /* station leaves */
    nxm_client_leave(&b->cli, s.now_us);
    sim_run(&s, 300 * MS);
    CHECK(!b->cli.in_room, "b left");
    CHECK(h->cli.netinfo[NXM_NI_NODE_COUNT] == 2 && !h->cli.peers[2].present, "host sees b gone");
    CHECK(b->n_closed == 0, "voluntary leave is not a 'closed' event");

    /* host leaves: room destroyed, a is told why */
    nxm_client_leave(&h->cli, s.now_us);
    sim_run(&s, 300 * MS);
    CHECK(!a->cli.in_room && a->n_closed == 1 && a->last_close_reason == NXM_CLOSE_DESTROYED_BY_USER, "a told room destroyed");
    CHECK(do_scan(&s, a, LCID_SMASH) == 0, "room gone from scans");
    CHECK(s.srv->stats.rooms == 0, "no rooms left");
    sim_free(&s);
}

static void t_limits(void) {
    printf("room limits and policies\n");
    sim s;
    sim_init(&s, 2);
    sim_node *h = sim_add_client(&s, SIM_NAT_NONE, 1, "", NXM_REDUNDANCY_AUTO);
    sim_node *a = sim_add_client(&s, SIM_NAT_NONE, 2, "", NXM_REDUNDANCY_AUTO);
    sim_node *b = sim_add_client(&s, SIM_NAT_NONE, 3, "", NXM_REDUNDANCY_AUTO);
    wait_online(&s);
    CHECK(do_create(&s, h, LCID_SMASH, 2, 0x2222) == NXM_OK, "create 2-player room");
    CHECK(do_join_first(&s, a, LCID_SMASH, "a") == NXM_OK, "a joins");
    CHECK(do_join_first(&s, b, LCID_SMASH, "b") == NXM_E_FULL, "b refused: full");
    CHECK(!b->cli.in_room, "b not in room");
    nxm_client_leave(&a->cli, s.now_us);
    sim_run(&s, 200 * MS);
    nxm_client_update(&h->cli, NXM_POLICY_REJECT_ALL, false, NULL, 0, s.now_us);
    CHECK(wait_req(&s, h, NULL) == NXM_OK, "set reject policy");
    CHECK(do_join_first(&s, b, LCID_SMASH, "b") == NXM_E_REJECTED, "b refused: policy");
    uint8_t sid[16] = {9};
    nxm_client_join(&b->cli, sid, 1, "b", s.now_us);
    CHECK(wait_req(&s, b, NULL) == NXM_E_NO_ROOM, "unknown room");

    /* two rooms with the same session id cannot coexist */
    nxm_client_update(&h->cli, NXM_POLICY_ACCEPT_ALL, false, NULL, 0, s.now_us);
    wait_req(&s, h, NULL);
    CHECK(do_create(&s, a, LCID_SMASH, 8, 0x2222) == NXM_OK, "second room, clashing session id");
    sim_run(&s, 200 * MS);
    CHECK(memcmp(a->cli.netinfo + NXM_NI_SESSION_ID, h->cli.netinfo + NXM_NI_SESSION_ID, 16) != 0, "session id made unique");
    CHECK(do_scan(&s, b, LCID_SMASH) == 2, "both rooms listed");
    sim_free(&s);
}

static void t_timeouts(void) {
    printf("timeouts\n");
    sim s;
    sim_init(&s, 3);
    sim_node *h = sim_add_client(&s, SIM_NAT_CONE, 1, "", NXM_REDUNDANCY_AUTO);
    sim_node *a = sim_add_client(&s, SIM_NAT_CONE, 2, "", NXM_REDUNDANCY_AUTO);
    sim_node *b = sim_add_client(&s, SIM_NAT_CONE, 3, "", NXM_REDUNDANCY_AUTO);
    wait_online(&s);
    CHECK(do_create(&s, h, LCID_SMASH, 8, 0x3333) == NXM_OK, "create");
    CHECK(do_join_first(&s, a, LCID_SMASH, "a") == NXM_OK, "a joins");
    CHECK(do_join_first(&s, b, LCID_SMASH, "b") == NXM_OK, "b joins");
    sim_run(&s, 1 * SEC);
    b->down = true; /* b's console dies */
    sim_run(&s, 12 * SEC);
    CHECK(h->cli.netinfo[NXM_NI_NODE_COUNT] == 2 && !h->cli.peers[2].present, "dead station removed");
    CHECK(a->cli.in_room && h->cli.in_room, "others unaffected");
    h->down = true; /* host dies */
    sim_run(&s, 12 * SEC);
    CHECK(!a->cli.in_room && a->n_closed == 1, "station told when host vanishes (reason %d)", a->last_close_reason);
    CHECK(s.srv->stats.rooms == 0 && s.srv->stats.clients == 1, "server cleaned up: %u rooms %u clients", s.srv->stats.rooms, s.srv->stats.clients);
    sim_free(&s);
}

static void nat_case(const char *name, enum sim_nat n1, int id1, enum sim_nat n2, int id2, int expect_path, int expect_cand) {
    sim s;
    sim_init(&s, 4);
    sim_node *h = sim_add_client(&s, n1, id1, "", NXM_REDUNDANCY_AUTO);
    sim_node *a = sim_add_client(&s, n2, id2, "", NXM_REDUNDANCY_AUTO);
    wait_online(&s);
    CHECK(do_create(&s, h, LCID_SMASH, 8, 0x4444) == NXM_OK, "%s: create", name);
    CHECK(do_join_first(&s, a, LCID_SMASH, "a") == NXM_OK, "%s: join", name);
    sim_run(&s, 1500 * MS);
    clear_rx(&s);
    pump_traffic(&s, 2 * SEC, 100);
    sim_run(&s, 200 * MS);
    nxm_stats sh, sa;
    nxm_client_get_stats(&h->cli, s.now_us, &sh);
    nxm_client_get_stats(&a->cli, s.now_us, &sa);
    CHECK(sh.peers[1].path == expect_path && sa.peers[0].path == expect_path, "%s: path %d/%d, want %d", name,
          sh.peers[1].path, sa.peers[0].path, expect_path);
    if (expect_cand >= 0)
        CHECK(sh.peers[1].cand == expect_cand || sa.peers[0].cand == expect_cand, "%s: candidate %d/%d, want %d", name,
              sh.peers[1].cand, sa.peers[0].cand, expect_cand);
    CHECK(count_rx(h, 1, NULL) >= 119 && count_rx(a, 0, NULL) >= 119, "%s: data flows (%d, %d)", name, count_rx(h, 1, NULL),
          count_rx(a, 0, NULL));
    CHECK(sh.peers[1].rtt_us > 0, "%s: rtt measured", name);
    if (expect_path == NXM_PATH_RELAY) CHECK(s.srv->stats.relayed_packets > 200, "%s: server relayed", name);
    else CHECK(s.srv->stats.relayed_packets < 40, "%s: relay barely used (%llu)", name, (unsigned long long)s.srv->stats.relayed_packets);
    sim_free(&s);
}

static void t_nat(void) {
    printf("NAT traversal matrix\n");
    nat_case("open-open", SIM_NAT_NONE, 1, SIM_NAT_NONE, 2, NXM_PATH_DIRECT, NXM_CAND_PUB);
    nat_case("cone-cone", SIM_NAT_CONE, 1, SIM_NAT_CONE, 2, NXM_PATH_DIRECT, NXM_CAND_PUB);
    nat_case("open-cone", SIM_NAT_NONE, 1, SIM_NAT_CONE, 2, NXM_PATH_DIRECT, NXM_CAND_PUB);
    nat_case("same-lan", SIM_NAT_CONE, 1, SIM_NAT_CONE, 1, NXM_PATH_DIRECT, NXM_CAND_LAN);
    nat_case("open-symmetric", SIM_NAT_NONE, 1, SIM_NAT_SYMMETRIC, 2, NXM_PATH_DIRECT, NXM_CAND_RFX);
    nat_case("cone-symmetric", SIM_NAT_CONE, 1, SIM_NAT_SYMMETRIC, 2, NXM_PATH_RELAY, -1);
    nat_case("symmetric-symmetric", SIM_NAT_SYMMETRIC, 1, SIM_NAT_SYMMETRIC, 2, NXM_PATH_RELAY, -1);
}

/* Fraction of a 60 Hz stream the game never receives, for a given link loss. */
static double loss_case(uint8_t redundancy, double loss, double burst, size_t payload, double *raw_out, int *recovered) {
    sim s;
    sim_init(&s, 5);
    sim_node *h = sim_add_client(&s, SIM_NAT_CONE, 1, "", redundancy);
    sim_node *a = sim_add_client(&s, SIM_NAT_CONE, 2, "", redundancy);
    wait_online(&s);
    do_create(&s, h, LCID_SMASH, 8, 0x5555);
    do_join_first(&s, a, LCID_SMASH, "a");
    sim_run(&s, 2 * SEC);
    a->link.loss = loss;
    a->link.burst_stay = burst;
    a->link.jitter_us = 4000;
    pump_traffic(&s, 5 * SEC, payload); /* let the loss estimate and redundancy settle */
    clear_rx(&s);
    uint32_t tag0 = g_tag;
    pump_traffic(&s, 60 * SEC, payload);
    uint32_t sent = g_tag - tag0;
    a->link.loss = 0;
    a->link.in_burst = false;
    sim_run(&s, 300 * MS);
    bool o1, o2;
    int got_h = count_rx(h, 1, &o1), got_a = count_rx(a, 0, &o2);
    CHECK(o1 && o2, "delivery stays ordered and duplicate-free under loss");
    nxm_stats st;
    nxm_client_get_stats(&h->cli, s.now_us, &st);
    if (raw_out) *raw_out = st.peers[1].loss_permille / 1000.0;
    if (recovered) *recovered = (int)st.peers[1].rx_recovered;
    double res = 1.0 - (double)(got_h + got_a) / (2.0 * sent);
    sim_free(&s);
    return res < 0 ? 0 : res;
}

static void t_loss(void) {
    printf("packet loss concealment (60 s of 60 Hz traffic each)\n");
    struct { double loss, burst; const char *name; } nets[] = {
        {0.01, 0.0, "1% random"}, {0.05, 0.0, "5% random"}, {0.03, 0.5, "3% bursty (Wi-Fi-like)"}, {0.10, 0.3, "10% bursty"},
    };
    for (size_t i = 0; i < sizeof(nets) / sizeof(nets[0]); i++) {
        double raw = 0;
        int rec = 0;
        double off = loss_case(0, nets[i].loss, nets[i].burst, 120, NULL, NULL);
        double on = loss_case(NXM_REDUNDANCY_AUTO, nets[i].loss, nets[i].burst, 120, &raw, &rec);
        printf("  %-24s game-visible loss: %6.3f%% without redundancy -> %6.3f%% with (measured raw %.1f%%, %d recovered)\n",
               nets[i].name, off * 100, on * 100, raw * 100, rec);
        CHECK(off > nets[i].loss * 0.8, "baseline really is lossy");
        CHECK(on < off / 8.0, "%s: redundancy cuts loss at least 8x (%.4f -> %.4f)", nets[i].name, off, on);
        /* the estimate is a 1 s-window snapshot, so only hold it to a loose band */
        CHECK(raw < 0.4 && (nets[i].loss < 0.05 || raw > nets[i].loss * 0.4), "%s: loss estimate plausible (%.3f)", nets[i].name, raw);
    }
    /* big datagrams leave no room for copies: must still be delivered, just unprotected */
    double big = loss_case(NXM_REDUNDANCY_AUTO, 0.0, 0.0, 1400, NULL, NULL);
    CHECK(big < 0.001, "1400-byte datagrams pass (%f)", big);
    double max = loss_case(NXM_REDUNDANCY_AUTO, 0.0, 0.0, NXM_MAX_PAYLOAD, NULL, NULL);
    CHECK(max < 0.001, "max-size datagrams pass (%f)", max);
}

static void t_server_outage(void) {
    printf("server outage during a match\n");
    sim s;
    sim_init(&s, 6);
    sim_node *h = sim_add_client(&s, SIM_NAT_CONE, 1, "", NXM_REDUNDANCY_AUTO);
    sim_node *a = sim_add_client(&s, SIM_NAT_CONE, 2, "", NXM_REDUNDANCY_AUTO);
    wait_online(&s);
    do_create(&s, h, LCID_SMASH, 8, 0x6666);
    do_join_first(&s, a, LCID_SMASH, "a");
    sim_run(&s, 2 * SEC);

    /* short blip: the session resumes, the room survives */
    s.srv_down = true;
    clear_rx(&s);
    pump_traffic(&s, 6 * SEC, 100);
    CHECK(h->cli.conn != NXM_CONN_ONLINE, "client noticed server silence");
    CHECK(count_rx(h, 1, NULL) >= 355, "match traffic unaffected by the blip (%d)", count_rx(h, 1, NULL));
    s.srv_down = false;
    /* the paused server would otherwise see everyone as long expired */
    for (int i = 0; i < NXM_SRV_MAX_CLIENTS; i++) s.srv->clients[i].last_rx_us = s.now_us;
    pump_traffic(&s, 3 * SEC, 100);
    CHECK(h->cli.conn == NXM_CONN_ONLINE && a->cli.conn == NXM_CONN_ONLINE, "sessions resumed");
    CHECK(h->cli.in_room && a->cli.in_room && !h->cli.orphaned && h->n_closed == 0, "room intact after resume");
    CHECK(s.srv->stats.rooms == 1, "server still has the room");

    /* server restarts and forgets everything: the match must keep going */
    nxm_server_init(s.srv, 99, s.srv->send, NULL, &s);
    clear_rx(&s);
    pump_traffic(&s, 15 * SEC, 100);
    CHECK(h->cli.in_room && a->cli.in_room, "match survives a server restart");
    CHECK(h->cli.orphaned && a->cli.orphaned, "room marked orphaned");
    CHECK(count_rx(h, 1, NULL) >= 890 && count_rx(a, 0, NULL) >= 890, "traffic continued (%d, %d)", count_rx(h, 1, NULL),
          count_rx(a, 0, NULL));
    CHECK(h->cli.conn == NXM_CONN_ONLINE, "re-registered with the new server");
    /* once the opponent is gone the orphaned room ends */
    a->down = true;
    sim_run(&s, 12 * SEC);
    CHECK(!h->cli.in_room && h->n_closed == 1 && h->last_close_reason == NXM_CLOSE_SIGNAL_LOST, "orphaned room ends when peers vanish");
    /* and the client is fully usable again */
    CHECK(do_create(&s, h, LCID_SMASH, 8, 0x7777) == NXM_OK, "can host again");
    sim_run(&s, 200 * MS);
    CHECK(h->cli.in_room && !h->cli.orphaned, "new room is live");
    sim_free(&s);
}

static void t_relay_only_quality(void) {
    printf("forced relay still carries the game\n");
    sim s;
    sim_init(&s, 7);
    sim_node *h = sim_add_client(&s, SIM_NAT_CONE, 1, "", NXM_REDUNDANCY_AUTO);
    sim_node *a = sim_add_client(&s, SIM_NAT_CONE, 2, "", NXM_REDUNDANCY_AUTO);
    h->cli.cfg.force_relay = a->cli.cfg.force_relay = true;
    wait_online(&s);
    do_create(&s, h, LCID_SMASH, 8, 0x8888);
    do_join_first(&s, a, LCID_SMASH, "a");
    sim_run(&s, 1 * SEC);
    clear_rx(&s);
    pump_traffic(&s, 2 * SEC, 100);
    sim_run(&s, 200 * MS);
    nxm_stats st;
    nxm_client_get_stats(&h->cli, s.now_us, &st);
    CHECK(st.peers[1].path == NXM_PATH_RELAY, "path is relay");
    CHECK(count_rx(h, 1, NULL) >= 119, "data via relay (%d)", count_rx(h, 1, NULL));
    CHECK(st.peers[1].rtt_us > 35000 && st.peers[1].rtt_us < 60000, "relay rtt ~44ms, got %u", st.peers[1].rtt_us);
    sim_free(&s);
}

static void t_eight_players(void) {
    printf("full 8-node room\n");
    sim s;
    sim_init(&s, 8);
    for (int i = 0; i < 8; i++) sim_add_client(&s, i % 3 == 2 ? SIM_NAT_NONE : SIM_NAT_CONE, i + 1, "", NXM_REDUNDANCY_AUTO);
    wait_online(&s);
    CHECK(do_create(&s, &s.nodes[0], LCID_SMASH, 8, 0x9999) == NXM_OK, "create");
    for (int i = 1; i < 8; i++) CHECK(do_join_first(&s, &s.nodes[i], LCID_SMASH, "p") == NXM_OK, "join %d", i);
    sim_run(&s, 2 * SEC);
    clear_rx(&s);
    pump_traffic(&s, 2 * SEC, 80);
    sim_run(&s, 200 * MS);
    int min = 1 << 30;
    bool all_direct = true;
    for (int i = 0; i < 8; i++) {
        nxm_stats st;
        nxm_client_get_stats(&s.nodes[i].cli, s.now_us, &st);
        for (int j = 0; j < 8; j++) {
            if (i == j) continue;
            int n = count_rx(&s.nodes[i], j, NULL);
            if (n < min) min = n;
            if (st.peers[j].path != NXM_PATH_DIRECT) all_direct = false;
        }
    }
    CHECK(min >= 119, "all 56 streams delivered (min %d)", min);
    CHECK(all_direct, "full mesh is direct");
    CHECK(s.nodes[7].cli.netinfo[NXM_NI_NODE_COUNT] == 8, "8 nodes");
    sim_free(&s);
}

/* Garbage and mutated packets must never crash or corrupt either core
 * (run under ASan/UBSan). */
static void fuzz_send(void *u, nxm_addr to, const uint8_t *d, size_t l) { (void)u; (void)to; (void)d; (void)l; }
static void fuzz_deliver(void *u, int a, uint16_t b, uint16_t c, bool e, const uint8_t *d, size_t l) {
    (void)u; (void)a; (void)b; (void)c; (void)e;
    volatile uint8_t x = 0;
    for (size_t i = 0; i < l; i++) x ^= d[i]; /* touch every byte so ASan sees bad lengths */
    (void)x;
}
static uint8_t g_cap[64][NXM_MAX_PACKET + 64];
static size_t g_cap_len[64];
static int g_ncap;
static void cap_send(void *u, nxm_addr to, const uint8_t *d, size_t l) {
    (void)u; (void)to;
    if (g_ncap < 64 && l <= sizeof(g_cap[0])) { memcpy(g_cap[g_ncap], d, l); g_cap_len[g_ncap++] = l; }
}

static void t_fuzz(void) {
    printf("malformed input\n");
    /* harvest real packets of every kind from a live session to mutate */
    sim s;
    sim_init(&s, 9);
    sim_node *h = sim_add_client(&s, SIM_NAT_NONE, 1, "", NXM_REDUNDANCY_AUTO);
    sim_node *a = sim_add_client(&s, SIM_NAT_NONE, 2, "", NXM_REDUNDANCY_AUTO);
    wait_online(&s);
    do_create(&s, h, LCID_SMASH, 8, 0xAAAA);
    do_join_first(&s, a, LCID_SMASH, "a");
    sim_run(&s, 1 * SEC);

    /* an outsider who knows neither the room key nor a client id gets nothing delivered */
    uint64_t now = s.now_us;
    uint64_t rng = 42;
    nxm_addr evil = {0x01020304, 999};
    uint8_t buf[NXM_MAX_PACKET + 64];
    int before = h->n_rx;
    for (int i = 0; i < 1000; i++) {
        nxm_wr w;
        nxm_wr_init(&w, buf, sizeof(buf));
        nxm_wr_hdr(&w, NXM_T_DATA, (uint32_t)nxm_rand64(&rng));
        nxm_wr_u8(&w, 1); nxm_wr_u8(&w, 0); nxm_wr_u16(&w, (uint16_t)i); nxm_wr_u8(&w, 1); nxm_wr_u8(&w, 0);
        nxm_wr_u16(&w, 4); nxm_wr_u16(&w, 1); nxm_wr_u16(&w, 2); nxm_wr_u8(&w, 0); nxm_wr_u32(&w, 0xDEAD);
        nxm_client_on_packet(&h->cli, evil, buf, w.pos, now);
    }
    CHECK(h->n_rx == before, "spoofed data without the room key is dropped");

    nxm_addr peer_addr = a->priv, srv_addr = s.srv_addr;
    nxm_client_cbs cb = h->cli.cb;
    h->cli.cb.send = fuzz_send;
    h->cli.cb.deliver = fuzz_deliver;
    s.srv->send = (nxm_srv_send_fn)fuzz_send;
    /* 1: pure noise, with and without a valid-looking header */
    for (int i = 0; i < 200000; i++) {
        size_t len = nxm_rand64(&rng) % 200;
        for (size_t k = 0; k < len; k++) buf[k] = (uint8_t)nxm_rand64(&rng);
        if (i & 1 && len >= 8) {
            buf[0] = NXM_MAGIC0; buf[1] = NXM_MAGIC1; buf[2] = NXM_VERSION;
            buf[3] = (uint8_t)(nxm_rand64(&rng) % 40);
            uint32_t sess = (i & 2) ? h->cli.client_id : h->cli.room_key;
            memcpy(buf + 4, &sess, 4);
        }
        nxm_addr from = (i % 3 == 0) ? srv_addr : (i % 3 == 1) ? peer_addr : evil;
        nxm_client_on_packet(&h->cli, from, buf, len, now);
        nxm_server_on_packet(s.srv, (i & 4) ? h->priv : evil, buf, len, now);
        now += 50;
    }
    /* 2: capture genuine packets, then replay them truncated and bit-flipped */
    h->cli.cb.send = cap_send;
    a->cli.cb.send = cap_send;
    s.srv->send = (nxm_srv_send_fn)cap_send;
    uint8_t pay[300];
    memset(pay, 7, sizeof(pay));
    for (int i = 0; i < 4; i++) nxm_client_send(&a->cli, 0, 1, 2, pay, 100, now);
    nxm_client_tick(&a->cli, now + 2 * SEC);
    nxm_server_init(s.srv, 1, (nxm_srv_send_fn)cap_send, NULL, NULL);
    nxm_client_cfg cfg = h->cli.cfg;
    static nxm_client tmp;
    nxm_client_cbs tcb = {NULL, cap_send, fuzz_deliver, NULL, NULL};
    nxm_client_init(&tmp, &cfg, &tcb);
    nxm_client_start(&tmp, now);
    for (int i = 0; i < g_ncap && i < 8; i++) nxm_server_on_packet(s.srv, h->priv, g_cap[i], g_cap_len[i], now);
    CHECK(g_ncap >= 6, "captured %d packets", g_ncap);
    (void)cb;
    h->cli.cb.send = fuzz_send;
    h->cli.cb.deliver = fuzz_deliver;
    s.srv->send = (nxm_srv_send_fn)fuzz_send;
    for (int i = 0; i < 300000; i++) {
        int k = (int)(nxm_rand64(&rng) % (uint64_t)g_ncap);
        size_t len = g_cap_len[k];
        memcpy(buf, g_cap[k], len);
        int flips = 1 + (int)(nxm_rand64(&rng) % 3);
        for (int f = 0; f < flips; f++) buf[8 + nxm_rand64(&rng) % (len > 8 ? len - 8 : 1)] ^= (uint8_t)(1u << (nxm_rand64(&rng) % 8));
        if (nxm_rand64(&rng) % 4 == 0) len = nxm_rand64(&rng) % (len + 1);
        nxm_client_on_packet(&h->cli, (i & 1) ? peer_addr : srv_addr, buf, len, now);
        nxm_server_on_packet(s.srv, h->priv, buf, len, now);
        now += 50;
    }
    CHECK(h->cli.my_slot >= 0 && h->cli.my_slot < NXM_MAX_NODES, "client state sane");
    CHECK(s.srv->stats.rooms <= NXM_SRV_MAX_ROOMS && s.srv->stats.clients <= NXM_SRV_MAX_CLIENTS, "server counters sane");
    sim_free(&s);
}

#define AIR_IP(x) (0xA9FE5500u | (x)) /* 169.254.85.x, as a real console hands out */

static int start_join_pass(sim *s, sim_node *n, uint64_t lcid, const char *name, const char *pass) {
    if (do_scan(s, n, lcid) < 1) return -100;
    const uint8_t *ni = nxm_client_scan_item(&n->cli, 0);
    return nxm_client_join_ex(&n->cli, ni + NXM_NI_SESSION_ID, 9, name, (const uint8_t *)pass, pass ? strlen(pass) + 1 : 0,
                              s->now_us);
}

static void t_bridged(void) {
    printf("bridged rooms (air bridge to a real console)\n");
    sim s;
    sim_init(&s, 77);
    sim_node *h = sim_add_client(&s, SIM_NAT_CONE, 1, "air", NXM_REDUNDANCY_AUTO);
    sim_node *a = sim_add_client(&s, SIM_NAT_CONE, 2, "air", NXM_REDUNDANCY_AUTO);
    sim_node *b = sim_add_client(&s, SIM_NAT_CONE, 3, "air", NXM_REDUNDANCY_AUTO);
    sim_node *c = sim_add_client(&s, SIM_NAT_NONE, 4, "air", NXM_REDUNDANCY_AUTO);
    wait_online(&s);

    uint8_t ni[NXM_NETINFO_SIZE];
    make_netinfo(ni, LCID_SMASH, 1, "Big ED", 8, 0xB1D9E);
    CHECK(nxm_client_create_ex(&h->cli, ni, NXM_CREATE_F_BRIDGED, s.now_us) == NXM_OK, "start bridged create");
    CHECK(wait_req(&s, h, NULL) == NXM_E_BAD_REQUEST, "bridged room without a host address is refused");
    nxm_put32(ni + NXM_NI_NODES + NXM_NODE_IP, AIR_IP(1));
    static const uint8_t console_mac[6] = {0x7c, 0xbb, 0x8a, 0x01, 0x02, 0x03};
    static const uint8_t station_mac[6] = {0x02, 0x5e, 0x11, 0x22, 0x33, 0x44};
    memcpy(ni + NXM_NI_NODES + NXM_NODE_MAC, console_mac, 6);
    memcpy(ni + NXM_NI_BSSID, console_mac, 6);
    CHECK(nxm_client_create_ex(&h->cli, ni, NXM_CREATE_F_BRIDGED, s.now_us) == NXM_OK, "start bridged create");
    CHECK(wait_req(&s, h, NULL) == NXM_OK, "bridged room created");
    sim_run(&s, 100 * MS);
    CHECK(nxm_ni_slot_ip(h->cli.netinfo, 0) == AIR_IP(1), "host keeps the real network's address: %08x",
          nxm_ni_slot_ip(h->cli.netinfo, 0));

    /* a joiner waits until the host has brought it onto the real network */
    static const char pass[] = "session_simple key";
    CHECK(start_join_pass(&s, a, LCID_SMASH, "alice", pass) == NXM_OK, "start join");
    sim_run(&s, 1500 * MS);
    CHECK(h->n_asks == 1, "host asked exactly once despite repeats (%d)", h->n_asks);
    CHECK(!nxm_client_req_done(&a->cli, NULL, NULL), "joiner still waiting for the host");
    CHECK(h->ask_slot == 1 && strcmp(h->ask_name, "alice") == 0 && h->ask_lcv == 9, "ask carries slot, name, version");
    CHECK(h->ask_pass_len == sizeof(pass) && memcmp(h->ask_pass, pass, sizeof(pass)) == 0,
          "ask carries the joiner's passphrase, terminator included");
    nxm_client_join_answer(&h->cli, h->ask_id, NXM_OK, AIR_IP(4), station_mac, s.now_us);
    uint32_t slot = 0;
    CHECK(wait_req(&s, a, &slot) == NXM_OK && slot == 1, "admitted into slot 1");
    sim_run(&s, 300 * MS);
    CHECK(a->cli.in_room && nxm_ni_slot_ip(a->cli.netinfo, 1) == AIR_IP(4) && nxm_ni_slot_ip(a->cli.netinfo, 0) == AIR_IP(1),
          "joiner sees the real network's addresses");
    CHECK(memcmp(nxm_ni_cnode(a->cli.netinfo, 0) + NXM_NODE_MAC, console_mac, 6) == 0 &&
              memcmp(a->cli.netinfo + NXM_NI_BSSID, console_mac, 6) == 0 &&
              memcmp(nxm_ni_cnode(a->cli.netinfo, 1) + NXM_NODE_MAC, station_mac, 6) == 0,
          "and its MAC addresses: the console's, and the station that stands in for the joiner");
    CHECK(nxm_ni_ip_slot(a->cli.netinfo, AIR_IP(4)) == 1 && nxm_ni_ip_slot(a->cli.netinfo, AIR_IP(1)) == 0 &&
              nxm_ni_ip_slot(a->cli.netinfo, AIR_IP(9)) < 0 && nxm_ni_broadcast(a->cli.netinfo) == AIR_IP(255),
          "address <-> slot mapping follows the room");
    CHECK(h->cli.netinfo[NXM_NI_NODE_COUNT] == 2, "two nodes");

    clear_rx(&s);
    pump_traffic(&s, 2 * SEC, 200);
    CHECK(count_rx(h, 1, NULL) > 100 && count_rx(a, 0, NULL) > 100, "game traffic flows through a bridged room (%d/%d)",
          count_rx(h, 1, NULL), count_rx(a, 0, NULL));

    /* turned away */
    int asks = h->n_asks;
    CHECK(start_join_pass(&s, b, LCID_SMASH, "bob", pass) == NXM_OK, "start join 2");
    sim_run(&s, 500 * MS);
    CHECK(h->n_asks == asks + 1 && h->ask_slot == 2, "second joiner asked for slot 2");
    nxm_client_join_answer(&h->cli, h->ask_id, NXM_E_REJECTED, 0, NULL, s.now_us);
    CHECK(wait_req(&s, b, NULL) == NXM_E_REJECTED, "host can turn a joiner away");

    /* an address outside the room's network, or one in use, is refused */
    CHECK(start_join_pass(&s, b, LCID_SMASH, "bob", pass) == NXM_OK, "start join 3");
    sim_run(&s, 500 * MS);
    nxm_client_join_answer(&h->cli, h->ask_id, NXM_OK, 0x0A0D0003u, NULL, s.now_us);
    CHECK(wait_req(&s, b, NULL) == NXM_E_REJECTED, "address outside the subnet refused");
    CHECK(start_join_pass(&s, b, LCID_SMASH, "bob", pass) == NXM_OK, "start join 4");
    sim_run(&s, 500 * MS);
    nxm_client_join_answer(&h->cli, h->ask_id, NXM_OK, AIR_IP(4), NULL, s.now_us);
    CHECK(wait_req(&s, b, NULL) == NXM_E_REJECTED, "address already in use refused");

    /* the host never answers: the server gives up before the joiner does */
    CHECK(start_join_pass(&s, b, LCID_SMASH, "bob", pass) == NXM_OK, "start join 5");
    uint64_t t0 = s.now_us;
    { int st = wait_req(&s, b, NULL); CHECK(st == NXM_E_TIMEOUT, "unanswered join times out (%d)", st); }
    CHECK(s.now_us - t0 < NXM_JOIN_TIMEOUT_US, "server's answer came before the joiner's own timeout (%llu ms)",
          (unsigned long long)((s.now_us - t0) / MS));
    CHECK(h->cli.netinfo[NXM_NI_NODE_COUNT] == 2, "timed-out joiner holds no slot");

    /* an old client without a passphrase still gets asked; the answer can be
     * the one the host gave before */
    CHECK(do_scan(&s, b, LCID_SMASH) == 1, "scan");
    CHECK(nxm_client_join(&b->cli, nxm_client_scan_item(&b->cli, 0) + NXM_NI_SESSION_ID, 9, "bob", s.now_us) == NXM_OK,
          "old-style join");
    sim_run(&s, 500 * MS);
    CHECK(h->ask_pass_len == 0, "no passphrase given, none passed on");
    nxm_client_join_answer(&h->cli, h->ask_id, NXM_OK, AIR_IP(5), NULL, s.now_us);
    CHECK(wait_req(&s, b, &slot) == NXM_OK && slot == 2, "admitted into slot 2");

    /* the host leaves while someone waits */
    CHECK(start_join_pass(&s, c, LCID_SMASH, "carol", pass) == NXM_OK, "start join 6");
    sim_run(&s, 300 * MS);
    CHECK(!nxm_client_req_done(&c->cli, NULL, NULL), "carol waiting");
    nxm_client_leave(&h->cli, s.now_us);
    CHECK(wait_req(&s, c, NULL) == NXM_E_NO_ROOM, "pending joiner told the room is gone");
    sim_run(&s, 1 * SEC);
    CHECK(!a->cli.in_room && !b->cli.in_room, "members see the room close");

    /* ordinary rooms are untouched by a passphrase */
    CHECK(do_create(&s, h, LCID_SMASH, 8, 0x5150) == NXM_OK, "ordinary create");
    CHECK(start_join_pass(&s, a, LCID_SMASH, "alice", pass) == NXM_OK, "start ordinary join");
    CHECK(wait_req(&s, a, &slot) == NXM_OK && slot == 1, "ordinary join needs no host answer");
    sim_run(&s, 300 * MS);
    CHECK(nxm_ni_slot_ip(a->cli.netinfo, 1) == nxm_slot_ip(1) && nxm_ni_broadcast(a->cli.netinfo) == NXM_VNET_BROADCAST,
          "ordinary room keeps the virtual LAN");
    sim_free(&s);
}

/* The sender raises its redundancy right after a loss: the extra copies reach
 * further back than any earlier packet, and must not be handed to the game
 * behind newer datagrams. */
static void t_redundancy_raise(void) {
    printf("redundancy raised after a loss\n");
    sim s;
    sim_init(&s, 91);
    sim_node *h = sim_add_client(&s, SIM_NAT_NONE, 1, "r", NXM_REDUNDANCY_AUTO);
    sim_node *a = sim_add_client(&s, SIM_NAT_NONE, 2, "r", 0);
    wait_online(&s);
    CHECK(do_create(&s, h, LCID_SMASH, 8, 0x77) == NXM_OK, "create");
    CHECK(do_join_first(&s, a, LCID_SMASH, "a") == NXM_OK, "join");
    sim_run(&s, 2 * SEC);
    clear_rx(&s);
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));
    for (uint32_t tag = 1; tag <= 4; tag++) {
        nxm_put32(buf, tag);
        if (tag == 2) a->link.loss = 1.0; /* lose datagram 2 */
        if (tag == 4) a->cli.cfg.redundancy = 2; /* 4 carries 3 and 2 */
        nxm_client_send(&a->cli, 0, 30000, 30000, buf, sizeof(buf), s.now_us);
        a->link.loss = 0;
        a->link.in_burst = false;
        sim_run(&s, 50 * MS);
    }
    bool ord = false;
    int n = count_rx(h, 1, &ord);
    CHECK(ord && n == 3, "late copy of 2 not delivered after 3 (%d datagrams, %s)", n, ord ? "in order" : "out of order");
    sim_free(&s);
}

/* Joins, rejoins, leaves and answers in random order on a bridged room, as a
 * flaky radio and impatient games produce them. Nothing may crash (ASan) and
 * the room must stay consistent. */
static void t_bridged_chaos(void) {
    printf("bridged room under random joins, rejoins and answers\n");
    sim s;
    sim_init(&s, 4242);
    sim_node *h = sim_add_client(&s, SIM_NAT_NONE, 1, "x", NXM_REDUNDANCY_AUTO);
    sim_node *j[3];
    for (int i = 0; i < 3; i++) j[i] = sim_add_client(&s, SIM_NAT_CONE, 2 + i, "x", NXM_REDUNDANCY_AUTO);
    wait_online(&s);
    uint64_t rng = 99;
    uint8_t ni[NXM_NETINFO_SIZE];
    int creates = 0, answers = 0, joins = 0;
    for (int step = 0; step < 3000; step++) {
        int act = (int)(nxm_rand64(&rng) % 100);
        if (!h->cli.in_room && !h->cli.want_room) {
            make_netinfo(ni, LCID_SMASH, 1, "Big ED", 8, 0xB1D9E + (uint64_t)creates);
            nxm_put32(ni + NXM_NI_NODES + NXM_NODE_IP, AIR_IP(1));
            if (nxm_client_create_ex(&h->cli, ni, NXM_CREATE_F_BRIDGED, s.now_us) == NXM_OK) creates++;
        } else if (act < 30) {
            sim_node *n = j[nxm_rand64(&rng) % 3];
            uint8_t st;
            bool idle = nxm_client_req_done(&n->cli, &st, NULL) || !n->cli.want_room;
            if (idle && h->cli.in_room) {
                if (do_scan(&s, n, LCID_SMASH) > 0 &&
                    nxm_client_join_ex(&n->cli, nxm_client_scan_item(&n->cli, 0) + NXM_NI_SESSION_ID, 9, "p",
                                       (const uint8_t *)"k", 2, s.now_us) == NXM_OK)
                    joins++;
            }
        } else if (act < 60 && h->n_asks) {
            uint8_t mac[6] = {2, 1, 2, 3, 4, (uint8_t)act};
            uint8_t status = act < 50 ? NXM_OK : NXM_E_REJECTED;
            nxm_client_join_answer(&h->cli, h->ask_id, status, AIR_IP(2 + (uint32_t)(nxm_rand64(&rng) % 4)),
                                   act & 1 ? mac : NULL, s.now_us);
            answers++;
        } else if (act < 70) {
            sim_node *n = j[nxm_rand64(&rng) % 3];
            if (n->cli.in_room || n->cli.want_room) nxm_client_leave(&n->cli, s.now_us);
        } else if (act < 72 && h->cli.in_room) {
            nxm_client_leave(&h->cli, s.now_us);
        }
        sim_run(&s, (uint64_t)(nxm_rand64(&rng) % 400) * MS);
        /* consistency: no two members share an address in the host's view */
        if (h->cli.in_room) {
            for (int a = 0; a < NXM_MAX_NODES; a++)
                for (int b = a + 1; b < NXM_MAX_NODES; b++) {
                    const uint8_t *na = nxm_ni_cnode(h->cli.netinfo, a), *nb = nxm_ni_cnode(h->cli.netinfo, b);
                    if (na[NXM_NODE_CONNECTED] && nb[NXM_NODE_CONNECTED] &&
                        nxm_get32(na + NXM_NODE_IP) == nxm_get32(nb + NXM_NODE_IP))
                        CHECK(false, "slots %d and %d share an address", a, b);
                }
        }
    }
    CHECK(creates > 1 && joins > 20 && answers > 50, "exercised (%d creates, %d joins, %d answers)", creates, joins,
          answers);
    CHECK(s.srv->stats.rooms <= NXM_SRV_MAX_ROOMS, "server sane");
    sim_free(&s);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    t_basic();
    t_limits();
    t_timeouts();
    t_nat();
    t_relay_only_quality();
    t_eight_players();
    t_bridged();
    t_redundancy_raise();
    t_bridged_chaos();
    t_server_outage();
    t_loss();
    t_fuzz();
    printf("\n%d checks, %d failed\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
