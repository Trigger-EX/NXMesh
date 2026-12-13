# Portable parts of nxmesh: room server, Linux test peer, tests (incl. the
# PC side of the nxdbg USB debug bridge, tools/nxdbg).
# The Switch sysmodule has its own build under sysmodule/ (needs devkitA64).

CC      ?= cc
CFLAGS  ?= -O2 -g
WARN    := -std=c99 -Wall -Wextra -Werror -pedantic -D_DEFAULT_SOURCE
INC     := -Icore/include -Inode
SAN     := -fsanitize=address,undefined -fno-sanitize-recover=undefined
BUILD   := build

# the session layer (WireGuard protocol) and its vendored crypto
SEC     := core/src/noise.c core/crypto/wg_crypto.c
CORE    := core/src/client.c core/src/server.c $(SEC)
NODE    := node/nxm_node.c node/nxm_config.c
HEADERS := $(wildcard core/include/nxm/*.h node/*.h tests/*.h core/crypto/*.h core/crypto/refc/*.h)

all: $(BUILD)/nxmesh-server $(BUILD)/nxmesh-peer $(BUILD)/nxmesh-agent

$(BUILD):
	@mkdir -p $(BUILD)

$(BUILD)/nxmesh-server: server/main.c server/admin_sock.c server/admin_sock.h core/src/server.c $(SEC) $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ server/main.c server/admin_sock.c core/src/server.c $(SEC)

# a stand-in for a console's remote admin link, for the tests
$(BUILD)/nxmesh-agent: tools/nxmesh-agent.c core/src/admin.c $(SEC) $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(WARN) $(SAN) $(INC) -o $@ tools/nxmesh-agent.c core/src/admin.c $(SEC)

$(BUILD)/nxmesh-peer: tools/nxmesh-peer.c $(CORE) $(NODE) $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tools/nxmesh-peer.c core/src/client.c $(SEC) $(NODE) -lpthread

$(BUILD)/sim_test: tests/sim_test.c tests/sim.c $(CORE) $(HEADERS) | $(BUILD)
	$(CC) -O1 -g $(WARN) $(SAN) $(INC) -o $@ tests/sim_test.c tests/sim.c $(CORE)

$(BUILD)/config_test: tests/config_test.c node/nxm_config.c $(SEC) $(HEADERS) | $(BUILD)
	$(CC) -O1 -g $(WARN) $(SAN) $(INC) -o $@ tests/config_test.c node/nxm_config.c $(SEC)

$(BUILD)/noise_test: tests/noise_test.c $(SEC) $(HEADERS) | $(BUILD)
	$(CC) -O1 -g $(WARN) $(SAN) $(INC) -o $@ tests/noise_test.c $(SEC)

$(BUILD)/wg_interop: tests/wg_interop.c $(SEC) $(HEADERS) | $(BUILD)
	$(CC) -O2 $(WARN) $(INC) -o $@ tests/wg_interop.c $(SEC)

# The session engine against real WireGuard (wireguard-go or the kernel), in
# both roles. Needs root and network namespaces; see the script.
test-wg-interop: $(BUILD)/wg_interop
	sudo -E python3 tests/wg_interop_test.py

test-sim: $(BUILD)/sim_test $(BUILD)/config_test $(BUILD)/noise_test
	$(BUILD)/noise_test
	$(BUILD)/config_test
	$(BUILD)/sim_test

test-e2e: all
	python3 tests/e2e_test.py

test-nxdbg:
	python3 tests/nxdbg_test.py

test-admin: all
	python3 tests/admin_test.py

# the console's always-on link: info-only without remote_admin, idle server,
# pause/resume, server restart
test-link: all
	python3 tests/link_test.py

test: test-sim test-e2e test-nxdbg test-admin test-link

clean:
	rm -rf $(BUILD)

.PHONY: all test test-sim test-e2e test-nxdbg test-admin test-link test-wg-interop clean
