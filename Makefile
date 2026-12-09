# Portable parts of nxmesh: room server, Linux test peer, tests (incl. the
# PC side of the nxdbg USB debug bridge, tools/nxdbg).
# The Switch sysmodule has its own build under sysmodule/ (needs devkitA64).

CC      ?= cc
CFLAGS  ?= -O2 -g
WARN    := -std=c99 -Wall -Wextra -Werror -pedantic -D_DEFAULT_SOURCE
INC     := -Icore/include -Inode -Iwg
SAN     := -fsanitize=address,undefined -fno-sanitize-recover=undefined
BUILD   := build

CORE    := core/src/client.c core/src/server.c
WG      := wg/nxm_wg.c wg/wg_crypto.c
NODE    := node/nxm_node.c node/nxm_config.c $(WG)
HEADERS := $(wildcard core/include/nxm/*.h node/*.h tests/*.h wg/*.h wg/crypto/refc/*.h)

all: $(BUILD)/nxmesh-server $(BUILD)/nxmesh-peer

$(BUILD):
	@mkdir -p $(BUILD)

$(BUILD)/nxmesh-server: server/main.c core/src/server.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ server/main.c core/src/server.c

$(BUILD)/nxmesh-peer: tools/nxmesh-peer.c $(CORE) $(NODE) $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tools/nxmesh-peer.c core/src/client.c $(NODE) -lpthread

$(BUILD)/sim_test: tests/sim_test.c tests/sim.c $(CORE) $(HEADERS) | $(BUILD)
	$(CC) -O1 -g $(WARN) $(SAN) $(INC) -o $@ tests/sim_test.c tests/sim.c $(CORE)

$(BUILD)/config_test: tests/config_test.c node/nxm_config.c $(WG) $(HEADERS) | $(BUILD)
	$(CC) -O1 -g $(WARN) $(SAN) $(INC) -o $@ tests/config_test.c node/nxm_config.c $(WG)

# WireGuard prototype: known-answer tests, and a per-packet cost benchmark
$(BUILD)/wg_test: tests/wg_test.c $(WG) $(HEADERS) | $(BUILD)
	$(CC) -O1 -g $(WARN) $(SAN) $(INC) -o $@ tests/wg_test.c $(WG)

$(BUILD)/wg_bench: tests/wg_bench.c $(WG) $(HEADERS) | $(BUILD)
	$(CC) -O2 $(WARN) $(INC) -o $@ tests/wg_bench.c $(WG)

test-wg: $(BUILD)/wg_test
	$(BUILD)/wg_test

# Needs root, network namespaces and wireguard-go (or kernel WireGuard).
test-wg-e2e: all
	sudo -E python3 tests/wg_e2e_test.py

test-sim: $(BUILD)/sim_test $(BUILD)/config_test $(BUILD)/wg_test
	$(BUILD)/config_test
	$(BUILD)/wg_test
	$(BUILD)/sim_test

test-e2e: all
	python3 tests/e2e_test.py

test-nxdbg:
	python3 tests/nxdbg_test.py

test: test-sim test-e2e test-nxdbg

clean:
	rm -rf $(BUILD)

.PHONY: all test test-sim test-e2e test-nxdbg test-wg test-wg-e2e clean
