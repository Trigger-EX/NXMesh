# Portable parts of nxmesh: room server, Linux test peer, tests (incl. the
# PC side of the nxdbg USB debug bridge, tools/nxdbg).
# The Switch sysmodule has its own build under sysmodule/ (needs devkitA64).

CC      ?= cc
CFLAGS  ?= -O2 -g
WARN    := -std=c99 -Wall -Wextra -Werror -pedantic -D_DEFAULT_SOURCE
INC     := -Icore/include -Inode
SAN     := -fsanitize=address,undefined -fno-sanitize-recover=undefined
BUILD   := build

CORE    := core/src/client.c core/src/server.c
NODE    := node/nxm_node.c node/nxm_config.c
HEADERS := $(wildcard core/include/nxm/*.h node/*.h tests/*.h)

all: $(BUILD)/nxmesh-server $(BUILD)/nxmesh-peer $(BUILD)/nxmesh-bridge

$(BUILD):
	@mkdir -p $(BUILD)

$(BUILD)/nxmesh-server: server/main.c core/src/server.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ server/main.c core/src/server.c

$(BUILD)/nxmesh-peer: tools/nxmesh-peer.c $(CORE) $(NODE) $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(WARN) $(INC) -o $@ tools/nxmesh-peer.c core/src/client.c $(NODE) -lpthread

# Air bridge for unmodded consoles (Linux only: AF_PACKET), see bridge/README.md
$(BUILD)/nxmesh-bridge: bridge/nxmesh-bridge.c bridge/air_frame.c bridge/air_frame.h core/src/client.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) $(WARN) $(INC) -Ibridge -o $@ bridge/nxmesh-bridge.c bridge/air_frame.c core/src/client.c

$(BUILD)/air_test: tests/air_test.c bridge/air_frame.c bridge/air_frame.h | $(BUILD)
	$(CC) -O1 -g $(WARN) $(SAN) -Ibridge -o $@ tests/air_test.c bridge/air_frame.c

$(BUILD)/sim_test: tests/sim_test.c tests/sim.c $(CORE) $(HEADERS) | $(BUILD)
	$(CC) -O1 -g $(WARN) $(SAN) $(INC) -o $@ tests/sim_test.c tests/sim.c $(CORE)

$(BUILD)/config_test: tests/config_test.c node/nxm_config.c $(HEADERS) | $(BUILD)
	$(CC) -O1 -g $(WARN) $(SAN) $(INC) -o $@ tests/config_test.c node/nxm_config.c

test-sim: $(BUILD)/sim_test $(BUILD)/config_test $(BUILD)/air_test
	$(BUILD)/config_test
	$(BUILD)/air_test
	$(BUILD)/sim_test

test-e2e: all
	python3 tests/e2e_test.py

test-nxdbg:
	python3 tests/nxdbg_test.py

test-bridge: all
	python3 tests/bridge_test.py

test: test-sim test-e2e test-nxdbg test-bridge

clean:
	rm -rf $(BUILD)

.PHONY: all test test-sim test-e2e test-nxdbg test-bridge clean
