# nxmesh plan

Goal: internet play for Switch local-wireless games (SSBU first) between
Atmosphère consoles, with a transport that hides packet loss and avoids relays.

## Steps

1. [done] Wire protocol and portable core: `core/` (client, server, no I/O).
2. [done] Deterministic simulator tests: NAT types, loss, reorder, fuzz (`tests/sim*`).
3. [done] POSIX/libnx node runtime with virtual NAT: `node/`.
4. [done] Server binary and PC test peer: `server/`, `tools/`, `tests/e2e_test.py`.
5. [done] Config parser: `node/nxm_config.*`, `tests/config_test.c`.
6. [done, unverified on hardware] Sysmodule: ldn_mitm fork with `ILdnBackend`,
   `WanDiscovery` backend and `bsd:u` address-rewriting mitm (`sysmodule/ldn_mitm/source`).
7. [open] Hardware test on two consoles; read `sdmc:/nxmesh.log`.
8. [open] `SendMMsg`/`RecvMMsg` translation if a game needs it.
9. [open] Overlay page showing path (direct/relay), RTT and loss.
10. [done, unverified on hardware] Bring-up tooling: `trace = yes` socket-call
    trace and stats file in the bsd:u mitm (`bsd_trace.*`), and the nxdbg USB
    debug bridge (`sysmodule/nxdbg`, `tools/nxdbg`) with an MCP server, so
    step 7 can be driven by an agent at the console.
11. [done, unverified on hardware] Observe mode (`mode = observe`): `ldn:u`
    forwarded to the real service with every call recorded (`ldn_trace.*`),
    `bsd:u` traced with socket options and payload heads, `ldn:m` monitor in
    nxdbg, and decoders (`nxdbg ldn`, `ldn_trace`, `ldn_monitor`). Use it to
    record what SSBU's real local wireless session looks like before step 7.
12. [done, unverified on hardware] Encryption (protocol v2): WireGuard's
    handshake and transport for the console-server link and end to end between
    players, server key file plus one `server_key` line per player, per-boot
    console keys (`core/src/noise.c`, `core/crypto/`, [security.md](security.md)).

## Verification

- `make test` on a PC: simulator + real-socket end-to-end.
- `make -C sysmodule` with devkitA64: sysmodule builds and packs `out/sd`.
- On hardware: two consoles, same `server`, `server_key` and `lobby`, SSBU local wireless.
  With nxdbg on each console: `nxdbg config log=yes trace=yes`, `nxdbg reboot`,
  start the session, then `nxdbg trace` and `nxdbg status`.
