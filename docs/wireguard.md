# WireGuard hub prototype: findings

**Question:** instead of nxmesh's own UDP protocol with hole punching, could
every console join one WireGuard VPN whose hub (for example a Raspberry Pi Zero
W with a forwarded port) routes traffic between players? Only the hub needs port
forwarding. What does that cost?

**Short answer:** it works, and the WireGuard part itself costs little on the Switch.
The real costs are the hub topology (every packet takes a detour), the packet
rate a Pi Zero W has to handle over Wi-Fi, a larger MTU limit, and key setup for
each console. Details and numbers are below.

## What was built

| Path | What |
|---|---|
| `wg/nxm_wg.[ch]` | WireGuard client for one peer (the hub), about 500 lines. Noise_IKpsk2 initiator, cookie reply, transport, a 2048-bit replay window, and the standard rekey and keepalive timers. No I/O and no heap, like `core/`. |
| `wg/crypto/refc/` | Reference C crypto (BLAKE2s, ChaCha20-Poly1305, XChaCha20, X25519) vendored from [smartalock/wireguard-lwip](https://github.com/smartalock/wireguard-lwip) (BSD-3 / MIT / public domain). X25519 uses 64-bit limbs on AArch64. |
| `node/nxm_node.c` | With `wg_*` config keys set, every nxmesh datagram (to the server and to peers) is wrapped in IPv4/UDP and sent through the tunnel. Only packets from the hub endpoint are accepted. The nxmesh protocol is otherwise unchanged. |
| `tests/wg_test.c` | Known-answer tests (RFC 7693, RFC 7748), and transport, replay, cryptokey-routing and timer tests against a fake hub. Runs in `make test`. |
| `tests/wg_e2e_test.py` | Real interop: a hub in a network namespace running **wireguard-go**, `nxmesh-server` inside the VPN, and N `nxmesh-peer` processes using our client. Then the same room over plain UDP, relayed by the same hub. `make test-wg-e2e` (needs root). |
| `tests/wg_bench.c`, `tools/wg-bench-nro/` | Cost per packet and per handshake. The NRO is the same benchmark built as a homebrew app, so it can run on the console's own CPU. |

Not implemented: acting as the responder (the client keeps the session fresh,
so the hub never needs to start a handshake), more than one peer, IPv6, or
on-console key generation.

Config on the console:

```ini
mode = internet
server = 10.77.0.1:11453          ; nxmesh-server's address *inside* the VPN
wg_private_key = <wg genkey>
wg_hub_public_key = <hub's public key>
wg_endpoint = hub.example.org:51820
wg_address = 10.77.0.2/24          ; this console's VPN address and network
; wg_preshared_key = ...
; wg_keepalive = 25
```

## Measurements

### Interop and correctness

- The handshake with wireguard-go succeeds on the first attempt (about 1 ms on loopback).
- 3 players for 8 s: 2,880 of 2,880 game packets delivered. Zero authentication failures.
- 8 players for 8 s: 26,879 of 26,880 delivered. The plain-UDP relay through the same hub delivered 26,880.

### Switch binary and memory (devkitA64, same Atmosphere-libs)

| | before | with WireGuard | change |
|---|---|---|---|
| `.text` | 305,750 B | 327,462 B | **+21.7 KB** (+7%) |
| `.bss` | 3,461,152 B | 3,469,568 B | **+8.4 KB** (the `nxm_wg` state, including a 4-packet queue) |
| `exefs.nsp` | 201,231 B | 218,569 B | +17.3 KB |
| heap | 0 | 0 | none |
| worst-case stack | | about 1.5 KB (handshake path) | the pump thread has 32 KB |

Memory is not a problem. The sysmodule's 128 KB heap and 1 MB malloc
buffer are untouched.

### CPU cost per packet

Measured with `build/wg_bench` (portable C, no NEON) on the build machine, a
2.3 GHz Xeon:

| game payload | seal (send) | open (receive) |
|---|---|---|
| 100 B | 0.7 µs | 0.7 µs |
| 200 B | 1.1 µs | 1.0 µs |
| 800 B | 2.7 µs | 2.6 µs |
| 1380 B | 4.2 µs | 4.9 µs |

One X25519 takes 62 µs, and our side of a whole handshake about 0.3 ms.

**Switch estimate (not yet measured):** the A57 runs at 1.02 GHz with lower IPC,
so assume 3–5x slower. That is roughly 3–6 µs per 200-byte packet each way, and
1–1.5 ms per handshake (once every 2 minutes). In an 8-player room a console
seals and opens about 840 packets a second (7 opponents × 60/s × 2), which is
**about 0.3–0.5% of one core**. The added latency per packet is microseconds,
against a 16.7 ms frame. To get real numbers, run `nxmesh-wg-bench.nro` from the
Homebrew Menu.

### Bytes on the wire

Each packet gains 16 B of WireGuard header, a 16 B tag, 28 B of inner IPv4/UDP,
and 0–15 B of padding: **about 67 B more per packet**. With the test's 100-byte
game packets, the average datagram leaving a console was 188–222 B. Plain
nxmesh sends about 67 B less per packet, so WireGuard adds roughly 40–50% at this
packet size.

## Drawbacks, most important first

1. **Every packet detours through the hub.** Plain nxmesh hole-punches direct
   console-to-console paths and uses the server only as a fallback. With the
   hub, latency between A and B becomes A→hub + hub→B. If the hub sits at one
   player's home, everyone else pays the detour. This is the cost players would
   actually feel, and no tuning removes it. (The e2e test runs on one machine,
   so it cannot show this. The relayed-plain-UDP comparison isolates the
   WireGuard cost only.)
2. **The hub's packet rate and uplink.** In 8-player rooms the hub receives and
   sends 8 × 7 × 60 ≈ **3,400 packets/s each way, about 6 Mbit/s each way**.
   That comes out of the hub owner's home upload, and the hub must decrypt and
   re-encrypt every packet. A wired Pi Zero manages about 20–40 Mbit/s of
   WireGuard with large packets ([oct8l](https://www.oct8l.com/posts/2019/140/wireguard-performance-with-a-pi-zero/)),
   which is only about 2–3.5 k packets/s. Small game packets push it near that
   limit. Over the Zero W's single-antenna 2.4 GHz Wi-Fi, every packet crosses
   the air twice and Wi-Fi power saving adds latency spikes. 2–4 players should
   be fine; 8 is marginal. A wired Pi 3/4 or a small VPS avoids both problems.
3. **MTU.** The tunnel's inner MTU is 1420, so the largest game datagram
   that fits is about 1,380 B, against 1,472 B today. A game that sends near-full
   datagrams would be dropped (`nxm_wg_send_udp` returns -1). Fixing that needs
   fragmentation in nxmesh or a larger outer MTU. It's unknown whether SSBU sends
   packets that large.
4. **Key setup for each console.** Every console needs its own keypair, and
   the hub owner must add each public key and VPN address by hand. Plain nxmesh
   only needs a lobby code. A real version would generate the key on the
   console and show it in the overlay.
5. **Clock dependency.** WireGuard rejects a handshake whose timestamp is not
   newer than the last one the hub saw from that key. The sysmodule now opens
   the time service and uses the network clock (falling back to the user clock).
   A console whose clock is set backwards can't connect until the hub restarts.
6. **Hole punching becomes pointless.** Inside the VPN every peer looks
   "direct" to nxmesh, even though all traffic goes through the hub. The overlay
   would need to say so.

What you gain: game traffic is encrypted and authenticated, each player's
home IP is hidden from the others (only the hub sees it), and only the hub needs
a forwarded port. Plain nxmesh also needs a reachable server, but it can be a
cheap VPS, and the server carries game traffic only when hole punching fails.

## Recommendation

WireGuard on the console itself is affordable: about 30 KB, well under 1% of a
core, and microseconds per packet. The hub-and-spoke topology is the part to
avoid as the default, because it gives up the direct paths that are nxmesh's
main latency advantage. If encryption or IP privacy is the goal, nxmesh's own
protocol could use the same primitives (ChaCha20-Poly1305 keyed per room) and
keep hole punching. Keep this WireGuard mode as an option for groups with a
wired hub near all players, or where some players' NAT blocks hole punching
entirely.

## Reproducing

```bash
make test                                   # includes wg_test
make build/wg_bench && build/wg_bench       # per-packet cost on this machine
go install golang.zx2c4.com/wireguard@latest
sudo env WIREGUARD_GO=$(go env GOPATH)/bin/wireguard PLAYERS=8 python3 tests/wg_e2e_test.py
make -C tools/wg-bench-nro                  # needs devkitA64 + libnx
```

`HUB_DELAY_MS=N` adds netem delay on the hub link where the kernel has `sch_netem`.
