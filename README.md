# nxmesh

Play Nintendo Switch **local wireless** games over the internet, peer to peer,
between consoles running Atmosphère. Built with Super Smash Bros. Ultimate in
mind, but nothing in it is specific to one game: any title with a local wireless
mode goes through the same path, and one server hosts rooms for all of them.

## What this is, and what it is not

The game's own online mode adds several frames of input delay on top of the
delay the game already has offline, and routes through Nintendo's matchmaking.
nxmesh does not touch that mode. Instead it makes the game's *local wireless*
mode, which has less built-in delay, work across the internet:

- the console thinks it is on a local wireless network;
- nxmesh carries the game's packets directly between the players' consoles
  (UDP hole punching, with a relay fallback when two routers refuse);
- every packet also carries copies of the previous one to three, so a lost
  packet is usually recovered from the next one instead of causing a stutter.

**This is not rollback netcode.** Rollback needs the game to save and re-run
its own simulation several times per frame; that cannot be bolted on to SSBU
from outside on real hardware. What nxmesh gives you is the lowest-delay mode
the game ships with, on the shortest network path, with loss concealment.
Lag you feel is then mostly the real distance between the players.

**Status: untested on real hardware.** The protocol core, server and PC node
are covered by automated tests. The Switch sysmodule compiles, but I have had
no console to run it on. See [Known unknowns](#known-unknowns).

## Parts

| Path | What |
|---|---|
| `core/` | Portable C99 protocol core (client and server), no sockets, no allocation |
| `server/` | `nxmesh-server`: rooms, rendezvous and relay. One small UDP process |
| `node/` | Socket runtime around the core, shared by PC tools and the Switch |
| `sysmodule/` | Atmosphère sysmodule, a fork of [ldn_mitm](https://github.com/spacemeowx2/ldn_mitm) (GPLv2) |
| `tools/nxmesh-peer` | Fake "game" for testing a server or a network path from a PC |
| `sysmodule/nxdbg`, `tools/nxdbg` | USB debug bridge: screenshots, virtual controller, SD files and socket traces, with an MCP server so Claude can drive the console. See [tools/nxdbg](tools/nxdbg/README.md) |
| `tests/` | Deterministic network simulator tests and a real-socket end-to-end test |

## Running the server

Anyone can host it: a cheap VPS, or a home PC with UDP port 11453 forwarded.
All players must point at the same server. It only carries game traffic when
two players cannot reach each other directly.

```bash
make
```

```bash
./build/nxmesh-server --port 11453
```

### Watching who connects

The server prints one timestamped line per event, so `tail -f` on its output
is a live log:

```
2026-12-11 02:41:08.846 HELLO   new client b962d000 from 203.0.113.5:52381, lan 192.168.1.20:11452, lobby 'test' (1 client now)
2026-12-11 02:41:08.856 CREATE  room 7536d030 created by b962d000 'Ted' (203.0.113.5:52381), lobby 'test', up to 8 players
2026-12-11 02:41:09.264 JOIN    caa29001 'Alex' (198.51.100.4:49725) joined room 7536d030 as slot 1, 2 players now
2026-12-11 02:41:09.264 RELAY   caa29001 'Alex' (198.51.100.4:49725) -> slot 0 in room 7536d030 goes through this server (no direct path yet)
2026-12-11 02:41:27.771 TIMEOUT b962d000 'Ted' (203.0.113.5:52381) silent for 10 s, dropped (1 client left)
```

| Tag | Meaning |
| --- | --- |
| `NET` | First packet from an address, and what it looked like. If a friend never shows up here, their packets are not reaching the server (port forward, firewall, wrong address in their config) |
| `HELLO`, `RESUME` | A console registered, or came back from a new address |
| `REFUSED`, `VERSION`, `NOHELLO`, `BAD` | Attempts that went nowhere: server full, wrong protocol version, unknown session (normal once after a server restart), malformed packet |
| `HSHAKE`, `HSFAIL` | Secure session set up or rejected (encrypted protocol) |
| `SCAN`, `CREATE`, `JOIN`, `LEAVE`, `CLOSED` | Room activity. Scans are only logged when the result changes |
| `RELAY` | A player's traffic started going through the server because no direct path worked |
| `TIMEOUT` | A console stopped talking for 10 s and was dropped |
| `DROPPED` | How many repeated or flooding lines were held back. Noisy kinds are logged once per address per minute |
| `STATUS` | Summary of every client and room, once a minute while anyone is around (`--summary SECS`, 0 turns it off) |

The same summary is rewritten every second to `/dev/shm/nxmesh-status.txt`
(`--status FILE`, or `none`), so a second terminal can show a live table:

```bash
watch -n1 cat /dev/shm/nxmesh-status.txt
```

Each client line shows its public and LAN address, lobby, player name, room
and slot, how long ago it was last heard, and whether its traffic is going
direct or through the server relay. `unregistered` lines are addresses that
sent something in the last two minutes but never became a client.

## Installing on the Switch

1. Remove ldn_mitm if you have it: delete `atmosphere/contents/4200000000000010`
   from the SD card. nxmesh replaces it and keeps its LAN-play behaviour when
   internet mode is off.
2. Copy the contents of `sysmodule/out/sd/` to the root of the SD card.
3. Create `config/nxmesh/config.ini` on the SD card:

   ```ini
   mode = internet
   server = your.server.example:11453
   lobby = friends-only-code
   ; redundancy = auto     (auto, or 0-3 copies of earlier packets)
   ; force_relay = no      (yes: always go through the server)
   ; log = no              (yes: write sdmc:/nxmesh.log)
   ; trace = no            (yes: record the game's ldn:u and socket calls, see below)
   ```

   Players only see rooms from others using the same `lobby` text.
4. Reboot. In the game, use **local wireless** as if you were in the same room.
   For SSBU: Smash, Local Wireless. One player creates the arena, the others
   find it in the list.

Without a config file, or with `mode = lan`, it behaves like stock ldn_mitm.

## Building the sysmodule

Needs devkitA64 with libnx.

```bash
git submodule update --init --recursive
```

```bash
make -C sysmodule
```

Output is in `sysmodule/out/sd/`.

## Tests

```bash
make test
```

Runs the simulator tests (NAT types, loss, reordering, server restarts, fuzzed
packets) and an end-to-end test with real UDP sockets on loopback.

Measured in those tests, with 60 packets per second per player:

| Network | Game-visible loss, redundancy off | Redundancy auto |
|---|---|---|
| 5% random loss (simulated) | 4.5% | 0.000% |
| 3% bursty loss, Wi-Fi-like (simulated) | 5.9% | 0.11% |
| 10% bursty loss (simulated) | 13.8% | 0.03% |
| Heavy loss, real sockets | 14.8% | 0.25% |

## How it works on the console

The sysmodule sits in front of two system services for the running game:

- `ldn:u` (local wireless). Creating, scanning for and joining networks is
  answered from the nxmesh server instead of the radio. Each player gets a
  virtual address `10.13.0.x`.
- `bsd:u` (sockets). When the game sends to a `10.13.0.x` address or to
  broadcast, the packet is redirected to a local port owned by nxmesh, which
  tunnels it to the right player. Incoming packets take the reverse path, and
  the source address is rewritten so the game sees the virtual one.

## Known unknowns

These could not be checked without a console, and are the first things to look
at if it does not work:

- Whether the Switch network stack delivers UDP over `127.0.0.1` between the
  game and the sysmodule. The whole socket redirection depends on it.
- Whether the game accepts an address from `ldn:u` that differs from the real
  interface address.
- Only UDP `SendTo`/`RecvFrom`/`Bind`/`Connect`/`GetPeerName` are translated.
  Games that use `SendMMsg`/`RecvMMsg` or TCP for local play will not work yet.
- The sysmodule uses about 3.8 MB of system memory, more than stock ldn_mitm,
  because the size of a buffer the socket service requires could not be
  measured and was set generously (`PointerBufferSize` in `ldnmitm_main.cpp`).
  If the console fails to boot with it installed, that is the first suspect.
- While internet mode is configured, every game's sockets pass through the
  sysmodule, not only local wireless sessions. Set `mode = lan` to rule it out
  when another game misbehaves.
- SSBU's local wireless mode still has the game's own base input delay.
  Community mods such as
  [local-latency-slider](https://github.com/saad-script/local-latency-slider)
  change that inside the game and should combine with nxmesh, untested.

Set `log = yes`, reproduce, and look at `sdmc:/nxmesh.log`.

With `trace = yes`, the sysmodule also records every socket call the game makes
to `sdmc:/nxmesh-trace.log`, and whether nxmesh rewrote it. Each second it
writes per-peer stats (path, RTT, loss) to `sdmc:/nxmesh-stats.txt`. Between
them they answer the first and third questions above. The
[nxdbg](tools/nxdbg/README.md) USB bridge reads and analyses both, and lets an
agent run the whole loop: change the config, reboot, open local wireless,
read the results. The game's local wireless calls (`ldn:u`) and what was
answered go to `sdmc:/nxmesh-ldn.log`.

To see how a game's **real** local wireless works, set `mode = observe` with
`trace = yes`. The console then uses its own radio as if nxmesh were not
installed, while both logs record everything the game asks for and sends. See
[observe mode](tools/nxdbg/README.md#observe-mode-watch-the-real-local-wireless-path).

## Related projects

- [ldn_mitm](https://github.com/spacemeowx2/ldn_mitm) with
  [switch-lan-play](https://github.com/spacemeowx2/switch-lan-play): needs a PC
  next to each console running the tunnel.
- ryu_ldn_nx: a sysmodule with a similar goal that talks to Ryujinx-compatible
  LDN servers over TCP relays.

nxmesh differs in sending game traffic directly between consoles over UDP, with
redundancy, and needing no PC per player.

## License

GPLv2, inherited from ldn_mitm. See `sysmodule/LICENSE`.
