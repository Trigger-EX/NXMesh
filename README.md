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
- everything is encrypted with WireGuard's protocol: the link to the server,
  and each pair of players end to end, even when the server relays. See
  [docs/security.md](docs/security.md).

**This is not rollback netcode.** Rollback needs the game to save and re-run
its own simulation several times per frame; that cannot be bolted on to SSBU
from outside on real hardware. What nxmesh gives you is the lowest-delay mode
the game ships with, on the shortest network path, with loss concealment.
Lag you feel is then mostly the real distance between the players.

**Status: works on real hardware.** Two Switches in different homes have played
SSBU matches through it (firmware 21.2.0, Atmosphère 1.12.1), with
a Raspberry Pi as the server. Measured in that session: about 44 ms round trip
between the consoles, 0.1 to 0.5% packet loss before redundancy. See
[Tested on hardware](#tested-on-hardware) for what has and has not been checked.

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

Anyone can host it: a cheap VPS, or a Raspberry Pi or PC at home. All players
must point at the same server. It carries game traffic only when two players
cannot reach each other directly, which with home routers is often.

```bash
make
```

```bash
./build/nxmesh-server --port 11453 --verbose
```

To keep it running across reboots, use the systemd unit in
[`server/nxmesh-server.service`](server/nxmesh-server.service) (edit the user
and paths in it first):

```bash
sudo cp server/nxmesh-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now nxmesh-server
```

**Hosting at home:** forward **UDP** port 11453 on your router to the server
(TCP is not used), and give the server a fixed LAN address. Prefer a wired
connection for it. Players outside your home use your public IP; see the next
section for what consoles inside your home use.

To update:

```bash
git pull --ff-only && make && sudo systemctl restart nxmesh-server
```

On first start the server creates `server.key` next to itself and prints its
public key:

```
server_key = 3sBjm1NH2vUazUv/J+Eme0J4NEaDWdxwF2vvYECBJjo=   (players put this line in config/nxmesh/config.ini)
```

Give that line to every player, once. It stays the same across restarts as
long as `server.key` is kept. Keep `server.key` private: anyone who has it can
pose as your server. `--key FILE` picks another location, and `--print-key`
prints just the public key and exits. The file uses WireGuard's format (`wg genkey`
output works, and `wg pubkey < server.key` gives the same public key).

## Installing on the Switch

Needs **Atmosphère 1.12 or newer** (any firmware it supports). On older
Atmosphère the sysmodule does not start, and the game falls back to the real
radio: entering local wireless then drops the console off Wi-Fi. Updating
Atmosphère does not require a firmware update.

1. Remove ldn_mitm if you have it: delete `atmosphere/contents/4200000000000010`
   from the SD card. nxmesh replaces it and keeps its LAN-play behaviour when
   internet mode is off.
2. Copy the package to the root of the SD card. A release package
   (`nxmesh-vX.7z`) holds `atmosphere/contents/4200000000000010/` and a
   commented `config/nxmesh/config.ini`. From a build, copy `sysmodule/out/sd/`.
3. Edit `config/nxmesh/config.ini`:

   ```ini
   mode = internet
   server = 203.0.113.7:11453
   server_key = 3sBjm1NH2vUazUv/J+Eme0J4NEaDWdxwF2vvYECBJjo=
   lobby = friends-only-code
   log = no
   trace = yes
   ; redundancy = auto     (auto, or 0-3 copies of earlier packets)
   ; force_relay = no      (yes: always go through the server)
   ```

   - `server`: players outside the server's home use its **public** IP or
     hostname. A console on the **same home network** as the server must use
     the server's **LAN** address (e.g. `192.168.10.11:11453`): most home
     routers do not loop traffic for their own public IP back inside, and the
     game then shows "A communication error has occurred" on Create Arena.
   - `server_key`: the line the server printed. Consoles make their own keys
     at every boot, so there is nothing else to set up or register.
   - `lobby`: players only see rooms from others with exactly the same text
     (case-sensitive).
   - `log = yes` writes about 100 lines a second to `sdmc:/nxmesh.log`; keep it
     off unless debugging. `trace = yes` is cheap and records the per-peer
     stats below.
4. Reboot (the config is read at boot). In the game, use **local wireless** as
   if you were in the same room. For SSBU: Smash, Local Wireless. One player
   creates the arena, the others find it in the list.

Without a config file, or with `mode = lan`, it behaves like stock ldn_mitm.

## Building the sysmodule

Needs devkitA64 with libnx.

```bash
git submodule update --init --recursive
```

```bash
make -C sysmodule
```

Output is in `sysmodule/out/sd/`. The build first applies the fixes in
`sysmodule/patches/` to the Atmosphere-libs submodule. With a newer GCC than
Atmosphere-libs expects, its `-Werror` can trip on new warnings in code we do
not own; build with the devkitPro version it targets, or drop `-Werror` from
`Atmosphere-libs/config/templates/stratosphere.mk` locally.

## Tests

```bash
make test
```

Runs the encryption engine tests, the simulator tests (NAT types, loss,
reordering, server restarts, fuzzed packets, eavesdropping, impersonation and
replay) and an end-to-end test with real UDP sockets on loopback.

`make test-wg-interop` (needs root and `wireguard-go`) checks the encryption
engine against the official WireGuard implementation, in both roles.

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

## Tested on hardware

Checked on real consoles (firmware 21.2.0, Atmosphère 1.12.1, SSBU):

- The socket redirection over `127.0.0.1` between the game and the sysmodule
  works, and SSBU accepts the virtual `10.13.0.x` addresses.
- Creating, finding and joining arenas, and full matches, between two homes,
  through the relay; also against a PC running `tools/nxmesh-peer`.
- Changing Wi-Fi or losing the server while the game is open gives the game an
  ordinary disconnect. (Earlier builds froze the console here.)
- After a "communication error", re-entering local wireless works. (Earlier
  builds made SSBU crash with 2001-0106 there.)
- Game datagrams over 1100 bytes are sent as two halves: one player's router
  corrupted the UDP checksum of every packet near 1500 bytes, which made his
  lobby impossible to join.

Lag is then mostly the real path between the players: in the test above, 40 of
the 44 ms round trip was the remote player's connection, with his Wi-Fi adding
20 ms swings. Wired connections help more than anything in nxmesh can.

## Known unknowns

Still unchecked:

- Only UDP `SendTo`/`RecvFrom`/`Bind`/`Connect`/`GetPeerName` are translated.
  Games that use `SendMMsg`/`RecvMMsg` or TCP for local play will not work yet.
- The sysmodule uses about 3.8 MB of system memory, more than stock ldn_mitm,
  because the size of a buffer the socket service requires could not be
  measured and was set generously (`PointerBufferSize` in `ldnmitm_main.cpp`).
  It boots fine on the console above.
- Direct (hole-punched) paths between two real homes: the test session went
  through the relay. On the same LAN the relay costs only a few ms.
- Games other than SSBU.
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
them they show what the game does and how each peer path performs. The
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
