# nxmesh security

Every nxmesh packet is encrypted and authenticated with WireGuard's protocol,
Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s, implemented in `core/src/noise.c` on
top of the same primitives WireGuard uses (`core/crypto/`). The engine speaks
real WireGuard on the wire: `make test-wg-interop` runs it against the official
`wireguard-go` in both roles.

## Keys

| Key | Who makes it | Lifetime | Shared how |
|---|---|---|---|
| Server key | `nxmesh-server`, first start | Until `server.key` is deleted | The host gives players the public half once (`server_key = ...`) |
| Console key | Each console | One boot | Sent to the server inside the encrypted handshake |
| Session keys | Both ends of each handshake | 2 minutes at most | Derived, never sent |

No password or pre-shared key is used (WireGuard's optional PSK slot is all
zeros, as in a WireGuard config without `PresharedKey`).

## Two layers

1. **Console to server.** Each console runs a WireGuard session with the
   server. Room control (lobby, scan, create, join, room state) travels inside
   it. A console that has the wrong `server_key` cannot even get the server to
   answer: its handshakes fail the `mac1` check and are dropped before any
   expensive work or any state is kept.
2. **Console to console.** Each pair of players in a room runs its own
   WireGuard session, end to end. The server tells room members each other's
   public keys (`NXM_T_KEYS`), inside layer 1. Game packets are encrypted with
   these sessions whether they go direct or through the relay. A relayed packet
   is a layer 2 packet wrapped in a layer 1 packet, so the server can route it
   but cannot read or change it.

## What WireGuard measures are kept

All of them, with WireGuard's constants:

- Handshake: Noise IK with identity hiding, ephemeral X25519 keys, TAI64N
  timestamps (rounded to 2^24 ns) so replayed initiations are refused, and at
  most one accepted initiation per peer every 20 ms (50 per second).
- `mac1` on every handshake message (keyed by the receiver's public key), and
  `mac2` with XChaCha20-Poly1305 encrypted cookies when the receiver is under
  load (more than 64 handshake messages a second), plus a per-IP token bucket
  (20 a second, burst 5) while under load.
- Transport: ChaCha20-Poly1305 with 64-bit counters, a 2048-packet sliding
  replay window, plaintext padded to a multiple of 16 bytes.
- Key rotation: a new handshake after 120 s or 2^60 messages, keys refused
  after 180 s or 2^64 - 2^13 - 1 messages, all key material wiped after 540 s
  without a new handshake.
- Retries: a handshake is resent after 5 s plus up to 333 ms of jitter, and
  given up after 90 s; a passive keepalive after 10 s of receiving without
  sending; a new handshake if 15 s pass after sending with no answer.
- The responder only starts using a new session once the initiator has sent on
  it (key confirmation), and keeps the previous session until then.
- Key material is wiped with a non-elidable zero fill.

## Deviations from WireGuard

None of these weaken the cryptography. They are about getting a session up on
networks WireGuard does not have to deal with.

- **Both sides start at once.** Two consoles that learn about each other at the
  same moment both send an initiation. WireGuard would let both complete and
  then settle; here the console with the lower public key keeps its own
  initiation and the other answers it, and a responder does not start a
  competing initiation for 5 s after answering one. If the lower key's
  initiation goes unanswered for 250 ms after it saw the other side start (it
  was lost, or arrived before the other side knew its key), it sends a fresh
  one instead of waiting WireGuard's 5 s, at most once a second. Every
  handshake is still fully authenticated.
- **Handshakes go over every path.** Before a session exists nobody knows
  which path works, so initiations and responses are sent to each candidate
  address and through the relay. The receiver takes the first copy; the
  others are refused as replays (initiations) or arrive after the handshake
  state is gone (responses).
- **A 2-byte length inside the encrypted payload.** WireGuard reads the length
  from the IP header it carries. nxmesh carries its own packets, so the real
  length comes first, then the data, then padding.
- **Data is tied to its session.** A console only accepts game data whose
  claimed sender slot matches the session it arrived on, so a room member
  cannot pose as another player.
- **One plaintext message.** A protocol v1 console that says hello in the clear
  gets one plaintext "version too old" error back, so the player sees a clear
  message instead of a timeout. It is 9 bytes, sent only in answer to
  a 56-byte or longer hello, so it cannot be used to amplify traffic.

## What an attacker can and cannot do

Checked by `t_security` in `tests/sim_test.c`, `tests/noise_test.c` and the
security section of `tests/e2e_test.py`.

| Attacker | Can | Cannot |
|---|---|---|
| Someone on the path (Wi-Fi, ISP) | See packet sizes, timing and IP addresses | Read or change game data or room control, replay packets, pose as the server or a player |
| Someone with the wrong or no `server_key` | Nothing beyond sending junk | Get online, make the server keep state, see rooms |
| A player in your room | See your IP address on a direct path (true of any peer-to-peer game) | Pose as another player, read traffic between two other players |
| The server operator | See who is in which room, IP addresses, which player sends to which, sizes and timing | Read or change relayed game data, *unless* they actively hand out fake keys (below) |

**The server is trusted for identity.** Consoles learn each other's keys from
the server, because console keys change every boot and players never exchange
them. A malicious server operator could therefore hand out keys of its own and
sit in the middle of a room. This is the cost of having nothing to set up but
one `server_key` line. Only use a server run by someone you trust with that,
which for a friends' server is the host.

Losing `server.key` to someone else has the same effect: they can pose as the
server. Players notice nothing until the host makes a new key and gives out
the new `server_key` line.

## Cost

Measured with `make -C sysmodule` (devkitA64), against main before this change:

| | Before | After | Change |
|---|---|---|---|
| Sysmodule code (`.text`) | 330,358 B | 355,510 B | +25.2 KB |
| Sysmodule static memory (`.bss`) | 3,534,880 B | 3,588,208 B | +53.3 KB |

The static memory is mostly the session table (a WireGuard peer for the server
and each of 8 room slots, about 1.5 KB each) and a 16-packet queue for data
sent while a handshake is in flight. Encrypting a packet costs about a
microsecond on a PC; the Switch's CPU is slower, but at 60 packets a second
per player this stays far below a millisecond per frame.

The one thing a player can notice: if a handshake packet is lost, WireGuard
waits 5 s before trying again, so on a lossy connection getting online can
occasionally take 5 s longer. Room sessions are less affected because their
handshakes go over every path at once.
