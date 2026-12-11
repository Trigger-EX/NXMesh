# nxdbg: USB debug bridge

nxdbg lets a PC, and an agent such as Claude Code running on it, operate a
Switch over a USB cable while nxmesh is being brought up. With it, the agent
can work through the [known unknowns](../../README.md#known-unknowns) itself:
change the config, reboot, open SSBU's local wireless mode, and read back what
the sysmodule saw.

It has two halves:

| Part | What |
|---|---|
| `sysmodule/nxdbg` | Atmosphère sysmodule (plain libnx). Serves a small request/response protocol over USB (`proto.h`). |
| `tools/nxdbg` | Python package: client library, CLI, MCP server, a fake console for testing, and a trace analyser. |

What it can do:

- **See**: screenshots of what is on screen (JPEG, game and overlays).
- **Press**: a virtual Pro Controller (`hid:dbg`). Single presses, or timed
  input scripts that the console plays back on its own timer, so USB latency
  does not change the timing.
- **Files**: list, read, write and delete files on the SD card. This covers
  `config/nxmesh/config.ini`, `nxmesh.log` and Atmosphère's crash reports.
- **nxmesh trace**: with `trace = yes`, the nxmesh sysmodule records every
  socket call the game makes that its `bsd:u` mitm sees. It also writes live
  per-peer stats (path, RTT, loss before and after redundancy). `nxmesh_trace`
  turns the trace into findings, for example "sendto to a virtual address was
  not translated", "translated sendto failed with errno N", or "UDP sockets were
  created but never used with a call we can see (SendMMsg?)".
- **ldn trace**: with `trace = yes`, every local wireless (`ldn:u`) call the
  game makes is recorded with its result and the structures that went in and
  out. `ldn_trace` decodes them, for example the local communication ID, scene
  ID, node limit, versions, security mode, advertise data and the
  `NetworkInfo` each node saw.
- **Observe mode**: `mode = observe` leaves local wireless to the console's
  real radio and records it all. See [below](#observe-mode-watch-the-real-local-wireless-path).
- **LDN monitor**: the system's own view of local wireless through `ldn:m`,
  at any time, in any mode.
- **Reboot**, then wait for the console to come back.

nxdbg does not read or write the game's memory, and it does not change anything
in the game.

## Requirements

- A console running Atmosphère.
- A USB-C data cable from the console to the PC. The console has to be in
  **handheld or tabletop mode**: a dock's USB ports cannot act as a device.
- Nothing else using the console's USB device port while nxdbg runs. DBI's MTP
  mode, Goldleaf, Tinfoil's USB install and usb-botbase all use the same port
  and the same USB ID (`057e:3000`). If one of them holds the port, nxdbg keeps
  retrying until it is released.
- Python 3.9 or newer and `pyusb` on the PC.

## Install

1. Build: `make -C sysmodule`, or download the `nxdbg-sd` artifact from CI.
2. Copy `sysmodule/out/nxdbg-sd/` to the root of the SD card. It contains
   `atmosphere/contents/42000000000000DB/`. It is a separate bundle on
   purpose: normal nxmesh installs do not need a USB debug server.
3. Reboot the console and connect the cable.
4. On the PC:

   ```bash
   pip install ./tools/nxdbg
   ```

   - **Linux**: allow non-root access with
     `sudo cp tools/nxdbg/99-nxdbg.rules /etc/udev/rules.d/`, reload udev, then
     replug the console.
   - **Windows**: libusb needs the WinUSB driver for the device. Run
     [Zadig](https://zadig.akeo.ie/), select the "Nintendo Switch" device
     (`057E 3000`), and install WinUSB. Then install the libusb DLL: either
     `pip install libusb-package`, or put `libusb-1.0.dll` next to `python.exe`.
   - **macOS**: `brew install libusb`.
5. Check the link:

   ```bash
   nxdbg info
   ```

## Let Claude drive it

Run Claude Code **on the PC the console is plugged into**. A cloud session
cannot reach your USB ports unless you attach that computer to the session.
Register the MCP server:

```bash
claude mcp add nxdbg -- python3 -m nxdbg.mcp_server
```

If you skipped `pip install` and run from the repository instead:

```bash
claude mcp add nxdbg --env PYTHONPATH=$PWD/tools/nxdbg -- python3 -m nxdbg.mcp_server
```

Claude gets these tools: `switch_info`, `screenshot`, `press_buttons`,
`input_sequence`, `release_controller`, `list_directory`, `read_file`,
`download_file`, `write_file`, `delete_file`, `nxmesh_config`, `nxmesh_status`,
`nxmesh_trace`, `ldn_trace`, `ldn_monitor` and `reboot_console`. The input
tools return a screenshot after acting, so each step shows its result.

A useful first request:

> Use nxdbg to enable nxmesh logging and tracing, reboot, open Smash → Local
> Wireless, and tell me what the trace says about the known unknowns.

Or, to learn what the real thing does first:

> Use nxdbg to set mode=observe and trace=yes, reboot, create an arena in
> Smash → Local Wireless, then summarise ldn_trace and the traffic profile
> from nxmesh_trace.

## CLI

```bash
nxdbg info                       # firmware, Atmosphère, running title
nxdbg screenshot -o now.jpg
nxdbg press A                    # also L+R, HOME, DDOWN ... (--hold, --times)
nxdbg seq 'HOME 100, wait 1500, A 100, wait 3000'
nxdbg seq @menu-script.txt
nxdbg ls sdmc:/atmosphere/crash_reports
nxdbg tail sdmc:/nxmesh.log -n 100
nxdbg config mode=internet log=yes trace=yes
nxdbg reboot
nxdbg status                     # config + live stats + log tail
nxdbg trace                      # analysed socket trace + traffic profile
nxdbg ldn                        # decoded ldn:u calls (--json for everything)
nxdbg ldn-monitor                # the system's own LDN state (ldn:m)
```

### Input scripts

Steps are separated by `,`, `;` or newlines. Each step holds its buttons and
sticks for its duration, then the next step starts. When the script ends, the
controller returns to neutral.

```
A 100            # hold A for 100 ms
wait 300         # nothing pressed for 300 ms
L+R 200          # both shoulders
ls=1:0 500       # left stick fully right for 0.5 s (X,Y in -1..1, Y up)
ZL+A ls=0:-1 80  # buttons and stick together
```

Two steps with the same buttons back to back merge into one long hold. To press
a button twice, put a `wait` between the presses. Games read input about once
every 16 ms, so hold each press for at least 50 ms.

## Observe mode: watch the real local wireless path

nxmesh imitates the console's local wireless service. To imitate it well, it
helps to see exactly what a game asks of the real one and what it gets back.
With this in `config/nxmesh/config.ini`:

```ini
mode = observe
trace = yes
```

after a reboot, the sysmodule:

- **hands `ldn:u` to the real service.** The game gets its own session with the
  console's LDN service, as without nxmesh. The sysmodule forwards each call
  unchanged and records the call, the result and the structures. The game's
  process ID is passed on with Atmosphère's mitm PID override, so the real
  service sees the game, not the sysmodule. The game's
  `CreateClientProcessMonitor` call also goes straight to the real service.
- **watches `bsd:u` for games.** Nothing is rewritten, but every socket call
  is recorded: `socket`, `bind`, `setsockopt` (broadcast, buffer sizes,
  multicast), `sendto`/`send` with the first 16 bytes of each packet, and
  `recvfrom` with the real source, the received length and its first bytes.
  `nxmesh_trace` turns that into a traffic profile: destinations, packets per
  second, sizes, broadcast, and the bytes every packet starts with.

The ldn trace is also written in `lan` and `internet` mode, so a run in
observe mode and a run through nxmesh can be compared call by call.

Notes:

- Observe mode uses the real radio, so it only finds consoles in the same room.
  One console is enough to see how a game creates a network, advertises it and
  sets up its sockets. A second console shows scanning and joining.
- Polled calls (`GetState`, `GetNetworkInfo`, ...) are recorded only when their
  answer changes.
- The log holds the game's LDN passphrase from `CreateNetwork`/`Connect`, in
  hex. It is the game's fixed key for its local sessions, not a user secret,
  but keep that in mind before sharing a log.
- The system-only calls `ScanPrivate`, `CreateNetworkPrivate` and
  `ConnectPrivate` are not forwarded. Games use the public ones.
- Recording happens in memory on the IPC threads. The bsd trace writer thread
  writes it to the SD card every 250 ms. If a burst overflows the 32-record
  ldn buffer, the log says how many records were dropped.

## Without hardware

```bash
python3 -m nxdbg fake --root ./fake-sd
```

```bash
NXDBG=tcp://127.0.0.1:7331 nxdbg info
```

The fake console speaks the same protocol over TCP. It maps `sdmc:/` to a
local folder, records input instead of acting on it, and returns a fixed
screenshot. `make test` runs it against the client and the MCP server.

## Protocol

See `sysmodule/nxdbg/source/proto.h`. Every message is a 20-byte header
followed by a payload, and the two are sent as separate bulk transfers. Each
request gets exactly one response. Requests are at most 256 KiB, so larger file
writes are sent in pieces. File reads stream up to 16 MiB.

## Status

The PC side is tested against the fake console. The `ldn:u` structure decoders
are checked against libnx's `ldn.h` offsets. The sysmodule builds with the same
devkitA64 container as CI, but has not run on a console yet. Observe mode in
particular depends on forwarding `ldn:u` the way libnx calls it. If a forwarded
call fails, its result code is in `nxdbg ldn`. If
`nxdbg info` cannot find the device, check the cable (some carry power only)
and look for another program holding the USB port. If the virtual controller
does not appear in a game, try the controller screen ("Change Grip/Order").
