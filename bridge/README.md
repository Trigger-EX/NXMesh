# Air bridge: unmodded Switches in nxmesh rooms

The air bridge lets a Switch **without** the sysmodule play in an nxmesh room.
A small Linux box (tested: Raspberry Pi Zero W) sits next to the unmodded
console with a USB Wi-Fi adapter. The console hosts an ordinary local wireless
session; the bridge puts that session on nxmesh, and modded players anywhere
join it as if they were in the room.

```
 unmodded Switch  ~~ local wireless ~~  Pi + RTL8812AU  ==== internet ====  modded Switches
   (hosts)          one station per         nxmesh-bridge                   (nxmesh sysmodule)
                    remote player
```

How it works:

- The bridge creates a **bridged room** that mirrors the console's session
  (same game, session id and advertisement data), with the console as node 0.
- When a modded player joins, the server holds them and asks the bridge
  first. The bridge joins the console's network over the air in that player's
  name, using the game's passphrase the player's sysmodule sent along, and
  tells the server the address the console gave it. Only then is the player
  admitted, with that address, so every player sees the same addresses.
- Game traffic: what the console sends to a remote player's address is read
  off that player's station interface and sent over nxmesh; what a remote
  player sends to the console is written onto their station interface with
  their address as the source.

Limits:

- The console must **host**. Joining a session hosted by a modded player is
  not supported (that needs an access point mode the adapter's driver lacks).
- It links an unmodded console to **modded** players only. Two unmodded
  consoles in different homes can't be linked: the far one would need the Pi
  to pretend to be a host, which is the same missing access point mode.
- The modded players must be in `mode = internet`. A modded console in
  `observe` mode, or with ldn_mitm switched off, uses its real radio: next to
  the unmodded console it joins directly (no Pi involved), and from another
  house it finds nothing.
- One RTL8812AU carries **two** remote players (the driver patch allows two
  stations). That is the "two modded + one unmodded" room.
- The game is Super Smash Bros. Ultimate by default (`--lcid` for others).
- Fragmented datagrams from the console are not reassembled (SSBU's are small).

## What you need

- Raspberry Pi (Zero W is enough) on Ethernet or its own Wi-Fi, running
  Raspberry Pi OS.
- An RTL8812AU USB adapter (`0bda:8812`), with the patched rtw88 driver below.
- `prod.keys` dumped from **your own** console with Lockpick_RCM. It stays on
  the Pi; never share it.
- Python 3.12+ with `pip install ldn==0.0.22` (kinnay's LDN library).
- The modded players on a sysmodule build that includes bridged-room support.

## 1. Driver

The in-kernel rtw88 allows one station per adapter and does encryption in
hardware keyed by the access point's address, so two stations on one network
collide. `rtw88-dual-sta.patch` adds two module options, both off by default:
`dual_sta=1` (two stations) and `sw_crypto=1` (let mac80211 do CCMP).

```sh
sudo apt install raspberrypi-kernel-headers git build-essential
git clone https://github.com/lwfinger/rtw88 && cd rtw88
git checkout f1dd7c3
git apply /path/to/nxmesh/bridge/rtw88-dual-sta.patch
# kernels older than 6.12 need the compat shim:
make -C /lib/modules/$(uname -r)/build M=$PWD \
     KCFLAGS="-include /path/to/nxmesh/bridge/compat61.h" \
     rtw_core.ko rtw_usb.ko rtw_88xxa.ko rtw_8812a.ko rtw_8812au.ko
sudo mkdir -p /lib/modules/$(uname -r)/updates/rtw88
sudo cp rtw_*.ko /lib/modules/$(uname -r)/updates/rtw88/
sudo mkdir -p /lib/firmware/rtw88 && sudo cp firmware/rtw8812a_fw.bin /lib/firmware/rtw88/
sudo depmod -a
```

Keep `wpa_supplicant` off the station interfaces: add `denyinterfaces ldn*`
to `/etc/dhcpcd.conf`, or with NetworkManager put `unmanaged-devices=interface-name:ldn*;driver:rtw_8812au`
under `[keyfile]` in `/etc/NetworkManager/conf.d/nxmesh-ldn.conf` (`install.sh` does both).

## 2. Build

```sh
make build/nxmesh-bridge
```

## 3. Run

```sh
sudo bridge/ldn-mode.sh
sudo build/nxmesh-bridge --server <server>:11453 --lobby <lobby> \
     --keys /root/prod.keys --helper "/opt/ldn-venv/bin/python bridge/ldn_air.py"
```

The bridge finds the adapter itself (its phy number changes with every driver
reload); `--phy` overrides that. `--helper` points at a Python 3.12+ that has
`ldn` installed, if plain `python3` is older. `ldn-mode.sh` reloads the driver with both options, removes the adapter's
normal interface and firewalls the `ldn*` interfaces so the Pi itself stays
silent on the console's network. `sudo bridge/normal-mode.sh` gives you the
adapter back as an ordinary Wi-Fi adapter. Neither survives a reboot.

Then open a local wireless arena on the unmodded console. The bridge log shows
`console session found` and `bridged room open`; the modded players find the
session in their scan and join it the usual way.

## 4. Make it plug-and-play

**Ready-made image.** `sudo bridge/image/build-image.sh --server <PUBLIC server>:11453
--lobby <lobby>` (on an Ubuntu 24.04 x86-64 machine) produces a Raspberry Pi OS
Lite (32-bit) image with everything below already in it, for any Pi from the
Zero to the 5. Flash it with Raspberry Pi Imager (its OS customisation sets your
user, SSH and Wi-Fi as usual), then put `prod.keys` in the `nxmesh` folder of
the card's boot partition. At first boot the Pi moves the keys to
`/etc/nxmesh/prod.keys` (root only) and deletes them from the boot partition.
Settings stay editable from any PC in `nxmesh/bridge.conf` on that partition.

**Fresh Pi, one command.** Flash Raspberry Pi OS Lite (32-bit for a Pi Zero),
based on trixie, with Raspberry Pi Imager; turn on SSH in its settings. Boot it
on Ethernet with the adapter plugged in, copy `prod.keys` over, then:

```sh
sudo apt install -y git
git clone -b claude/project-thread-8d2mhb https://github.com/Trigger-EX/NXMesh ~/nxmesh
sudo ~/nxmesh/bridge/setup-pi.sh --server <PUBLIC server address>:11453 \
     --lobby <lobby> --keys ~/prod.keys
```

`setup-pi.sh` does steps 1 to 3 and the install below: kernel headers, the
patched driver, a venv with `ldn`, the bridge, a hardware watchdog and the boot
service. It takes 30 to 60 minutes on a Pi Zero. If it says the kernel was
updated, reboot and run the same command again.

**Pi that already has the driver:**

To hand the Pi to the unmodded player so that they only plug it into their
router and the wall, install it as a service once, while you still have a shell:

```sh
sudo bridge/install.sh --server <PUBLIC server address>:11453 --lobby <lobby> \
     --keys ~/air/prod.keys --python /opt/ldn-venv/bin/python
```

From then on it starts at every boot: it switches the adapter to LDN mode,
connects to the server, waits for the console's arena and opens the room by
itself, and restarts on any failure (adapter unplugged, network late). Use the
server's **public** address, since the Pi will be on someone else's network.
The kernel packages are put on hold, because the driver is built for the
running kernel. `install.sh` copies what it needs to `/opt/nxmesh-bridge`; run it
again after a `git pull` to update. Settings: `/etc/nxmesh/bridge.conf`.
Logs: `journalctl -u nxmesh-bridge -f`.

**Checking it without a screen.** The Pi's green ACT LED says whether the
bridge reached the server:

| LED | Meaning |
| --- | --- |
| Fast flashing for 2 s | The server just answered (after boot, or after the connection came back) |
| Three short blinks every 3 s | Connected to the server, ready for the console |
| Normal flicker (SD card activity) | Not connected: still booting, waiting for Wi-Fi or `prod.keys`, or the server is unreachable |

If the LED is lit where it should be dark (some older boot configs swap it on
the Pi Zero), add `LED_OPTS="--led-invert"` to `bridge.conf`; `LED_OPTS="--led off"`
leaves the LED alone. Over SSH, `systemctl status nxmesh-bridge` shows the same
thing as its `Status:` line (`connected to ...`, `connecting to ...` or
`lost the server ..., retrying`). On the server, `systemctl status nxmesh-server`
shows how many devices are online, and the log gets a
`client ... connected from <address>` line for each one that comes online.

## Troubleshooting

**No SSH.** Images from 2026-12-15 on turn SSH on themselves and make missing
host keys at every start. On an older image, at the Pi's own screen run
`sudo ssh-keygen -A && sudo systemctl enable --now ssh`, then
`systemctl status ssh`. From the PC use `ssh <user>@<hostname>.local` (or the
address from `hostname -I`); a plain hostname without `.local` usually
doesn't resolve.

**Reading the state without SSH.** The image writes `nxmesh/status.txt` on the
boot partition 2 minutes after boot and every 10 minutes: addresses, whether
the internet answers, SSH, the bridge log, the adapter and its driver options.
Unplug the Pi, put the card in a PC and open the file. The full log is kept on
the card too (`journalctl -b -1 -u nxmesh-bridge` shows the boot before).

**Which step failed.** The bridge log (`journalctl -u nxmesh-bridge`, or
status.txt) goes through these lines in order; the first one missing is
where it stops:

| Line | If it never appears |
| --- | --- |
| `server: online` | The Pi can't reach the server: wrong address in `bridge.conf`, the server is down, or its port forward is missing. |
| `console session found on channel N` | The adapter doesn't see the console's arena: the console isn't hosting a local wireless arena, it's out of the adapter's range, or the driver isn't in two-station mode (`dual_sta`/`sw_crypto` in status.txt). |
| `bridged room open` | The server refused the room (`request C failed`), for example a server built before bridged rooms existed. |
| `join <name> into slot N` | The modded player never asked to join: they're not in internet mode, use another lobby or server, or don't see the room. |
| `station ldnN joined the console as ...` | The console refused the Pi's station. |
| `stats: ... mesh->air` above 0 | The modded player's game sends nothing back. |

## Files

- `nxmesh-bridge.c`: the daemon (nxmesh client as the room's host, raw data path).
- `air_frame.c`: Ethernet/IPv4/UDP frames (tested in `tests/air_test.c`).
- `ldn_air.py`: radio helper: scans for the console and joins it once per
  remote player; the daemon starts it.
- `ldn-mode.sh`, `normal-mode.sh`: adapter mode switch.
- `setup-pi.sh`: fresh Raspberry Pi OS to working bridge, in one command.
- `install.sh`, `nxmesh-bridge.service`: run as a boot service.
- `rtw88-dual-sta.patch`, `compat61.h`: driver patch and build shim.

`tests/bridge_test.py` runs the whole control path on loopback with a
pretend radio (`tests/fake_air.py`), no Wi-Fi needed.
