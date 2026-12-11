#!/usr/bin/env python3
"""
Radio side of the nxmesh air bridge.

nxmesh-bridge starts this helper and talks to it over stdin/stdout, one
command or report per line. The helper finds the real console's local
wireless network, keeps the bridge told about it, and joins it once per
remote player, each as its own station interface (ldn1, ldn2, ...) on the
patched RTL8812AU. The game traffic itself never passes through here: the
bridge reads and writes it on the station interfaces directly.

Bridge -> helper
    JOIN <ask> <ifname> <lcv> <name-hex> <passphrase-hex | ->
    LEAVE <ask>

Helper -> bridge
    NET key=value ...        the real network, whenever it changes
    GONE                     the real network has disappeared
    JOINED <ask> <ifname> <ip> <mac>
    FAIL <ask> <reason>
    LOST <ask> <reason>      a station was dropped by the console
    LOG <text>

Needs Python 3.12+, `pip install ldn` (0.0.22), root, the patched rtw88
driver in LDN mode (see bridge/README.md), and prod.keys from your own
console. The keys never leave this machine.
"""
from __future__ import annotations

import argparse
import contextlib
import glob
import os
import secrets
import signal
import subprocess
import sys

import trio
import ldn
from ldn import wlan
from netlink import nl80211

SSBU_LCID = 0x01006A800016E000


# ldn 0.0.22 creates every interface with the adapter's own MAC address, and
# two stations cannot share one. Give each new station interface its own.
def _random_mac() -> bytes:
    b = bytearray(secrets.token_bytes(6))
    b[0] = (b[0] & 0xFC) | 0x02  # locally administered, unicast
    return bytes(b)


_orig_create_interface = wlan.Factory._create_interface


def _create_interface(self, phyname, ifname, type, extra={}):
    if type == nl80211.NL80211_IFTYPE_STATION and nl80211.NL80211_ATTR_MAC not in extra:
        extra = dict(extra)
        extra[nl80211.NL80211_ATTR_MAC] = _random_mac()
    return _orig_create_interface(self, phyname, ifname, type, extra)


wlan.Factory._create_interface = _create_interface


def find_phy() -> str:
    """The wiphy of the RTL8812AU. Its number changes with every driver reload."""
    for path in sorted(glob.glob("/sys/class/ieee80211/*")):
        if "rtw_8812au" in os.path.realpath(os.path.join(path, "device", "driver")):
            return os.path.basename(path)
    raise SystemExit("no RTL8812AU found; did you run ldn-mode.sh?")


def clear_interfaces(phy: str) -> None:
    """Remove interfaces left on the adapter (a crashed run, NetworkManager):
    with any interface up, the adapter refuses to scan (EBUSY)."""
    for path in glob.glob(f"/sys/class/ieee80211/{phy}/device/net/*"):
        name = os.path.basename(path)
        result = subprocess.run(["iw", "dev", name, "del"], capture_output=True, text=True)
        log(f"removed leftover interface {name}" if result.returncode == 0
            else f"could not remove {name}: {result.stderr.strip()}")


def emit(*parts: object) -> None:
    sys.stdout.write(" ".join(str(p) for p in parts) + "\n")
    sys.stdout.flush()


def log(text: str) -> None:
    emit("LOG", text.replace("\n", " "))


def net_line(n: ldn.NetworkInfo) -> str:
    """One NET report. Participants go as p<i>=ip,mac,app_version,name-hex."""
    parts = [
        "NET",
        f"mac={n.address}",
        f"ch={n.channel}",
        f"lcid={n.local_communication_id:#x}",
        f"scene={n.scene_id}",
        f"ssid={n.ssid.hex()}",
        f"rand={n.server_random.hex()}",
        f"sec={n.security_mode}",
        f"policy={n.accept_policy}",
        f"max={n.max_participants}",
        f"adv={n.application_data.hex() or '-'}",
    ]
    for i, p in enumerate(n.participants):
        if p.connected:
            name = p.name.split(b"\0", 1)[0]
            parts.append(f"p{i}={p.ip_address},{p.mac_address},{p.app_version},{name.hex() or '-'}")
    return " ".join(parts)


class Air:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.keys = ldn.load_keys(args.keys)
        self.network: ldn.NetworkInfo | None = None
        self.radio = trio.Lock()  # a scan and a connect cannot share the adapter
        self.stations: dict[int, tuple[trio.Event, ldn.STANetwork | None]] = {}
        self.last_net = ""

    def report(self, n: ldn.NetworkInfo) -> None:
        self.network = n
        line = net_line(n)
        if line != self.last_net:
            self.last_net = line
            emit(line)

    async def watch(self) -> None:
        """Keep the real network's state current: by scanning while no station
        is joined, else from the advertisements the stations receive."""
        misses = 0
        while True:
            live = [sta for _, sta in self.stations.values() if sta is not None]
            if live:
                self.report(live[0].info())
                await trio.sleep(0.5)
                continue
            if self.stations:  # a join is under way
                await trio.sleep(0.2)
                continue
            channels = [self.network.channel] if self.network and misses == 0 else self.args.channels
            async with self.radio:
                try:
                    found = await ldn.scan(self.keys, ifname="ldnscan", phyname=self.args.phy,
                                           channels=channels, dwell_time=self.args.dwell)
                except Exception as e:  # a busy or vanished adapter: not a verdict on the console
                    log(f"scan failed: {e!r}")
                    await trio.sleep(self.args.interval)
                    continue
            found = [n for n in found if n.local_communication_id == self.args.lcid]
            if found:
                misses = 0
                self.report(found[0])
            else:
                misses += 1
                if self.network is not None and misses >= 3:
                    self.network = None
                    self.last_net = ""
                    emit("GONE")
            await trio.sleep(self.args.interval)

    async def station(self, ask: int, ifname: str, lcv: int, name: bytes, password: bytes) -> None:
        # LEAVE sets the event; nothing here is ever cancelled from outside,
        # because a cancelled teardown leaves the station interface behind
        # (the adapter then refuses to scan: "Device or resource busy").
        leave = trio.Event()
        self.stations[ask] = (leave, None)
        try:
            if self.network is None:
                emit("FAIL", ask, "no-network")
                return
            param = ldn.ConnectNetworkParam()
            param.ifname = ifname
            param.phyname = self.args.phy
            param.network = self.network
            param.password = password
            param.keys = self.keys
            param.name = name
            param.app_version = lcv
            async with contextlib.AsyncExitStack() as stack:
                async with self.radio:
                    try:
                        sta = await stack.enter_async_context(ldn.connect(param))
                    except Exception as e:
                        emit("FAIL", ask, type(e).__name__)
                        log(f"join {ask} failed: {e!r}")
                        return
                me = sta.participant()
                self.stations[ask] = (leave, sta)
                with contextlib.suppress(OSError):
                    with open(f"/proc/sys/net/ipv6/conf/{ifname}/disable_ipv6", "w") as f:
                        f.write("1")
                emit("JOINED", ask, ifname, me.ip_address, me.mac_address)
                async with trio.open_nursery() as nursery:
                    async def on_leave() -> None:
                        await leave.wait()
                        nursery.cancel_scope.cancel()
                    nursery.start_soon(on_leave)
                    while not leave.is_set():
                        event = await sta.next_event()
                        if isinstance(event, ldn.DisconnectEvent):
                            emit("LOST", ask, event.reason)
                            nursery.cancel_scope.cancel()
                            break
            log(f"station {ifname} left")
        finally:
            self.stations.pop(ask, None)

    async def leave_all(self) -> None:
        for leave, _ in list(self.stations.values()):
            leave.set()
        with trio.move_on_after(10):
            while self.stations:
                await trio.sleep(0.1)

    async def commands(self, nursery: trio.Nursery) -> None:
        stream = trio.lowlevel.FdStream(os.dup(sys.stdin.fileno()))
        buf = b""
        while True:
            data = await stream.receive_some(4096)
            if not data:
                return  # the bridge went away: leave everything
            buf += data
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                words = raw.decode(errors="replace").split()
                try:
                    self.command(nursery, words)
                except (ValueError, IndexError) as e:
                    log(f"bad command {words!r}: {e}")

    def command(self, nursery: trio.Nursery, words: list[str]) -> None:
        if not words:
            return
        if words[0] == "JOIN":
            ask, ifname, lcv = int(words[1]), words[2], int(words[3])
            name = b"" if words[4] == "-" else bytes.fromhex(words[4])
            password = b"" if words[5] == "-" else bytes.fromhex(words[5])
            if ask in self.stations:
                return
            nursery.start_soon(self.station, ask, ifname, lcv, name, password)
        elif words[0] == "LEAVE":
            entry = self.stations.get(int(words[1]))
            if entry:
                entry[0].set()
        else:
            log(f"unknown command {words[0]}")


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keys", required=True, help="path to prod.keys")
    ap.add_argument("--phy", default="auto", help="wiphy of the RTL8812AU (default: find it)")
    ap.add_argument("--lcid", type=lambda s: int(s, 0), default=SSBU_LCID, help="game to bridge")
    ap.add_argument("--channels", type=lambda s: [int(c) for c in s.split(",")], default=[1, 6, 11])
    ap.add_argument("--dwell", type=float, default=0.5, help="seconds per channel when scanning")
    ap.add_argument("--interval", type=float, default=1.0, help="seconds between scans")
    args = ap.parse_args()
    if args.phy == "auto":
        args.phy = find_phy()

    clear_interfaces(args.phy)
    air = Air(args)
    log(f"helper up on {args.phy}, looking for {args.lcid:#x}")
    async with trio.open_nursery() as nursery:
        nursery.start_soon(air.watch)
        await air.commands(nursery)
        await air.leave_all()  # tear the stations down before anything is cancelled
        nursery.cancel_scope.cancel()


if __name__ == "__main__":
    # Ctrl+C is for the bridge, which shuts down and then closes our input
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    trio.run(main)
