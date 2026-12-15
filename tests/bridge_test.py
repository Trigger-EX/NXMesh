#!/usr/bin/env python3
"""Air bridge control plane over real UDP on loopback.

Runs the server, nxmesh-bridge with a pretend radio (tests/fake_air.py, no
Wi-Fi needed) and nxmesh-peer as a modded player, and checks that the player
finds the console's session, is admitted only after the bridge joined the
console in its name, with its passphrase, and gets the console's addresses.
"""
import json
import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "build", "nxmesh-server")
PEER = os.path.join(ROOT, "build", "nxmesh-peer")
BRIDGE = os.path.join(ROOT, "build", "nxmesh-bridge")
FAKE_AIR = os.path.join(ROOT, "tests", "fake_air.py")
failures = 0


def check(cond, msg):
    global failures
    if not cond:
        failures += 1
        print("  FAIL:", msg)


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def peer(port, name, *extra, duration=2):
    return subprocess.run(
        [PEER, "--server", f"127.0.0.1:{port}", "join", "--lobby", "air", "--name", name, "--local-ip", "127.0.20.1",
         "--duration", str(duration), "--players", "2", "--quiet", *extra],
        capture_output=True, text=True, timeout=60)


def main():
    print("air bridge: modded player joins an unmodded console's session")
    port = free_port()
    server = subprocess.Popen([SERVER, "--port", str(port), "--bind", "127.0.0.1"], stdout=subprocess.DEVNULL)
    time.sleep(0.2)
    env = dict(os.environ, NXM_BRIDGE_FAKE_AIR="1")
    bridge = subprocess.Popen(
        [BRIDGE, "--server", f"127.0.0.1:{port}", "--lobby", "air", "--keys", "/nonexistent", "--phy", "phy9",
         "--max-stations", "1", "--helper", f"{sys.executable} {FAKE_AIR}"],
        stderr=subprocess.PIPE, text=True, env=env)
    try:
        time.sleep(1.0)
        r = peer(port, "alice", "--pass", "session_simple key")
        check(r.returncode == 0, f"peer joined (exit {r.returncode}: {r.stderr.strip()[-300:]})")
        res = json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else {}
        check(res.get("slot") == 1, f"player in slot 1: {res}")
        check(res.get("ip") == "169.254.85.3", f"player has the address the console gave it: {res.get('ip')}")

        # the station is given back once alice has left the room
        time.sleep(3.5)

        # one station only: a second player at the same time is turned away
        first = subprocess.Popen(
            [PEER, "--server", f"127.0.0.1:{port}", "join", "--lobby", "air", "--name", "bob", "--local-ip",
             "127.0.21.1", "--duration", "4", "--players", "2", "--quiet"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(1.5)
        r2 = peer(port, "carol", duration=1)
        check(r2.returncode != 0 and "join failed" in r2.stderr, f"second player refused: {r2.stderr.strip()[-200:]}")
        out, _ = first.communicate(timeout=60)
        check(first.returncode == 0, "bob (no passphrase) joined once alice left")
        check(json.loads(out or "{}").get("ip") == "169.254.85.4", "bob got the next address")
    finally:
        bridge.terminate()
        try:
            _, log = bridge.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            bridge.kill()
            _, log = bridge.communicate()
        server.terminate()
    pw = "session_simple key\0".encode().hex()
    check(f"name=alice pass={pw}" in log, "bridge handed alice's name and passphrase to the radio")
    check("name=bob pass=-" in log, "a player without a passphrase joins with none")
    check("bridged room open" in log, "bridged room created")
    check("player left the room" in log, "station released after the player left")
    check("no free station" in log, "full adapter reported")
    if failures:
        print(log[-3000:])
    print("bridge:", "all passed" if not failures else f"FAILED ({failures})")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
