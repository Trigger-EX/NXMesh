#!/usr/bin/env python3
"""End-to-end test over real UDP sockets on loopback.

Starts the real server binary and several nxmesh-peer processes (each one is the
sysmodule's node runtime plus a fake 60 Hz game) and checks what the "games"
actually received.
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


def run_room(name, n_peers, duration, extra=(), lobby="e2e"):
    print(name)
    port = free_port()
    server = subprocess.Popen([SERVER, "--port", str(port), "--bind", "127.0.0.1"], stdout=subprocess.DEVNULL)
    time.sleep(0.2)
    procs = []
    try:
        for i in range(n_peers):
            cmd = [PEER, "--server", f"127.0.0.1:{port}", "host" if i == 0 else "join", "--lobby", lobby,
                   "--local-ip", f"127.0.{10 + i}.1", "--duration", str(duration), "--players", str(n_peers),
                   "--name", f"p{i}", "--quiet", *extra]
            procs.append(subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
            if i == 0:
                time.sleep(0.3)
        results = []
        for p in procs:
            out, err = p.communicate(timeout=duration + 40)
            check(p.returncode == 0, f"peer exited with {p.returncode}: {err.strip()[-300:]}")
            results.append(json.loads(out) if p.returncode == 0 and out.strip() else None)
        return results
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
        server.terminate()
        server.wait()


def main():
    for binary in (SERVER, PEER):
        if not os.path.exists(binary):
            sys.exit(f"missing {binary}: run `make` first")

    # 1. three players, clean network: everything arrives, directly, in order
    res = run_room("3 players, clean loopback", 3, 4)
    for r in res:
        if not r:
            continue
        check(len(r["peers"]) == 2, f"slot {r['slot']} sees 2 peers")
        check(r["foreign"] == 0 and r["bad_port"] == 0, f"addresses translated correctly: {r}")
        for p in r["peers"]:
            check(p["path"] == "direct", f"{r['slot']}<-{p['slot']} path {p['path']}")
            check(p["received"] >= r["sent"] - 3, f"{r['slot']}<-{p['slot']} got {p['received']}/{r['sent']}")
            check(p["misordered"] == 0, "in order")
            check(p["rtt_ms"] < 20, f"loopback rtt {p['rtt_ms']} ms")

    # 2. 8% loss each way on every tunnel socket (so ~15% per path)
    res_off = run_room("2 players, heavy loss, redundancy off", 2, 10, ["--drop", "80", "--redundancy", "0"])
    res_on = run_room("2 players, heavy loss, redundancy auto", 2, 10, ["--drop", "80"])
    def delivered(res):
        got = sum(p["received"] for r in res if r for p in r["peers"])
        sent = sum(r["sent"] for r in res if r)
        return got / max(sent, 1)
    off, on = delivered(res_off), delivered(res_on)
    print(f"  delivered to the game: {off * 100:.1f}% without redundancy, {on * 100:.2f}% with")
    check(off < 0.92, f"baseline is lossy ({off:.3f})")
    check(on > 0.99, f"redundancy recovers nearly everything ({on:.4f})")
    for r in res_on:
        if r:
            for p in r["peers"]:
                check(p["misordered"] == 0, "recovered datagrams stay in order")
                check(p["recovered"] > 20, f"recovered counter moved ({p['recovered']})")
                check(p["redundancy"] >= 2, f"redundancy adapted upward ({p['redundancy']})")

    # 3. no direct path allowed: the server relays
    res = run_room("2 players, relay only", 2, 4, ["--force-relay"])
    for r in res:
        if not r:
            continue
        for p in r["peers"]:
            check(p["path"] == "relay", f"path {p['path']}")
            check(p["received"] >= r["sent"] - 3, f"relay delivered {p['received']}/{r['sent']}")
            check(p["relayed"] >= r["sent"] - 30, f"data went through the relay ({p['relayed']}/{r['sent']})")

    print("e2e: %s" % ("FAILED (%d)" % failures if failures else "all passed"))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
