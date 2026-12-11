#!/usr/bin/env python3
"""End-to-end test over real UDP sockets on loopback.

Starts the real server binary and several nxmesh-peer processes (each one is the
sysmodule's node runtime plus a fake 60 Hz game) and checks what the "games"
actually received.
"""
import json
import shutil
import os
import socket
import subprocess
import struct
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "build", "nxmesh-server")
PEER = os.path.join(ROOT, "build", "nxmesh-peer")
failures = 0
KEYDIR = tempfile.mkdtemp(prefix="nxm-e2e-")
KEY = os.path.join(KEYDIR, "server.key")
SERVER_PUB = None


def server_pub():
    global SERVER_PUB
    if SERVER_PUB is None:
        # the first call creates the key file; every server in the run reuses it
        SERVER_PUB = subprocess.run([SERVER, "--key", KEY, "--print-key"], capture_output=True, text=True,
                                    check=True).stdout.strip()
    return SERVER_PUB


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


def run_room(name, n_peers, duration, extra=(), lobby="e2e", key=None):
    print(name)
    port = free_port()
    server = subprocess.Popen([SERVER, "--port", str(port), "--bind", "127.0.0.1", "--key", KEY], stdout=subprocess.DEVNULL)
    time.sleep(0.2)
    procs = []
    try:
        for i in range(n_peers):
            cmd = [PEER, "--server", f"127.0.0.1:{port}", "--server-key", key or server_pub(),
                   "host" if i == 0 else "join", "--lobby", lobby,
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
    res_off = run_room("2 players, heavy loss, redundancy off", 2, 20, ["--drop", "80", "--redundancy", "0"])
    res_on = run_room("2 players, heavy loss, redundancy auto", 2, 20, ["--drop", "80"])
    def delivered(res):
        got = sum(p["received"] for r in res if r for p in r["peers"])
        sent = sum(r["sent"] for r in res if r)
        return got / max(sent, 1)
    off, on = delivered(res_off), delivered(res_on)
    print(f"  delivered to the game: {off * 100:.1f}% without redundancy, {on * 100:.2f}% with")
    check(off < 0.92, f"baseline is lossy ({off:.3f})")
    check(on > 0.98, f"redundancy recovers nearly everything ({on:.4f})")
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

    # 4. security: a wrong server key gets nowhere; an old plaintext client is told to update
    print("wrong server key, old client")
    port = free_port()
    server = subprocess.Popen([SERVER, "--port", str(port), "--bind", "127.0.0.1", "--key", KEY], stdout=subprocess.DEVNULL)
    try:
        time.sleep(0.2)
        wrong = subprocess.run(["wg", "genkey"], capture_output=True, text=True).stdout.strip() if shutil.which("wg") else None
        if not wrong:
            wrong = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
        r = subprocess.run([PEER, "--server", f"127.0.0.1:{port}", "--server-key", wrong, "host", "--quiet",
                            "--duration", "1"], capture_output=True, text=True, timeout=30)
        check(r.returncode != 0 and "could not reach the server" in r.stderr, f"wrong key must fail: {r.stderr[-200:]}")
        # a protocol v1 HELLO in the clear: magic, version 1, type HELLO, padded to 56 bytes
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        s.sendto(b"NX" + bytes([1, 1]) + struct.pack("<I", 0) + bytes(48), ("127.0.0.1", port))
        try:
            d, _ = s.recvfrom(2048)
            check(d[:4] == b"NX" + bytes([2, 14]) and d[8] == 9, f"old client gets ERR version, got {d!r}")
            check(len(d) < 56, "answer smaller than the request")
        except socket.timeout:
            check(False, "old client got no answer")
        # junk and replays are ignored, the server stays up
        for i in range(200):
            s.sendto(os.urandom(i % 180), ("127.0.0.1", port))
        check(server.poll() is None, "server survived junk")
    finally:
        server.terminate()
        server.wait()
    shutil.rmtree(KEYDIR, ignore_errors=True)

    print("e2e: %s" % ("FAILED (%d)" % failures if failures else "all passed"))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
