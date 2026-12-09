#!/usr/bin/env python3
"""WireGuard prototype: end-to-end test against a real WireGuard hub.

Builds a hub in a network namespace (wireguard-go, or kernel WireGuard when
WG_KERNEL=1), runs nxmesh-server inside the VPN on it, and points two or more
nxmesh-peer processes (the sysmodule's node runtime plus a fake 60 Hz game) at
it through our own WireGuard client. Then runs the same room over plain UDP to
the same hub with --force-relay, so both paths take the same route.

Needs root, iproute2, wireguard-tools, and wireguard-go on PATH (or
WIREGUARD_GO=/path). Optional: HUB_DELAY_MS adds netem delay on the hub link.
"""
import json
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "build", "nxmesh-server")
PEER = os.path.join(ROOT, "build", "nxmesh-peer")
NS = "nxmhub"
HUB_IP = "192.168.77.2"
WG_PORT = 51820
DELAY = os.environ.get("HUB_DELAY_MS")
failures = 0


def check(cond, msg):
    global failures
    if not cond:
        failures += 1
        print("  FAIL:", msg)


def sh(*cmd, ns=False, check_rc=True, inp=None):
    if ns:
        cmd = ("ip", "netns", "exec", NS) + cmd
    r = subprocess.run(cmd, input=inp, capture_output=True, text=True)
    if check_rc and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {r.stderr.strip()}")
    return r.stdout.strip()


def keypair():
    priv = sh("wg", "genkey")
    return priv, sh("wg", "pubkey", inp=priv + "\n")


def teardown():
    subprocess.run(["ip", "netns", "exec", NS, "ip", "link", "del", "wg0"], capture_output=True)
    subprocess.run(["ip", "netns", "del", NS], capture_output=True)
    subprocess.run(["ip", "link", "del", "nxmv0"], capture_output=True)


def setup(n_peers):
    teardown()
    sh("ip", "netns", "add", NS)
    sh("ip", "link", "add", "nxmv0", "type", "veth", "peer", "name", "nxmv1")
    sh("ip", "link", "set", "nxmv1", "netns", NS)
    sh("ip", "addr", "add", "192.168.77.1/24", "dev", "nxmv0")
    sh("ip", "link", "set", "nxmv0", "up")
    sh("ip", "addr", "add", f"{HUB_IP}/24", "dev", "nxmv1", ns=True)
    sh("ip", "link", "set", "nxmv1", "up", ns=True)
    sh("ip", "link", "set", "lo", "up", ns=True)
    if DELAY:
        # one-way delay on each direction of the hub's link
        sh("tc", "qdisc", "add", "dev", "nxmv0", "root", "netem", "delay", f"{DELAY}ms")
        sh("tc", "qdisc", "add", "dev", "nxmv1", "root", "netem", "delay", f"{DELAY}ms", ns=True)
    sh("sysctl", "-w", "net.ipv4.ip_forward=1", ns=True)

    hub_priv, hub_pub = keypair()
    if os.environ.get("WG_KERNEL") == "1":
        sh("ip", "link", "add", "wg0", "type", "wireguard", ns=True)
    else:
        wggo = os.environ.get("WIREGUARD_GO") or shutil.which("wireguard-go")
        if not wggo:
            raise RuntimeError("wireguard-go not found (set WIREGUARD_GO)")
        sh(wggo, "wg0", ns=True)
    key_file = "/tmp/nxm_hub.key"
    with open(key_file, "w") as f:
        f.write(hub_priv + "\n")
    os.chmod(key_file, 0o600)
    sh("wg", "set", "wg0", "private-key", key_file, "listen-port", str(WG_PORT), ns=True)
    peers = []
    for i in range(n_peers):
        priv, pub = keypair()
        addr = f"10.77.0.{2 + i}"
        sh("wg", "set", "wg0", "peer", pub, "allowed-ips", f"{addr}/32", ns=True)
        peers.append((priv, addr))
    sh("ip", "addr", "add", "10.77.0.1/24", "dev", "wg0", ns=True)
    sh("ip", "link", "set", "wg0", "up", ns=True)
    return hub_pub, peers


def run_room(name, n_peers, duration, peer_args, server_bind):
    print(name)
    server = subprocess.Popen(["ip", "netns", "exec", NS, SERVER, "--port", "11453", "--bind", server_bind],
                              stdout=subprocess.DEVNULL)
    time.sleep(0.3)
    procs = []
    try:
        for i in range(n_peers):
            cmd = [PEER, "host" if i == 0 else "join", "--lobby", "wg", "--local-ip", f"127.0.{40 + i}.1",
                   "--duration", str(duration), "--players", str(n_peers), "--name", f"p{i}", "--quiet",
                   *peer_args(i)]
            procs.append(subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
            if i == 0:
                time.sleep(0.5)
        results = []
        for p in procs:
            out, err = p.communicate(timeout=duration + 60)
            check(p.returncode == 0, f"peer exited with {p.returncode}: {err.strip()[-400:]}")
            results.append(json.loads(out) if p.returncode == 0 and out.strip() else None)
        return results
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
        server.terminate()
        server.wait()


def summarize(label, results):
    rtts, recv, sent = [], 0, 0
    for r in results:
        if not r:
            continue
        sent += r["sent"]
        for p in r["peers"]:
            rtts.append(p["rtt_ms"])
            recv += p["received"]
    line = {"label": label, "peer_rtt_ms": round(sum(rtts) / len(rtts), 2) if rtts else None,
            "delivered": recv, "sent": sent}
    wg = [r["wg"] for r in results if r and "wg" in r]
    if wg:
        tx = sum(w["tx_bytes"] for w in wg)
        pk = sum(w["tx_packets"] for w in wg)
        line["wg_handshake_ms"] = round(sum(w["handshake_ms"] for w in wg) / len(wg), 2)
        line["wg_avg_tx_datagram_bytes"] = round(tx / pk, 1) if pk else None
        line["wg_bad_auth"] = sum(w["bad_auth"] for w in wg)
    print("  " + json.dumps(line))
    return line


def main():
    if os.geteuid() != 0:
        print("needs root (network namespaces)")
        return 2
    n, duration = int(os.environ.get("PLAYERS", "3")), int(os.environ.get("DURATION", "8"))
    hub_pub, peers = setup(n)
    try:
        def wg_args(i):
            priv, addr = peers[i]
            return ["--server", "10.77.0.1:11453", "--wg-key", priv, "--wg-hub-key", hub_pub,
                    "--wg-endpoint", f"{HUB_IP}:{WG_PORT}", "--wg-address", f"{addr}/24"]

        res = run_room(f"{n} players through the WireGuard hub", n, duration, wg_args, "10.77.0.1")
        wg_line = summarize("wireguard", res)
        for r in res:
            check(r is not None, "peer produced no result")
            if not r:
                continue
            check(r["wg"]["handshakes"] >= 1, "no WireGuard handshake completed")
            check(r["wg"]["bad_auth"] == 0, "authentication failures")
            check(len(r["peers"]) == n - 1, f"saw {len(r['peers'])} peers, wanted {n - 1}")
            for p in r["peers"]:
                check(p["received"] > 0.95 * 60 * duration * 0.8, f"too little game traffic: {p['received']}")

        def plain_args(i):
            return ["--server", f"{HUB_IP}:11453", "--force-relay"]

        res = run_room(f"{n} players, plain UDP relayed by the same hub", n, duration, plain_args, "0.0.0.0")
        plain_line = summarize("plain-relay", res)
        for r in res:
            check(r is not None, "peer produced no result")
        stats = sh("wg", "show", "wg0", "transfer", ns=True)
        print("  hub transfer counters:", stats.replace("\n", "; "))
        print(json.dumps({"wireguard": wg_line, "plain": plain_line}))
    finally:
        teardown()
    print("wg-e2e:", "all passed" if not failures else f"{failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
