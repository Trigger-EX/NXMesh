#!/usr/bin/env python3
"""Interop: the nxmesh session engine against real WireGuard, in both roles.

A hub in a network namespace runs wireguard-go (or kernel WireGuard with
WG_KERNEL=1). build/wg_interop then
  1. starts a handshake to the hub and exchanges UDP echoes through it;
  2. waits for the hub to start the handshake and answers its traffic.
Needs root, iproute2, wireguard-tools, wireguard-go (WIREGUARD_GO=path).
"""
import json
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "build", "wg_interop")
NS = "nxmwgi"
failures = 0


def check(cond, msg):
    global failures
    if not cond:
        failures += 1
        print("  FAIL:", msg)


def sh(*cmd, ns=False, inp=None):
    if ns:
        cmd = ("ip", "netns", "exec", NS) + cmd
    r = subprocess.run(cmd, input=inp, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {r.stderr.strip()}")
    return r.stdout.strip()


def keypair():
    priv = sh("wg", "genkey")
    return priv, sh("wg", "pubkey", inp=priv + "\n")


def teardown():
    subprocess.run(["ip", "netns", "exec", NS, "ip", "link", "del", "wg0"], capture_output=True)
    subprocess.run(["ip", "netns", "del", NS], capture_output=True)
    subprocess.run(["ip", "link", "del", "nxmw0"], capture_output=True)


ECHO = r"""
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.77.0.1", 9999))
s.settimeout(15)
try:
    while True:
        d, a = s.recvfrom(2048)
        s.sendto(d, a)
except socket.timeout:
    pass
"""

PROBE = r"""
import socket, json, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.77.0.1", 0))
s.settimeout(0.3)
got = 0
for i in range(20):
    s.sendto(b"hub%02d" % i, ("10.77.0.3", 7777))
    try:
        d, a = s.recvfrom(2048)
        if d.startswith(b"hub"):
            got += 1
    except socket.timeout:
        pass
    time.sleep(0.05)
print(json.dumps({"echoes": got}))
"""


def main():
    if os.geteuid() != 0:
        print("needs root")
        return 2
    teardown()
    sh("ip", "netns", "add", NS)
    sh("ip", "link", "add", "nxmw0", "type", "veth", "peer", "name", "nxmw1")
    sh("ip", "link", "set", "nxmw1", "netns", NS)
    sh("ip", "addr", "add", "192.168.78.1/24", "dev", "nxmw0")
    sh("ip", "link", "set", "nxmw0", "up")
    sh("ip", "addr", "add", "192.168.78.2/24", "dev", "nxmw1", ns=True)
    sh("ip", "link", "set", "nxmw1", "up", ns=True)
    sh("ip", "link", "set", "lo", "up", ns=True)
    try:
        hub_priv, hub_pub = keypair()
        if os.environ.get("WG_KERNEL") == "1":
            sh("ip", "link", "add", "wg0", "type", "wireguard", ns=True)
        else:
            sh(os.environ.get("WIREGUARD_GO") or shutil.which("wireguard-go"), "wg0", ns=True)
        with open("/tmp/nxm_wgi.key", "w") as f:
            f.write(hub_priv + "\n")
        os.chmod("/tmp/nxm_wgi.key", 0o600)
        sh("wg", "set", "wg0", "private-key", "/tmp/nxm_wgi.key", "listen-port", "51820", ns=True)
        a_priv, a_pub = keypair()
        b_priv, b_pub = keypair()
        sh("wg", "set", "wg0", "peer", a_pub, "allowed-ips", "10.77.0.2/32", ns=True)
        sh("wg", "set", "wg0", "peer", b_pub, "allowed-ips", "10.77.0.3/32", "endpoint", "192.168.78.1:51999", ns=True)
        sh("ip", "addr", "add", "10.77.0.1/24", "dev", "wg0", ns=True)
        sh("ip", "link", "set", "wg0", "up", ns=True)

        print("we initiate, the hub responds")
        echo = subprocess.Popen(["ip", "netns", "exec", NS, sys.executable, "-c", ECHO])
        time.sleep(0.3)
        r = subprocess.run([TOOL, "initiate", a_priv, hub_pub, "192.168.78.2:51820", "10.77.0.2", "10.77.0.1", "9999"],
                           capture_output=True, text=True, timeout=30)
        out = json.loads(r.stdout)
        print("  " + json.dumps(out))
        check(out["echoed"] == 20 and out["done"] >= 1 and out["bad_auth"] == 0, "initiator interop")
        echo.kill()

        print("the hub initiates, we respond")
        resp = subprocess.Popen([TOOL, "respond", b_priv, hub_pub, "192.168.78.2:51820", "10.77.0.3", "51999", "6"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(0.3)
        p = json.loads(sh(sys.executable, "-c", PROBE, ns=True))
        out = json.loads(resp.communicate(timeout=30)[0])
        print("  " + json.dumps(out), json.dumps(p))
        check(out["handshakes_resp"] >= 1 and out["served"] >= 18 and p["echoes"] >= 18, "responder interop")
        print("  hub:", sh("wg", "show", "wg0", "latest-handshakes", ns=True).replace("\n", "; "))
    finally:
        teardown()
    print("wg-interop:", "all passed" if not failures else f"{failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
