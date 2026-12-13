#!/usr/bin/env python3
"""The console's always-on link to the server (the remote admin link, started
at boot, see core/include/nxm/admin.h), end to end with the real server and
nxmesh-agent standing in for the sysmodule.

Covers: the link is up without remote_admin and answers only INFO; the server
stays near idle with only such links connected (1 s tick, not 20 ms); the link
pauses when the network goes and comes back at once on the same session id
when it returns; it finds a restarted server again by itself and backs off
while the server is away.
"""
import importlib.machinery
import importlib.util
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "build", "nxmesh-server")
AGENT = os.path.join(ROOT, "build", "nxmesh-agent")
CLI = os.path.join(ROOT, "tools", "nxmesh-admin")

loader = importlib.machinery.SourceFileLoader("nxmesh_admin", CLI)
spec = importlib.util.spec_from_loader("nxmesh_admin", loader)
adm = importlib.util.module_from_spec(spec)
loader.exec_module(adm)

failures = 0
TMP = tempfile.mkdtemp(prefix="nxm-link-")
SD = os.path.join(TMP, "sd")
os.makedirs(SD)
with open(os.path.join(SD, "nxmesh.log"), "wb") as f:
    f.write(b"hello\n")
SOCK = os.path.join(TMP, "admin.sock")
KEY = os.path.join(TMP, "server.key")
NET = os.path.join(TMP, "net-up")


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


def ctx_switches(pid):
    """Times the process went to sleep and woke up again: one per poll() wakeup."""
    n = 0
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith(("voluntary_ctxt_switches", "nonvoluntary_ctxt_switches")):
                n += int(line.split()[1])
    return n


def wakeups(pid, seconds):
    a = ctx_switches(pid)
    time.sleep(seconds)
    return ctx_switches(pid) - a


PORT = free_port()
PUB = subprocess.run([SERVER, "--key", KEY, "--print-key"], capture_output=True, text=True, check=True).stdout.strip()
procs = []


def start_server():
    p = subprocess.Popen([SERVER, "--port", str(PORT), "--bind", "127.0.0.1", "--key", KEY, "--admin-socket", SOCK],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    procs.append(p)
    for _ in range(50):
        if os.path.exists(SOCK):
            break
        time.sleep(0.05)
    time.sleep(0.1)
    return p


def start_agent(name, extra=()):
    p = subprocess.Popen([AGENT, "--server", f"127.0.0.1:{PORT}", "--server-key", PUB, "--root", SD, "--name", name,
                          "--version", "test", *extra], stderr=subprocess.PIPE, text=True)
    procs.append(p)
    return p


def find(conn, name):
    for c in conn.consoles():
        if c["name"] == name:
            return c
    return None


def wait_for(conn, name, timeout, newer_than_ms=None):
    end = time.time() + timeout
    while time.time() < end:
        try:
            c = find(conn, name)
        except OSError:
            c = None
        if c and (newer_than_ms is None or c["last_ms"] < newer_than_ms):
            return c
        time.sleep(0.1)
    return None


try:
    server = start_server()

    print("idle server sleeps")
    w = wakeups(server.pid, 2.0)
    print(f"  {w} wakeups in 2 s with nobody connected")
    check(w <= 3, f"an empty server should not wake up ({w})")

    print("the link is up at boot without remote_admin, info only")
    agent = start_agent("home", ["--no-remote-admin", "--net-file", NET, "--keepalive", "1000", "--silent", "3500", "--retry-max", "4000"])
    open(NET, "w").close()
    conn = adm.Conn(SOCK)
    c = wait_for(conn, "home", 5)
    check(c is not None, "console listed")
    if c:
        check(c["flags"] & adm.F_OPS_OFF, f"listed as remote admin off ({c['flags']})")
        st, data = conn.rpc_many(c["id"], [bytes([adm.OP_INFO])])[0]
        check(st == 0 and b"remote admin: off" in data, f"info answered ({st}, {data[:80]!r})")
        path = b"nxmesh.log"
        st, _ = conn.rpc_many(c["id"], [bytes([adm.OP_READ, len(path)]) + path + bytes(8) + (512).to_bytes(2, "little")])[0]
        check(st == 3, f"reading a file is refused without remote_admin ({st})")
        st, _ = conn.rpc_many(c["id"], [bytes([adm.OP_REBOOT, 1])])[0]
        check(st == 3, f"restart is refused without remote_admin ({st})")
        check(agent.poll() is None, "the agent did not restart")

    print("server stays near idle with only console links")
    time.sleep(1.0)
    w = wakeups(server.pid, 4.0)
    print(f"  {w} wakeups in 4 s with one console link (keepalive every 1 s in this test)")
    # 1 s tick + 1 keepalive/s, a few extra for handshakes: far below the 200
    # a 20 ms tick would cost
    check(w <= 25, f"the server should tick slowly for console links only ({w})")

    print("pause without network, resume on the same session")
    before = find(conn, "home")
    os.remove(NET)
    time.sleep(2.0)
    c = find(conn, "home")
    check(c is not None and c["last_ms"] >= 1500, f"nothing sent while paused ({c and c['last_ms']} ms)")
    t0 = time.time()
    open(NET, "w").close()
    c = wait_for(conn, "home", 5, newer_than_ms=300)
    check(c is not None, "back right after the network returns")
    if c and before:
        print(f"  back in {time.time() - t0:.2f} s")
        check(time.time() - t0 < 2.0, "reconnects at once, without waiting for a timer")
        check(c["id"] == before["id"], "same session id (the server kept the console)")

    print("finds a restarted server, backs off while it is away")
    server.terminate()
    server.wait(timeout=5)
    conn = None
    # stand in for the dead server and count what arrives
    sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sink.bind(("127.0.0.1", PORT))
    sink.settimeout(0.2)
    got = 0
    end = time.time() + 12
    while time.time() < end:
        try:
            sink.recv(2048)
            got += 1
        except socket.timeout:
            pass
    sink.close()
    print(f"  {got} datagrams in 12 s while the server was away")
    check(got <= 12, f"backs off instead of hammering a dead server ({got})")
    check(got >= 1, "still tries")
    server = start_server()
    conn = adm.Conn(SOCK)
    # silent 3.5 s -> new session; retry interval was capped by --retry-max
    c = wait_for(conn, "home", 25)
    check(c is not None, "the console found the restarted server by itself")

    print("the link with remote_admin on still serves files")
    a2 = start_agent("admin", ["--keepalive", "1000"])
    c = wait_for(conn, "admin", 5)
    check(c is not None and not (c["flags"] & adm.F_OPS_OFF), "remote admin console listed with ops on")
    if c:
        path = b"nxmesh.log"
        st, data = conn.rpc_many(c["id"], [bytes([adm.OP_READ, len(path)]) + path + bytes(8) + (512).to_bytes(2, "little")])[0]
        check(st == 0 and data.endswith(b"hello\n"), f"file read ({st})")
finally:
    for p in procs:
        if p.poll() is None:
            p.terminate()
    for p in procs:
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
    shutil.rmtree(TMP, ignore_errors=True)

print("\nlink tests:", "OK" if failures == 0 else f"{failures} FAILED")
sys.exit(1 if failures else 0)
