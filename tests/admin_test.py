#!/usr/bin/env python3
"""Remote admin end to end: the real server, its admin socket, tools/nxmesh-admin
and nxmesh-agent (the sysmodule's admin core with a folder for an SD card).

Covers pulling logs over a lossy link, the path rules, staged installs with
hash checks, restarting into the new version, manual and automatic rollback,
and an install cut off by a power loss.
"""
import hashlib
import importlib.machinery
import importlib.util
import io
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "build", "nxmesh-server")
AGENT = os.path.join(ROOT, "build", "nxmesh-agent")
CLI = os.path.join(ROOT, "tools", "nxmesh-admin")

loader = importlib.machinery.SourceFileLoader("nxmesh_admin", CLI)
spec = importlib.util.spec_from_loader("nxmesh_admin", loader)
adm = importlib.util.module_from_spec(spec)
loader.exec_module(adm)

failures = 0
TMP = tempfile.mkdtemp(prefix="nxm-admin-")
SD = os.path.join(TMP, "sd")
SOCK = os.path.join(TMP, "admin.sock")
KEY = os.path.join(TMP, "server.key")
NSP = "atmosphere/contents/4200000000000010/exefs.nsp"
OVL = "switch/.overlays/ldnmitm_config.ovl"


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


def sd(path):
    return os.path.join(SD, path)


def write(path, data):
    os.makedirs(os.path.dirname(sd(path)), exist_ok=True)
    with open(sd(path), "wb") as f:
        f.write(data)


def read(path):
    with open(sd(path), "rb") as f:
        return f.read()


def journal():
    try:
        return open(sd("config/nxmesh/update/journal.txt")).read()
    except FileNotFoundError:
        return ""


PORT = free_port()
PUB = subprocess.run([SERVER, "--key", KEY, "--print-key"], capture_output=True, text=True, check=True).stdout.strip()
server = subprocess.Popen([SERVER, "--port", str(PORT), "--bind", "127.0.0.1", "--key", KEY, "--admin-socket", SOCK],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
agents = []


def start_agent(version, extra=(), key=None, name="alex"):
    p = subprocess.Popen([AGENT, "--server", f"127.0.0.1:{PORT}", "--server-key", key or PUB, "--root", SD,
                          "--name", name, "--version", version, *extra], stderr=subprocess.PIPE, text=True)
    agents.append(p)
    return p


def agent_once(extra):
    """One start that never reaches the server: returns its exit status."""
    return subprocess.run([AGENT, "--server", f"127.0.0.1:{PORT}", "--server-key", PUB, "--root", SD, *extra],
                          capture_output=True, text=True).returncode


def wait_console(conn, version, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        for c in conn.consoles():
            if c["version"] == version and c["last_ms"] < 1500:
                return c
        time.sleep(0.1)
    return None


def raw(conn, cid, body):
    return conn.rpc_many(cid, [body])[0]


def make_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    path = os.path.join(TMP, f"pkg-{time.time_ns()}.zip")
    with open(path, "wb") as f:
        f.write(buf.getvalue())
    return path


try:
    time.sleep(0.2)
    old_nsp = os.urandom(200_000)
    write(NSP, old_nsp)
    write(OVL, b"old overlay")
    log = os.urandom(700_000)
    write("nxmesh.log", log)
    write("atmosphere/crash_reports/1700000000_0100000000001000.log", b"crash")
    write("switch/prod.keys", b"secret")
    write("prod.keys", b"secret")

    print("admin link and listing")
    conn = adm.Conn(SOCK)
    # 10% loss each way: every transfer below has to survive retransmits
    a1 = start_agent("v1", ["--drop", "100"])
    c = wait_console(conn, "v1")
    check(c is not None, "the agent's admin link shows up in the list")
    stranger = start_agent("x", key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", name="stranger")
    time.sleep(1.5)
    check(all(x["name"] != "stranger" for x in conn.consoles()), "a console with the wrong server key never gets listed")
    stranger.kill()
    cid = c["id"]
    names = {n for n, _, _ in adm.listdir(conn, cid, "")}
    check({"nxmesh.log", "atmosphere", "switch"} <= names, f"root listing: {names}")

    print("download over a lossy link")
    out = os.path.join(TMP, "dl", "nxmesh.log")
    t0 = time.time()
    adm.download(conn, cid, "nxmesh.log", out, quiet=True)
    check(open(out, "rb").read() == log, "downloaded log is byte-identical")
    print(f"  700 KB with 10% loss each way in {time.time() - t0:.1f} s")

    print("path rules")
    st, _ = raw(conn, cid, bytes([adm.OP_READ]) + adm.pstr("switch/prod.keys") + struct.pack("<QH", 0, 100))
    check(st == 3, f"reading outside nxmesh's folders is refused ({st})")
    st, _ = raw(conn, cid, bytes([adm.OP_READ]) + adm.pstr("prod.keys") + struct.pack("<QH", 0, 100))
    check(st == 3, f"a non-nxmesh file at the root is refused ({st})")
    st, _ = raw(conn, cid, bytes([adm.OP_READ]) + adm.pstr("config/nxmesh/../../prod.keys") + struct.pack("<QH", 0, 9))
    check(st == 4, f"'..' is refused ({st})")
    st, _ = raw(conn, cid, bytes([adm.OP_PUT_BEGIN]) + adm.pstr("atmosphere/package3"))
    check(st == 3, f"staging a file outside nxmesh's folders is refused ({st})")
    st, _ = raw(conn, cid, bytes([adm.OP_PUT_BEGIN]) + adm.pstr("config/nxmesh/update/journal.txt"))
    check(st == 3, f"the update folder itself cannot be written ({st})")
    st, _ = raw(conn, cid, bytes([adm.OP_DELETE]) + adm.pstr("switch/prod.keys"))
    check(st == 3 and os.path.exists(sd("switch/prod.keys")), f"deleting other files is refused ({st})")

    print("a corrupted upload installs nothing")
    adm.conn = conn
    st, _ = raw(conn, cid, bytes([adm.OP_PUT_BEGIN]) + adm.pstr(NSP))
    st2, _ = raw(conn, cid, bytes([adm.OP_PUT]) + adm.pstr(NSP) + struct.pack("<Q", 0) + b"evil")
    body = bytes([adm.OP_INSTALL, 1]) + adm.pstr(NSP) + struct.pack("<Q", 4) + hashlib.blake2s(b"good").digest()
    st3, d = raw(conn, cid, body)
    check(st == 0 and st2 == 0 and st3 == 5, f"hash mismatch is reported ({st}, {st2}, {st3})")
    check(read(NSP) == old_nsp and journal() == "", "nothing changed on the card")

    print("update, restart, confirm")
    new_nsp = os.urandom(250_000)
    pkg = make_zip({NSP: new_nsp, OVL: b"new overlay", "atmosphere/contents/4200000000000010/flags/boot2.flag": b"",
                    "nxdbg-sd/atmosphere/contents/42000000000000DB/exefs.nsp": b"other"})
    files, skipped = adm.read_package(pkg)
    check(len(files) == 3 and len(skipped) == 1, "package filter keeps nxmesh's files only")
    adm.upload_files(conn, cid, files)
    check(read(NSP) == new_nsp and read(OVL) == b"new overlay", "new files are in place")
    check(read("config/nxmesh/update/backup/" + NSP.replace("/", "!")) == old_nsp, "old exefs.nsp is backed up")
    check("state pending" in journal(), "journal says pending")
    time.sleep(0.3)
    c = next(x for x in conn.consoles() if x["id"] == cid)
    check(c["flags"] & adm.F_REBOOT_NEEDED and c["flags"] & adm.F_PENDING, f"hello reports restart needed ({c['flags']})")

    write(".in_game", b"")
    st, _ = raw(conn, cid, bytes([adm.OP_REBOOT, 0]))
    check(st == 6, f"no restart while a game is running ({st})")
    os.remove(sd(".in_game"))
    st, _ = raw(conn, cid, bytes([adm.OP_REBOOT, 0]))
    check(st == 0, "restart accepted")
    try:
        a1.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    check(a1.returncode == 42, f"agent 'restarted' ({a1.returncode})")
    a2 = start_agent("v2")
    c2 = wait_console(conn, "v2")
    check(c2 is not None, "the new version comes back online")
    time.sleep(2.5)
    check("state committed" in journal(), f"new version confirmed once online: {journal()!r}")
    c2 = next(x for x in conn.consoles() if x["id"] == c2["id"])
    check(c2["flags"] == 0, f"no flags after confirming ({c2['flags']})")

    print("manual rollback")
    st, _ = raw(conn, c2["id"], bytes([adm.OP_ROLLBACK]))
    check(st == 0, f"rollback accepted ({st})")
    check(read(NSP) == old_nsp and read(OVL) == b"old overlay", "previous files are back")
    check(not os.path.exists(sd("atmosphere/contents/4200000000000010/flags/boot2.flag")), "file the update added is gone")
    st, _ = raw(conn, c2["id"], bytes([adm.OP_ROLLBACK]))
    check(st == 7, f"a second rollback has nothing to do ({st})")
    a2.kill()
    a2.wait()

    print("a new version that never reaches the server is rolled back")
    a3 = start_agent("v1b")
    c3 = wait_console(conn, "v1b")
    adm.upload_files(conn, c3["id"], [(NSP, new_nsp)])
    raw(conn, c3["id"], bytes([adm.OP_REBOOT, 0]))
    a3.wait(timeout=5)
    rc1 = agent_once(["--offline"])
    check(rc1 == 0 and read(NSP) == new_nsp and "boots 1" in journal(), f"first start runs the new version ({rc1})")
    rc2 = agent_once(["--offline"])
    check(rc2 == 43, f"second unconfirmed start rolls back and restarts ({rc2})")
    check(read(NSP) == old_nsp and "state rolledback" in journal(), "old exefs.nsp restored")
    check(agent_once(["--offline"]) == 0, "and the start after that is normal")

    print("an install cut off by a power loss is undone at boot")
    shutil.copy(sd(NSP), sd("config/nxmesh/update/backup/" + NSP.replace("/", "!")))
    os.remove(sd(NSP))  # moved to backup, the power went before the new file moved in
    write("config/nxmesh/update/journal.txt", f"state installing\nboots 0\nfile 1 {NSP}\nfile 0 {OVL}x\n".encode())
    rc = agent_once(["--offline"])
    check(rc == 43 and read(NSP) == old_nsp, f"interrupted install restored ({rc})")

    print("delete a log")
    a4 = start_agent("v1c")
    c4 = wait_console(conn, "v1c")
    st, _ = raw(conn, c4["id"], bytes([adm.OP_DELETE]) + adm.pstr("nxmesh.log"))
    check(st == 0 and not os.path.exists(sd("nxmesh.log")), f"log deleted ({st})")

    print("the command-line tool")
    r = subprocess.run([sys.executable, CLI, "--socket", SOCK, "info"], capture_output=True, text=True)
    check(r.returncode == 0 and "version: v1c" in r.stdout, f"nxmesh-admin info: {r.stdout}{r.stderr}")
    r = subprocess.run([sys.executable, CLI, "--socket", SOCK, "logs", "--out", os.path.join(TMP, "logs")],
                       capture_output=True, text=True)
    check(r.returncode == 0 and os.path.exists(os.path.join(TMP, "logs", "crash_reports",
                                                            "1700000000_0100000000001000.log")),
          f"nxmesh-admin logs: {r.stdout}{r.stderr}")
finally:
    for p in agents:
        p.kill()
    server.terminate()
    try:
        out, _ = server.communicate(timeout=3)
    except subprocess.TimeoutExpired:
        server.kill()
        out = ""
    if failures:
        print(out)
    shutil.rmtree(TMP, ignore_errors=True)

print("admin tests:", "OK" if failures == 0 else f"{failures} FAILED")
sys.exit(1 if failures else 0)
