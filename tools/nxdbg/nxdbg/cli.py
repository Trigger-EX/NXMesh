"""Command line: python3 -m nxdbg <command> ...  (or `nxdbg` once installed)."""

import argparse
import json
import os
import sys
import time

from . import mcp_server
from .client import NxdbgError, connect
from .transport import TransportError


def _tool_text(name, args):
    """Run an MCP tool and print its text parts (shares the logic)."""
    res = mcp_server.call_tool(name, args)
    for part in res["content"]:
        if part["type"] == "text":
            print(part["text"])
    return 1 if res["isError"] else 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="nxdbg", description="Drive a Switch running the nxdbg sysmodule over USB.")
    ap.add_argument("--target", help="usb (default) or tcp://host:port for the fake console; also $NXDBG")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("info", help="firmware, Atmosphère, running game")
    sub.add_parser("ping")
    p = sub.add_parser("screenshot", help="save a JPEG of the screen")
    p.add_argument("-o", "--output", default=None)
    p = sub.add_parser("press", help="press and release buttons, e.g. A or L+R")
    p.add_argument("buttons")
    p.add_argument("--hold", type=int, default=100)
    p.add_argument("--times", type=int, default=1)
    p = sub.add_parser("seq", help="play an input script, e.g. 'A 100, wait 300, DDOWN 80'")
    p.add_argument("script", help="script text, or @file")
    sub.add_parser("detach", help="unplug the virtual controller")
    p = sub.add_parser("ls")
    p.add_argument("path", nargs="?", default="sdmc:/")
    p = sub.add_parser("cat")
    p.add_argument("path")
    p = sub.add_parser("tail")
    p.add_argument("path")
    p.add_argument("-n", type=int, default=40)
    p = sub.add_parser("get", help="copy a file from the SD card")
    p.add_argument("path")
    p.add_argument("local")
    p = sub.add_parser("put", help="copy a file to the SD card")
    p.add_argument("local")
    p.add_argument("path")
    p = sub.add_parser("rm")
    p.add_argument("path")
    p = sub.add_parser("mkdir")
    p.add_argument("path")
    sub.add_parser("reboot")
    sub.add_parser("status", help="nxmesh config, stats and log tail")
    p = sub.add_parser("trace", help="analyse sdmc:/nxmesh-trace.log")
    p.add_argument("--lines", type=int, default=40)
    p = sub.add_parser("ldn", help="decode sdmc:/nxmesh-ldn.log (ldn:u calls; trace=yes)")
    p.add_argument("--lines", type=int, default=120)
    p.add_argument("--json", action="store_true", help="every record fully decoded")
    sub.add_parser("ldn-monitor", help="the console's own LDN state via ldn:m")
    p = sub.add_parser("config", help="show or set nxmesh config keys: config trace=yes log=yes")
    p.add_argument("settings", nargs="*")
    sub.add_parser("mcp", help="run the MCP server on stdio")
    p = sub.add_parser("fake", help="run a fake console over TCP for testing")
    p.add_argument("--root", default="./fake-sd")
    p.add_argument("--port", type=int, default=7331)

    a = ap.parse_args(argv)
    if a.target:
        os.environ["NXDBG"] = a.target

    if a.cmd == "mcp":
        mcp_server.main()
        return 0
    if a.cmd == "fake":
        from .fake import FakeConsole
        os.makedirs(a.root, exist_ok=True)
        fake = FakeConsole(a.root, port=a.port, realtime=True).start()
        print("fake console on %s, sdmc:/ = %s  (NXDBG=%s)" % (fake.spec, os.path.abspath(a.root), fake.spec))
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            return 0

    try:
        if a.cmd == "status":
            return _tool_text("nxmesh_status", {})
        if a.cmd == "trace":
            return _tool_text("nxmesh_trace", {"tail_lines": a.lines})
        if a.cmd == "ldn":
            return _tool_text("ldn_trace", {"max_lines": a.lines, "json": a.json})
        if a.cmd == "config":
            sets = dict(s.split("=", 1) for s in a.settings)
            return _tool_text("nxmesh_config", {"set": sets})

        c = connect()
        if a.cmd == "ldn-monitor":
            print(json.dumps(c.ldn_monitor(), indent=2))
        elif a.cmd == "info":
            print(json.dumps(c.info(), indent=2))
        elif a.cmd == "ping":
            t0 = time.time()
            c.ping()
            print("pong in %.1f ms" % ((time.time() - t0) * 1000))
        elif a.cmd == "screenshot":
            out = a.output or time.strftime("switch-%Y%m%d-%H%M%S.jpg")
            with open(out, "wb") as f:
                f.write(c.screenshot())
            print(out)
        elif a.cmd == "press":
            from . import protocol as P
            mask = P.parse_buttons(a.buttons)
            c.sequence([(mask, 0, 0, 0, 0, a.hold), (0, 0, 0, 0, 0, 120)] * a.times)
        elif a.cmd == "seq":
            script = a.script
            if script.startswith("@"):
                with open(script[1:]) as f:
                    script = f.read()
            print("%d ms" % c.sequence(script))
        elif a.cmd == "detach":
            c.pad_detach()
        elif a.cmd == "ls":
            for e in c.listdir(a.path):
                print("%s/" % e["name"] if e["dir"] else "%10d  %s" % (e["size"], e["name"]))
        elif a.cmd == "cat":
            sys.stdout.buffer.write(c.read(a.path))
        elif a.cmd == "tail":
            lines = c.tail(a.path, 256 * 1024).decode("utf-8", "replace").splitlines()
            print("\n".join(lines[-a.n:]))
        elif a.cmd == "get":
            c.download(a.path, a.local)
        elif a.cmd == "put":
            with open(a.local, "rb") as f:
                c.write(a.path, f.read())
        elif a.cmd == "rm":
            c.delete(a.path)
        elif a.cmd == "mkdir":
            c.mkdir(a.path)
        elif a.cmd == "reboot":
            c.reboot()
            print("rebooting; waiting for the console...")
            time.sleep(5)
            print("back" if c.wait_for_console(150) else "no answer yet")
        return 0
    except (NxdbgError, TransportError, ValueError) as e:
        print("nxdbg: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
