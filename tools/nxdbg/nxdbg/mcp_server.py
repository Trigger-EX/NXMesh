"""MCP server (stdio) exposing the console to an agent such as Claude Code.

    claude mcp add nxdbg -- python3 -m nxdbg.mcp_server

Dependency-free on purpose (JSON-RPC 2.0 over stdin/stdout, one message per
line), so MCP SDK releases cannot break it. Set NXDBG=tcp://127.0.0.1:7331 to
drive the fake console (python3 -m nxdbg fake) instead of real hardware.
"""

import base64
import json
import os
import sys
import time
import traceback

from . import protocol as P
from . import ldn as ldn_mod
from . import trace as trace_mod
from .client import NxdbgError, connect
from .transport import TransportError

SERVER_NAME = "nxdbg"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")

CONFIG_PATH = "sdmc:/config/nxmesh/config.ini"
LOG_PATH = "sdmc:/nxmesh.log"
TRACE_PATH = "sdmc:/nxmesh-trace.log"
STATS_PATH = "sdmc:/nxmesh-stats.txt"

INSTRUCTIONS = """\
Controls a Nintendo Switch (Atmosphère, nxdbg sysmodule) over USB, for bringing
up nxmesh (internet play over SSBU's local wireless mode).

Look before you act: take a screenshot, press, look again. Inputs go through a
virtual Pro Controller; games poll about every 16 ms, so hold buttons for at
least 50-100 ms and leave a release gap between repeated presses. HOME returns
to the system menu.

Debugging nxmesh: nxmesh_status shows config, per-peer path/RTT/loss and the
log tail; nxmesh_trace analyses which socket calls the game made and whether
nxmesh rewrote them (set trace=yes with nxmesh_config and reboot first).

Learning how the game's real local wireless works: set mode=observe and
trace=yes, reboot, open the game's local wireless mode. The console then uses
its real radio, while ldn_trace shows every ldn:u call the game made with the
decoded network config, advertise data and NetworkInfo, and nxmesh_trace shows
its real socket traffic (ports, rates, sizes, broadcast, first payload bytes).
ldn_monitor reads the system's own LDN state at any time. Repeat with
mode=internet to compare what nxmesh answers.
Atmosphère crash reports are under sdmc:/atmosphere/crash_reports and
sdmc:/atmosphere/fatal_errors.

Only use this console offline or in local-wireless sessions with consenting
players; do not use input automation in Nintendo's online modes."""

_client = None


def client():
    global _client
    if _client is None:
        _client = connect()
    return _client


def _drop_client():
    global _client
    if _client is not None:
        try:
            _client.close()
        except Exception:
            pass
    _client = None


# ---------------------------------------------------------------------------
# tools

TOOLS = {}


def tool(name, description, properties=None, required=()):
    def wrap(fn):
        TOOLS[name] = {
            "fn": fn,
            "spec": {
                "name": name,
                "description": description,
                "inputSchema": {"type": "object", "properties": properties or {}, "required": list(required)},
            },
        }
        return fn
    return wrap


def text(s):
    return {"type": "text", "text": s}


def image(jpeg):
    return {"type": "image", "data": base64.b64encode(jpeg).decode("ascii"), "mimeType": "image/jpeg"}


def _maybe_screenshot(want, settle_ms):
    if not want:
        return []
    time.sleep(max(0, settle_ms) / 1000.0)
    return [image(client().screenshot())]


def _read_text(path, max_bytes=65536, tail=True):
    try:
        data = client().tail(path, max_bytes) if tail else client().read(path, 0, max_bytes)
    except NxdbgError as e:
        if e.result == P.ERR_NOT_FOUND:
            return None
        raise
    return data.decode("utf-8", "replace")


BUTTON_HELP = ("Buttons: " + ", ".join(P.BUTTONS) + " (aliases: UP/DOWN/LEFT/RIGHT, START, SELECT, LS, RS). "
               "Combine with '+', e.g. 'L+R' or 'ZL+A'.")


@tool("switch_info", "Firmware, Atmosphère version, the running game's program id, and whether the virtual controller is attached.")
def t_info(args):
    return [text(json.dumps(client().info(), indent=2))]


@tool("screenshot", "Capture what is on the console's screen right now (JPEG).")
def t_screenshot(args):
    return [image(client().screenshot())]


@tool("press_buttons",
      "Press and release buttons on the virtual Pro Controller, then (by default) return a screenshot. " + BUTTON_HELP,
      {
          "buttons": {"type": "string", "description": "e.g. 'A', 'L+R', 'DDOWN'"},
          "hold_ms": {"type": "integer", "default": 100, "minimum": 16, "maximum": 10000},
          "times": {"type": "integer", "default": 1, "minimum": 1, "maximum": 50, "description": "repeat count"},
          "gap_ms": {"type": "integer", "default": 120, "description": "released time after each press"},
          "screenshot": {"type": "boolean", "default": True},
          "settle_ms": {"type": "integer", "default": 400, "description": "wait before the screenshot"},
      }, ["buttons"])
def t_press(args):
    mask = P.parse_buttons(args["buttons"])
    hold, gap = int(args.get("hold_ms", 100)), int(args.get("gap_ms", 120))
    steps = []
    for _ in range(int(args.get("times", 1))):
        steps += [(mask, 0, 0, 0, 0, hold), (0, 0, 0, 0, 0, gap)]
    client().sequence(steps)
    return [text("pressed %s x%d" % (P.button_names(mask), int(args.get("times", 1))))] + \
        _maybe_screenshot(args.get("screenshot", True), int(args.get("settle_ms", 400)))


@tool("input_sequence",
      "Play a timed input script on the console's own timer (frame-accurate enough for menus and simple "
      "in-game actions), then return to neutral. Steps are separated by commas or newlines; each step holds "
      "its buttons/sticks for its duration: 'A 100, wait 300, DDOWN 80, wait 80, ls=1:0 500, L+R 200'. "
      "Sticks: ls=X:Y / rs=X:Y with X,Y in -1..1 (Y up is positive). Duration in ms (default 100). "
      "Max 120 s total. " + BUTTON_HELP,
      {
          "script": {"type": "string"},
          "screenshot": {"type": "boolean", "default": True},
          "settle_ms": {"type": "integer", "default": 300},
      }, ["script"])
def t_sequence(args):
    steps = P.parse_sequence(args["script"])
    total = client().sequence(steps)
    return [text("played %d step(s), %d ms" % (len(steps), total))] + \
        _maybe_screenshot(args.get("screenshot", True), int(args.get("settle_ms", 300)))


@tool("release_controller", "Unplug the virtual controller (e.g. to let a real controller be player 1).")
def t_detach(args):
    client().pad_detach()
    return [text("virtual controller detached")]


@tool("list_directory", "List a directory on the SD card.",
      {"path": {"type": "string", "default": "sdmc:/"}})
def t_list(args):
    path = args.get("path") or "sdmc:/"
    entries = client().listdir(path)
    lines = ["%s/" % e["name"] if e["dir"] else "%s  (%d bytes)" % (e["name"], e["size"]) for e in entries]
    return [text("%s\n%s" % (path, "\n".join(lines) or "(empty)"))]


@tool("read_file", "Read a text file from the SD card (by default its last max_bytes, like tail).",
      {
          "path": {"type": "string"},
          "max_bytes": {"type": "integer", "default": 65536, "maximum": 1048576},
          "from_start": {"type": "boolean", "default": False},
      }, ["path"])
def t_read(args):
    content = _read_text(args["path"], int(args.get("max_bytes", 65536)), not args.get("from_start", False))
    if content is None:
        return [text("%s does not exist" % args["path"])]
    return [text(content or "(empty file)")]


@tool("download_file", "Copy a file (any size, binary ok) from the SD card to a path on this PC.",
      {"path": {"type": "string"}, "local_path": {"type": "string"}}, ["path", "local_path"])
def t_download(args):
    local = os.path.abspath(os.path.expanduser(args["local_path"]))
    client().download(args["path"], local)
    return [text("saved %s (%d bytes)" % (local, os.path.getsize(local)))]


@tool("write_file", "Write a text file on the SD card (replaces it unless append is true).",
      {"path": {"type": "string"}, "content": {"type": "string"}, "append": {"type": "boolean", "default": False}},
      ["path", "content"])
def t_write(args):
    data = args["content"].encode("utf-8")
    client().write(args["path"], data, bool(args.get("append", False)))
    return [text("wrote %d bytes to %s" % (len(data), args["path"]))]


@tool("delete_file", "Delete a file (or an empty directory) on the SD card.",
      {"path": {"type": "string"}}, ["path"])
def t_delete(args):
    client().delete(args["path"])
    return [text("deleted %s" % args["path"])]


def _parse_ini(textv):
    keys = {}
    for line in textv.splitlines():
        s = line.strip()
        if s and s[0] not in "#;[" and "=" in s:
            k, v = s.split("=", 1)
            keys[k.strip().lower()] = v.strip()
    return keys


@tool("nxmesh_config",
      "Show sdmc:/config/nxmesh/config.ini, or change keys in it. Keys: mode (internet|lan|observe; observe = real "
      "radio, every call recorded), server (host:port), "
      "lobby, redundancy (auto|0-3), force_relay, log, trace (yes|no). Changes take effect after reboot_console.",
      {"set": {"type": "object", "additionalProperties": {"type": "string"},
               "description": "keys to set, e.g. {\"trace\": \"yes\", \"log\": \"yes\"}; empty string removes a key"}})
def t_config(args):
    current = _read_text(CONFIG_PATH, 16384, tail=False) or ""
    updates = {k.lower(): str(v) for k, v in (args.get("set") or {}).items()}
    if not updates:
        return [text(current or "(no config file: the sysmodule behaves like stock ldn_mitm, LAN mode)")]
    out, done = [], set()
    for line in current.splitlines():
        s = line.strip()
        if s and s[0] not in "#;[" and "=" in s:
            k = s.split("=", 1)[0].strip().lower()
            if k in updates:
                done.add(k)
                if updates[k] != "":
                    out.append("%s = %s" % (k, updates[k]))
                continue
        out.append(line)
    out += ["%s = %s" % (k, v) for k, v in updates.items() if k not in done and v != ""]
    new = "\n".join(out).strip("\n") + "\n"
    try:
        client().mkdir("sdmc:/config")
        client().mkdir("sdmc:/config/nxmesh")
    except NxdbgError:
        pass
    client().write(CONFIG_PATH, new.encode("utf-8"))
    return [text("updated %s (reboot to apply):\n%s" % (CONFIG_PATH, new))]


@tool("nxmesh_status",
      "One-stop nxmesh state: config, live stats (server link, per-peer direct/relay path, RTT, loss before and "
      "after redundancy; written each second when trace=yes), and the tail of sdmc:/nxmesh.log (log=yes).",
      {"log_lines": {"type": "integer", "default": 60}})
def t_status(args):
    parts = []
    cfg = _read_text(CONFIG_PATH, 16384, tail=False)
    parts.append("== %s ==\n%s" % (CONFIG_PATH, cfg if cfg is not None else "(missing: LAN mode)"))
    stats = _read_text(STATS_PATH, 16384, tail=False)
    parts.append("== %s ==\n%s" % (STATS_PATH, stats if stats is not None else "(missing: set trace=yes and reboot)"))
    log = _read_text(LOG_PATH, 65536)
    if log is None:
        parts.append("== %s ==\n(missing: set log=yes and reboot)" % LOG_PATH)
    else:
        n = int(args.get("log_lines", 60))
        parts.append("== %s (last %d lines) ==\n%s" % (LOG_PATH, n, "\n".join(log.splitlines()[-n:])))
    try:
        parts.append("== console ==\n" + json.dumps(client().info()))
    except NxdbgError as e:
        parts.append("== console ==\ninfo failed: %s" % e)
    return [text("\n\n".join(parts))]


@tool("nxmesh_trace",
      "Analyse sdmc:/nxmesh-trace.log: which socket calls the game made, which nxmesh rewrote, failures, and "
      "what that says about the known unknowns (loopback delivery, SendMMsg, TCP), plus a traffic profile "
      "(destinations, rates, sizes, broadcast, socket options, first payload bytes). Needs trace=yes.",
      {"analyze": {"type": "boolean", "default": True},
       "tail_lines": {"type": "integer", "default": 40, "description": "raw lines to include"}})
def t_trace(args):
    raw = _read_text(TRACE_PATH, 4 << 20)
    if raw is None:
        return [text("%s does not exist: set trace=yes with nxmesh_config, reboot, and start a local "
                     "wireless session." % TRACE_PATH)]
    out = []
    if args.get("analyze", True):
        out.append(trace_mod.summarize(raw))
    n = int(args.get("tail_lines", 40))
    if n > 0:
        out.append("== last %d trace lines ==\n%s" % (n, "\n".join(raw.splitlines()[-n:])))
    return [text("\n\n".join(out))]


@tool("ldn_trace",
      "Decode sdmc:/nxmesh-ldn.log: every ldn:u (local wireless) call the game made, in order, with results and "
      "decoded structures (local communication id, scene id, node limits, versions, security mode, advertise data, "
      "the NetworkInfo answered, per-node addresses). With mode=observe these are the real radio's answers. "
      "Needs trace=yes.",
      {"max_lines": {"type": "integer", "default": 120, "description": "timeline lines to include"},
       "json": {"type": "boolean", "default": False, "description": "return every record fully decoded as JSON"}})
def t_ldn_trace(args):
    raw = _read_text(ldn_mod.LDN_LOG_PATH, 4 << 20)
    if raw is None:
        return [text("%s does not exist: set trace=yes (and mode=observe for the real radio) with nxmesh_config, "
                     "reboot, and open the game's local wireless mode." % ldn_mod.LDN_LOG_PATH)]
    if args.get("json"):
        mode, records = ldn_mod.parse_log(raw)
        return [text(json.dumps({"mode": mode, "records": records}, indent=1))]
    return [text(ldn_mod.summarize(raw, int(args.get("max_lines", 120))))]


@tool("ldn_monitor",
      "The console's own local wireless state right now, read through the system's ldn:m monitor (independent of "
      "the game and of nxmesh): state, own address, and the current network if there is one.")
def t_ldn_monitor(args):
    return [text(json.dumps(client().ldn_monitor(), indent=1))]


@tool("reboot_console",
      "Reboot the console (needed after nxmesh_config changes) and wait for nxdbg to answer again. "
      "Interrupts whatever is running; unsaved game state is lost.",
      {"confirm": {"type": "boolean", "description": "must be true"},
       "wait_s": {"type": "integer", "default": 150}}, ["confirm"])
def t_reboot(args):
    if not args.get("confirm"):
        return [text("not rebooted: pass confirm=true")]
    client().reboot()
    time.sleep(5)
    if client().wait_for_console(int(args.get("wait_s", 150))):
        return [text("console rebooted and nxdbg is answering again")]
    return [text("console rebooted but nxdbg has not answered yet; check the USB cable and that the console "
                 "booted into Atmosphère (not stock firmware)")]


# ---------------------------------------------------------------------------
# JSON-RPC plumbing


def call_tool(name, args):
    entry = TOOLS.get(name)
    if entry is None:
        return {"content": [text("unknown tool %s" % name)], "isError": True}
    try:
        return {"content": entry["fn"](args or {}), "isError": False}
    except TransportError as e:
        _drop_client()
        return {"content": [text("console not reachable: %s" % e)], "isError": True}
    except (NxdbgError, ValueError) as e:
        return {"content": [text("error: %s" % e)], "isError": True}
    except Exception:
        _drop_client()
        return {"content": [text("internal error:\n" + traceback.format_exc())], "isError": True}


def handle(msg):
    method, mid = msg.get("method"), msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        asked = params.get("protocolVersion")
        result = {
            "protocolVersion": asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": INSTRUCTIONS,
        }
    elif method == "tools/list":
        result = {"tools": [t["spec"] for t in TOOLS.values()]}
    elif method == "tools/call":
        result = call_tool(params.get("name"), params.get("arguments"))
    elif method == "ping":
        result = {}
    elif mid is None:
        return None  # notification (initialized, cancelled, ...)
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found: %s" % method}}
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def serve(stdin=sys.stdin, stdout=sys.stdout):
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            batch = msg if isinstance(msg, list) else [msg]
            replies = [r for r in (handle(m) for m in batch) if r is not None]
            reply = (replies if isinstance(msg, list) else replies[0]) if replies else None
        if reply is not None:
            stdout.write(json.dumps(reply) + "\n")
            stdout.flush()


def main():
    serve()


if __name__ == "__main__":
    main()
