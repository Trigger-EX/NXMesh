"""Decode what the console's local wireless (LDN) service was asked and answered.

Two sources:
  - sdmc:/nxmesh-ldn.log, written by the ldn_mitm sysmodule with `trace = yes`
    (ldn_trace.cpp): every ldn:u call the game made, with the structures in
    hex. With `mode = observe` those are the console's real answers; in lan or
    internet mode they are what nxmesh answered.
  - nxdbg's LDN_MONITOR command: the system's own view through ldn:m.

Layouts follow libnx's ldn.h (sizes are asserted in ldn_icommunication.cpp).
"""

import re
import struct

LDN_LOG_PATH = "sdmc:/nxmesh-ldn.log"

STATES = {0: "None", 1: "Initialized", 2: "AccessPoint", 3: "AccessPointCreated",
          4: "Station", 5: "StationConnected", 6: "Error"}
DISCONNECT_REASONS = {0: "None", 1: "DisconnectedByUser", 2: "DisconnectedBySystem", 3: "DestroyedByUser",
                      4: "DestroyedBySystem", 5: "Rejected", 6: "SignalLost"}
SECURITY_MODES = {0: "Any", 1: "Product", 2: "Debug", 3: "SystemDebug"}
ACCEPT_POLICIES = {0: "AlwaysAccept", 1: "AlwaysReject", 2: "BlackList", 3: "WhiteList"}
STATE_CHANGES = {0: "None", 1: "Connect", 2: "Disconnect", 3: "DisconnectAndConnect"}
SCAN_FLAGS = {0: "LocalCommunicationId", 1: "SessionId", 2: "NetworkType", 3: "Bssid", 4: "Ssid", 5: "SceneId"}
SESSION_KINDS = {0: "lan (ldn_mitm)", 1: "internet (nxmesh)", 2: "observe (real radio)"}

NETWORK_INFO_SIZE = 0x480
MONITOR = struct.Struct("<IIIIII")  # state, state_result, info_result, ipv4_result, ipv4, netmask


def ip4(v):
    """LDN addresses are host-order u32s: 0xC0A80001 -> 192.168.0.1."""
    return "%d.%d.%d.%d" % ((v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF)


def mac(b):
    return ":".join("%02x" % x for x in b)


def cstr(b):
    return b.split(b"\0", 1)[0].decode("utf-8", "replace")


def _intent(b, off=0):
    lcid, scene = struct.unpack_from("<q2xH", b, off)
    return {"local_communication_id": "%016X" % (lcid & 0xFFFFFFFFFFFFFFFF), "scene_id": scene}


def _ssid(b, off):
    n = min(b[off], 32)
    return b[off + 1:off + 1 + n].decode("ascii", "replace")


def _security(b, off=0):
    mode, size = struct.unpack_from("<HH", b, off)
    return {"security_mode": SECURITY_MODES.get(mode, mode), "passphrase_size": size,
            "passphrase": b[off + 4:off + 4 + min(size, 64)].hex()}


def _network_config(b, off=0):
    d = _intent(b, off)
    channel, node_max, lcv = struct.unpack_from("<hbxh", b, off + 0x10)
    d.update({"channel": channel, "node_count_max": node_max, "local_communication_version": lcv})
    return d


def decode_network_info(b):
    """LdnNetworkInfo (0x480 bytes) -> dict."""
    if len(b) < NETWORK_INFO_SIZE:
        return {"error": "short NetworkInfo (%d bytes)" % len(b)}
    d = _intent(b, 0)
    d["session_id"] = b[0x10:0x20].hex()
    d["bssid"] = mac(b[0x20:0x26])
    d["ssid"] = _ssid(b, 0x26)
    d["channel"], d["link_level"], d["network_type"] = struct.unpack_from("<hbB", b, 0x48)
    d["server_random"] = b[0x50:0x60].hex()
    sec, policy, version = struct.unpack_from("<HBB", b, 0x60)
    d["security_mode"] = SECURITY_MODES.get(sec, sec)
    d["station_accept_policy"] = ACCEPT_POLICIES.get(policy, policy)
    d["version"] = version
    d["node_count_max"], d["node_count"] = struct.unpack_from("<bB", b, 0x66)
    nodes = []
    for i in range(8):
        o = 0x68 + i * 0x40
        ip, = struct.unpack_from("<I", b, o)
        node_id, connected = struct.unpack_from("<bB", b, o + 10)
        platform, lcv = struct.unpack_from("<Bh", b, o + 0x2D)
        if not connected and ip == 0 and i >= d["node_count"]:
            continue
        nodes.append({"slot": i, "node_id": node_id, "connected": bool(connected), "ip": ip4(ip),
                      "mac": mac(b[o + 4:o + 10]), "user_name": cstr(b[o + 12:o + 45]),
                      "platform": platform, "local_communication_version": lcv})
    d["nodes"] = nodes
    adv_size, = struct.unpack_from("<H", b, 0x26A)
    d["advertise_data_size"] = adv_size
    d["advertise_data"] = b[0x26C:0x26C + min(adv_size, 0x180)].hex()
    return d


def decode_scan_filter(b):
    d = {"network_id": _intent(b, 0), "session_id": b[0x10:0x20].hex()}
    d["network_type"], = struct.unpack_from("<I", b, 0x20)
    d["bssid"] = mac(b[0x24:0x2A])
    d["ssid"] = _ssid(b, 0x2A)
    flags, = struct.unpack_from("<I", b, 0x5C)
    d["flags"] = [name for bit, name in SCAN_FLAGS.items() if flags & (1 << bit)]
    return d


def decode_create_network(b):
    """CreateNetworkConfig (0x98): SecurityConfig, UserConfig, pad, NetworkConfig."""
    d = _security(b, 0)
    d["user_name"] = cstr(b[0x44:0x65])
    d["network_config"] = _network_config(b, 0x78)
    return d


def decode_connect(b):
    """ConnectNetworkData (0x7C): SecurityConfig, UserConfig, version, option."""
    d = _security(b, 0)
    d["user_name"] = cstr(b[0x44:0x65])
    d["local_communication_version"], d["option"] = struct.unpack_from("<II", b, 0x74)
    return d


def decode_security_parameter(b):
    return {"server_random": b[:16].hex(), "session_id": b[16:32].hex()}


def decode_updates(b):
    return [STATE_CHANGES.get(b[i], b[i]) for i in range(0, len(b) - 7, 8)]


DECODERS = {
    "info": decode_network_info,
    "filter": decode_scan_filter,
    "param": lambda b: decode_connect(b) if len(b) == 0x7C else decode_security_parameter(b),
    "updates": decode_updates,
    "data": lambda b: {"size": len(b), "hex": b.hex()},
    "mac": mac,
}


def _decode_blob(call, tag, b):
    if tag == "config":
        return decode_create_network(b) if call == "CreateNetwork" else _network_config(b)
    fn = DECODERS.get(tag)
    return fn(b) if fn else b.hex()


LINE = re.compile(r"^(?P<ms>\d+) (?P<call>\S+) rc=0x(?P<rc>[0-9a-fA-F]+) a=(?P<a>\d+) b=(?P<b>\d+)(?: (?P<tag>\w+)=(?P<hex>[0-9a-f]*))?$")


def describe_result(rc):
    if rc == 0:
        return "ok"
    return "0x%X (%04d-%04d)" % (rc, 2000 + (rc & 0x1FF), (rc >> 9) & 0x1FFF)


def parse_log(text):
    """nxmesh-ldn.log -> list of records with decoded fields."""
    records = []
    mode = None
    for line in text.splitlines():
        if line.startswith("# nxmesh ldn:u trace, mode "):
            mode = line[len("# nxmesh ldn:u trace, mode "):].split(":", 1)[0]
            continue
        m = LINE.match(line.strip())
        if not m:
            continue
        rc = int(m["rc"], 16)
        rec = {"ms": int(m["ms"]), "call": m["call"], "result": describe_result(rc), "rc": rc}
        a, b = int(m["a"]), int(m["b"])
        call = m["call"]
        if call == "GetState":
            rec["state"] = STATES.get(a, a)
        elif call == "GetIpv4Address":
            rec["ipv4"], rec["netmask"] = ip4(a), ip4(b)
        elif call == "GetDisconnectReason":
            rec["reason"] = DISCONNECT_REASONS.get(a, a)
        elif call == "Scan":
            rec["count"], rec["channel"] = a, b
        elif call in ("Initialize", "Initialize2", "session.open", "CreateUserLocalCommunicationService"):
            rec["a"], rec["b"] = a, b
            if call == "session.open":
                rec["kind"] = SESSION_KINDS.get(a, a)
            if call == "CreateUserLocalCommunicationService":
                rec["pid"], rec["program_id"] = a, "%016X" % b
        elif a or b:
            rec["a"], rec["b"] = a, b
        if m["tag"]:
            rec[m["tag"]] = _decode_blob(call, m["tag"], bytes.fromhex(m["hex"]))
        records.append(rec)
    return mode, records


def _short(rec):
    call = rec["call"]
    bits = []
    if "state" in rec:
        bits.append(rec["state"])
    if "ipv4" in rec:
        bits.append("%s/%s" % (rec["ipv4"], rec["netmask"]))
    if "reason" in rec:
        bits.append(rec["reason"])
    if "kind" in rec:
        bits.append(rec["kind"])
    if "program_id" in rec:
        bits.append("program %s" % rec["program_id"])
    if call == "Scan":
        bits.append("%d found, channel %d" % (rec["count"], rec["channel"]))
    info = rec.get("info")
    if isinstance(info, dict) and "nodes" in info:
        bits.append("lcid %s scene %d, %d/%d nodes, ch %d, adv %d B" % (
            info["local_communication_id"], info["scene_id"], info["node_count"], info["node_count_max"],
            info["channel"], info["advertise_data_size"]))
    cfg = rec.get("config")
    if isinstance(cfg, dict) and "network_config" in cfg:
        nc = cfg["network_config"]
        bits.append("lcid %s scene %d, max %d nodes, version %d, security %s" % (
            nc["local_communication_id"], nc["scene_id"], nc["node_count_max"], nc["local_communication_version"],
            cfg["security_mode"]))
    if call == "SetAdvertiseData" and isinstance(rec.get("data"), dict):
        bits.append("%d bytes" % rec["data"]["size"])
    if "updates" in rec:
        changed = [u for u in rec["updates"] if u != "None"]
        bits.append("updates: %s" % (", ".join(changed) or "none"))
    return "%9d  %-36s %-10s %s" % (rec["ms"], call, rec["result"], "; ".join(bits))


def summarize(text, max_lines=120):
    """Timeline plus the facts worth comparing between observe and nxmesh runs."""
    mode, records = parse_log(text)
    if not records:
        return ("No ldn:u calls recorded. Set trace = yes (and mode = observe to watch the real radio), reboot, "
                "and open the game's local wireless mode.")
    out = ["ldn:u trace, mode %s: %d records over %.1f s." % (
        mode or "?", len(records), (records[-1]["ms"] - records[0]["ms"]) / 1000.0)]

    facts = []
    seen = set()

    def fact(s):
        if s not in seen:
            seen.add(s)
            facts.append(s)

    for r in records:
        if r["call"] == "CreateUserLocalCommunicationService" and "program_id" in r:
            fact("game program id %s" % r["program_id"])
        cfg = r.get("config")
        if r["call"] == "CreateNetwork" and isinstance(cfg, dict):
            nc = cfg["network_config"]
            fact("CreateNetwork: local communication id %s, scene %d, node_count_max %d, local communication "
                 "version %d, channel %d, security %s, passphrase %d bytes, user %r" % (
                     nc["local_communication_id"], nc["scene_id"], nc["node_count_max"],
                     nc["local_communication_version"], nc["channel"], cfg["security_mode"],
                     cfg["passphrase_size"], cfg["user_name"]))
        if r["call"] == "Scan" and isinstance(r.get("filter"), dict):
            f = r["filter"]
            fact("Scan filter on %s (lcid %s, scene %d)" % (", ".join(f["flags"]) or "nothing",
                                                           f["network_id"]["local_communication_id"],
                                                           f["network_id"]["scene_id"]))
        if r["call"] == "SetAdvertiseData" and isinstance(r.get("data"), dict):
            fact("advertise data size %d" % r["data"]["size"])
        if r["call"] == "Connect" and isinstance(r.get("param"), dict):
            p = r["param"]
            fact("Connect: local communication version %d, option %d, security %s, passphrase %d bytes" % (
                p["local_communication_version"], p["option"], p["security_mode"], p["passphrase_size"]))
        if r["call"] == "GetIpv4Address" and r["rc"] == 0 and r.get("ipv4") != "0.0.0.0":
            fact("own address %s netmask %s" % (r["ipv4"], r["netmask"]))
        if r["call"] == "SetWirelessControllerRestriction":
            fact("SetWirelessControllerRestriction(%d)" % r.get("a", 0))
        if r["call"] == "SetStationAcceptPolicy":
            fact("SetStationAcceptPolicy(%d)" % r.get("a", 0))
        info = r.get("info")
        if isinstance(info, dict) and info.get("node_count"):
            fact("network: ssid %r, channel %d, network type %d, security %s, version %d, accept policy %s" % (
                info["ssid"], info["channel"], info["network_type"], info["security_mode"], info["version"],
                info["station_accept_policy"]))
            for n in info["nodes"]:
                if n["connected"]:
                    fact("node %d: %s %s %r version %d" % (n["node_id"], n["ip"], n["mac"], n["user_name"],
                                                         n["local_communication_version"]))
        if r["rc"] != 0 and not r["call"].endswith(".result"):
            fact("%s failed: %s" % (r["call"], r["result"]))

    out += ["", "Facts:"] + ["  - " + f for f in facts] if facts else []
    out += ["", "Timeline (polled calls only when their answer changed):"]
    lines = [_short(r) for r in records]
    if len(lines) > max_lines:
        out.append("  ... %d earlier records omitted" % (len(lines) - max_lines))
        lines = lines[-max_lines:]
    out += lines
    return "\n".join(out)


def decode_monitor(data):
    """nxdbg LDN_MONITOR response -> dict."""
    if len(data) < MONITOR.size + NETWORK_INFO_SIZE:
        raise ValueError("short LDN_MONITOR response (%d bytes)" % len(data))
    state, state_rc, info_rc, ip_rc, ip, mask = MONITOR.unpack_from(data)
    d = {"state": STATES.get(state, state) if state_rc == 0 else "unavailable (%s)" % describe_result(state_rc)}
    if ip_rc == 0:
        d["ipv4"], d["netmask"] = ip4(ip), ip4(mask)
    if info_rc == 0:
        d["network"] = decode_network_info(data[MONITOR.size:MONITOR.size + NETWORK_INFO_SIZE])
    else:
        d["network"] = None
        d["network_result"] = describe_result(info_rc)
    return d
