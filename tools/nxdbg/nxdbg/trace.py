"""Read sdmc:/nxmesh-trace.log (written by the ldn_mitm sysmodule with
`trace = yes`) and point at what it says about the README's known unknowns."""

import re
from collections import Counter, defaultdict

LINE = re.compile(r"^\s*(?P<ms>\d+)\s+(?P<kind>\S+)\s+(?P<call>\S+)\s+fd=(?P<fd>-?\d+)(?P<rest>.*)$")
FIELD = re.compile(r"(\w+)=(\S+)")

VIRTUAL_PREFIX = "10.13."
SOCK_TYPES = {1: "stream(TCP)", 2: "dgram(UDP)", 3: "raw"}


def parse(text):
    events = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        m = LINE.match(line)
        if not m:
            continue
        ev = {"ms": int(m["ms"]), "kind": m["kind"], "call": m["call"], "fd": int(m["fd"])}
        for k, v in FIELD.findall(m["rest"]):
            ev[k] = v
        for k in ("ret", "errno", "len", "type", "level", "opt", "val"):
            if k in ev:
                try:
                    ev[k] = int(ev[k], 0)
                except ValueError:
                    pass
        events.append(ev)
    return events


def summarize(text):
    """A short report: counts, sockets, and findings worth acting on."""
    events = parse(text)
    if not events:
        return ("No trace events. Check that config.ini has `trace = yes` and `mode = internet` (or `mode = observe` "
                "to watch the real local wireless path), that the console was rebooted after setting them, and that "
                "a game has opened sockets.")

    counts = Counter((e["call"], e["kind"]) for e in events)
    sockets = {}
    used = defaultdict(set)
    findings = []

    for e in events:
        call = e["call"]
        if call in ("socket", "socket_exempt") and e.get("ret", -1) >= 0:
            sockets[e["ret"]] = SOCK_TYPES.get(e.get("type", 0) & 0xF, "type %s" % e.get("type"))
        elif call in ("sendto", "send", "recvfrom", "recv", "connect", "bind"):
            used[e["fd"]].add(call)

    def addr_virtual(e, key="addr"):
        return str(e.get(key, "")).startswith(VIRTUAL_PREFIX)

    missed = [e for e in events if e["kind"] == "pass" and e["call"] in ("sendto", "connect") and addr_virtual(e)]
    if missed:
        findings.append(
            "%d %s call(s) to a virtual 10.13.x.x address went through UNtranslated (no node or no proxy "
            "for that peer at the time); first at %d ms." % (len(missed), "/".join(sorted({e['call'] for e in missed})), missed[0]["ms"]))

    failed = [e for e in events if e["kind"] in ("XLAT", "fwd") and isinstance(e.get("ret"), int) and e["ret"] < 0]
    by_call = Counter((e["call"], e.get("errno")) for e in failed)
    for (call, err), n in sorted(by_call.items(), key=lambda x: -x[1]):
        hint = ""
        if call == "sendto":
            hint = " (loopback delivery to nxmesh's proxy socket failing would show up here: known unknown #1)"
        elif call == "bind":
            hint = " (a rewritten bind failing: the game may need its virtual address on a real interface)"
        findings.append("%d translated %s call(s) failed with errno %s%s." % (n, call, err, hint))

    xlat_send = counts[("sendto", "XLAT")]
    xlat_recv = counts[("recvfrom", "XLAT")]
    if xlat_send and not xlat_recv:
        findings.append("The game sent %d packet(s) to peers but received none from them: check the other console's "
                        "trace, and the peer path/loss in nxmesh-stats.txt." % xlat_send)
    if xlat_send and xlat_recv:
        findings.append("Translation works both ways: %d sends and %d receives rewritten." % (xlat_send, xlat_recv))

    udp_idle = [fd for fd, t in sockets.items() if t.startswith("dgram") and not used.get(fd)]
    if udp_idle and not xlat_send:
        findings.append("UDP socket(s) %s were created but never used with send/sendto/recv/recvfrom/connect/bind "
                        "that the mitm can see: the game may be using SendMMsg/RecvMMsg or another call "
                        "(known unknown #3)." % ", ".join(map(str, sorted(udp_idle))))
    if any(t.startswith("stream") for t in sockets.values()):
        findings.append("The game opened TCP socket(s); only UDP addresses are translated (known unknown #3).")
    seen_plain = counts[("send", "seen")] + counts[("recv", "seen")]
    if seen_plain:
        findings.append("%d connected-socket send/recv call(s) seen; they carry no address, so they rely on "
                        "connect() having been translated." % seen_plain)

    lines = ["%d events over %.1f s." % (len(events), (events[-1]["ms"] - events[0]["ms"]) / 1000.0), "", "Calls:"]
    for (call, kind), n in sorted(counts.items()):
        lines.append("  %-14s %-4s %6d" % (call, kind, n))
    if sockets:
        lines += ["", "Sockets created: " + ", ".join("fd %d %s" % (fd, t) for fd, t in sorted(sockets.items()))]
    lines += ["", "Traffic profile:"] + ["  " + l for l in profile(events)]
    lines += ["", "Findings:"] + (["  - " + f for f in findings] if findings else ["  - nothing unusual"])
    lines += ["", "Kinds: XLAT = address rewritten by nxmesh, pass = not a virtual address so untouched, "
              "fwd = forwarded with result, seen = observed only."]
    return "\n".join(lines)


SOCKOPT_NAMES = {
    (0xFFFF, 0x0004): "SO_REUSEADDR", (0xFFFF, 0x0020): "SO_BROADCAST", (0xFFFF, 0x0200): "SO_REUSEPORT",
    (0xFFFF, 0x1001): "SO_SNDBUF", (0xFFFF, 0x1002): "SO_RCVBUF", (0xFFFF, 0x1005): "SO_SNDTIMEO",
    (0xFFFF, 0x1006): "SO_RCVTIMEO", (0xFFFF, 0x0080): "SO_LINGER", (0xFFFF, 0x0008): "SO_KEEPALIVE",
    (0, 2): "IP_HDRINCL", (0, 3): "IP_TOS", (0, 4): "IP_TTL", (0, 9): "IP_MULTICAST_IF",
    (0, 10): "IP_MULTICAST_TTL", (0, 11): "IP_MULTICAST_LOOP", (0, 12): "IP_ADD_MEMBERSHIP",
    (6, 1): "TCP_NODELAY",
}


def _is_broadcast(addr):
    host = addr.rsplit(":", 1)[0]
    return host == "255.255.255.255" or host.endswith(".255")


def _common_prefix(heads):
    if not heads:
        return ""
    first = heads[0]
    n = len(first)
    for h in heads[1:]:
        n = min(n, len(h))
        while n and h[:n] != first[:n]:
            n -= 2
    return first[:n]


def profile(events):
    """What the game's traffic looks like: who it talks to, how often, how big,
    socket options, and the bytes every packet starts with. The same in every
    mode; in observe mode this is the real local wireless traffic."""
    out = []
    span_ms = max(1, events[-1]["ms"] - events[0]["ms"])

    binds = sorted({e.get("addr", "?") for e in events if e["call"] == "bind"})
    if binds:
        out.append("bound: " + ", ".join(binds))

    opts = []
    for e in events:
        if e["call"] == "setsockopt":
            name = SOCKOPT_NAMES.get((e.get("level", 0) & 0xFFFF, e.get("opt", 0)), "level %s opt %s" % (e.get("level"), e.get("opt")))
            item = "fd %d %s=%s" % (e["fd"], name, e.get("val"))
            if item not in opts:
                opts.append(item)
    if opts:
        out.append("socket options: " + ", ".join(opts))

    def table(title, rows):
        if not rows:
            return
        out.append(title)
        for key, sizes, heads, first_ms, last_ms in rows:
            rate = len(sizes) * 1000.0 / max(1, last_ms - first_ms) if len(sizes) > 1 else 0.0
            bits = "%-22s %6d pkts  %5.1f/s  size %d-%d avg %.0f" % (
                key, len(sizes), rate, min(sizes), max(sizes), sum(sizes) / float(len(sizes)))
            if _is_broadcast(key):
                bits += "  [broadcast]"
            prefix = _common_prefix(heads)
            if prefix:
                bits += "  starts %s" % prefix
            out.append("  " + bits)

    def group(pred, key_of, size_of):
        by = {}
        for e in events:
            if not pred(e):
                continue
            size = size_of(e)
            if size is None:
                continue
            k = key_of(e)
            sizes, heads, first, last = by.setdefault(k, ([], [], e["ms"], e["ms"]))
            sizes.append(size)
            if "head" in e:
                heads.append(e["head"])
            by[k] = (sizes, heads, first, e["ms"])
        return sorted(((k,) + v for k, v in by.items()), key=lambda r: -len(r[1]))

    sends = group(lambda e: e["call"] == "sendto", lambda e: e.get("addr", "?"), lambda e: e.get("len"))
    table("sent, by destination (as the game addressed it):", sends)
    connected = group(lambda e: e["call"] == "send", lambda e: "fd %d (connected)" % e["fd"], lambda e: e.get("len"))
    table("sent on connected sockets:", connected)
    recvs = group(lambda e: e["call"] == "recvfrom" and isinstance(e.get("ret"), int) and e["ret"] > 0,
                  lambda e: e.get("as", e.get("addr", "?")), lambda e: e["ret"])
    table("received, by real source:", recvs)
    if not (sends or connected or recvs):
        out.append("no packets seen")
    out.append("(over %.1f s of trace)" % (span_ms / 1000.0))
    return out
