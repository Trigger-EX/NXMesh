"""Wire format. Mirrors sysmodule/nxdbg/source/proto.h; keep the two in step."""

import re
import struct

MAGIC_REQ = 0x4244584E  # "NXDB"
MAGIC_RESP = 0x5244584E  # "NXDR"
VERSION = 2  # 2: LDN_MONITOR
MAX_REQUEST = 256 << 10

HEADER = struct.Struct("<IHHIII")  # magic, cmd, flags, seq, result, len
PAD_STATE = struct.Struct("<Qiiii")
PAD_STEP = struct.Struct("<QiiiiI")

CMD_PING = 0x01
CMD_INFO = 0x02
CMD_PAD_SET = 0x10
CMD_PAD_SEQUENCE = 0x11
CMD_PAD_DETACH = 0x12
CMD_SCREENSHOT = 0x20
CMD_FILE_LIST = 0x30
CMD_FILE_READ = 0x31
CMD_FILE_WRITE = 0x32
CMD_FILE_DELETE = 0x33
CMD_MKDIR = 0x34
CMD_FILE_STAT = 0x35
CMD_REBOOT = 0x40
CMD_LDN_MONITOR = 0x50


def nxdbg_result(desc):
    return 0x1DB | (desc << 9)


ERR_UNKNOWN_CMD = nxdbg_result(1)
ERR_BAD_PAYLOAD = nxdbg_result(2)
ERR_BAD_PATH = nxdbg_result(3)
ERR_IO = nxdbg_result(4)
ERR_TOO_LARGE = nxdbg_result(5)
ERR_NOT_FOUND = nxdbg_result(6)

ERROR_NAMES = {
    ERR_UNKNOWN_CMD: "unknown command",
    ERR_BAD_PAYLOAD: "bad payload",
    ERR_BAD_PATH: "bad path (must start with sdmc:/)",
    ERR_IO: "I/O error",
    ERR_TOO_LARGE: "too large",
    ERR_NOT_FOUND: "not found",
}


def describe_result(rc):
    if rc in ERROR_NAMES:
        return ERROR_NAMES[rc]
    module, desc = rc & 0x1FF, (rc >> 9) & 0x1FFF
    return "result 0x%X (%04d-%04d)" % (rc, 2000 + module, desc)


# HidNpadButton bit numbers; HOME and Capture are the hiddbg extras.
BUTTONS = {
    "A": 0, "B": 1, "X": 2, "Y": 3,
    "LSTICK": 4, "RSTICK": 5,
    "L": 6, "R": 7, "ZL": 8, "ZR": 9,
    "PLUS": 10, "MINUS": 11,
    "DLEFT": 12, "DUP": 13, "DRIGHT": 14, "DDOWN": 15,
    "HOME": 18, "CAPTURE": 19,
}
ALIASES = {
    "+": "PLUS", "START": "PLUS", "-": "MINUS", "SELECT": "MINUS",
    "LEFT": "DLEFT", "UP": "DUP", "RIGHT": "DRIGHT", "DOWN": "DDOWN",
    "LS": "LSTICK", "RS": "RSTICK", "L3": "LSTICK", "R3": "RSTICK",
}
STICK_MAX = 32767
DEFAULT_STEP_MS = 100


def parse_buttons(text):
    """'A', 'L+R', 'zl+dup' -> bitmask. 'none' / 'wait' / '' -> 0."""
    text = text.strip().upper()
    if text in ("", "NONE", "WAIT", "RELEASE"):
        return 0
    mask = 0
    # '+' doubles as the PLUS button name; split only between names.
    for name in re.split(r"(?<=[A-Z0-9])\+(?=[A-Z+-])", text):
        name = ALIASES.get(name, name)
        if name not in BUTTONS:
            raise ValueError("unknown button %r (known: %s)" % (name, ", ".join(sorted(BUTTONS))))
        mask |= 1 << BUTTONS[name]
    return mask


def button_names(mask):
    return "+".join(n for n, b in BUTTONS.items() if mask & (1 << b)) or "none"


def _axis(v):
    f = float(v)
    if -1.0 <= f <= 1.0 and not re.fullmatch(r"-?\d{2,}", v.strip()):
        return int(round(f * STICK_MAX))
    return max(-STICK_MAX, min(STICK_MAX, int(f)))


def parse_step(text):
    """One step: space-separated tokens, any order.
         A+B        buttons held (or 'wait'/'none' for nothing)
         ls=X:Y     left stick, X and Y in -1..1 (or raw -32767..32767)
         rs=X:Y     right stick
         150 / 150ms  duration (default 100 ms)
    Returns (buttons, lx, ly, rx, ry, ms)."""
    buttons, lx, ly, rx, ry, ms = 0, 0, 0, 0, 0, DEFAULT_STEP_MS
    for tok in text.split():
        low = tok.lower()
        if low.startswith(("ls=", "rs=")):
            try:
                x, y = low[3:].split(":")
            except ValueError:
                raise ValueError("stick must be ls=X:Y, got %r" % tok)
            if low[0] == "l":
                lx, ly = _axis(x), _axis(y)
            else:
                rx, ry = _axis(x), _axis(y)
        elif re.fullmatch(r"\d+(ms)?", low):
            ms = int(low.rstrip("ms"))
        elif re.fullmatch(r"\d+(\.\d+)?s", low):
            ms = int(float(low[:-1]) * 1000)
        else:
            buttons |= parse_buttons(tok)
    return buttons, lx, ly, rx, ry, ms


def parse_sequence(text):
    """Steps separated by ',' ';' or newlines, e.g.
         'A 100, wait 300, DDOWN 80, wait 80, ls=1:0 500, L+R 200'
    Lines starting with '#' are comments."""
    steps = []
    for line in text.splitlines():
        line = line.split("#", 1)[0]
        for part in re.split(r"[;,]", line):
            if part.strip():
                steps.append(parse_step(part))
    if not steps:
        raise ValueError("empty input sequence")
    return steps


def pack_header(magic, cmd, seq, result, length):
    return HEADER.pack(magic, cmd, 0, seq, result, length)


def pack_sequence(steps):
    return struct.pack("<I", len(steps)) + b"".join(PAD_STEP.pack(*s) for s in steps)


def pack_path(path):
    data = path.encode("utf-8")
    if not path.startswith("sdmc:/"):
        raise ValueError("paths must start with sdmc:/")
    return data
