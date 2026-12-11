"""High-level API over the nxdbg protocol."""

import json
import os
import struct
import threading
import time

from . import protocol as P
from .transport import TransportError, open_transport

DEFAULT_TIMEOUT_MS = 5000
WRITE_PIECE = int(os.environ.get("NXDBG_WRITE_PIECE", 4096))


class NxdbgError(Exception):
    def __init__(self, message, result=None):
        super().__init__(message)
        self.result = result


class Client:
    def __init__(self, transport, spec=None):
        self.t = transport
        self.spec = spec
        self.seq = 0
        self.lock = threading.Lock()

    # -- framing ------------------------------------------------------------

    def call(self, cmd, payload=b"", timeout_ms=DEFAULT_TIMEOUT_MS):
        if len(payload) > P.MAX_REQUEST:
            raise NxdbgError("request too large (%d bytes, max %d)" % (len(payload), P.MAX_REQUEST))
        with self.lock:
            self.seq = (self.seq + 1) & 0xFFFFFFFF
            seq = self.seq
            try:
                self.t.write(P.pack_header(P.MAGIC_REQ, cmd, seq, 0, len(payload)), timeout_ms)
                if payload:
                    self.t.write(payload, timeout_ms)
                while True:
                    magic, rcmd, _flags, rseq, result, length = P.HEADER.unpack(
                        self.t.read_exact(P.HEADER.size, timeout_ms))
                    if magic != P.MAGIC_RESP:
                        raise NxdbgError("bad response magic 0x%08X" % magic)
                    data = self.t.read_exact(length, timeout_ms) if length else b""
                    if rseq == seq and rcmd == cmd:
                        break
                    # A late answer to an earlier, timed-out request: skip it.
            except (TransportError, NxdbgError):
                self.t.drain()
                raise
        if result != 0:
            raise NxdbgError(P.describe_result(result), result)
        return data

    def close(self):
        self.t.close()

    def reconnect(self):
        """Open the transport again (after a reboot or a replug)."""
        try:
            self.t.close()
        except Exception:
            pass
        self.t = open_transport(self.spec)

    # -- commands -----------------------------------------------------------

    def ping(self, data=b"nxdbg"):
        return self.call(P.CMD_PING, data)

    def info(self):
        return json.loads(self.call(P.CMD_INFO).decode("utf-8"))

    def pad_set(self, buttons=0, lx=0, ly=0, rx=0, ry=0):
        self.call(P.CMD_PAD_SET, P.PAD_STATE.pack(buttons, lx, ly, rx, ry))

    def sequence(self, steps):
        """steps: [(buttons, lx, ly, rx, ry, ms)], or a text script (see
        protocol.parse_sequence). Played back by the console's own timer."""
        if isinstance(steps, str):
            steps = P.parse_sequence(steps)
        total = sum(s[5] for s in steps)
        self.call(P.CMD_PAD_SEQUENCE, P.pack_sequence(steps), timeout_ms=total + DEFAULT_TIMEOUT_MS)
        return total

    def press(self, buttons, hold_ms=100, release_ms=100):
        """Press and release. A release gap keeps two presses from merging."""
        if isinstance(buttons, str):
            buttons = P.parse_buttons(buttons)
        return self.sequence([(buttons, 0, 0, 0, 0, hold_ms), (0, 0, 0, 0, 0, release_ms)])

    def pad_detach(self):
        self.call(P.CMD_PAD_DETACH)

    def screenshot(self):
        """JPEG bytes of the current screen."""
        return self.call(P.CMD_SCREENSHOT, timeout_ms=10000)

    def listdir(self, path):
        text = self.call(P.CMD_FILE_LIST, P.pack_path(path)).decode("utf-8", "replace")
        entries = []
        for line in text.splitlines():
            if line.startswith("d "):
                entries.append({"name": line[2:], "dir": True, "size": None})
            elif line.startswith("f "):
                size, _, name = line[2:].partition(" ")
                entries.append({"name": name, "dir": False, "size": int(size)})
        return entries

    def stat(self, path):
        """Size in bytes, None for a directory; raises NxdbgError if missing."""
        (size,) = struct.unpack("<Q", self.call(P.CMD_FILE_STAT, P.pack_path(path)))
        return None if size == 0xFFFFFFFFFFFFFFFF else size

    def read(self, path, offset=0, size=1 << 24):
        return self.call(P.CMD_FILE_READ, struct.pack("<QI", offset, size) + P.pack_path(path),
                         timeout_ms=max(DEFAULT_TIMEOUT_MS, size // 1000))

    def tail(self, path, max_bytes=16384):
        size = self.stat(path)
        offset = max(0, (size or 0) - max_bytes)
        data = self.read(path, offset, max_bytes)
        if offset:
            nl = data.find(b"\n")
            data = data[nl + 1:] if nl >= 0 else data
        return data

    def write(self, path, data, append=False):
        """Writes in pieces that fit a request; append=False replaces the file."""
        p = P.pack_path(path)
        # Large host-to-console requests hung the console's USB reads on real
        # hardware (Windows, WinUSB); small pieces avoid that.
        room = min(P.MAX_REQUEST - 4 - len(p), WRITE_PIECE)
        first = True
        pos = 0
        while first or pos < len(data):
            piece = data[pos:pos + room]
            mode = 1 if (append or not first) else 0
            self.call(P.CMD_FILE_WRITE, struct.pack("<BBH", mode, 0, len(p)) + p + piece)
            pos += len(piece)
            first = False

    def delete(self, path):
        self.call(P.CMD_FILE_DELETE, P.pack_path(path))

    def mkdir(self, path):
        self.call(P.CMD_MKDIR, P.pack_path(path))

    def reboot(self):
        self.call(P.CMD_REBOOT)

    def ldn_monitor(self):
        """The console's own local wireless state via ldn:m (see ldn.decode_monitor)."""
        from .ldn import decode_monitor
        return decode_monitor(self.call(P.CMD_LDN_MONITOR))

    def download(self, path, local_path):
        with open(local_path, "wb") as f:
            f.write(self.read(path))

    def wait_for_console(self, timeout_s=120):
        """After a reboot: retry until the console answers again."""
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            try:
                self.reconnect()
                self.ping()
                return True
            except (TransportError, NxdbgError):
                time.sleep(2)
        return False


def connect(spec=None):
    """spec: 'usb' (default) or 'tcp://host:port'. Also read from $NXDBG."""
    spec = spec or os.environ.get("NXDBG") or "usb"
    return Client(open_transport(spec), spec)
