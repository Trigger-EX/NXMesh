"""A fake console speaking the nxdbg protocol over TCP, for tests and for
trying the CLI or the MCP server without hardware. sdmc:/ maps to a local
directory; input is recorded, not acted on; screenshots are a fixed image."""

import base64
import json
import os
import socket
import socketserver
import struct
import threading
import time

from . import protocol as P

_JPEG = base64.b64decode("""
/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAA0JCgsKCA0LCgsODg0PEyAVExISEyccHhcgLikxMC4p
LSwzOko+MzZGNywtQFdBRkxOUlNSMj5aYVpQYEpRUk//2wBDAQ4ODhMREyYVFSZPNS01T09PT09P
T09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0//wAARCAC0AUADASIA
AhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQA
AAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3
ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWm
p6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEA
AwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSEx
BhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElK
U1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3
uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDz6iii
thBRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUU
AFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQA
UUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABR
RRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFF
FABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUU
AFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQA
UUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABW
rp2kQ3lvavJdtFLd3TW0SCLcNwCYJORgZcDofxrKqxBfXNv9n8mTb9mmM8Xyg7XO3n3+4vB44pAX
4NEWa1t7n7VtjnViP3fI2KzSd+wHHrkdOcWv7N0z7H5nmSeX/Zv2jzth3b/tOzOzdjO35cZx3rLj
1W+iCLHPhUChV2LgbcgcY/2mz65Oc5p/9tahv3ebH/qfI2+Qm3y92/btxjG7npRqBdl8PxQsscl8
fMltHvIAIch4wjMMnd8pO08c4ostOtbrQ4WLPHK9xL5kghDEIix4GSwAGX74HPXgZYniGUWckckZ
kneOSPzSVwFcEEY25HBOACB049aFtqV3aw+TDIoiyx2NGrA7tucgg5+4n0xRqBp3OhLb6ZPLI237
HeXEE0ygtuKiMIoGe5Lc+nrwKrarow06FibuKSWOXypYwyEhsHphicDBHIHbiq7avfu0jNPnzXld
wUXDGTG/Ix32r9CMjFMutRu7uIRzyhlB3HCKpY4xliBljjuc0agXn0e2jluo5L9g1kD9qUQ5KkMF
+TnDfMwHO31qZfD0W62R78h7ucQ24EOQ2UjZWb5uARKueuPeqB1rUCQTMp4IYGJCH4x84x8546tm
mHVb4zwzGf8AeQTefGdo+V/l56f7C8dOKNQLy6HF9gF614xhSISSskO4LnA2g7uWDMAQdvryKn/4
R+M2kZEyrtaSR5yQu6LZAU4ZgoP731HXqcCs1NZ1BIhEsybAApUxId4AwA3HzYHTOcUDWdQ5zOGD
MzENGrA7gARgjGMKvHT5R6UagQaharZ3jwLMkyqFIdCCCCAexIzzg4J571XqS4nluZ2mnfdI3U4x
+nYe1R0wCiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiii
gAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKA
CiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAK
KKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAoo
ooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiii
gAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKA
CiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAK
KKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAoo
ooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiii
gAooooAKKKKACiiigAooooAKKKKACiiigD//2Q==
""")


class FakeConsole:
    def __init__(self, root, host="127.0.0.1", port=0, realtime=False):
        self.root = os.path.abspath(root)
        self.realtime = realtime  # sleep through input sequences like the console
        self.pad_log = []  # (buttons, lx, ly, rx, ry, ms) as received
        self.pad_attached = False
        self.reboots = 0
        # LDN_MONITOR answer: idle console (ldn:m state None, not in a network).
        # Tests replace it with a built NetworkInfo.
        idle_rc = 0xCB | (32 << 9)
        self.ldn_monitor = struct.pack("<IIIIII", 0, 0, idle_rc, idle_rc, 0, 0) + bytes(0x480)
        fake = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                fake._serve(self.request)

        socketserver.ThreadingTCPServer.allow_reuse_address = True
        self.server = socketserver.ThreadingTCPServer((host, port), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.spec = "tcp://%s:%d" % (host, self.port)

    def start(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    # -- plumbing -----------------------------------------------------------

    def _local(self, raw):
        path = raw.decode("utf-8")
        if not path.startswith("sdmc:/") or "\0" in path:
            raise _Fail(P.ERR_BAD_PATH)
        local = os.path.normpath(os.path.join(self.root, path[6:]))
        if local != self.root and not local.startswith(self.root + os.sep):
            raise _Fail(P.ERR_BAD_PATH)
        return local

    def _serve(self, sock):
        def recv_exact(n):
            buf = bytearray()
            while len(buf) < n:
                chunk = sock.recv(n - len(buf))
                if not chunk:
                    raise EOFError
                buf += chunk
            return bytes(buf)

        try:
            while True:
                magic, cmd, _f, seq, _r, length = P.HEADER.unpack(recv_exact(P.HEADER.size))
                payload = recv_exact(length) if length else b""
                if magic != P.MAGIC_REQ:
                    continue
                try:
                    result, data = 0, self._dispatch(cmd, payload)
                except _Fail as e:
                    result, data = e.result, b""
                sock.sendall(P.pack_header(P.MAGIC_RESP, cmd, seq, result, len(data)))
                if data:
                    sock.sendall(data)
        except (EOFError, OSError):
            pass

    def _dispatch(self, cmd, p):
        if len(p) > P.MAX_REQUEST:
            raise _Fail(P.ERR_TOO_LARGE)
        if cmd == P.CMD_PING:
            return p
        if cmd == P.CMD_INFO:
            return json.dumps({
                "nxdbg": P.VERSION, "firmware": "fake", "atmosphere": "fake",
                "application_running": True, "application_pid": 0x51,
                "application_program_id": "01006A800016E000", "pad_attached": self.pad_attached,
            }).encode()
        if cmd == P.CMD_PAD_SET:
            if len(p) != P.PAD_STATE.size:
                raise _Fail(P.ERR_BAD_PAYLOAD)
            self.pad_attached = True
            self.pad_log.append(P.PAD_STATE.unpack(p) + (None,))
            return b""
        if cmd == P.CMD_PAD_SEQUENCE:
            if len(p) < 4:
                raise _Fail(P.ERR_BAD_PAYLOAD)
            (count,) = struct.unpack_from("<I", p)
            if count == 0 or len(p) != 4 + count * P.PAD_STEP.size:
                raise _Fail(P.ERR_BAD_PAYLOAD)
            steps = [P.PAD_STEP.unpack_from(p, 4 + i * P.PAD_STEP.size) for i in range(count)]
            if sum(s[5] for s in steps) > 120000:
                raise _Fail(P.ERR_TOO_LARGE)
            self.pad_attached = True
            for s in steps:
                self.pad_log.append(s)
                if self.realtime:
                    time.sleep(s[5] / 1000)
            return b""
        if cmd == P.CMD_PAD_DETACH:
            self.pad_attached = False
            return b""
        if cmd == P.CMD_SCREENSHOT:
            return _JPEG
        if cmd == P.CMD_FILE_LIST:
            d = self._local(p)
            if not os.path.isdir(d):
                raise _Fail(P.ERR_NOT_FOUND)
            lines = []
            for name in sorted(os.listdir(d)):
                full = os.path.join(d, name)
                lines.append("d %s" % name if os.path.isdir(full) else "f %d %s" % (os.path.getsize(full), name))
            return ("\n".join(lines) + ("\n" if lines else "")).encode()
        if cmd == P.CMD_FILE_STAT:
            f = self._local(p)
            if not os.path.exists(f):
                raise _Fail(P.ERR_NOT_FOUND)
            return struct.pack("<Q", 0xFFFFFFFFFFFFFFFF if os.path.isdir(f) else os.path.getsize(f))
        if cmd == P.CMD_FILE_READ:
            if len(p) < 12:
                raise _Fail(P.ERR_BAD_PAYLOAD)
            offset, size = struct.unpack_from("<QI", p)
            f = self._local(p[12:])
            if not os.path.isfile(f):
                raise _Fail(P.ERR_NOT_FOUND)
            with open(f, "rb") as fh:
                fh.seek(offset)
                return fh.read(min(size, 16 << 20))
        if cmd == P.CMD_FILE_WRITE:
            if len(p) < 4:
                raise _Fail(P.ERR_BAD_PAYLOAD)
            append, _pad, plen = struct.unpack_from("<BBH", p)
            f = self._local(p[4:4 + plen])
            parent = os.path.dirname(f)
            if not os.path.isdir(parent):
                raise _Fail(P.ERR_NOT_FOUND)
            with open(f, "ab" if append else "wb") as fh:
                fh.write(p[4 + plen:])
            return b""
        if cmd == P.CMD_FILE_DELETE:
            f = self._local(p)
            try:
                os.rmdir(f) if os.path.isdir(f) else os.remove(f)
            except FileNotFoundError:
                raise _Fail(P.ERR_NOT_FOUND)
            except OSError:
                raise _Fail(P.ERR_IO)
            return b""
        if cmd == P.CMD_MKDIR:
            os.makedirs(self._local(p), exist_ok=True)
            return b""
        if cmd == P.CMD_LDN_MONITOR:
            return self.ldn_monitor
        if cmd == P.CMD_REBOOT:
            self.reboots += 1
            return b""
        raise _Fail(P.ERR_UNKNOWN_CMD)


class _Fail(Exception):
    def __init__(self, result):
        super().__init__(result)
        self.result = result
