"""Tests for the PC side of nxdbg (tools/nxdbg) against the fake console.

The console side (sysmodule/nxdbg) speaks the same protocol over USB; this
exercises framing, every command, the input-script parser, the trace analyser
and the MCP server over real stdio."""

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools", "nxdbg"))

from nxdbg import protocol as P  # noqa: E402
from nxdbg import trace  # noqa: E402
from nxdbg.client import NxdbgError, connect  # noqa: E402
from nxdbg.fake import FakeConsole  # noqa: E402

# Lines in the exact format bsd_trace.cpp writes.
SAMPLE_TRACE = """\
# nxmesh socket trace: ms kind call fd ...  (XLAT = address rewritten by nxmesh)
    10001 fwd  socket        fd=5 type=2 ret=5 errno=0
    10002 XLAT bind          fd=5 addr=10.13.0.1:12345 as=0.0.0.0:12345 ret=0 errno=0
    10003 pass sendto        fd=5 len=64 flags=0x0 addr=10.13.255.255:12345
    10010 XLAT sendto        fd=5 len=120 flags=0x0 addr=10.13.0.2:12345 as=127.0.0.1:40001 ret=120 errno=0
    10011 XLAT sendto        fd=5 len=120 flags=0x0 addr=10.13.0.2:12345 as=127.0.0.1:40001 ret=-1 errno=111
    10020 XLAT recvfrom      fd=5 len=1500 flags=0x0 addr=10.13.0.2:12345 as=127.0.0.1:40001 ret=120 errno=0
    10030 fwd  socket        fd=6 type=2 ret=6 errno=0
    10040 seen close         fd=6
"""


class NxdbgTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.fake = FakeConsole(cls.tmp.name).start()
        cls.c = connect(cls.fake.spec)

    @classmethod
    def tearDownClass(cls):
        cls.c.close()
        cls.fake.stop()
        cls.tmp.cleanup()

    def test_ping_and_info(self):
        self.assertEqual(self.c.ping(b"hello"), b"hello")
        self.assertEqual(self.c.ping(b"x" * 100000), b"x" * 100000)
        info = self.c.info()
        self.assertEqual(info["nxdbg"], P.VERSION)

    def test_input(self):
        self.fake.pad_log.clear()
        self.c.press("L+R", hold_ms=80)
        self.assertEqual(self.fake.pad_log[0][0], (1 << 6) | (1 << 7))
        self.assertEqual(self.fake.pad_log[0][5], 80)
        self.assertEqual(self.fake.pad_log[1][0], 0)
        total = self.c.sequence("A 100, wait 300; ls=1:-1 250\n# comment\nHOME+DUP")
        self.assertEqual(total, 750)
        self.assertEqual(self.fake.pad_log[-2][1:3], (32767, -32767))
        self.assertEqual(self.fake.pad_log[-1][0], (1 << 18) | (1 << 13))
        self.c.pad_set(P.parse_buttons("ZL"), lx=100)
        self.assertEqual(self.fake.pad_log[-1][:2], (1 << 8, 100))
        self.c.pad_detach()
        self.assertFalse(self.c.info()["pad_attached"])

    def test_sequence_too_long(self):
        with self.assertRaises(NxdbgError) as cm:
            self.c.sequence([(0, 0, 0, 0, 0, 121000)])
        self.assertEqual(cm.exception.result, P.ERR_TOO_LARGE)

    def test_parse(self):
        self.assertEqual(P.parse_buttons("+"), 1 << 10)
        self.assertEqual(P.parse_buttons("a++"), (1 << 0) | (1 << 10))
        self.assertEqual(P.parse_buttons("zl+dup"), (1 << 8) | (1 << 13))
        self.assertEqual(P.parse_buttons("wait"), 0)
        self.assertEqual(P.parse_step("rs=0.5:0 1.5s"), (0, 0, 0, 16384, 0, 1500))
        self.assertEqual(P.parse_step("ls=-32767:100 20ms")[1:3], (-32767, 100))
        with self.assertRaises(ValueError):
            P.parse_buttons("Q")
        with self.assertRaises(ValueError):
            P.parse_sequence(" , ;")

    def test_files(self):
        c = self.c
        c.mkdir("sdmc:/config")
        c.mkdir("sdmc:/config/nxmesh")
        big = os.urandom(P.MAX_REQUEST * 2 + 123)  # split over several requests
        c.write("sdmc:/config/nxmesh/blob.bin", big)
        self.assertEqual(c.stat("sdmc:/config/nxmesh/blob.bin"), len(big))
        self.assertEqual(c.read("sdmc:/config/nxmesh/blob.bin"), big)
        self.assertEqual(c.read("sdmc:/config/nxmesh/blob.bin", 10, 5), big[10:15])
        self.assertIsNone(c.stat("sdmc:/config"))
        c.write("sdmc:/log.txt", b"one\ntwo\n")
        c.write("sdmc:/log.txt", b"three\n", append=True)
        self.assertEqual(c.tail("sdmc:/log.txt", 8), b"three\n")
        names = {e["name"]: e for e in c.listdir("sdmc:/")}
        self.assertTrue(names["config"]["dir"])
        self.assertEqual(names["log.txt"]["size"], 14)
        c.delete("sdmc:/log.txt")
        with self.assertRaises(NxdbgError) as cm:
            c.stat("sdmc:/log.txt")
        self.assertEqual(cm.exception.result, P.ERR_NOT_FOUND)
        with self.assertRaises(ValueError):
            c.read("/etc/passwd")
        with self.assertRaises(NxdbgError) as cm:
            c.read("sdmc:/../../etc/passwd")
        self.assertEqual(cm.exception.result, P.ERR_BAD_PATH)

    def test_screenshot(self):
        jpeg = self.c.screenshot()
        self.assertEqual(jpeg[:2], b"\xff\xd8")

    def test_trace_summary(self):
        events = trace.parse(SAMPLE_TRACE)
        self.assertEqual(len(events), 8)
        self.assertEqual(events[3]["ret"], 120)
        report = trace.summarize(SAMPLE_TRACE)
        self.assertIn("UNtranslated", report)
        self.assertIn("errno 111", report)
        self.assertIn("Translation works both ways", report)
        self.assertIn("No trace events", trace.summarize("# header only\n"))
        idle = "    1 fwd  socket        fd=7 type=2 ret=7 errno=0\n"
        self.assertIn("SendMMsg", trace.summarize(idle))

    def test_mcp_server_stdio(self):
        os.makedirs(os.path.join(self.tmp.name, "config", "nxmesh"), exist_ok=True)
        with open(os.path.join(self.tmp.name, "nxmesh-trace.log"), "w") as f:
            f.write(SAMPLE_TRACE)
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "press_buttons", "arguments": {"buttons": "A", "settle_ms": 0}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "nxmesh_config", "arguments": {"set": {"mode": "internet", "trace": "yes"}}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
             "params": {"name": "nxmesh_config", "arguments": {"set": {"trace": "no", "lobby": "abc"}}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "nxmesh_trace", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
             "params": {"name": "press_buttons", "arguments": {"buttons": "NOPE"}}},
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "nxmesh_status", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 9, "method": "bogus"},
        ]
        env = dict(os.environ, NXDBG=self.fake.spec, PYTHONPATH=os.path.join(ROOT, "tools", "nxdbg"))
        proc = subprocess.run([sys.executable, "-m", "nxdbg.mcp_server"], input="\n".join(json.dumps(r) for r in requests) + "\n",
                              capture_output=True, text=True, env=env, timeout=60)
        replies = {r["id"]: r for r in map(json.loads, proc.stdout.splitlines())}
        self.assertEqual(sorted(replies), [1, 2, 3, 4, 5, 6, 7, 8, 9])  # no reply to the notification
        self.assertEqual(replies[1]["result"]["protocolVersion"], "2025-06-18")
        names = {t["name"] for t in replies[2]["result"]["tools"]}
        self.assertTrue({"screenshot", "press_buttons", "input_sequence", "nxmesh_trace", "reboot_console"} <= names)
        content = replies[3]["result"]["content"]
        self.assertFalse(replies[3]["result"]["isError"])
        self.assertEqual(content[1]["type"], "image")
        self.assertEqual(base64.b64decode(content[1]["data"])[:2], b"\xff\xd8")
        with open(os.path.join(self.tmp.name, "config", "nxmesh", "config.ini")) as f:
            self.assertEqual(f.read(), "mode = internet\ntrace = no\nlobby = abc\n")
        self.assertIn("Translation works both ways", replies[6]["result"]["content"][0]["text"])
        self.assertTrue(replies[7]["result"]["isError"])
        self.assertIn("missing: set log=yes", replies[8]["result"]["content"][0]["text"])
        self.assertEqual(replies[9]["error"]["code"], -32601)


if __name__ == "__main__":
    unittest.main(verbosity=2)
