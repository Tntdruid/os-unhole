"""python3 tests/monitor_test.py"""
import os
import socket
import sys
import tempfile
import threading
import time
import types
import unittest

for name in ("fcntl", "syslog"):    # findes ikke på Windows
    try:
        __import__(name)
    except ImportError:
        sys.modules[name] = types.SimpleNamespace(
            flock=lambda *a: None, LOCK_EX=2, LOCK_NB=4, syslog=lambda *a: None, LOG_NOTICE=5)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "opnsense", "scripts", "unhole"))
sys.dont_write_bytecode = True
import monitor  # noqa: E402


class Server:
    """Svarer på 127.0.0.x med det, testen vælger."""

    def __init__(self, ip, port=0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((ip, port))
        self.port, self.mode, self.asked = self.sock.getsockname()[1], "ok", 0
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                q, addr = self.sock.recvfrom(4096)
            except OSError:
                return
            self.asked += 1
            if self.mode == "tavs" or (self.mode == "taber den første" and self.asked % 3 == 1):
                continue
            rcode, answers = (2, 0) if self.mode == "fejl" else (0, 0 if self.mode == "tomt" else 1)
            ident = b"\0\0" if self.mode == "forkert id" and q[:2] != b"\0\0" else q[:2]
            self.sock.sendto(ident + bytes([0x81, 0x80 | rcode, 0, 1, 0, answers]) + q[8:], addr)


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        monitor.CONFIG, monitor.STATE = (os.path.join(tmp.name, n) for n in ("config.xml", "state.json"))
        monitor.TIMEOUT, self.reloads = 0.2, 0
        monitor.subprocess = types.SimpleNamespace(DEVNULL=None, run=self.reloaded)
        self.a = Server("127.0.0.1")
        self.b = Server("127.0.0.2", self.a.port)
        self.addCleanup(self.a.sock.close)
        self.addCleanup(self.b.sock.close)
        self.config()

    def reloaded(self, *args, **kw):
        self.reloads += 1

    def config(self, enabled=1, servers="127.0.0.1,127.0.0.2"):
        with open(monitor.CONFIG, "w", encoding="utf-8") as f:
            f.write("<opnsense><OPNsense><unhole><general><enabled>%d</enabled><servers>%s</servers><mode>redirect</mode>"
                    "</general></unhole></OPNsense></opnsense>" % (enabled, servers))

    def check(self, force=False):
        before = self.reloads
        monitor.run(force, self.a.port)
        return self.reloads - before, monitor.status()["active"]

    def test_answers(self):
        for mode, up in (("ok", True), ("taber den første", True), ("tavs", False), ("fejl", False), ("tomt", False), ("forkert id", False)):
            self.a.mode, self.a.asked = mode, 0
            self.assertEqual(monitor.probe("127.0.0.1", self.a.port)["up"], up, mode)

    def test_reloads_only_on_change(self):
        self.assertEqual(self.check(), (1, ["127.0.0.1"]), "første kontrol efter opstart")
        self.assertEqual(self.check(), (0, ["127.0.0.1"]))
        self.b.mode = "tavs"
        self.assertEqual(self.check(), (0, ["127.0.0.1"]), "reserven er ikke i brug")
        self.b.mode, self.a.mode = "ok", "tavs"
        self.assertEqual(self.check(), (1, ["127.0.0.2"]))
        self.b.mode = "tavs"
        self.assertEqual(self.check(), (1, []), "ingen svarer: reglerne tages ud")
        self.assertEqual(self.check(), (0, []))
        self.a.mode = "ok"
        self.assertEqual(self.check(), (1, ["127.0.0.1"]))

    def test_old_state_is_not_trusted(self):
        self.check()
        state = monitor.load()
        state["time"] = time.time() - 900
        monitor.save(state)
        self.assertEqual(monitor.status()["active"], [])
        self.assertEqual(self.check(), (1, ["127.0.0.1"]), "firewallen havde set bort fra den gamle")
        with open(monitor.STATE, "w", encoding="utf-8") as f:
            f.write("{ødelagt")
        self.assertEqual(self.check(), (1, ["127.0.0.1"]))

    def test_disabled(self):
        self.check()
        self.config(enabled=0)
        self.assertEqual(self.check(force=True), (1, []))
        self.assertEqual(monitor.load()["up"], [])
        with open(monitor.CONFIG, "w", encoding="utf-8") as f:
            f.write("<opnsense/>")
        self.assertEqual(monitor.status(), {"enabled": False, "mode": "redirect", "servers": [], "active": []})

    def test_first_per_family(self):
        self.assertEqual(monitor.active(["fd00::1", "10.0.0.1", "10.0.0.2"], ["10.0.0.2", "10.0.0.1", "fd00::1"]), ["fd00::1", "10.0.0.1"])


if __name__ == "__main__":
    unittest.main()
