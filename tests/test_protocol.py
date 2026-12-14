import contextlib
import io
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest

from authd.client import cli, exchange
from authd.transport import one
from authd.broker import initialize, Broker
from authd.policy import decode, Refused, MAX_WIRE


class LocalProtocol(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = folder.name + "/socket"
        self.db = Path(folder.name) / "ledger"
        initialize(self.db)
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(self.listener.close)
        self.listener.bind(self.path)
        os.chmod(self.path, 0o600)
        self.listener.listen()
        self.listener.settimeout(3)

    def serve(self, uid=None):
        def run():
            broker = Broker(self.db, uid or os.getuid() or 900)
            try:
                one(self.listener, broker)
            finally:
                broker.close()
        t = threading.Thread(target=run)
        t.start()
        self.addCleanup(t.join)

    def test_real_client(self):
        self.serve()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(cli(["status"], self.path, os.getuid()), 0)
        self.assertEqual(decode(output.getvalue().encode())["controller"], "submit_only")

    def test_peer_credentials(self):
        if os.getuid() == 0:
            self.skipTest("root is the system owner")
        self.serve(os.getuid() + 1)
        self.assertEqual(exchange(self.path, {"op": "status"}, os.getuid())["error"], "denied")

    def test_client_rejects_untrusted_socket_owner(self):
        with self.assertRaises(Refused):
            exchange(self.path, {"op": "status"}, os.getuid() + 1)

    def test_oversized_packet(self):
        self.serve()
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
            s.settimeout(3)
            s.connect(self.path)
            s.send(b"x" * (MAX_WIRE + 1))
            self.assertFalse(decode(s.recv(512))["ok"])

    def test_bad_schema_returns_sanitized_error(self):
        self.serve()
        r = exchange(self.path, {"op": "submit", "role": "owner"}, os.getuid())
        self.assertEqual(r, {"ok": False, "error": "action_denied"})
