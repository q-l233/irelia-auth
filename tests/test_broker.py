import os
from pathlib import Path
import tempfile
import unittest
from authd.broker import Broker, initialize, TTL, LEASE, RESULT_TTL
from authd.policy import ACTIONS, Refused, encode

UID = 1234
RID = "1" * 32
SECOND = "2" * 32
ACTION = "model.deepseek"
DATA = {"prompt": "test sensitive payload", "max_output": 64}
REPLY = {"text": "test sensitive reply"}


class BrokerCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = Path(folder.name) / "ledger"
        self.now = 50000
        initialize(self.db)
        self.restart()
        self.addCleanup(lambda: self.b.close())

    def restart(self):
        if hasattr(self, "b"):
            self.b.close()
        self.b = Broker(self.db, UID, clock=lambda: self.now)

    def call(self, op, uid=UID, **params):
        return self.b.handle(uid, {"op": op, **params})

    def ok(self, op, uid=UID, **params):
        r = self.call(op, uid, **params)
        self.assertTrue(r["ok"], r)
        return r

    def denied(self, code, op, uid=UID, **params):
        self.assertEqual(self.call(op, uid, **params), {"ok": False, "error": code})

    def submit(self, rid=RID, action=ACTION, data=DATA):
        return self.ok("submit", id=rid, action=action, data=data)

    def claim(self):
        review = self.ok("inspect", 0, id=RID)
        return self.ok("claim", 0, id=RID, seal=review["seal"])

    def test_complete_and_no_plaintext(self):
        self.assertEqual(self.submit()["state"], "pending")
        self.assertEqual(self.submit()["state"], "pending")
        self.denied("id_used", "submit", id=RID, action=ACTION, data=dict(DATA, prompt="different"))
        self.denied("not_available", "result", id=RID)
        self.denied("denied", "inspect", id=RID)
        self.denied("changed", "claim", 0, id=RID, seal="0" * 64)
        self.assertEqual(self.claim()["state"], "running")
        self.denied("not_pending", "inspect", 0, id=RID)
        self.denied("denied", "finish", id=RID, outcome="ok", result=REPLY)
        self.ok("finish", 0, id=RID, outcome="ok", result=REPLY)
        self.denied("not_running", "finish", 0, id=RID, outcome="ok", result=REPLY)
        self.assertEqual(self.ok("result", id=RID)["result"], REPLY)
        self.denied("not_available", "result", id=RID)
        self.restart()
        self.assertEqual(self.ok("receipt", id=RID)["state"], "ok")
        self.denied("id_used", "submit", id=RID, action=ACTION, data=DATA)
        for saved in (self.db.read_bytes(), encode(self.ok("audit")), encode(self.ok("requests"))):
            self.assertNotIn(DATA["prompt"].encode(), saved)
            self.assertNotIn(REPLY["text"].encode(), saved)

    def test_denied_peer_spoof_and_untrusted_text(self):
        self.denied("denied", "status", UID + 1)
        self.denied("invalid", "status", role="owner")
        self.denied("denied", "freeze", action=ACTION)
        self.denied("action_denied", "submit", action="secret_untrusted", id=RID, data={})
        self.denied("invalid", "submit", action=ACTION, id="secret_untrusted", data=DATA)
        self.denied("invalid", "secret_untrusted")
        self.assertNotIn(b"secret_untrusted", encode(self.ok("audit")))

    def test_pending_and_response_ttls(self):
        self.submit()
        self.now += TTL
        self.denied("not_pending", "inspect", 0, id=RID)
        self.assertEqual(self.ok("receipt", id=RID)["state"], "expired")
        self.submit(SECOND)
        self.restart()
        self.assertEqual(self.ok("receipt", id=SECOND)["state"], "lost")
        self.submit("3" * 32)
        self.ok("cancel", id="3" * 32)
        self.assertEqual(self.ok("receipt", id="3" * 32)["state"], "cancelled")

    def test_result_expires(self):
        self.submit()
        self.claim()
        self.ok("finish", 0, id=RID, outcome="ok", result=REPLY)
        self.now += RESULT_TTL
        self.denied("not_available", "result", id=RID)

    def test_freeze_invalidates_queued_work(self):
        self.submit()
        self.ok("freeze", 0, action=ACTION)
        self.restart()
        self.denied("frozen", "submit", id=SECOND, action=ACTION, data=DATA)
        self.assertEqual(self.ok("receipt", id=RID)["state"], "cancelled")
        self.ok("thaw", 0, action=ACTION)
        self.submit(SECOND)

    def test_crash_holds_provider_and_needs_owner_reconciliation(self):
        self.submit()
        self.claim()
        self.restart()
        self.assertEqual(self.ok("receipt", id=RID)["state"], "unknown")
        self.denied("unresolved", "submit", id=SECOND, action=ACTION, data=DATA)
        self.denied("denied", "resolve", id=RID, disposition="verified_done")
        self.ok("resolve", 0, id=RID, disposition="verified_done")
        self.submit(SECOND)

    def test_timeout_and_unfinished_operation_no_retry(self):
        self.submit()
        self.claim()
        self.now += LEASE
        self.denied("not_running", "finish", 0, id=RID, outcome="ok", result={})
        self.denied("unresolved", "submit", id=SECOND, action=ACTION, data=DATA)
        self.ok("resolve", 0, id=RID, disposition="verified_none")
        self.submit(SECOND)

    def test_missing_and_duplicate_db(self):
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            initialize(self.db)
        with self.assertRaises((Refused, OSError)):
            Broker(self.db.parent / "missing", UID)

    def test_catalog_and_observations(self):
        self.assertEqual(set(self.ok("catalog")["actions"]), set(ACTIONS))
        self.assertEqual(self.ok("can", action=ACTION)["permission"], "owner_required")
        self.denied("invalid", "snapshot", statuses={"x": "hello"})
        self.denied("invalid", "snapshot", statuses={"deepseek": "untrusted"})
        self.ok("snapshot", statuses={"deepseek": "unknown"})
        self.assertIn("deepseek", self.ok("observations")["items"])

    def test_external_scope_and_observations_do_not_grant_access(self):
        self.ok("snapshot", statuses={"google": "ready"})
        self.denied("action_denied", "can", action="google.iam")
        self.denied("denied", "maintenance", resource="google", event="check", outcome="ok")
        self.ok("maintenance", 0, resource="google", event="check", outcome="ok")
        self.denied("invalid", "maintenance", 0, resource="google", event="credentials", outcome="ok")
        self.denied("invalid", "submit", id=RID, action=ACTION, data=DATA, authorizer="owner")
        self.denied("denied", "resolve", id=RID, disposition="verified_none")
        self.denied("denied", "claim", id=RID, seal="0" * 64)

    def test_local_bridge(self):
        self.b.close()
        self.b = Broker(self.db, UID, clock=lambda: self.now, local={"local.health": "google"})
        self.assertEqual(self.ok("can", action="local.health")["permission"], "local_only")
        self.ok("bridge", action="local.health", outcome="started", id=RID)
        self.ok("bridge", action="local.health", outcome="ok", id=RID)
        self.denied("action_denied", "bridge", action=ACTION, outcome="started", id=RID)
        self.denied("action_denied", "submit", action="local.health", id=RID, data={})
        self.ok("freeze", 0, action="local.health")
        self.denied("frozen", "bridge", action="local.health", outcome="started", id=RID)

    def test_frozen_and_accepted_modes(self):
        self.submit(action="google.instance.start", data={"target": "lab"})
        self.claim()
        self.ok("finish", 0, id=RID, outcome="accepted", result={"status": "PENDING"})
        self.denied("unresolved", "can", action="google.instance.stop")
        self.ok("can", action="google.instance.get")
        self.ok("resolve", 0, id=RID, disposition="verified_done")
        self.ok("can", action="google.instance.stop")

    def test_time_reversal_closes_requests(self):
        self.submit()
        self.now -= 1
        with self.assertRaises(Refused):
            self.claim()

    def test_capacity(self):
        for i in range(32):
            self.submit("%032x" % i)
        self.denied("capacity", "submit", id=RID, action=ACTION, data=DATA)

    def test_audit_cursor_and_denial_coverage(self):
        for _ in range(105):
            self.denied("action_denied", "can", action="diagnostic")
        first = self.ok("audit")["items"]
        self.assertEqual(len(first), 100)
        second = self.ok("audit", before=first[-1]["seq"])["items"]
        self.assertEqual(len(second), 5)
        self.assertTrue(all(r["decision"]=="action_denied" and r["op"]=="can" for r in second))
        for bad in (-1, True, "1", 2**65):
            self.denied("invalid", "audit", before=bad)
