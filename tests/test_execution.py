import tempfile
import unittest
from pathlib import Path
from authd.broker import Broker, initialize
from authd.owner import execute, review
from authd.policy import Refused

A = {"prompt": "ok", "max_output": 60}
ID = "c" * 32
ACTION = "model.openai"


class OwnerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        db = Path(folder.name) / "db"
        initialize(db)
        self.b = Broker(db, 123)
        self.addCleanup(self.b.close)
        self.call("submit", action=ACTION, id=ID, data=A)

    def call(self, op, **kw):
        rep = self.b.handle(0, {"op":op, **kw})
        if not rep["ok"]:
            raise Refused(rep["error"])
        return rep

    def test_owner_end_to_end(self):
        requests, phrase = review(self.call, [ID], lambda row: {"scope": "demo"})
        called = []
        with self.assertRaises(Refused):
            execute(self.call, requests, "wrong", lambda row: called.append(row))
        self.assertFalse(called)
        def success(row):
            called.append(row)
            return "ok", {"text": "retained in memory"}
        receipt = execute(self.call, requests, phrase, success)
        self.assertEqual(receipt[0]["state"], "ok")
        self.assertEqual(len(called), 1)
        self.assertNotIn("retained", str(receipt))
        self.assertEqual(self.call("result", id=ID)["result"]["text"], "retained in memory")

    def test_change_after_review(self):
        requests, phrase = review(self.call, [ID], lambda row: {})
        requests[0]["data"]["max_output"] = 99
        with self.assertRaises(Refused):
            execute(self.call, requests, phrase, lambda row: self.fail())
        self.assertEqual(self.call("inspect", id=ID)["data"]["max_output"], 60)

    def test_cancel_race(self):
        requests, phrase = review(self.call, [ID], lambda row: {})
        self.call("cancel", id=ID)
        with self.assertRaises(Refused):
            execute(self.call, requests, phrase, lambda row: self.fail())

    def test_bad_ids_cannot_be_approved(self):
        for ids in ([ID, ID], [], ["xyz"], [ID] * 9):
            with self.assertRaises(Refused):
                review(self.call, ids, lambda row: {})

    def test_unknown_stops_batch(self):
        other = "d" * 32
        self.call("submit", action="colab.usage", id=other, data={})
        rows, phrase = review(self.call, [ID, other], lambda row: {})
        def fail(row):
            raise RuntimeError("sensitive exception")
        out = execute(self.call, rows, phrase, fail)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["state"], "unknown")
        self.assertNotIn("sensitive", repr(out))
        self.assertEqual(self.call("inspect", id=other)["state"], "pending")
