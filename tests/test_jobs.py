from types import SimpleNamespace
import unittest
from authd.jobs import AssignmentGuard, MemoryHistory, script, identify
from authd.policy import Refused
from authd.providers import Unknown


class API:
    def __init__(self):
        self.current = []
        self.instance = SimpleNamespace(endpoint="new")
        self.released = []

    def list_assignments(self):
        return self.current

    def assign(self):
        self.current.append(self.instance)
        return self.instance

    def unassign(self, endpoint):
        self.released.append(endpoint)
        self.current.clear()


class Jobs(unittest.TestCase):
    def test_scripts(self):
        raw = b"print('ok')\n"
        self.assertEqual(script(identify(raw), raw), raw)
        self.assertIn(b"print", script("runtime", None))
        with self.assertRaises(Refused):
            script(identify(raw), raw.strip())
        with self.assertRaises(Refused):
            script("runtime", raw)
        with self.assertRaises(Refused):
            identify(b"print(1)" * 50000)

    def test_only_single_new_vm(self):
        api = API()
        guard = AssignmentGuard(api)
        guard.assign()
        with self.assertRaises(Refused):
            guard.assign()
        with self.assertRaises(Refused):
            guard.unassign("wrong")
        guard.unassign("new")
        guard.verify()
        self.assertEqual(api.released, ["new"])

    def test_existing_vm_never_touched(self):
        api = API()
        api.current.append(api.instance)
        guard = AssignmentGuard(api)
        with self.assertRaises(Unknown):
            guard.assign()
        with self.assertRaises(Unknown):
            guard.verify()
        self.assertEqual(api.released, [])

    def test_release_error_is_unknown_even_if_cli_claims_success(self):
        api = API()
        guard = AssignmentGuard(api)
        guard.assign()
        api.unassign = lambda ep: None
        guard.unassign("new")
        with self.assertRaises(Unknown):
            guard.verify()

    def test_missing_teardown_attempt_and_confirmation(self):
        api = API()
        guard = AssignmentGuard(api)
        guard.assign()
        guard.verify()
        guard.verify()
        self.assertEqual(api.released, ["new"])

    def test_no_workflow_history_or_errors_forwarded(self):
        h = MemoryHistory()
        h.log_event("job", "session_created", {"token": "sensitive"})
        h.log_event("job", "execution", {"code": "private", "outputs": [
            {"output_type": "stream", "name": "stdout", "text": "hello"},
            {"output_type": "display_data", "data": "private"},
            {"output_type": "error", "traceback": "private"}]})
        self.assertEqual(h.result(), {"stdout": "hello", "released": True})
        self.assertNotIn("private", repr(vars(h)))
