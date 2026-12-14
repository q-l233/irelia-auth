from unittest import TestCase
from unittest.mock import patch
from authd.policy import Refused, encode
from authd.providers import infer, cloud, Transport, Unknown, validate_target

PROMPT = {"prompt": "say ok", "max_output": 64}
TARGET = dict(project="demo-target", number="123456789", alias="lab",
              identity="123456789012345678901", instance="sample", instance_id="6789",
              zone="us-central1-a")
REQ = "1234" * 8
READ = {"target": "lab"}
ACCOUNT = dict(email="auth-resource-ops@demo-target.iam.gserviceaccount.com",
               uniqueId=TARGET["identity"], projectId=TARGET["project"])
PROJECT = dict(projectId=TARGET["project"], name="projects/123456789", state="ACTIVE")
VM = dict(name="sample", id="6789", status="RUNNING", disks=[{"type": "PERSISTENT"}])


class Http:
    def __init__(self, *responses):
        self.responses = iter(responses)
        self.calls = []

    def __call__(self, *args):
        self.calls.append(args)
        return next(self.responses)


class ProviderTests(TestCase):
    def test_openai(self):
        http = Http({"status": "completed", "output": [
            {"type": "message", "role": "assistant",
             "content": [{"type": "output_text", "text": "ok"}]}]})
        self.assertEqual(infer("model.openai", PROMPT, "test", http)["text"], "ok")
        (host, method, path, _, body), = http.calls
        self.assertEqual((host, method, path), ("api.openai.com", "POST", "/v1/responses"))
        self.assertFalse(body["store"])
        self.assertEqual(body["tools"], [])
        self.assertEqual(body["max_output_tokens"], 64)

    def test_deepseek(self):
        http = Http({"choices": [{"finish_reason": "length", "message": {
            "content": "ok", "reasoning_content": "not passed through"}}]})
        reply = infer("model.deepseek", PROMPT, "test", http)
        self.assertEqual(reply, dict(text="ok", truncated=True))
        (host, method, path, _, body), = http.calls
        self.assertEqual((host, method, path), ("api.deepseek.com", "POST", "/chat/completions"))
        self.assertEqual(body["thinking"], {"type": "disabled"})
        self.assertEqual(body["max_tokens"], 64)

    def test_unexpected_or_empty_response_is_never_success(self):
        for r in ({}, {"status": "failed"}, {"status": "completed", "output": []},
                  {"status": "completed", "output": [{"type": "function_call"}]}):
            with self.assertRaises(Unknown):
                infer("model.openai", PROMPT, "test", Http(r))
        with self.assertRaises(Unknown):
            infer("model.deepseek", PROMPT, "test", Http({
                "choices": [{"finish_reason": "stop", "message": {"content": " "}}]}))

    def test_no_redirect_or_retry_or_error_reflection(self):
        with patch("authd.providers.HTTPSConnection") as cls:
            conn = cls.return_value
            res = conn.getresponse.return_value
            res.status = 307
            res.read.return_value = b"private error"
            with self.assertRaises(Unknown):
                Transport()("api.openai.com", "POST", "/v1/responses", "test", {})
            self.assertEqual(conn.request.call_count, 1)
            self.assertTrue(conn.close.called)
            res.status = 401
            with self.assertRaisesRegex(Refused, "rejected"):
                Transport()("api.openai.com", "POST", "/v1/responses", "test", {})
            res.status = 200
            res.getheader.return_value = "application/json"
            res.read.return_value = encode({"float": 2.3})
            self.assertEqual(Transport()("api.openai.com", "POST", "/v1/responses", "test", {}),
                             {"float": 2.3})

    def test_compute_start_and_minimal_read(self):
        http = Http(ACCOUNT, {"accessToken": "delegate"}, PROJECT, dict(VM, status="TERMINATED"),
                    {"id": "89", "status": "PENDING"})
        result = cloud("google.instance.start", READ, REQ, TARGET, "source", http)
        self.assertEqual(result, {"operation": "89", "status": "PENDING"})
        self.assertEqual([c[3] for c in http.calls], ["source"] * 2 + ["delegate"] * 3)
        self.assertEqual(http.calls[1][4]["lifetime"], "300s")
        self.assertIn("/start?requestId=", http.calls[4][2])
        self.assertEqual(http.calls[4][1], "POST")
        http = Http(ACCOUNT, {"accessToken": "delegate"}, PROJECT, dict(VM, metadata={"private": "x"}))
        result = cloud("google.instance.get", READ, REQ, TARGET, "source", http)
        self.assertEqual(result, {"status": "RUNNING"})
        self.assertEqual(len(http.calls), 4)

    def test_stop_refuses_scratch_disks_and_drift(self):
        for vm in (dict(VM, disks=[{"type": "SCRATCH"}]), dict(VM, id="111"),
                   dict(VM, disks=[]), dict(VM, status="TERMINATED")):
            http = Http(ACCOUNT, {"accessToken": "delegate"}, PROJECT, vm)
            with self.assertRaises(Refused):
                cloud("google.instance.stop", READ, REQ, TARGET, "source", http)
            self.assertEqual(len(http.calls), 4)

    def test_sa_target_and_project_pins(self):
        for bad in (dict(identity="1"), dict(project="other/cloud"), dict(alias=".."),
                    dict(instance="../change"), dict(zone="x"), dict(allow_iam=True)):
            with self.assertRaises(Refused):
                validate_target({**TARGET, **bad})
        for account in (dict(ACCOUNT, disabled=True), dict(ACCOUNT, uniqueId="1"),
                        dict(ACCOUNT, email="other")):
            http = Http(account)
            with self.assertRaises(Refused):
                cloud("google.project.get", READ, REQ, TARGET, "source", http)
            self.assertEqual(len(http.calls), 1)
        http = Http(ACCOUNT, {"accessToken": "delegate"},
                    dict(projectId=TARGET["project"], name="projects/123456789", state="ACTIVE"))
        self.assertEqual(cloud("google.project.get", READ, REQ, TARGET, "source", http),
                         {"state": "ACTIVE"})
        with self.assertRaises(Refused):
            cloud("google.instance.get", {"target": "other"}, REQ, TARGET, "source", Http())

    def test_compute_cannot_cross_project_number(self):
        http = Http(ACCOUNT, {"accessToken": "delegate"},
                    dict(projectId="wrong", name="projects/123456789", state="ACTIVE"))
        with self.assertRaises(Refused):
            cloud("google.instance.get", READ, REQ, TARGET, "source", http)
        self.assertIn("cloudresourcemanager.", http.calls[-1][0])
