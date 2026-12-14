import unittest
from authd.policy import ACTIONS, check, encode, decode, Refused, validate

A = {"prompt": "算术测试", "max_output": 96}
DIGEST = "sha256:" + "f" * 64
BUILD = "11111111-1111-4111-8111-111111111111"


class Protocol(unittest.TestCase):
    def test_strict_json(self):
        self.assertEqual(decode(encode(A)), A)
        for raw in (b'{"x":0,"x":1}', b'{"a":{"x":1,"x":2}}', b'{"a":NaN}',
                    b'{"a":1.2}', b'[]', b'{"a":"\\ud800"}', b'\xff', b' ' * 100000):
            with self.subTest(raw=raw[:12]), self.assertRaises(Refused):
                decode(raw)

    def test_closed_shapes(self):
        for op in ("model.deepseek", "model.openai"):
            check(validate(op, A) == A)
            for bad in (True, 0, 1, -1, 10000, "1"):
                with self.assertRaises(Refused):
                    validate(op, dict(A, max_output=bad))
            for bad in ("", " ", "x" * 10000, "\x00", "a\x1b", "\u202e",
                        "Authorization: Bearer " + "a" * 20):
                with self.assertRaises(Refused):
                    validate(op, dict(A, prompt=bad))
        for op in ACTIONS:
            with self.assertRaises(Refused):
                validate(op, {"url": "example.invalid"})
        for op in ["shell", "google.iam", "academy.delete", "key.get", "proxy", []]:
            with self.assertRaises(Refused):
                validate(op, {})

    def test_cloud(self):
        validate("google.project.get", {"target": "dev"})
        for verb in ("start", "stop", "get"):
            op = "google.instance." + verb
            validate(op, {"target": "lab-2"})
            for bad in ("..", "--x", "/", "a.b", "x\n", "a" * 70):
                with self.assertRaises(Refused):
                    validate(op, {"target": bad})
        for stage in ("preview", "promote", "rollback"):
            op = "academy." + stage
            validate(op, {"image": DIGEST, "build": BUILD})
            for bad in ("latest", "sha256:a", DIGEST + "0"):
                with self.assertRaises(Refused):
                    validate(op, {"image": bad, "build": BUILD})

    def test_native(self):
        for op in ("antigravity.login", "antigravity.usage", "colab.login", "colab.usage"):
            validate(op, {})
            with self.assertRaises(Refused):
                validate(op, {"command": "env"})
        job = dict(job="runtime", hardware="cpu", timeout=90)
        validate("colab.run", job)
        validate("colab.run", dict(job= DIGEST, hardware="t4", timeout=60))
        for fields in (dict(job="file"), dict(job="../path"), dict(hardware="a100"),
                       dict(timeout=True), dict(timeout=99999), dict(env={})):
            with self.assertRaises(Refused):
                validate("colab.run", {**job, **fields})
