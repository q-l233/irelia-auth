import unittest

from scripts.check import validate_file, ALLOWED


class ReleaseTests(unittest.TestCase):
    def test_only_reviewed_paths(self):
        self.assertIn("authd/policy.py", ALLOWED)
        self.assertIn("tests/test_release.py", ALLOWED)
        for path in (".env", ".github/workflows/deploy.yml", "authd/site.py",
                     "tests/credentials.json", "README.md/../config", "state.sqlite"):
            with self.assertRaises(ValueError):
                validate_file(path, b"metadata")

    def test_sensitive_examples_are_generated_only_at_runtime(self):
        examples = [
            "sk-" + "a"*48, "AIza" + "a"*35, "ghp_" + "x"*40,
            "github_" + "pat_" + "x"*64,
            "-----BEGIN " + "PRIVATE KEY-----",
            "Bearer " + "z"*40, "password" + ' = "' + "demo"*9 + '"',
            "https://" + "user:example@example.invalid",
            "/home" + "/fixture/user", "192." + "168.10.10",
            "C:" + "\\Users\\example", "aa"*32, "x"*2048,
        ]
        for data in examples:
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                validate_file("README.md", data.encode())
        for raw in (b"\0", b"\xff", b"x" * 150000):
            with self.assertRaises(ValueError):
                validate_file("README.md", raw)

    def test_clean(self):
        validate_file("README.md", b"Use a dedicated credential. Keep it outside Git.")
