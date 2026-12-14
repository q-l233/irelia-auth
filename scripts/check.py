"""Check exact tracked bytes before publication. Never print matching content."""
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess

ROOT = Path(__file__).resolve().parent.parent
ALLOWED = frozenset("""
.gitignore AGENTS.md README.md SECURITY.md docs/protocol.md scripts/check.py
authd/__init__.py authd/__main__.py authd/broker.py authd/client.py authd/jobs.py
authd/owner.py authd/policy.py authd/providers.py authd/transport.py
tests/test_broker.py tests/test_execution.py tests/test_jobs.py tests/test_policy.py
tests/test_protocol.py tests/test_providers.py tests/test_release.py
""".split())

PATTERNS = (
    r"-----BEGIN [A-Z0-9 ]{0,50}(?:KEY|CERTIFICATE)-----",
    r"(?:sk-|gh[pousr]_|github_pat_|AIza|ya29\.|AKIA|ASIA|hf_|xox[baprs]-)[A-Za-z0-9._-]{15,}",
    r"(?i)\bBearer\s+[a-z0-9._~+/-]{12,}",
    r"""(?i)\b(?:token|password|passphrase|api[_-]?key|(?:client|app)[_-]?secret|refresh_token|access_token)["']?\s*[:=]\s*["'][a-z0-9._/+~-]{12,}""",
    r"(?i)https?://[^\s/]+@",
    r"(?i)/(?:home|users|run/user)/[a-z0-9_][a-z0-9_.-]+",
    r"(?i)[a-z]:\\users\\",
    r"\b(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)\d{1,3}\.\d{1,3}",
    r"""(?i)(?:\.internal|\.ts\.net)(?:/|\s|$)|\.local(?:/|["'])""",
    r"[A-Za-z0-9+/=_-]{48,}",
    r"\b[a-fA-F0-9]{32,}\b",
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]",
)


def validate_file(path, raw):
    if path not in ALLOWED or len(raw) > 128 * 1024:
        raise ValueError("path or size")
    data = raw.decode("utf-8")
    for index, pattern in enumerate(PATTERNS):
        scan = data
        if index == 9 and path.startswith("tests/"):
            scan = re.sub(r"(?m)^(    def )test_[a-z_]+\(self\):", r"\1test(self):", data)
        if path == "docs/protocol.md":
            scan = scan.replace('"' + "1" * 32 + '"', '"example-id"')
            if index == 9:
                scan = re.sub(r"https://(?:docs\.cloud\.google\.com|developers\.openai\.com)/[a-z0-9./]+",
                              "documentation", scan)
        found = re.search(pattern, scan)
        if found:
            raise ValueError("rule %d at line %d" % (index, scan.count("\n", 0, found.start()) + 1))


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def manifest():
    entries = git("ls-files", "--stage", "-z")
    result = {}
    for entry in entries.split(b"\x00"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        path = name.decode("utf-8")
        mode, oid, stage = meta.split()
        if mode != b"100644" or stage != b"0" or path not in ALLOWED or path in result:
            raise ValueError("unreviewed index entry")
        current = ROOT / path
        info = current.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                current.resolve(strict=True) != current or info.st_size > 128 * 1024):
            raise ValueError("unsafe local entry")
        blob = git("cat-file", "blob", oid.decode())
        if blob != current.read_bytes():
            raise ValueError("unstaged changes at " + path)
        try:
            validate_file(path, blob)
        except ValueError as exc:
            raise ValueError(path + " rejected by " + str(exc)) from None
        result[path] = {"blob": oid.decode(), "sha256": hashlib.sha256(blob).hexdigest()}
    if result.keys() != ALLOWED:
        raise ValueError("incomplete index")
    return result


if __name__ == "__main__":
    print(json.dumps(manifest(), sort_keys=True))
