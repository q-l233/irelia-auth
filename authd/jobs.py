"""A single owner-reviewed Python program on one fresh Colab assignment."""
import hashlib
import os
from pathlib import Path

from .policy import DIGEST, check, matches, safe_text, validate
from .providers import Unknown

BUILTIN = {
    "runtime": b"import platform\nprint(platform.python_version())\n",
    "primes": (b"print(sum(all(x % i for i in range(2, int(x ** .5)+1))"
               b" for x in range(2, 10001)))\n"),
}


def identify(raw):
    check(type(raw) is bytes and not raw.startswith(b"#!"))
    safe_text(raw.decode(), 32768)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def script(job, raw):
    if job in BUILTIN:
        check(raw is None)
        return BUILTIN[job]
    check(matches(DIGEST, job) and identify(raw) == job)
    return raw


class AssignmentGuard:
    """Never touch a pre-existing session. Never retry a submitted release."""
    def __init__(self, api):
        self.api = api
        self.existing = {row.endpoint for row in api.list_assignments()}
        self.endpoint = None
        self.started = self.attempted = self.confirmed = False

    def assign(self, *args, **kwargs):
        check(not self.started)
        self.started = True
        response = self.api.assign(*args, **kwargs)
        endpoint = response.endpoint
        if not endpoint or endpoint in self.existing:
            raise Unknown()
        self.endpoint = endpoint
        return response

    def unassign(self, endpoint):
        check(endpoint and endpoint == self.endpoint and not self.attempted)
        self.attempted = True
        response = self.api.unassign(endpoint)
        self.confirmed = True
        return response

    def verify(self):
        try:
            if not self.endpoint:
                raise Unknown()
            if not self.attempted:
                self.unassign(self.endpoint)
            if not self.confirmed or any(s.endpoint == self.endpoint for s in self.api.list_assignments()):
                raise Unknown()
        except Exception:
            raise Unknown() from None

    def __getattr__(self, name):
        return getattr(self.api, name)


class MemoryHistory:
    def __init__(self):
        self.chunks = []

    def log_event(self, name, event, data=None, **kwargs):
        if event == "execution":
            self.chunks = [o["text"] for o in data["outputs"]
                           if o.get("output_type") == "stream" and o.get("name") == "stdout"]

    def result(self):
        text = "".join(self.chunks)
        if text:
            safe_text(text, 8192)
        return {"stdout": text, "released": True}


def run_job(api, payload, raw, scratch, session):
    """Worker-only. The caller supplies an empty private RAM directory and a hard deadline."""
    validate("colab.run", payload)
    source = script(payload["job"], raw)
    check(matches(r"[a-f0-9]{32}", session))
    from colab_cli.commands import run
    from colab_cli.common import state
    path = Path(scratch) / "task.py"
    with path.open("xb") as f:
        f.write(source)
    os.environ["COLAB_CLI_ASSIGN_RETRIES"] = "0"
    guard = AssignmentGuard(api)
    history = MemoryHistory()
    state._client = guard
    state._history = history
    state.config_path = str(path.parent / "sessions.json")
    # Suppress image display and terminal rendering. Capture plain stdout only.
    run._make_run_output_hook = lambda *a, **kw: lambda *args, **kwargs: None
    try:
        run.run_command(None, str(path), session="job-" + session, keep=False,
                        gpu="T4" if payload["hardware"] == "t4" else None,
                        timeout=payload["timeout"])
    finally:
        if guard.started:
            guard.verify()
    return history.result()
