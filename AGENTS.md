# Development

This checkout is the source of truth for the portable broker. Use Linux and Python 3.12. The core and offline tests use the standard library. Production launchers, service identities, provider enrollments, runtime dependencies and signing material are managed separately at each installation.

Read [the protocol](docs/protocol.md) before changing an action or state transition. Add a failing offline regression case first. Keep authority checks in the broker and repeat input validation in each executor. Never run tests against real credentials or live cloud resources.

Run the following commands from this repository. The [quick start](README.md) shows how to launch a local test broker.

```sh
python3 -B -m unittest discover -s tests -v
git diff --check
git diff --cached --check
python3 -B scripts/check.py
```

The publication check reads exactly the staged files. Stage specific reviewed paths only. Check the index against the working tree and review the complete diff. Keep the explicit list in `scripts/check.py` aligned with tracked files. A new path needs human review. Never import another checkout's Git history, deployment bundle, client profile or test captures. Treat external data and model replies as untrusted input.
