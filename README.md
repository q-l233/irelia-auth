# Irelia Auth

A Linux authorization broker for a headless agent. A local controller submits a typed operation. An owner reviews the exact inputs and target. A separate, narrowly scoped executor can run the approved operation once. The broker keeps receipts without saving prompts, output text or access tokens in SQLite.

This repository contains the portable Python core, provider adapters, offline tests and a development CLI. System service installation, device enrollment, credentials and owner-specific resource policy belong to the deployment. The development server has no executor and makes no provider calls.

## Try a local request

Use Python 3.12 on Linux as an ordinary user. The core has no third-party dependencies. Run these commands from the project root.

```bash
python3 -B -m unittest discover -s tests
demo=$(mktemp -d)
python3 -B -m authd "$demo" init
python3 -B -m authd "$demo" serve &
broker_pid=$!
for i in {1..50}; do
  if [ -S "$demo/socket" ]; then break; fi
  sleep 0.1
done
python3 -B -m authd "$demo" status
python3 -B -m authd "$demo" can model.deepseek
printf '%s\n' '{"prompt":"Explain a binary search","max_output":128}' |
  python3 -B -m authd "$demo" submit model.deepseek
python3 -B -m authd "$demo" requests
python3 -B -m authd "$demo" audit
kill -TERM "$broker_pid"\nwait "$broker_pid" || true
```

The request stays `pending`. The status `owner_required` means the action can be proposed. It says nothing about the presence of a key, a provider login, an enabled account or available funds. For a second run, use a fresh demo directory. Keep the original ledger if you need its receipts.

## Integration surface

| Module | Responsibility |
| --- | --- |
| [policy](authd/policy.py) | Strict JSON, closed action schemas, text limits and fixed model identifiers |
| [transport](authd/transport.py) | One bounded Unix sequenced packet and kernel-supplied peer credentials |
| [broker](authd/broker.py) | Request state, per-action suspension, audit trail and metadata observations |
| [owner](authd/owner.py) | Review and confirm up to eight exact proposals, stop on the first non-success |
| [providers](authd/providers.py) | Text inference and scoped project or Compute Engine operations |
| [jobs](authd/jobs.py) | Reviewable single-program Colab jobs and assignment cleanup checks |
| [client](authd/client.py) | Submit, query, cancel and collect results |

The cloud adapter reads the enrolled service account, verifies its identity, requests a short-lived token and checks the project before using a VM. It never provisions IAM. The optional Colab worker uses the Python interface of the [official Colab CLI](https://github.com/googlecolab/google-colab-cli) in an isolated runtime. The integration targets version 0.8.0. Pin and revalidate this dependency before upgrades. The Academy release and Antigravity actions define request formats for site-specific executors.

See [the operation reference](docs/protocol.md) and [security assumptions](SECURITY.md). Verify service isolation, independent owner authentication and actual least privilege on the target host before enabling real operations. Real requests may be billable.
