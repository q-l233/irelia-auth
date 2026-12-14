# Security boundaries

The development CLI exercises a queue with synthetic input. Do not give a development checkout, demo socket or owner-editable plugin access to a privileged production launcher.

## Host requirements

- Install the broker as a dedicated, unprivileged service. Keep network access and deployment credentials out of that service. Protect its ledger, the socket's parent directory and the installed code. Use a system-managed Unix socket with a restricted group.
- The peer UID comes from the kernel. UID zero is the authority for review, claim, completion and maintenance. All processes with the configured controller UID share one identity. Give mutually untrusted callers different identities and separate entry points. A privileged host administrator can change or bypass these controls.
- Verify owner presence independently at a trusted terminal. Display exact inputs, scope, target, cost implications and the confirmation challenge. A request ID, digest or metadata observation never authorizes execution. Reject missing registrations and expired grants.
- Revalidate the request inside a single-purpose worker. Pass one required credential through an isolated credential facility. Keep personal sessions, inherited environment variables, cloud defaults, arbitrary command strings and custom destination URLs out of the worker.
- Protect terminal output and pipes. Disable core dumps, uncontrolled swap and request tracing. Prompts and outputs are in process memory while pending. A content filter only recognizes some obvious secrets. Review content before sending it to a provider.
- Separate grants, provider audit logs and local service receipts. An external observation is a report by its sender. Native clients, management access and external copies of credentials can bypass this broker. Reconcile those systems at their actual owners.
- The ledger can survive a process restart. A privileged actor can modify it or replay a filesystem snapshot. Back it up separately with appropriate protection. After restoring a host, independently verify outstanding operations and current revocations before enabling execution.

## Incident response

Suspend the affected action and verify any in-flight operation at the provider. Revoke or rotate exposed material at its source. Review the audit metadata, retention and any unmanaged access paths. Never submit passwords, keys, private prompts, deployment configuration, raw provider responses or personal data to an issue or pull request. Use private vulnerability reporting when available.

## Publication

The repository uses a default-deny ignore list and a second explicit path manifest. Run `python3 -B scripts/check.py` against the reviewed index before publication. It checks tracked bytes and file types, rejects several credential and local-identifier patterns, and prints only names and digests. Pattern checks have false negatives. Review synthetic fixtures and the full diff manually. Do not publish live state, client libraries copied from a host, compiled releases, site identifiers or credentials, including encrypted credentials.
