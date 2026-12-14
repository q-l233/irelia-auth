# Protocol and lifecycle

## Local channel

The caller sends one UTF-8 JSON object per Linux `AF_UNIX` `SOCK_SEQPACKET` connection. The response is a single JSON object. Each direction is limited to 65,536 bytes. Duplicate fields, non-integral numbers and unknown keys fail closed. Peer identity is supplied by [Linux Unix sockets](https://man7.org/linux/man-pages/man7/unix.7.html). A client of a system-owned listener verifies the endpoint owner and peer UID.

All requests have an `op`. The controller CLI exposes `status`, `catalog`, `can ACTION`, `requests`, `observations`, `audit [--before SEQ]`, `submit ACTION [--id ID]`, `receipt ID`, `cancel ID` and `result ID`. An ID is 32 lower-case hexadecimal characters. Generate an independent random ID for each new request. For a submission, the CLI prints the ID to standard error before transport. Use the receipt after a timeout. A single-use result can be lost if the connection drops during retrieval.

The CLI reads the input object for `submit` on standard input. Request framing is illustrated below. The ID is synthetic.

```json
{
  "op": "submit",
  "id": "11111111111111111111111111111111",
  "action": "model.openai",
  "data": {"prompt": "Return the sum of two and three", "max_output": 32}
}
```

## Actions

| Action | Required data | Execution constraints |
| --- | --- | --- |
| `model.openai` | `prompt`, `max_output` | [Responses API](https://developers.openai.com/api/reference/resources/responses/methods/create) with storage disabled and no tools |
| `model.deepseek` | `prompt`, `max_output` | [Chat completions](https://api-docs.deepseek.com/api/create-chat-completion/) with a single user input and thinking disabled |
| `google.project.get` | `target` | Enrolled alias, approved project number and project ID |
| `google.instance.get`, `google.instance.start`, `google.instance.stop` | `target` | One enrolled VM, zone and instance ID. Reject changes with local scratch disks |
| `academy.preview`, `academy.promote`, `academy.rollback` | `image`, `build` | Immutable image digest and build UUID. One stage per proposal |
| `antigravity.login`, `antigravity.usage` | `{}` | Site-owned native authentication and status adapter |
| `colab.login`, `colab.usage` | `{}` | Site-owned OAuth registration and usage adapter |
| `colab.run` | `job`, `hardware`, `timeout` | A fresh CPU or T4 assignment, one program and verified release |

Text input is limited to 8,192 UTF-8 bytes. The output cap ranges from 16 to 2,048 tokens. These bounds do not enforce a monetary budget. Model IDs and destinations are defined in [policy](../authd/policy.py) and [providers](../authd/providers.py).

For Google, the owner token is used for account verification and [short-term delegation](https://docs.cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateAccessToken). Resource operations use the delegated identity. A VM change requires both a matching resource and an expected source state. A pending provider operation requires independent reconciliation. Read the [start](https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/start) and [stop](https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/stop) semantics before enabling either.

Colab jobs accept `runtime`, `primes` or a pre-approved `sha256` digest of a UTF-8 script. The worker verifies the selected program bytes, disables CLI assignment retries and verifies that the assigned endpoint no longer appears in the account listing. Hardware is `cpu` or `t4`. The CLI timeout is an idle limit of 30 to 600 seconds. Enforce a separate hard worker deadline. A forced kill can leave an active VM. Review it in Colab before authorizing more work.

## Owner integration

A deployment provides the `call`, `context` and `dispatch` callbacks of [owner.py](../authd/owner.py). Use a trusted terminal outside the controller session. Display the entire reviewed payload and target context with invisible characters escaped. Require a manual confirmation of the exact batch. Recheck local enrollments before dispatch. Do not treat the computed confirmation string as authentication. Grant no generic shell, cloud CLI or arbitrary network forwarding.

| Transition | Meaning |
| --- | --- |
| `pending` → `running` | Owner reviewed and atomically claimed the exact proposal within 15 minutes |
| `pending` → `cancelled`, `expired` or `lost` | Cancel, action suspension, timeout or broker restart invalidated the request |
| `running` → `ok`, `blocked` or `failed` | A final disposition was reported. A result is available at most once for ten minutes |
| `running` → `accepted` or `unknown` | Provider still working or outcome unclear. The 30-minute lease and restart recovery also mark interrupted work unknown |
| `accepted` or `unknown` → `verified_done` or `verified_none` | Owner independently reconciled the provider state |

The broker retains only metadata in SQLite. It accepts up to 32 pending proposals and 120 new submissions per rolling hour. Same-ID resubmission with identical content returns the same pending request. Used IDs cannot authorize another execution. A held family rejects new mutations, with limited read-only lookups still possible. Freezing a specific action cancels its pending proposals. It does not interrupt an active executor or revoke a provider token.

An optional local adapter may use `bridge` and `snapshot` to report whitelisted operations and enumerated metadata. These reflect the reporting process and never expand grants. The last 100 events are returned by `audit`. Pass the oldest returned sequence as `--before` to continue backward.
