"""Bind explicit owner confirmation to an immutable batch. No reusable bearer grant."""
import hashlib
import hmac

from .policy import RID, Refused, check, decode, encode, matches, validate


def confirmation(rows):
    return "approve " + hashlib.sha256(encode(rows)).hexdigest()[:16]


def review(call, ids, context):
    check(1 <= len(ids) <= 8 and all(matches(RID, rid) for rid in ids) and len(set(ids)) == len(ids))
    rows = []
    for rid in ids:
        item = decode(encode(call("inspect", id=rid)))
        check(item["id"] == rid and item["state"] == "pending" and matches("[a-f0-9]{64}", item["seal"]))
        validate(item["action"], item["data"])
        row = {key: item[key] for key in ("action", "id", "seal", "data", "created")}
        row["context"] = context(decode(encode(row)))
        rows.append(row)
    return rows, confirmation(rows)


def execute(call, rows, answer, dispatch):
    check(type(answer) is str and answer.isascii() and hmac.compare_digest(confirmation(rows), answer),
          "not_confirmed")
    results = []
    for proposal in rows:
        row = decode(encode(proposal))
        rid = row["id"]
        validate(row["action"], row["data"])
        claim = call("claim", id=rid, seal=row["seal"])
        check(claim["state"] == "running" and claim["id"] == rid and claim["action"] == row["action"])
        try:
            outcome, result = dispatch(row)
        except Refused:
            outcome, result = "blocked", {}
        except (Exception, KeyboardInterrupt):
            outcome, result = "unknown", {}
        receipt = call("finish", id=rid, outcome=outcome, result=result)
        results.append({key: receipt[key] for key in ("id", "action", "state")})
        if outcome != "ok":
            break
    return results
