"""Fixed outbound operations. Import inside the isolated, approved worker only."""
from http.client import HTTPSConnection
import json
import ssl
import uuid

from .policy import (ALIAS, MODELS, RID, TIMEOUT, Refused, check, encode, fields,
                     invalid_number, matches, safe_text, unique, validate)

MAX_REPLY = 512 * 1024
SCOPE = "https://www.googleapis.com/auth/cloud-platform"
ENDPOINTS = {
    "model.deepseek": ("api.deepseek.com", "/chat/completions"),
    "model.openai": ("api.openai.com", "/v1/responses"),
}
IAM = "iam.googleapis.com"
MINT = "iamcredentials.googleapis.com"
PROJECT = "cloudresourcemanager.googleapis.com"
COMPUTE = "compute.googleapis.com"
HOSTS = {IAM, MINT, PROJECT, COMPUTE, *(host for host, _ in ENDPOINTS.values())}


class Unknown(Exception):
    """Side effects, charging or cleanup cannot be excluded. Do not retry."""


class Transport:
    """No environment proxy, redirects, request logging, cookies or retries."""
    def __init__(self, proxy=None):
        self.proxy = proxy

    def __call__(self, host, method, path, auth, body):
        check(host in HOSTS and method in ("GET", "POST") and path.startswith("/"))
        check(matches(r"[A-Za-z0-9._~+/=-]{1,4096}", auth))
        conn = HTTPSConnection(*(self.proxy or (host, 443)), context=ssl.create_default_context(),
                               timeout=TIMEOUT)
        try:
            if self.proxy:
                conn.set_tunnel(host, 443)
            headers = {"Authorization": "Bearer " + auth, "Accept": "application/json"}
            raw = None
            if body is not None:
                headers["Content-Type"] = "application/json"
                raw = encode(body)
            conn.request(method, path, body=raw, headers=headers)
            res = conn.getresponse()
            if res.status in (400, 401, 403, 404, 405, 413, 422, 429):
                raise Refused("rejected")
            if res.status != 200 or res.getheader("Content-Type", "").split(";")[0].strip() != "application/json":
                raise Unknown()
            data = res.read(MAX_REPLY + 1)
            if len(data) > MAX_REPLY:
                raise Unknown()
            try:
                result = json.loads(data.decode(), object_pairs_hook=unique,
                                    parse_constant=invalid_number)
                if type(result) is not dict:
                    raise Unknown()
                return result
            except (Refused, ValueError, RecursionError):
                raise Unknown() from None
        except Refused:
            raise
        except Exception:
            raise Unknown() from None
        finally:
            conn.close()


def infer(action, data, key, http):
    validate(action, data)
    check(action in MODELS)
    host, path = ENDPOINTS[action]
    body = {"model": MODELS[action], "stream": False}
    if action == "model.openai":
        body.update(input=data["prompt"], max_output_tokens=data["max_output"],
                    store=False, tools=[])
    else:
        body.update(messages=[{"role": "user", "content": data["prompt"]}],
                    max_tokens=data["max_output"], thinking={"type": "disabled"})
    answer = http(host, "POST", path, key, body)
    try:
        if action == "model.openai":
            check(answer["status"] in ("completed", "incomplete"))
            truncated = answer["status"] == "incomplete"
            if truncated:
                check(answer["incomplete_details"]["reason"] == "max_output_tokens")
            chunks = []
            for item in answer["output"]:
                check(item["type"] == "message" and item["role"] == "assistant")
                for part in item["content"]:
                    check(part["type"] == "output_text")
                    chunks.append(part["text"])
            text = "\n".join(chunks)
        else:
            choice, = answer["choices"]
            check(choice["finish_reason"] in ("stop", "length"))
            truncated = choice["finish_reason"] == "length"
            text = choice["message"]["content"]
        safe_text(text, 24000)
        check(key not in text)
        result = dict(text=text, truncated=truncated)
        check(len(encode(result)) <= 32768)
        return result
    except (Refused, KeyError, TypeError, ValueError):
        raise Unknown() from None


def validate_target(target):
    fields(target, "alias", "project", "number", "identity", "zone", "instance", "instance_id")
    check(matches(ALIAS, target["alias"]))
    check(matches(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", target["project"]))
    check(matches(r"[1-9][0-9]{4,19}", target["number"]))
    check(matches(r"[1-9][0-9]{19,20}", target["identity"]))
    if any(target[k] for k in ("zone", "instance", "instance_id")):
        check(matches(r"[a-z]{2,20}-[a-z]{1,20}[1-9][0-9]?-[a-z]", target["zone"]))
        check(matches(r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", target["instance"]))
        check(matches(r"[1-9][0-9]{0,19}", target["instance_id"]))
    else:
        check(target["zone"] == target["instance"] == target["instance_id"] == "")
    return target


def cloud(action, data, rid, target, owner_token, http):
    """The source token is allowed only for identity verification and delegation."""
    validate(action, data)
    validate_target(target)
    check(action.startswith("google.") and data["target"] == target["alias"])
    check(matches(RID, rid))
    check(action == "google.project.get" or target["instance"])
    project, identity = target["project"], target["identity"]
    email = "auth-resource-ops@" + project + ".iam.gserviceaccount.com"
    account = http(IAM, "GET", "/v1/projects/" + project + "/serviceAccounts/" + email,
                   owner_token, None)
    check(account.get("email") == email and account.get("uniqueId") == identity
          and account.get("projectId") == project and account.get("disabled", False) is False)
    token = http(MINT, "POST", "/v1/projects/-/serviceAccounts/" + identity + ":generateAccessToken",
                 owner_token, {"scope": [SCOPE], "lifetime": "300s"})["accessToken"]
    check(token and token != owner_token)
    response = http(PROJECT, "GET", "/v3/projects/" + target["number"], token, None)
    check(response["name"] == "projects/" + target["number"] and response["projectId"] == project)
    check(response["state"] in ("ACTIVE", "DELETE_REQUESTED"))
    if action == "google.project.get":
        return {"state": response["state"]}
    check(response["state"] == "ACTIVE")

    instance = target["instance"]
    path = "/compute/v1/projects/" + project + "/zones/" + target["zone"] + "/instances/" + instance
    current = http(COMPUTE, "GET", path + "?fields=id,name,status,disks(type)", token, None)
    check(current["id"] == target["instance_id"] and current["name"] == instance)
    state = current["status"]
    verb = action.split(".")[-1]
    if verb == "get":
        check(state in ("RUNNING", "TERMINATED", "PROVISIONING", "STAGING", "SUSPENDING",
                        "SUSPENDED", "STOPPING", "REPAIRING", "PENDING", "PENDING_STOP"))
        return {"status": state}
    check((verb, state) in (("start", "TERMINATED"), ("stop", "RUNNING")))
    check(current["disks"] and all(d["type"] == "PERSISTENT" for d in current["disks"]))
    request_id = str(uuid.uuid5(uuid.NAMESPACE_OID, rid))
    response = http(COMPUTE, "POST", path + "/" + verb + "?requestId=" + request_id, token, None)
    if response.get("error") or response.get("status") not in ("PENDING", "RUNNING", "DONE"):
        raise Unknown()
    if not matches(r"[0-9]{1,25}", response.get("id")):
        raise Unknown()
    return {"operation": response["id"], "status": response["status"]}
