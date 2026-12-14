"""Closed request language. There is no string-to-command or raw HTTP action."""
import json
import re
import unicodedata

MAX_WIRE = 65536
RID = r"[a-f0-9]{32}"
DIGEST = r"sha256:[a-f0-9]{64}"
ALIAS = r"[a-z][a-z0-9-]{0,30}"
BUILD = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
MODELS = {"model.deepseek": "deepseek-flash", "model.openai": "gpt-4.1-mini"}
TIMEOUT = 90
SENSITIVE = re.compile(
    r"(?i)(?:-----BEGIN [^\n]{0,50}PRIVATE KEY|(?:^|[^a-z0-9])(?:sk-(?:proj-)?|gh[pousr]_|"
    r"github_pat_|AIza|ya29\.|Bearer\s+)[a-zA-Z0-9._+=/-]{12,}|"
    r"\b(?:authorization|access[_-]?token|refresh[_-]?token|api[_-]?key|client[_-]?secret)"
    r"""["']?\s*[:=]\s*["']?\S{6,})"""
)


class Refused(Exception):
    """Only application-defined reason codes may cross the protocol boundary."""


def check(condition, reason="invalid"):
    if not condition:
        raise Refused(reason)


def matches(pattern, value):
    return type(value) is str and bool(re.fullmatch(pattern, value))


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      allow_nan=False, separators=(",", ":")).encode("utf-8")


def unique(pairs):
    result = {}
    for key, value in pairs:
        check(key not in result)
        result[key] = value
    return result


def invalid_number(_):
    raise Refused("invalid")


def decode(raw, limit=MAX_WIRE):
    check(type(raw) is bytes and 0 < len(raw) <= limit)
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                           parse_float=invalid_number, parse_constant=invalid_number)
        check(type(value) is dict and len(encode(value)) <= limit)
        return value
    except (ValueError, RecursionError, OverflowError):
        raise Refused("invalid") from None


def fields(obj, *keys):
    check(type(obj) is dict and obj.keys() == set(keys))


def safe_text(value, maximum):
    check(type(value) is str and value.strip() and len(value.encode("utf-8")) <= maximum)
    check(not any(c not in "\n\t\r" and unicodedata.category(c) in {"Cc", "Cf", "Cs"}
                  for c in value))
    check(not SENSITIVE.search(value), "sensitive_text")
    return value


def model(data):
    fields(data, "prompt", "max_output")
    safe_text(data["prompt"], 8192)
    cap = data["max_output"]
    check(type(cap) is int and 16 <= cap <= 2048)


def resource(data):
    fields(data, "target")
    check(matches(ALIAS, data["target"]))


def academy(data):
    fields(data, "image", "build")
    check(matches(DIGEST, data["image"]) and matches(BUILD, data["build"]))


def colab(data):
    fields(data, "job", "hardware", "timeout")
    check(data["job"] in ("runtime", "primes") or matches(DIGEST, data["job"]))
    check(data["hardware"] in ("cpu", "t4"))
    check(type(data["timeout"]) is int and 30 <= data["timeout"] <= 600)


# Keys are also the unit of emergency suspension, auditing and owner review.
ACTIONS = {
    **dict.fromkeys(MODELS, model),
    **dict.fromkeys(("google.project.get", "google.instance.get",
                     "google.instance.start", "google.instance.stop"), resource),
    **dict.fromkeys(("academy.preview", "academy.promote", "academy.rollback"), academy),
    **dict.fromkeys(("antigravity.login", "antigravity.usage", "colab.login",
                     "colab.usage"), fields),
    "colab.run": colab,
}


def validate(action, data):
    check(type(action) is str and action in ACTIONS, "action_denied")
    ACTIONS[action](data)
    return data
