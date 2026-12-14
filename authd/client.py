"""Controller CLI. The site client fixes its endpoint and expected socket owner."""
import argparse
import json
import os
import secrets
import socket
import stat
import sys

from .policy import MAX_WIRE, RID, Refused, check, decode, encode, matches
from .transport import peer


def exchange(path, msg, expected=0):
    raw = encode(msg)
    check(len(raw) <= MAX_WIRE)
    info = os.lstat(path)
    check(stat.S_ISSOCK(info.st_mode) and info.st_uid == expected and
          not stat.S_IMODE(info.st_mode) & 0o007, "unsafe_socket")
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(5)
        conn.connect(path)
        check(peer(conn) == expected, "unsafe_peer")
        check(conn.send(raw) == len(raw), "transport")
        response = decode(conn.recv(MAX_WIRE + 1))
        check(type(response.get("ok")) is bool, "transport")
        return response


def output(obj):
    # JSON control escapes also make terminal output safe to paste into a parser.
    print(json.dumps(obj, ensure_ascii=True, sort_keys=True))
    return 0 if obj["ok"] else 3


def cli(argv, path, expected=0):
    parser = argparse.ArgumentParser(prog="authctl", allow_abbrev=False)
    sub = parser.add_subparsers(required=True, dest="op")
    for name in ("status", "catalog", "requests", "observations"):
        sub.add_parser(name)
    sub.add_parser("audit", allow_abbrev=False).add_argument("--before", type=int, default=argparse.SUPPRESS)
    for name in ("receipt", "result", "cancel"):
        sub.add_parser(name).add_argument("id")
    sub.add_parser("can").add_argument("action")
    submit = sub.add_parser("submit", allow_abbrev=False, help="read a JSON object from stdin")
    submit.add_argument("action")
    submit.add_argument("--id")
    args = vars(parser.parse_args(argv))
    try:
        if args["op"] == "submit":
            if args["id"] is None:
                args["id"] = secrets.token_hex(16)
            check(matches(RID, args["id"]))
            print("request_id=" + args["id"], file=sys.stderr, flush=True)
            args["data"] = decode(sys.stdin.buffer.read(MAX_WIRE + 1))
        return output(exchange(path, args, expected))
    except Refused as error:
        return output({"ok": False, "error": str(error)})
    except OSError:
        return output({"ok": False, "error": "transport"})
