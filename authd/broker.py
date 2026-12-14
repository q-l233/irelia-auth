"""Single-writer, offline request ledger. Inputs and outputs are memory-only."""
from collections import Counter
import copy
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import time

from .policy import ACTIONS, RID, Refused, check, encode, fields, matches, validate

TTL, LEASE, RESULT_TTL = 900, 1800, 600
STATUS = ("ok", "unknown", "missing", "registered", "present", "sealed", "expired",
          "inactive", "blocked", "external", "active", "unconfirmed", "auth_required",
          "profile_only", "revoked", "drift", "retired", "partial", "due", "ready")
ADMIN = ("inspect", "claim", "finish", "freeze", "thaw", "resolve", "maintenance")
OPS = (*ADMIN, "status", "requests", "audit", "receipt", "submit", "cancel", "can",
       "catalog", "result", "snapshot", "observations", "bridge")
MAINTENANCE = ("import", "register", "disable", "install", "quarantine", "restore", "check")
FINAL = ("ok", "failed", "unknown", "blocked", "accepted")
PUBLIC = ("id", "action", "created", "changed", "state")


def group(action):
    return action.split(".")[1 if action.startswith("model.") else 0]


DEFAULTS = {group(k): {"custody": "external", "audit": "broker"} for k in ACTIONS}


def initialize(path):
    """Provision once in a protected directory. Never recreate a missing live ledger."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    sql = sqlite3.connect(path)
    try:
        sql.executescript("""
        BEGIN IMMEDIATE;
        CREATE TABLE jobs(id TEXT PRIMARY KEY, action TEXT NOT NULL, family TEXT NOT NULL,
            created INTEGER NOT NULL, changed INTEGER NOT NULL, state TEXT NOT NULL);
        CREATE INDEX outstanding ON jobs(state, family);
        CREATE TABLE log(seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER, actor TEXT,
            op TEXT, subject TEXT, id TEXT, decision TEXT);
        CREATE TABLE frozen(action TEXT PRIMARY KEY);
        CREATE TABLE seen(subject TEXT PRIMARY KEY, at INTEGER, state TEXT, actor TEXT);
        CREATE TABLE timeline(at INTEGER NOT NULL);
        INSERT INTO timeline VALUES(0);
        PRAGMA user_version=1;
        COMMIT;
        """)
    finally:
        sql.close()


class Broker:
    def __init__(self, path, controller, *, clock=time.time, registry=None, links=None, local=None):
        info = Path(path).lstat()
        check(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
              info.st_uid == os.geteuid() and info.st_nlink == 1)
        check(type(controller) is int and controller > 0)
        self.controller, self.clock = controller, clock
        self.registry = registry if registry is not None else DEFAULTS
        self.links = links if links is not None else {k: group(k) for k in ACTIONS}
        check(self.links.keys() == ACTIONS.keys() and
              set(self.links.values()).issubset(self.registry))
        self.local = local or {}
        check(set(self.local).isdisjoint(ACTIONS) and set(self.local.values()).issubset(self.registry))
        self.pending, self.results = {}, {}
        self.key = secrets.token_bytes(32)
        self.db = sqlite3.connect(Path(path).absolute().as_uri() + "?mode=rw",
                                  uri=True, isolation_level=None, timeout=2)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA trusted_schema=OFF")
        self.db.execute("PRAGMA synchronous=FULL")
        check(self.db.execute("PRAGMA user_version").fetchone()[0] == 1)
        check(self.db.execute("PRAGMA quick_check").fetchone()[0] == "ok")
        self.tick(startup=True)

    def close(self):
        self.db.close()

    def log(self, actor, op, decision, subject="", rid=""):
        self.db.execute("INSERT INTO log(at,actor,op,subject,id,decision) VALUES(?,?,?,?,?,?)",
                        (self.now, actor, op, subject, rid, decision))

    def state(self, rid, value):
        self.db.execute("UPDATE jobs SET state=?, changed=? WHERE id=?", (value, self.now, rid))
        self.pending.pop(rid, None)

    def tick(self, startup=False):
        self.db.execute("BEGIN IMMEDIATE")
        with self.db:
            self.now = int(self.clock())
            last = self.db.execute("SELECT at FROM timeline").fetchone()[0]
            check(self.now >= last, "clock_rollback")
            if self.now != last:
                self.db.execute("UPDATE timeline SET at=?", (self.now,))
            rows = self.db.execute("SELECT * FROM jobs WHERE state IN ('pending','running')").fetchall()
            for row in rows:
                waiting = row["state"] == "pending"
                if startup or self.now - row["changed"] >= (TTL if waiting else LEASE):
                    state = ("lost" if startup else "expired") if waiting else "unknown"
                    self.state(row["id"], state)
                    self.log("service", "recover" if startup else "expire", state,
                             row["action"], row["id"])
            self.results = {k: v for k, v in self.results.items() if v[0] > self.now}

    def request(self, rid):
        row = self.db.execute("SELECT * FROM jobs WHERE id=?", (rid,)).fetchone()
        check(row is not None, "missing")
        return {k: row[k] for k in PUBLIC}

    def permit(self, action):
        check(not self.db.execute("SELECT 1 FROM frozen WHERE action=?", (action,)).fetchone(),
              "frozen")
        if action in self.local:
            return
        held = self.db.execute("SELECT state FROM jobs WHERE family=? AND state IN "
                               "('unknown','running','accepted') ORDER BY state='running' DESC", (group(action),)).fetchone()
        if held and held[0] != "running" and action in (
                "google.project.get", "google.instance.get", "colab.usage", "antigravity.usage"):
            return
        if held:
            raise Refused("busy" if held[0] == "running" else "unresolved")

    def handle(self, uid, msg):
        self.tick()
        actor = "owner" if uid == 0 else "controller" if uid == self.controller else "denied"
        op, subject, rid = "invalid", "", ""
        self.db.execute("BEGIN IMMEDIATE")
        with self.db:
            try:
                check(actor != "denied", "denied")
                check(type(msg) is dict and msg.get("op") in OPS)
                op = msg["op"]
                if matches(RID, msg.get("id")):
                    rid = msg["id"]
                if type(msg.get("action")) is str and (msg["action"] in ACTIONS or msg["action"] in self.local):
                    subject = msg["action"]
                check(op not in ADMIN or actor == "owner", "denied")
                result = self.dispatch(actor, op, rid, msg)
            except Refused as error:
                self.log(actor, op, str(error), subject, rid)
                return {"ok": False, "error": str(error)}
            self.log(actor, op, result.get("state", "ok"), result.get("action", subject), rid)
            return dict(result, ok=True)

    def dispatch(self, actor, op, rid, msg):
        if op in ("status", "requests", "audit", "catalog", "observations"):
            if op == "audit" and "before" in msg:
                fields(msg, "op", "before")
                check(type(msg["before"]) is int and 1 <= msg["before"] < 2**63)
            else:
                fields(msg, "op")
            if op == "catalog":
                return {"resources": self.registry, "actions": self.links, "local": self.local}
            if op == "status":
                return {"time": self.now, "version": 1, "resources": len(self.registry),
                        "actions": len(ACTIONS), "local": len(self.local), "controller": "submit_only",
                        "frozen": [r[0] for r in self.db.execute("SELECT action FROM frozen")],
                        "counts": dict(self.db.execute("SELECT state,count(*) FROM jobs GROUP BY state"))}
            if op == "requests":
                rows = self.db.execute("SELECT * FROM jobs ORDER BY changed DESC,rowid DESC LIMIT 64")
                return {"items": [{k: r[k] for k in PUBLIC} for r in rows]}
            if op == "audit":
                return {"items": [dict(r) for r in self.db.execute(
                    "SELECT * FROM log WHERE seq < ? ORDER BY seq DESC LIMIT 100",
                    (msg.get("before", 2**63-1),))]}
            return {"items": {r["subject"]: dict(r) for r in self.db.execute("SELECT * FROM seen")}}
        if op == "snapshot":
            fields(msg, "op", "statuses")
            values = msg["statuses"]
            check(type(values) is dict and values and all(
                key in self.registry and val in STATUS for key, val in values.items()))
            for key, val in values.items():
                prev = self.db.execute("SELECT state FROM seen WHERE subject=?", (key,)).fetchone()
                if not prev or prev[0] != val:
                    self.log(actor, "observation", val, key)
                self.db.execute("INSERT OR REPLACE INTO seen VALUES(?,?,?,?)",
                                (key, self.now, val, actor))
            return {"counts": dict(Counter(values.values()))}
        if op == "maintenance":
            fields(msg, "op", "resource", "event", "outcome")
            key, event, outcome = msg["resource"], msg["event"], msg["outcome"]
            check(type(key) is str and key in self.registry and event in MAINTENANCE
                  and outcome in (*FINAL, "started"))
            self.log(actor, event, outcome, key)
            return {"state": outcome}
        if op == "bridge":
            fields(msg, "op", "action", "id", "outcome")
            action = msg["action"]
            check(type(action) is str and action in self.local, "action_denied")
            check(rid and msg["outcome"] in ("started", "ok", "failed"))
            if msg["outcome"] == "started":
                self.permit(action)
            return {"state": msg["outcome"]}
        if op in ("freeze", "thaw", "can", "submit"):
            action = msg.get("action")
            check(type(action) is str and (action in ACTIONS or
                  (op != "submit" and action in self.local)), "action_denied")
            if op != "submit":
                fields(msg, "op", "action")
            if op == "freeze":
                self.db.execute("INSERT OR IGNORE INTO frozen VALUES(?)", (action,))
                rows = self.db.execute("SELECT id FROM jobs WHERE action=? AND state='pending'",
                                       (action,)).fetchall()
                for row in rows:
                    self.state(row["id"], "cancelled")
                    self.log(actor, "cancel", "cancelled", action, row["id"])
                return {"state": "frozen"}
            if op == "thaw":
                self.db.execute("DELETE FROM frozen WHERE action=?", (action,))
                return {"state": "thawed"}
            self.permit(action)
            if op == "can" and action in self.local:
                return {"permission": "local_only", "resource": self.local[action]}
            if op == "can":
                return {"permission": "owner_required", "resource": self.links[action]}
            fields(msg, "op", "id", "action", "data")
            check(rid)
            data = validate(action, msg["data"])
            seal = hmac.new(self.key, encode([action, rid, data]), hashlib.sha256).hexdigest()
            if self.db.execute("SELECT 1 FROM jobs WHERE id=?", (rid,)).fetchone():
                check(rid in self.pending and self.pending[rid][0] == seal, "id_used")
                return self.request(rid)
            check(len(self.pending) < 32 and len(self.results) < 64, "capacity")
            check(self.db.execute("SELECT count(*) FROM jobs WHERE created>?",
                                  (self.now - 3600,)).fetchone()[0] < 120, "rate")
            self.db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,'pending')",
                            (rid, action, group(action), self.now, self.now))
            self.pending[rid] = (seal, copy.deepcopy(data))
            return self.request(rid)

        check(rid)
        row = self.request(rid)
        action, state = row["action"], row["state"]
        if op in ("receipt", "cancel", "inspect", "result"):
            fields(msg, "op", "id")
        if op == "receipt":
            return row
        if op == "result":
            check(rid in self.results, "not_available")
            return dict(row, result=self.results.pop(rid)[1])
        if op == "resolve":
            fields(msg, "op", "id", "disposition")
            check(state in ("unknown", "accepted"), "not_unresolved")
            check(msg["disposition"] in ("verified_done", "verified_none"))
            self.state(rid, msg["disposition"])
        elif op == "finish":
            fields(msg, "op", "id", "outcome", "result")
            check(state == "running", "not_running")
            outcome, result = msg["outcome"], msg["result"]
            check(outcome in FINAL and type(result) is dict and len(encode(result)) <= 32768)
            check(outcome in ("ok", "accepted") or not result)
            self.state(rid, outcome)
            if result:
                self.results[rid] = (self.now + RESULT_TTL, result)
        else:
            check(state == "pending" and rid in self.pending, "not_pending")
            if op == "cancel":
                self.state(rid, "cancelled")
            else:
                self.permit(action)
                seal, data = self.pending[rid]
                if op == "inspect":
                    return dict(row, data=copy.deepcopy(data), seal=seal)
                check(op == "claim")
                fields(msg, "op", "id", "seal")
                check(msg["seal"] == seal, "changed")
                self.state(rid, "running")
        return self.request(rid)
