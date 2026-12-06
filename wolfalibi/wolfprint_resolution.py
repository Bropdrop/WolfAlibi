"""Version 4 witness. One durable open proposal, then one immutable decision for its cut."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import time

from alibi import canon, verify_sig
from .history_authority import _HEAD_DOMAIN
from .voidcell002 import _file_id, _private_directory, _sync_directory
from .wolfprint_gate import checked, hashed, require, signed

PROFILE = "wolfprint-004/v1"


def sign4(key, tag, data):
    return signed(key, "004/" + tag, data)


def check4(public, tag, envelope):
    return checked(public, "004/" + tag, envelope)


class ResolutionWitness:
    def __init__(self, path, policy, signer, *, enroll=None):
        self.path = Path(path).absolute()
        _private_directory(self.path.parent)
        self.policy, self.resource, self.key = hashed(policy), policy["resource"], signer
        require(policy["protocol"] == PROFILE and self.resource != signer.pub.hex() == policy["witness"],
                "distinct provisioned roles")
        if enroll is not None:
            require(enroll[0] == 0 and len(bytes.fromhex(enroll[1])) == 32, "empty enrollment")
            os.close(os.open(self.path, os.O_EXCL | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600))
            with closing(self._open()) as db, db:
                db.execute("CREATE TABLE enrollment(policy TEXT PRIMARY KEY, genesis TEXT NOT NULL)")
                db.execute("INSERT INTO enrollment VALUES(?,?)", (self.policy, canon(enroll).decode()))
                db.execute("CREATE TABLE pending(id INTEGER PRIMARY KEY CHECK(id=1), proposal TEXT NOT NULL)")
                db.execute("CREATE TABLE terminal(seq INTEGER PRIMARY KEY, operation TEXT UNIQUE NOT NULL,"
                           " proposal TEXT NOT NULL, receipt TEXT NOT NULL, proof TEXT NOT NULL)")
            _sync_directory(self.path.parent)
        self.identity = _file_id(self.path)

    def _open(self):
        db = sqlite3.connect(self.path.as_uri()+"?mode=rw", uri=True)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _state(self, db):
        policy, genesis = db.execute("SELECT policy,genesis FROM enrollment").fetchone()
        require(policy == self.policy, "witness policy")
        last = db.execute("SELECT receipt FROM terminal ORDER BY seq DESC LIMIT 1").fetchone()
        receipt = json.loads(last[0]) if last else None
        tip = check4(self.key.pub.hex(), "receipt", receipt)["tip"] if last else json.loads(genesis)
        pending = db.execute("SELECT proposal FROM pending WHERE id=1").fetchone()
        return dict(tip=tip, last=receipt, pending=json.loads(pending[0]) if pending else None)

    def exchange(self, envelope):
        cmd = check4(self.resource, "rpc", envelope)
        require(cmd["policy"] == self.policy and _file_id(self.path) == self.identity, "witness binding")
        with closing(self._open()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            state = self._state(db)
            result = self._apply(db, cmd, state)
        return sign4(self.key, "reply", {"request": hashed(cmd), "result": result})

    def _apply(self, db, cmd, state):
        op, arg = cmd["op"], cmd["arg"]
        if op == "status":
            return state
        if op == "lookup":
            row = db.execute("SELECT receipt FROM terminal WHERE operation=?", (arg,)).fetchone()
            return json.loads(row[0]) if row else None
        if op == "prepare":
            p = arg
            c = check4(self.resource, "candidate", p["candidate"])
            require(c["policy"] == self.policy and c["prior"] == state["tip"] and
                    c["prior_receipt"] == hashed(state["last"]) and p["after"][0] == state["tip"][0]+1
                    and len(bytes.fromhex(p["after"][1])) == 32, "prepare predecessor")
            require(c["kind"] in ("publish","move","revoke") and len(bytes.fromhex(c["operation"])) == 32,
                    "candidate kind or operation")
            require(not db.execute("SELECT 1 FROM terminal WHERE operation=?", (c["operation"],)).fetchone(),
                    "spent operation")
            if state["pending"] is None:
                db.execute("INSERT INTO pending VALUES(1,?)", (canon(p).decode(),))
            else:
                require(state["pending"] == p, "conflicting reservation")
            return hashed(p)
        require(op in ("finish","resolve"), "unknown reconciliation command")
        p = state["pending"]
        if p is None or arg["proposal"] != hashed(p):
            # A delayed request may retrieve its own immutable decision. It cannot replace a newer one.
            row = db.execute("SELECT receipt FROM terminal WHERE seq=?", (arg["seq"],)).fetchone()
            require(row is not None, "no such decision")
            receipt = json.loads(row[0])
            require(receipt["data"]["proposal"] == arg["proposal"], "different terminal proposal")
            return receipt
        c = check4(self.resource, "candidate", p["candidate"])
        native = {"policy_sha256":self.policy, "state_sha256":p["after"][1]}
        require(arg["seq"] == p["after"][0] and verify_sig(bytes.fromhex(self.resource), _HEAD_DOMAIN,
                canon(native), bytes.fromhex(arg["installed"])), "installed native checkpoint")
        now = int(time.time())
        if c["kind"] == "publish":
            publish = op == "finish" and c["admitted"] <= now < c["deadline"]
            outcome = "PUBLISHED" if publish else "CANCELLED"
        else:
            outcome = {"move":"MOVED", "revoke":"REVOKED"}[c["kind"]]
        receipt = sign4(self.key, "receipt", dict(policy=self.policy, prior=c["prior"],
                    prior_receipt=c["prior_receipt"], tip=p["after"], proposal=hashed(p),
                    operation=c["operation"], outcome=outcome, at=now, method=op))
        db.execute("INSERT INTO terminal VALUES(?,?,?,?,?)", (p["after"][0], c["operation"],
                   canon(p).decode(), canon(receipt).decode(), arg["installed"]))
        db.execute("DELETE FROM pending WHERE id=1")
        return receipt

    def audit(self):
        with closing(self._open()) as db, db:
            db.execute("BEGIN")
            rows = db.execute("SELECT proposal,receipt,proof FROM terminal ORDER BY seq").fetchall()
            return sign4(self.key, "history", dict(policy=self.policy, state=self._state(db),
                         decisions=[[json.loads(p), json.loads(r), proof] for p,r,proof in rows]))
