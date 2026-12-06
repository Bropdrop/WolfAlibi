"""Durable witness for one provisioned WolfPrint resource. Transport is supplied by its operator."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3

from alibi import canon
from .wolfprint_gate import checked, hashed, require, signed
from .voidcell002 import _file_id, _private_directory, _sync_directory


class Witness:
    def __init__(self, path, policy, signer, *, enroll=None):
        self.path = Path(path).absolute()
        _private_directory(self.path.parent)
        self.policy, self.resource, self.key = hashed(policy), policy["resource"], signer
        require(self.resource != signer.pub.hex() == policy["witness"], "witness enrollment")
        if enroll is not None:
            require(type(enroll) is list and len(enroll) == 2 and enroll[0] == 0, "initial cut")
            os.close(os.open(self.path, os.O_EXCL | os.O_NOFOLLOW | os.O_CREAT | os.O_WRONLY, 0o600))
            with closing(self._open()) as db, db:
                db.execute("CREATE TABLE cuts(seq INTEGER PRIMARY KEY, hash TEXT, policy TEXT, request TEXT)")
                db.execute("INSERT INTO cuts VALUES(0,?,?,NULL)", (enroll[1], self.policy))
            _sync_directory(self.path.parent)
        self.identity = _file_id(self.path)

    def _open(self):
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def exchange(self, envelope):
        cmd = checked(self.resource, "witness-request", envelope)
        require(cmd["policy"] == self.policy and cmd["kind"] in ("read", "advance"), "witness binding")
        require(_file_id(self.path) == self.identity, "witness file changed")
        with closing(self._open()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            seq, head, policy = db.execute("SELECT seq,hash,policy FROM cuts ORDER BY seq DESC LIMIT 1").fetchone()
            require(policy == self.policy, "witness policy changed")
            tip = [seq, head]
            ok = cmd["before"] == tip
            if ok and cmd["kind"] == "advance":
                new_seq, new_hash = cmd["after"]
                require(type(new_seq) is int and new_seq == seq + 1 and len(bytes.fromhex(new_hash)) == 32,
                        "advance shape")
                db.execute("INSERT INTO cuts VALUES(?,?,?,?)",
                           (new_seq, new_hash, self.policy, canon(envelope).decode()))
                tip = [new_seq, new_hash]
        return signed(self.key, "witness-reply", {"request": hashed(cmd), "tip": tip, "ok": ok})

    def history(self):
        with closing(self._open()) as db:
            return [{"tip": [seq, head], "request": json.loads(raw) if raw else None}
                    for seq, head, raw in db.execute("SELECT seq,hash,request FROM cuts ORDER BY seq")]
