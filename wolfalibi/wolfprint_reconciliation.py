"""Recoverable, jointly certified journal publications. Pending private rows have no delivery API."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import secrets
import sqlite3
import time

from alibi import canon
from .voidcell002 import _file_id, _sync_directory
from .wolfprint_gate import WolfPrintGate, _Admission, ContinuityError, checked, hashed, require, signed, SITES
from .wolfprint_resolution import PROFILE, sign4, check4


def consistent(ok, reason):
    if not ok:
        raise ContinuityError(reason)


class ReconciliationGate(WolfPrintGate):
    def __init__(self, directory, policy, signer, exchange, *, create=False):
        require(policy["protocol"] == PROFILE, "requires a new v4 enrollment")
        super().__init__(directory, policy, signer, exchange, create=create)
        self.lock_path = Path(directory).absolute() / "resource" / "writer.lock"
        if create:
            os.close(os.open(self.lock_path, os.O_EXCL | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600))
            _sync_directory(self.lock_path.parent)
        self.lock_id = _file_id(self.lock_path)

    @contextmanager
    def _exclusive(self):
        with self.lock_path.open("rb") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            st = os.fstat(handle.fileno())
            consistent((st.st_dev, st.st_ino) == _file_id(self.lock_path) == self.lock_id, "writer lock changed")
            yield

    def _rpc(self, route, op, arg=None):
        cmd = dict(policy=self.policy_id, op=op, arg=arg, nonce=secrets.token_hex(32))
        try:
            reply = check4(self.policy["witness"], "reply", self.exchange(route, sign4(self.signer, "rpc", cmd)))
            consistent(reply["request"] == hashed(cmd), "stale witness reply")
            return reply["result"]
        except (OSError, EOFError, KeyError, TypeError, ValueError) as exc:
            raise ContinuityError("witness unavailable or unverified") from exc

    def _witness(self, route, kind, before, after=None):
        # Invoked inside WolfAlibi's ordinary _Admission before the private candidate is prepared.
        consistent(kind == "read" and after is None, "unexpected legacy operation")
        state = self._rpc(route, "status")
        consistent(state["pending"] is None and state["tip"] == before, "unsettled admission")
        return before[1]

    def challenge(self, route, grant, value, *, operation):
        """Bind a fresh challenge to the caller's durable logical operation ID on every attempt."""
        require(route in SITES and type(operation) is str and len(operation) == 64
                and bytes.fromhex(operation).hex() == operation and type(value) is str and len(value) <= 8,
                "logical operation or challenge scope")
        start = int(time.time())
        return signed(self.signer, "challenge", dict(policy=self.policy_id, site=route, value=value,
                      grant=hashed(grant), operation=operation, nonce=secrets.token_hex(32), start=start, end=start+60))

    @staticmethod
    def _published(candidate, receipt):
        if receipt["data"]["outcome"] != "PUBLISHED":
            return {}
        c = candidate["data"]
        return {"publication": dict(operation=c["operation"], value=c["input"]["request"]["value"],
                                    epoch=c["epoch"], site=c["route"])}

    def reconcile(self, route):
        return self._decide(route, "reconcile", None)

    def receipt(self, route, operation):
        return self._decide(route, "lookup", operation)

    def _decide(self, route, kind, packet):
        try:
            require(route in SITES, "unknown route")
            with self._exclusive():
                state = self._rpc(route, "status")
                with self.store._transaction() as db:
                    local = self._tip(db)
                if kind == "reconcile":
                    return self._reconcile(route, local, state)
                consistent(state["pending"] is None and state["tip"] == local, "reconciliation required")
                if kind is None:
                    return {"outcome":"READY", "tip":local, "last":state["last"]}
                if kind == "lookup":
                    receipt = self._rpc(route, "lookup", packet)
                    if receipt is None:
                        return {"outcome":"NO_TERMINAL_RECORD"}
                    r = check4(self.policy["witness"], "receipt", receipt)
                    consistent(r["policy"] == self.policy_id and r["operation"] == packet
                               and 0 < r["tip"][0] <= local[0], "receipt scope")
                    with self.store._transaction() as db:
                        consistent(self._tip(db) == local, "native state changed before receipt delivery")
                        candidate = self._event(db, r["tip"][0])
                    consistent(r["proposal"] == hashed(dict(candidate=candidate,after=r["tip"])), "receipt content")
                    return {"outcome":"RECORDED", "receipt":receipt, **self._published(candidate, receipt)}
                with self.store._transaction() as db:
                    consistent(self._tip(db) == local, "unexpected native change")
                    item = json.loads(canon(packet))
                    candidate = self._candidate(db, route, kind, item, state)
                    if "outcome" in candidate:
                        return candidate
                    self._install(db, candidate)
                    proposal = dict(candidate=candidate, after=self._tip(db))
                    ack = self._rpc(route, "prepare", proposal)
                    consistent(ack == hashed(proposal), "unconfirmed reservation")
                return self._finish(route, proposal, "finish")
        except (OSError, RuntimeError, sqlite3.Error) as exc:
            return {"outcome":"BLOCKED", "reason":str(exc)}
        except (ValueError, KeyError, TypeError, IndexError):
            if kind in ("lookup", "reconcile", None):
                return {"outcome":"BLOCKED", "reason":"unverified state or receipt"}
            return {"outcome":"DENIED", "reason":"invalid request"}

    @staticmethod
    def _event(db, seq):
        row = db.execute("SELECT binding FROM decisions WHERE kind='event' AND subject=?",
                         (f"{seq:08d}",)).fetchone()
        consistent(row is not None, "missing candidate")
        return json.loads(row[0])

    @staticmethod
    def _control(db):
        return json.loads(db.execute("SELECT binding FROM decisions WHERE kind='control' AND subject='active'")
                          .fetchone()[0])

    def _candidate(self, db, route, kind, item, state):
        epoch, site, revoked = self._control(db)
        tick = int(time.time())
        deadline = None
        if kind == "admin":
            order = checked(self.policy["owner"], "order", item)
            require(not revoked and order["policy"] == self.policy_id and order["epoch"] == epoch, "stale order")
            kind = order["op"]
            require(kind == "revoke" or (kind == "move" and site == "source"), "administrative intent")
            operation = hashed(item)
        else:
            require(kind == "publish", "operation")
            obs = checked(self.policy["sites"][route]["attestor"], "peer", item["observation"])
            admission = _Admission(self, db, route, state["tip"], epoch, site, revoked)
            db.execute("SAVEPOINT admission")
            try:
                result = admission._access("publish", item, obs["peer"], tick)
            finally:
                db.execute("ROLLBACK TO admission")
                db.execute("RELEASE admission")
            if result["outcome"] != "STAGED":
                return result
            tick, operation = result["effect"]["time"], result["effect"]["operation"]
            deadline = min(item["grant"]["data"]["end"],item["request"]["challenge"]["data"]["end"])
        return sign4(self.signer, "candidate", dict(policy=self.policy_id, prior=state["tip"],
                     prior_receipt=hashed(state["last"]), route=route, kind=kind, epoch=epoch, input=item,
                     operation=operation, admitted=tick, deadline=deadline))

    def _install(self, db, candidate):
        c = check4(self.policy["resource"], "candidate", candidate)
        epoch, site, revoked = self._control(db)
        consistent(c["policy"] == self.policy_id and c["prior"] == self._tip(db)
                   and epoch == c["epoch"] and not revoked, "candidate predecessor or authority")
        if c["kind"] == "publish":
            req = c["input"]["request"]
            consistent(site == c["route"] and req["operation"] == c["operation"], "candidate scope")
            db.execute("INSERT INTO decisions VALUES('used',?,?)", (c["operation"], hashed(req)))
            db.execute("UPDATE configuration SET watermark=? WHERE id=1", (c["admitted"],))
        else:
            consistent(c["kind"] in ("move","revoke"), "candidate authority change")
            new = [epoch+1, "destination" if c["kind"] == "move" else site, c["kind"] == "revoke"]
            db.execute("UPDATE decisions SET binding=? WHERE kind='control' AND subject='active'",
                       (canon(new).decode(),))
        db.execute("INSERT INTO decisions VALUES('event',?,?)",
                   (f"{c['prior'][0]+1:08d}", canon(candidate).decode()))

    def _reconcile(self, route, local, state):
        proposal = state["pending"]
        if proposal is None:
            consistent(local == state["tip"], "sealed native history mismatch")
            return {"outcome":"READY", "tip":local, "last":state["last"]}
        c = check4(self.policy["resource"], "candidate", proposal["candidate"])
        consistent(c["prior"] == state["tip"] and c["prior_receipt"] == hashed(state["last"])
                   and c["policy"] == self.policy_id, "prepared prefix mismatch")
        if local == state["tip"]:
            with self.store._transaction() as db:
                self._install(db, proposal["candidate"])
                consistent(self._tip(db) == proposal["after"], "prepared native reconstruction mismatch")
        else:
            consistent(local == proposal["after"], "native history outside prepared edge")
        return self._finish(route, proposal, "resolve")

    def _finish(self, route, proposal, method):
        with self.store._transaction() as db:
            after = self._tip(db)
            consistent(after == proposal["after"] and self._event(db, after[0]) == proposal["candidate"],
                       "installed proposal mismatch")
            proof, = db.execute("SELECT signature FROM retained.head WHERE id=1").fetchone()
        receipt = self._rpc(route, method, dict(seq=after[0], proposal=hashed(proposal), installed=proof))
        r = check4(self.policy["witness"], "receipt", receipt)
        c = proposal["candidate"]["data"]
        consistent(r["policy"] == self.policy_id and r["proposal"] == hashed(proposal) and
                   r["tip"] == after and r["prior"] == c["prior"] and r["operation"] == c["operation"]
                   and r["prior_receipt"] == c["prior_receipt"], "terminal binding")
        with self.store._transaction() as db:
            consistent(self._tip(db) == after, "native state changed before terminal delivery")
        return {"outcome":r["outcome"], "tip":after, "receipt":receipt, **self._published(proposal["candidate"], receipt)}
