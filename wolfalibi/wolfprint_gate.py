"""Witnessed single-resource handoff. Public entry points are recover, administer and publish."""
import hashlib
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path

from alibi import canon, verify_sig
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .education_records import validate_peer
from .education_target import _DurableTarget
from .history_authority import HistoryAuthority
from .voidcell002 import _file_id, _private_directory, _sync_directory

DOMAIN = b"wolfprint/003/"
AUDIENCE = "wolfprint-003/publication"
SITES = ("source", "destination")


def hashed(data):
    return hashlib.sha256(canon(data)).hexdigest()


def signed(key, role, data):
    return {"data": data, "signature": key.sign(DOMAIN + role.encode(), canon(data)).hex()}


def checked(public, role, item):
    data = item["data"]
    if not verify_sig(bytes.fromhex(public), DOMAIN + role.encode(), canon(data),
                      bytes.fromhex(item["signature"])):
        raise ValueError(role + " signature")
    return data


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


class ContinuityError(RuntimeError):
    """No authority to commit until the current external state is established."""


class _Journal(HistoryAuthority):
    def __init__(self, directory, policy, signer, create):
        self._policy, self._signer = policy, signer
        self._db, self._head = (Path(directory).absolute() / sub / "state" for sub in ("resource", "head"))
        for path in (self._db, self._head):
            if create:
                path.parent.mkdir(mode=0o700)
            _private_directory(path.parent)
            if create:
                os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
                _sync_directory(path.parent)
        self._file_ids = _file_id(self._db), _file_id(self._head)
        if create:
            with self._transaction(initialize=True) as db:
                db.execute("CREATE VIEW revoked AS SELECT subject AS grant_id FROM decisions WHERE kind='revoked'")
                db.execute("INSERT INTO decisions VALUES('control','active',?)", ('[1,"source",false]',))


class WolfPrintGate:
    """One shared protected store; credential holders cannot write either store directly."""
    def __init__(self, directory, policy, signer, exchange, *, create=False):
        self.policy = json.loads(canon(policy))
        require(all(isinstance(policy[k], str) and policy[k] for k in ("run", "instance")), "identity scope")
        roots = [policy["owner"], policy["witness"], signer.pub.hex()]
        require(policy["resource"] == signer.pub.hex() and set(policy["sites"]) == set(SITES), "enrollment")
        for site in SITES:
            entry = policy["sites"][site]
            validate_peer(entry["peer"])
            roots.extend((entry["attestor"], entry["holder"]))
        require(len(set(roots)) == len(roots), "role separation")
        self.policy_id = hashed(policy)
        self.signer, self.exchange = signer, exchange
        self.store = _Journal(directory, self.policy_id, signer, create)

    def _tip(self, db):
        seq, = db.execute("SELECT count(*) FROM decisions WHERE kind='event'").fetchone()
        return [seq, self.store._checkpoint(db)["state_sha256"]]

    def enrollment_tip(self):
        with self.store._transaction() as db:
            tip = self._tip(db)
            require(tip[0] == 0, "nonempty enrollment")
            return tip

    def _witness(self, route, kind, before, after=None):
        body = dict(policy=self.policy_id, kind=kind, before=before, after=after,
                    nonce=secrets.token_hex(32))
        try:
            reply = self.exchange(route, signed(self.signer, "witness-request", body))
            result = checked(self.policy["witness"], "witness-reply", reply)
            if (result["request"] != hashed(body) or result["ok"] is not True
                    or result["tip"] != (after if kind == "advance" else before)):
                raise ContinuityError("witness disagrees")
        except (ValueError, KeyError, TypeError, OSError, EOFError) as exc:
            raise ContinuityError("witness unavailable or invalid") from exc
        return before[1]

    def recover(self, route):
        return self._decide(route, None, None)

    def administer(self, route, order):
        return self._decide(route, "admin", order)

    def challenge(self, route, grant, value):
        """Issue a public request nonce. Issuance by itself grants no publication authority."""
        require(route in SITES and isinstance(value, str) and len(value) <= 8, "challenge scope")
        start = int(time.time())
        return signed(self.signer, "challenge", dict(policy=self.policy_id, site=route, value=value,
                      grant=hashed(grant), operation=secrets.token_hex(32), start=start, end=start+60))

    def publish(self, route, packet):
        return self._decide(route, "publish", packet)

    def _decide(self, route, kind, packet):
        try:
            require(route in SITES, "unknown route")
            with self.store._transaction() as db:
                before = self._tip(db)
                self._witness(route, "read", before)
                if kind is None:
                    return {"outcome": "READY", "tip": before}
                item = json.loads(canon(packet))
                epoch, site, revoked = json.loads(db.execute(
                    "SELECT binding FROM decisions WHERE kind='control' AND subject='active'").fetchone()[0])
                if kind == "admin":
                    order = checked(self.policy["owner"], "order", item)
                    require(order.get("policy") == self.policy_id and order["epoch"] == epoch and not revoked,
                            "stale order")
                    if order["op"] == "move" and site == "source":
                        state = [epoch + 1, "destination", False]
                    elif order["op"] == "revoke":
                        state = [epoch + 1, site, True]
                    else:
                        raise ValueError("unsupported order")
                    db.execute("UPDATE decisions SET binding=? WHERE kind='control' AND subject='active'",
                               (canon(state).decode(),))
                    effect = {"admin": order["op"], "epoch": state[0]}
                else:
                    admission = _Admission(self, db, route, before, epoch, site, revoked)
                    evidence = checked(self.policy["sites"][route]["attestor"], "peer", item["observation"])
                    result = admission._access("publish", item, evidence["peer"], int(time.time()))
                    if result["outcome"] != "STAGED":
                        return result
                    effect = result["effect"]
                event = signed(self.signer, "event", {"prior": before, "input": hashed(item), "route": route,
                                                       "effect": effect, "policy": self.policy_id})
                db.execute("INSERT INTO decisions VALUES('event',?,?)",
                           (f"{before[0]+1:08d}", canon(event).decode()))
                after = self._tip(db)
                self._witness(route, "advance", before, after)
                if kind == "publish":
                    final_time = int(time.time())
                    deadline = min(item["grant"]["data"]["end"], item["request"]["challenge"]["data"]["end"])
                    if not effect["time"] <= final_time < deadline:
                        raise ContinuityError("clock or grant changed during witness advance")
            return {"outcome": "COMMITTED", "tip": after, "event": event}
        except (OSError, sqlite3.Error, RuntimeError) as exc:
            return {"outcome": "BLOCKED", "reason": str(exc)}
        except (ValueError, KeyError, TypeError, InvalidSignature):
            return {"outcome": "DENIED", "reason": "invalid authorization"}


class _Admission(_DurableTarget):
    _actions = ("publish",)
    _snapshot_packet = staticmethod(lambda pkt: json.loads(canon(pkt)))

    def __init__(self, gate, db, route, before, epoch, active, revoked):
        self.gate, self._db, self.route, self.before = gate, db, route, before
        self.epoch, self.active, self.revoked = epoch, active, revoked
        self.enrolled = gate.policy["sites"][route]
        self._peer, self._scope, self._keys = self.enrolled["peer"], AUDIENCE, {}

    def _witness_head(self):
        return self.gate._witness(self.route, "read", self.before)

    def _checked_now(self):
        return int(time.time())

    def _observe_time(self, now):
        # Publish only at a time at least as recent as the last committed publication.
        return now >= self._db.execute("SELECT watermark FROM configuration WHERE id=1").fetchone()[0]

    def _check_packet(self, packet, *, expected_scope, peer, now, witness_head):
        request, token = packet["request"], packet["grant"]
        grant = checked(self.gate.policy["owner"], "grant", token)
        obs = checked(self.enrolled["attestor"], "peer", packet["observation"])
        msg = hashed(["request", request])
        require(obs["request"] == msg and obs["peer"] == peer and obs["proof"] == packet["proof"],
                "attestation binding")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.enrolled["holder"])).verify(
                bytes.fromhex(packet["proof"]), bytes.fromhex(msg))
        except InvalidSignature as exc:
            raise ValueError("holder proof") from exc
        require(not self.revoked and self.active == self.route and
                (grant["policy"], grant["epoch"], grant["site"], grant["holder"], grant["audience"]) ==
                (self.gate.policy_id, self.epoch, self.route, self.enrolled["holder"], expected_scope),
                "inactive grant")
        require(request["grant"] == hashed(token) and request["value"] in grant["values"] and
                grant["values"] == ["B", "H"], "operation scope")
        issued = checked(self.gate.policy["resource"], "challenge", request["challenge"])
        require((issued["policy"], issued["site"], issued["grant"], issued["value"], issued["operation"])
                == (self.gate.policy_id, self.route, hashed(token), request["value"], request["operation"]),
                "challenge binding")
        op = request["operation"]
        require(isinstance(op, str) and len(op) == 64 and len(bytes.fromhex(op)) == 32, "operation ID")
        require(not self._db.execute("SELECT 1 FROM decisions WHERE kind='used' AND subject=?",
                                     (op,)).fetchone(), "spent operation")
        self._check_admission_time(packet, now)
        return hashed(token)

    def _check_admission_time(self, packet, now):
        g = packet["grant"]["data"]
        require(type(g["start"]) is int and type(g["end"]) is int and
                g["start"] <= now < g["end"] <= g["start"] + 60, "expired")
        challenge = packet["request"]["challenge"]["data"]
        require(challenge["start"] <= now < challenge["end"] == challenge["start"] + 60, "expired challenge")
        return min(g["end"], challenge["end"])

    def _apply(self, action, packet, peer, now, deadline, head):
        req = packet["request"]
        self._db.execute("UPDATE configuration SET watermark=? WHERE id=1", (now,))
        self._db.execute("INSERT INTO decisions VALUES('used',?,?)", (req["operation"], hashed(req)))
        return {"outcome": "STAGED", "effect": {"value": req["value"], "epoch": self.epoch,
                                                "operation": req["operation"], "time": now}}
