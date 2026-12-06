import tempfile
import unittest
from pathlib import Path
from alibi import Signer
from wolfalibi.wolfprint_gate import WolfPrintGate, signed
from wolfalibi.wolfprint_witness import Witness


class WitnessedHandoff(unittest.TestCase):
    def test_epoch_scope_and_witness_ahead(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            owner, resource, witness = (Signer() for _ in range(3))
            peer = dict(pid=1, uid=1000, gid=1000, start_ticks=1,
                        boot_id="00000000-0000-0000-0000-000000000001",
                        exe_sha256="01"*32, argv_sha256="02"*32, source_sha256="03"*32)
            sites = {s: dict(attestor=Signer().pub.hex(), holder=Signer().pub.hex(), peer=peer)
                     for s in ("source", "destination")}
            policy = dict(run="trial", instance="alpha", owner=owner.pub.hex(), witness=witness.pub.hex(), resource=resource.pub.hex(), sites=sites)
            def exchange(site, data):
                result = external.exchange(data)
                if drop and data["data"]["kind"] == "advance":
                    raise ConnectionError("uncertain advance")
                return result
            gate = WolfPrintGate(root, policy, resource, exchange, create=True)
            external = Witness(root/"cuts", policy, witness, enroll=gate.enrollment_tip())
            drop = False
            order = dict(op="move", epoch=1, policy=gate.policy_id)
            self.assertEqual(gate.administer("source", signed(resource, "order", order))["outcome"], "DENIED")
            self.assertEqual(gate.administer("source", signed(owner, "order", order))["outcome"], "COMMITTED")
            self.assertEqual(gate.administer("source", signed(owner, "order", order))["outcome"], "DENIED")
            drop = True
            result = gate.administer("destination", signed(owner, "order", dict(order, epoch=2, op="revoke")))
            self.assertEqual(result["outcome"], "BLOCKED")
            self.assertEqual(gate.recover("source")["outcome"], "BLOCKED")
            self.assertEqual(len(external.history()), 3)
