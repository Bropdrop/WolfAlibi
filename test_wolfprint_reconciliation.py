import tempfile
import unittest
from pathlib import Path
from alibi import Signer
from wolfalibi.wolfprint_gate import hashed, signed
from wolfalibi.wolfprint_resolution import PROFILE, ResolutionWitness, sign4
from wolfalibi.wolfprint_reconciliation import ReconciliationGate


class ReconciliationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.owner, self.resource, witness = (Signer() for _ in range(3))
        peer = dict(pid=2,uid=1000,gid=1000,start_ticks=1,boot_id="00000000-0000-0000-0000-000000000001",
                    exe_sha256="01"*32,argv_sha256="02"*32,source_sha256="03"*32)
        sites = {s:dict(holder=Signer().pub.hex(),attestor=Signer().pub.hex(),peer=peer)
                 for s in ("source","destination")}
        self.p = dict(protocol=PROFILE,run="unit",instance="alpha",sites=sites,owner=self.owner.pub.hex(),
                      resource=self.resource.pub.hex(),witness=witness.pub.hex())
        self.fault = None
        self.g = ReconciliationGate(self.root,self.p,self.resource,self.exchange,create=True)
        self.w = ResolutionWitness(self.root/"cuts", self.p, witness, enroll=self.g.enrollment_tip())
        self.order = signed(self.owner,"order",dict(policy=hashed(self.p),op="revoke",epoch=1))

    def exchange(self, site, msg):
        reply = self.w.exchange(msg)
        if msg["data"]["op"] == self.fault:
            raise EOFError()
        return reply

    def test_reconcile_lost_prepare_preserves_revocation(self):
        self.fault = "prepare"
        self.assertEqual(self.g.administer("source",self.order)["outcome"], "BLOCKED")
        self.assertEqual(self.g.recover("destination")["outcome"], "BLOCKED")
        p = self.w.audit()["data"]["state"]["pending"]
        bad = sign4(self.resource,"rpc",dict(policy=hashed(self.p),nonce="00"*32,op="finish",
                    arg=dict(seq=1,proposal=hashed(p),installed="00"*64)))
        with self.assertRaises(ValueError):
            self.w.exchange(bad)
        self.fault = None
        result = self.g.reconcile("destination")
        self.assertEqual(result["outcome"],"REVOKED")
        self.assertEqual(self.g.receipt("source",hashed(self.order))["receipt"], result["receipt"])
        self.assertEqual(self.g.administer("source",self.order)["outcome"],"DENIED")

    def test_lost_terminal_reply_returns_original_receipt(self):
        self.fault = "finish"
        self.assertEqual(self.g.administer("source",self.order)["outcome"], "BLOCKED")
        prior = self.w.audit()["data"]["state"]["last"]
        self.assertEqual(self.g.reconcile("source")["last"], prior)
        self.assertEqual(len(self.w.audit()["data"]["decisions"]),1)
