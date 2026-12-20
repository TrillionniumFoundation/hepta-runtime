"""Native binding tests without loading an ELF or calling an owner/model."""
import argparse
import copy
from fractions import Fraction
import json
from pathlib import Path
import unittest
import native_cached_quality_consumer as n
PROTOCOL=None

class BindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if PROTOCOL is None:raise unittest.SkipTest("supply actual prepared protocol")
        p=json.loads(PROTOCOL.read_bytes());cls.c=n.load_cached_consumer(p["cached_consumer"])
        h=cls.c.load_helper(p["helper"])
        cls.cache=cls.c.verify_cache(h,p,h.pinned(p["source"],16384),h.pinned(p["candidate"],16384))

    def test_actual_argument_order(self):
        self.assertEqual(n.native_arguments(self.cache),[0,40,0,40,40,7])

    def test_actual_rejection_agrees(self):
        result=n.reconcile_native(self.c,self.cache,0,True)
        self.assertTrue(result["native_gate_verified"])
        self.assertEqual(result["decision"],"REJECT_AND_RESTORE")

    def test_disagreement_never_falls_back(self):
        result=n.reconcile_native(self.c,self.cache,1,True)
        self.assertFalse(result["native_gate_verified"])
        self.assertEqual(result["native_error"],"NATIVE_PYTHON_DISAGREEMENT")
        self.assertEqual(result["decision"],"REJECT_AND_RESTORE")
        self.assertFalse(result["python_fallback_claimed_as_native"])

    def test_load_error_and_invalid_result_reject(self):
        for value,done,error in [(None,False,"LOAD_ERROR"),(2,True,"NATIVE_INPUT_INVALID")]:
            result=n.reconcile_native(self.c,self.cache,value,done,error)
            self.assertFalse(result["native_gate_verified"])
            self.assertEqual(result["decision"],"REJECT_AND_RESTORE")
            self.assertEqual(result["native_error"],error)

    def test_guard_bits_require_each_actual_precondition(self):
        for key,expected in [("budget",5),("protected",3),("identity",6)]:
            cache=copy.deepcopy(self.cache)
            if key=="budget":cache["arms"]["direct_protected"]["budget_passed"]=False
            elif key=="protected":cache["protected_word_mismatches"]=1
            else:cache["row_order_sha256"]="0"*64
            self.assertEqual(n.native_arguments(cache)[-1],expected)

    def test_synthetic_positive_stays_isolated(self):
        cache=copy.deepcopy(self.cache);a=cache["arms"]["direct_protected"]
        a.update(mean=Fraction(39,80),escalate=39,correct_accept=1,ACT_count=1)
        self.assertEqual(n.native_arguments(cache),[0,39,0,40,40,7])
        result=n.reconcile_native(self.c,cache,1,True)
        self.assertTrue(result["native_gate_verified"])
        self.assertEqual(result["decision"],"KEEP_ISOLATED_ARTIFACT_ONLY")
        self.assertFalse(result["production_eligible"])

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--protocol",type=Path,required=True)
    known,rest=ap.parse_known_args();PROTOCOL=known.protocol
    unittest.main(argv=[__file__]+rest)
