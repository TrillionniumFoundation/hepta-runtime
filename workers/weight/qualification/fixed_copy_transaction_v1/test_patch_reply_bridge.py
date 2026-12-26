#!/usr/bin/env python3
"""Focused patch-wrapper regressions only; no real model, HIA or store."""
import copy
import os
import sys
import tempfile
from pathlib import Path
import unittest
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE/"reference")]
from PATCH_REPLY_BRIDGE import inner_patch_result
from TRANSACTION_CORE import Journal
from record_bridge import canonical


def fixture():
    retained={"artifact":{"id":"synthetic","sha256":"a"*64,"uri":"synthetic://only"},
              "generation":"1","status":"returned","termination_confirmed":True,
              "values":[0],"buffers":[]}
    response=copy.deepcopy(retained)
    response.update(session_id="fixed-session",cost={"worker_wall_seconds":0.125,
        "worker_cpu_seconds":0.0625,"forward_examples_total":0,"patch_candidates_total":0})
    return response,retained


class PatchReplyContract(unittest.TestCase):
    def test_exact_wrapper_preserves_all_original_values(self):
        response,retained=fixture()
        before_response,before_retained=canonical(response),canonical(retained)
        self.assertEqual(canonical(inner_patch_result(response,retained,"fixed-session")),before_retained)
        self.assertEqual(canonical(response),before_response)
        self.assertEqual(canonical(retained),before_retained)

    def test_session_identity_and_type_are_strict(self):
        for changed in ("another-session",None,0,False):
            response,retained=fixture();response["session_id"]=changed
            with self.subTest(session=changed),self.assertRaises(AssertionError):
                inner_patch_result(response,retained,"fixed-session")

    def test_only_the_two_documented_wrapper_keys_are_accepted(self):
        for variation in ("extra","missing_cost","missing_status","retained_session","retained_cost"):
            response,retained=fixture()
            if variation=="extra":response["future_wrapper"]=True
            elif variation=="missing_cost":del response["cost"]
            elif variation=="missing_status":del response["status"]
            elif variation=="retained_session":retained["session_id"]="fixed-session"
            elif variation=="retained_cost":retained["cost"]={}
            with self.subTest(variation=variation),self.assertRaises(AssertionError):
                inner_patch_result(response,retained,"fixed-session")

    def test_cost_and_every_retained_value_remain_checked(self):
        for variation in ("bool_count","integer_clock","extra_cost","changed_return"):
            response,retained=fixture()
            if variation=="bool_count":response["cost"]["forward_examples_total"]=False
            elif variation=="integer_clock":response["cost"]["worker_cpu_seconds"]=0
            elif variation=="extra_cost":response["cost"]["future"]=0
            elif variation=="changed_return":response["values"]=[1]
            with self.subTest(variation=variation),self.assertRaises(AssertionError):
                inner_patch_result(response,retained,"fixed-session")

    def test_binding_mismatch_releases_constructor_lock(self):
        with tempfile.TemporaryDirectory(prefix="hepta-q2-constructor-") as temporary:
            root=Path(temporary)/"journal"
            good={"id":"fixed","authority":"synthetic"}
            created=Journal(root,good,fresh=True)
            created.close()
            with self.assertRaises(AssertionError):
                Journal(root,{"id":"wrong","authority":"synthetic"},fresh=False)
            reopened=Journal(root,good,fresh=False)
            try:
                self.assertEqual(reopened.binding,good)
                self.assertEqual(reopened.unfinished(),[])
            finally:
                reopened.close()


if __name__=="__main__":
    unittest.main()
