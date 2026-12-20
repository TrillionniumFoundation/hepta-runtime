#!/usr/bin/env python3
"""Artificial-only behavioral tests. No Fresh16 inputs, Actor, RNG or actual-data DP."""
from pathlib import Path
from fractions import Fraction as F
import hashlib,importlib.util,json,unittest
from polynomial_core import *

ARTIFICIAL_COUNTS={}
def terminal_law(rewards,rows,masks):
    return {"n":len(rewards),"rewards":tuple(tuple(v) for v in rewards),
            "edges":tuple(tuple(v) for v in rows),"masks":tuple(tuple(v) for v in masks)}

class ExactPolynomialTests(unittest.TestCase):
    def test_endpoint_safe_full_dag_has_interior_loss(self):
        states=[{"tick":i} for i in (0,1,1,2,2)]
        masks=[[True,True,False,False,False,False]]*3+[[True,False,False,False,True,False]]*2
        rewards=[[F(0)]*6 for _ in states]
        rewards[3][4]=F(1,10);rewards[4][4]=F(-2,5)
        def law(children):
            rows=[]
            for i in range(5):
                r=[None]*6
                if i<3:r[1]=((F(1),children[i],F(0)),)
                rows.append(r)
            return terminal_law(rewards,rows,masks)
        l,r=law((1,3,4)),law((2,4,3))
        reference=policy_polynomials(l,r,[0,1,1,4,4],states,ARTIFICIAL_COUNTS,100,100)
        candidate=policy_polynomials(l,r,[1,1,1,4,4],states,ARTIFICIAL_COUNTS,100,100)
        differences=[sub(a,b) for a,b in zip(candidate,reference)]
        self.assertEqual(differences[0],(F(1,10),F(-1),F(1)))
        self.assertTrue(all(evaluate(p,F(x))>=0 for p in differences for x in (0,1)))
        self.assertTrue(all(p==(F(0),) for p in differences[1:]))
        result=diagnose_nonnegative(differences[0],12,{})
        self.assertEqual((result["status"],result["theta"],result["value"]),("NEGATIVE_WITNESS",F(1,2),F(-3,20)))

    def test_nonnegative_touching_zero_is_proven(self):
        p=(F(1,4),F(-1),F(1))
        self.assertLess(min(bernstein(p)),0)
        result=diagnose_nonnegative(p,12,{})
        self.assertEqual(result["status"],"PROVEN_NONNEGATIVE")
        self.assertEqual(result["lower_bound"],F(0))
        self.assertEqual(evaluate(p,F(1,2)),F(0))

    def test_nondyadic_zero_stays_unresolved_at_fixed_depth(self):
        p=(F(1,9),F(-2,3),F(1))
        result=diagnose_nonnegative(p,12,{})
        self.assertEqual(result["status"],"UNRESOLVED")
        self.assertTrue(result["unresolved_intervals"])
        self.assertTrue(all(v["depth"]==12 for v in result["unresolved_intervals"]))

    def test_zero_polynomial_exactly_identified(self):
        self.assertEqual(diagnose_nonnegative((F(0),F(0),F(0)),12,{})["status"],"IDENTICALLY_ZERO")

    def test_positive_polynomial_bernstein_certificate(self):
        result=diagnose_nonnegative((F(2),F(3),F(1)),12,{})
        self.assertEqual(result["status"],"PROVEN_NONNEGATIVE")
        self.assertEqual(result["lower_bound"],F(2))

    def test_negative_endpoint_is_exact_witness(self):
        result=diagnose_nonnegative((F(-1),F(3)),12,{})
        self.assertEqual((result["theta"],result["value"]),(F(0),F(-1)))

    def test_degree_limit_rejects_invalid(self):
        with self.assertRaises(ValueError):validate_degree((F(0),)*8+(F(1),))
        with self.assertRaises(ValueError):validate_degree((F(0),F(0),F(1)),6)
        with self.assertRaises(ValueError):diagnose_nonnegative((F(1),),13,{})

    def test_endpoint_mismatch_rejects(self):
        check_endpoints((F(1),F(2)),F(1),F(3))
        with self.assertRaises(ValueError):check_endpoints((F(1),F(2)),F(1),F(4))

    def test_mixed_expected_fee_and_terminal_reward(self):
        path=Path(__file__).resolve().parents[1]/"upstream/fixed_value_core.py"
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),"b98f3c44bbb181f348d9e25e593ad2d160afbfb6a9ccd1af3d6e3c328e4e1314")
        spec=importlib.util.spec_from_file_location("artificial_original_prepare",path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        states=[{"tick":0},{"tick":1},{"tick":1}]
        masks=[[True,True,False,False,True,True]]+[[True,False,False,False,True,True]]*2
        def raw(weights,fees,terminal):
            rewards=[[0.0]*6 for _ in states]
            rewards[1][4],rewards[2][4]=terminal
            return {"posterior":[.5]*3,"terminal_rewards":rewards,
                    "edges":[[[[weights[0],1,fees[0]],[weights[1],2,fees[1]]],[],[]],[[],[],[]],[[],[],[]]],
                    "probability_sum_error_max":0.0}
        c={}
        l=module.prepare_law(raw((.75,.25),(0.,.5),(1.,0.)),states,masks,c)
        r=module.prepare_law(raw((.25,.75),(.75,.25),(0.,1.)),states,masks,c)
        result=policy_polynomials(l,r,[1,4,4],states,ARTIFICIAL_COUNTS,100,100)
        self.assertEqual(result[0],(F(5,8),F(-5,4),F(1)))
        check_endpoints(result[0],F(5,8),F(3,8))
        self.assertEqual(evaluate(result[0],F(1,2)),F(1,4))
        self.assertEqual(c["law_graphs_validated"],2)

if __name__=="__main__":
    runner=unittest.main(exit=False,verbosity=2)
    r=runner.result
    print(json.dumps({"artificial_only":True,"tests":r.testsRun,"failures":len(r.failures),
        "errors":len(r.errors),"skipped":len(r.skipped),"actual_Fresh16_polynomial_DP":0,
        "Actor_RNG_new_world_calls":0,"artificial_polynomial_counters":ARTIFICIAL_COUNTS},sort_keys=True))
    raise SystemExit(0 if r.wasSuccessful() else 1)

