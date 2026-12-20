"""Consumer tests; synthetic predicates are not model experiments."""
import argparse
import copy
from fractions import Fraction
import json
from pathlib import Path
import tempfile
import unittest
import cached_quality_consumer as c
FIXTURE = None

def sample_cache():
    return {"arms":{"noop":{"mean":Fraction(1,2),"rows":40,"budget_passed":True},
                    "direct_protected":{"mean":Fraction(1,2),"rows":40,"budget_passed":True}},
            "protected_word_mismatches":0}

class PredicateTests(unittest.TestCase):
    def test_cost_and_PRICE_label_exclusion(self):
        rows=[{"kind":"ACT","parent_correct":True},{"kind":"ACT","parent_correct":False},
              {"kind":"ACT","parent_correct":True},{"kind":"PRICE","parent_correct":"DO_NOT_READ"}]
        rec=["RESEARCH_ONLY_ACT_CANDIDATE"]*2+["ESCALATE_RESEARCH_ONLY","RESEARCH_ONLY_ACT_CANDIDATE"]
        got=c.recompute_cost(rows,rec)
        self.assertEqual((got["rows"],got["correct_accept"],got["incorrect_accept"],got["escalate"]),(3,1,1,1))
        self.assertEqual(got["mean"],Fraction(7,6))

    def test_equal_cost_rejects(self):
        got=c.quality_decision(sample_cache())
        self.assertEqual(got["decision"],"REJECT_AND_RESTORE")
        self.assertFalse(got["strict_cost_improvement"])

    def test_strict_improvement_only_retains_isolated(self):
        cache=sample_cache();cache["arms"]["direct_protected"]["mean"]=Fraction(19,40)
        got=c.quality_decision(cache)
        self.assertEqual(got["decision"],"KEEP_ISOLATED_ARTIFACT_ONLY")
        self.assertFalse(got["production_eligible"])
        self.assertFalse(got["trade_permission"])

    def test_each_guard_required_even_for_lower_cost(self):
        base=sample_cache();base["arms"]["direct_protected"]["mean"]=Fraction(0)
        variants=[]
        for arm in ("noop","direct_protected"):
            v=copy.deepcopy(base);v["arms"][arm]["budget_passed"]=False;variants.append(v)
        v=copy.deepcopy(base);v["protected_word_mismatches"]=1;variants.append(v)
        v=copy.deepcopy(base);v["arms"]["direct_protected"]["rows"]=39;variants.append(v)
        for v in variants:self.assertEqual(c.quality_decision(v)["decision"],"REJECT_AND_RESTORE")

    def test_unknown_recommendation_or_empty_ACT_refused(self):
        with self.assertRaises(ValueError):c.recompute_cost([{"kind":"ACT","parent_correct":True}],["UNBOUND"])
        with self.assertRaises(ValueError):c.recompute_cost([{"kind":"PRICE"}],["ESCALATE_RESEARCH_ONLY"])

class ActualCacheTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if FIXTURE is None:raise unittest.SkipTest("provide --fixture-directory for original private inputs")
        cls.h=c.load_helper({"path":str(Path(__file__).with_name("native_act_transaction.py").absolute()),"sha256":c.HELPER_SHA})
        cls.p={"cache":json.loads((FIXTURE/"LOCAL_CACHE_PINS.private.json").read_bytes())}
        cls.source=(FIXTURE/"source.safetensors").read_bytes()
        cls.candidate=(FIXTURE/"protected.safetensors").read_bytes()

    def test_actual_cache_recomputed(self):
        cache=c.verify_cache(self.h,self.p,self.source,self.candidate)
        self.assertEqual(cache["cache_cost_rows_recomputed"],80)
        self.assertEqual(cache["protected_words_compared"],64)
        self.assertEqual(cache["protected_word_mismatches"],0)
        self.assertEqual(cache["arms"]["direct_protected"]["mean"],Fraction(1,2))
        self.assertEqual(c.quality_decision(cache)["decision"],"REJECT_AND_RESTORE")

    def test_actual_factor_budget(self):
        members,factors=c.candidate_plan(self.h,self.source,self.candidate)
        self.assertEqual([len(x["edits"]) for x in members],[64,2])
        self.assertEqual(factors["global_budget"]["radius_f64_bits"],"3fe74b39f6c9213d")
        self.assertFalse(factors["factor_word_budget_is_effective_BA_budget"])

    def test_changed_cache_refused_before_native(self):
        p=copy.deepcopy(self.p)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"changed.json"
            path.write_bytes(Path(p["cache"]["RESULT.json"]["path"]).read_bytes()+b" ")
            p["cache"]["RESULT.json"]["path"]=str(path)
            with self.assertRaisesRegex(ValueError,"file pin mismatch"):c.verify_cache(self.h,p,self.source,self.candidate)

    def test_wrong_adapter_refused(self):
        with self.assertRaisesRegex(ValueError,"protected identities"):c.candidate_plan(self.h,self.source,self.source)

if __name__ == "__main__":
    parser=argparse.ArgumentParser();parser.add_argument("--fixture-directory",type=Path)
    known,rest=parser.parse_known_args();FIXTURE=known.fixture_directory
    unittest.main(argv=[__file__]+rest)
