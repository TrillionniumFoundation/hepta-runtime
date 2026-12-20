"""Changed-contract tests with fabricated dictionaries; no NumPy/RNG/Actor/DP."""
from pathlib import Path
from fractions import Fraction as F
import copy,unittest
from fresh16_support import ROOT,release_gate
from fivearm_contract import ARMS,CONTRASTS,MAIN_CONTRASTS,baselines,verify_model_family,verify_world_metadata,delta_summary,aggregate
from fresh16_sampling import sample

def protocol():
    return {"schema":"hepta-joint196-fresh16-fivearm-frozen-v1","status":"FROZEN_APPROVED","candidate_set_finalized":True,
        "arms":list(ARMS),"root":str(ROOT),"output":str(ROOT/"run"),"worlds_per_domain":8,"known_count":4096,
        "seed_contract":{"bytes":16,"byteorder":"big","signed":False,"bit_generator":"PCG64"},
        "total_new_entropy_calls":1,"autograd_backward_calls":0,
        "contrasts":[list(x) for x in CONTRASTS],"main_contrasts":[list(x) for x in MAIN_CONTRASTS],
        "root_review_pin":{"test_only":True},"candidate_decision_pin":{"test_only":True},"execution_environment_selected_by_root":True}

def models():
    base={"family":"fabricated_test_only","network":{"w1":[[0.0]*85 for _ in range(48)],"b1":[0.0]*48,
        "w2":[[0.0]*48 for _ in range(4)],"b2":[0.0]*4}}
    out={a:copy.deepcopy(base) for a in ARMS}
    for a,value in (("accepted_lp",1/3),("f32_q147",0.5)):
        for i in range(3):
            out[a]["network"]["w2"][i]=[value]*48;out[a]["network"]["b2"][i]=value
    return out

class FakePCG64:pass
class FakeGenerator:
    def __init__(self):self.bit_generator=FakePCG64()
    def choice(self,*a,**kw):return None
class FakeRandom:
    PCG64=FakePCG64
    @staticmethod
    def default_rng(seed):
        assert type(seed)is int and seed==0
        return FakeGenerator()
class FakeNP:random=FakeRandom
class FakeCtx:protocol={"prior_distances":[],"train_domain":{},"ood_domain":{}}
class FakeBudget:
    def check(self):pass

def fabricated_sample(duplicates=False):
    count={k:0 for k in ("rng_choice_calls","default_rng_calls","proposal_calls_started","proposal_calls_completed")}
    recorded=[]
    def draw(d,ctx,domain,rng,split,slot):
        for _ in range(6):rng.choice([])
        key="new_same" if duplicates else ("known0" if slot==0 else "unseen_"+split+str(slot))
        return {"id":d["namespace"]+"/"+split+"/"+str(slot),"fake_signature":key}
    rows,receipt=sample(FakeNP,FakeCtx,b"\x00"*131072,frozenset("known"+str(i) for i in range(4096)),
        draw,lambda x:x["fake_signature"],recorded.append,FakeBudget(),"fabricated",count)
    return rows,receipt,count,recorded

class ChangedContractTests(unittest.TestCase):
    def test_exact_five_roster(self):
        self.assertEqual(release_gate(protocol(),ROOT),list(ARMS))
    def test_other_rosters_rejected(self):
        for arms in (list(ARMS[:4]),list(ARMS)+["sixth"],list(reversed(ARMS))):
            p=protocol();p["arms"]=arms
            with self.assertRaises(ValueError):release_gate(p,ROOT)
    def test_unreviewed_draft_rejected(self):
        p=protocol();p["status"]="PREPARED_NOT_AUTHORIZED"
        with self.assertRaises(ValueError):release_gate(p,ROOT)
    def test_old4080_not_accepted(self):
        p=protocol();p["known_count"]=4080
        with self.assertRaises(ValueError):release_gate(p,ROOT)
    def test_exact_Q147_scope(self):
        r=verify_model_family(models())
        self.assertEqual(r["f32_q147"]["exact_F32_representable_Q_words"],147)
        self.assertEqual(r["new_vs_old_Q_words_different"],147)
    def test_non_Q_change_rejected(self):
        m=models();m["f32_q147"]["network"]["w1"][0][0]=0.5
        with self.assertRaises(ValueError):verify_model_family(m)
    def test_nonrepresentable_Q_rejected(self):
        m=models();m["f32_q147"]["network"]["w2"][0][0]=1/3
        with self.assertRaises(ValueError):verify_model_family(m)
    def test_history_rejection_keeps_local_and_global_indices(self):
        rows,receipt,count,_=fabricated_sample()
        self.assertEqual([r["global_index"] for r in rows],list(range(16)))
        self.assertEqual([r["index"] for r in rows],list(range(8))*2)
        self.assertEqual([r["slot"] for r in rows],list(range(1,9))*2)
        self.assertEqual(count["default_rng_calls"],18)
        self.assertEqual(count["rng_choice_calls"],108)
        self.assertEqual(receipt["domains"]["ood"]["historical_rejections"],1)
        verify_world_metadata(rows,"fabricated")
    def test_peer_duplicates_are_retained(self):
        rows,receipt,count,_=fabricated_sample(True)
        self.assertEqual(len(rows),16);self.assertEqual(receipt["retained_peer_duplicates"],15)
        self.assertEqual(count["default_rng_calls"],16)
    def test_OOD_global_index_cannot_replace_local(self):
        rows,_,_,_=fabricated_sample();rows[8]["index"]=8
        with self.assertRaises(ValueError):verify_world_metadata(rows,"fabricated")
    def test_public_id_uses_proposal_slot(self):
        rows,_,_,_=fabricated_sample();rows[0]["public"]["id"]="fabricated/iid/0"
        with self.assertRaises(ValueError):verify_world_metadata(rows,"fabricated")
    def test_exact_all_declared_zeros_losses_and_means(self):
        worlds=[]
        for wi in range(16):
            local=wi%8
            constants={"parent":F(0),"reference":F(1),"r3":F(2),"accepted_lp":F(3),"f32_q147":F(3)+F(local-3,8)}
            vals={a:[v,v+1] for a,v in constants.items()}
            report={a:{"root":vals[a][0],"versus":{b:delta_summary(vals[a],vals[b]) for b in baselines(a)}} for a in ARMS}
            worlds.append({"split":"iid" if wi<8 else "ood","index":local,"global_index":wi,
                "laws":{law:copy.deepcopy(report) for law in ("learned","independent")},
                "action_changes":{a:{b:0 for b in baselines(a)} for a in ARMS}})
        result=aggregate(worlds,list(ARMS))["iid"]["learned"]["f32_q147"]["versus"]["accepted_lp"]
        self.assertEqual((result["negative_worlds"],result["equal_worlds"],result["positive_worlds"]),(3,1,4))
        self.assertEqual((result["all_state_negative_count"],result["all_state_equal_count"],result["all_state_positive_count"]),(6,2,8))
        self.assertEqual(F(int(result["mean_root_delta"]["numerator_hex"],16),int(result["mean_root_delta"]["denominator_hex"],16)),F(1,16))
        self.assertEqual(len(CONTRASTS),12)


class ReviewBindingTests(unittest.TestCase):
    def test_only_release_fields_change(self):
        from fivearm_contract import verify_reviewed_metadata
        draft=protocol();draft["status"]="DRAFT";draft["execution_environment_selected_by_root"]=False;draft["reviewed_draft_pin"]=None
        final=copy.deepcopy(draft);final["status"]="FROZEN_APPROVED";final["root_review_pin"]={"new":True}
        final["execution_environment_selected_by_root"]=True;final["reviewed_draft_pin"]={"pinned":True}
        self.assertTrue(verify_reviewed_metadata(final,draft))
    def test_post_review_namespace_change_rejected(self):
        from fivearm_contract import verify_reviewed_metadata
        draft=protocol();draft["namespace"]="original";final=copy.deepcopy(draft);final["namespace"]="changed"
        with self.assertRaises(ValueError):verify_reviewed_metadata(final,draft)

if __name__=="__main__":unittest.main(verbosity=2)

