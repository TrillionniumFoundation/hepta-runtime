"""Four controls of the new comparator/entry; no original model execution."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import unittest

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE/"reference")]
import fma_compare as C
import run


def fixture():
    first=dict(tick=0,budget=0,pending=None,broken=False,last_symbol=0,
        last_reliability=0.,history=[],elapsed=0.,charges=0.,terminal=False,submitted=None)
    second=dict(first,tick=1,elapsed=1.)
    states=[first,second]
    masks=[[True,True,False,False,True,True],[True,False,False,False,True,True]]
    graph=dict(states=states,initial=0,order=[0,1],masks=masks,
        edges=[[[[1.,1,0.]],[],[]],[[],[],[]]],terminal=[[0.]*6,[0.]*6])
    hidden=[[.25]*48+[1.] for _ in states];scores=[[0.]*6 for _ in states];logits=[[0.]*4 for _ in states]
    nodes=[]
    for index,state in enumerate(states):
        nodes.append(dict(state=deepcopy(state),state_bits_sha256=C.digest(C.state_bytes(state)),
            hidden=hidden[index].copy(),network_scores=scores[index].copy(),
            raw_logits=logits[index].copy(),
            legal=masks[index].copy(),terminal_payoffs=[0.]*3,fixed_terminal_action=0,policy_action=0,
            continuations=[dict(action=1,outcomes=[dict(target=1,probability=1.,fee=0.)])] if index==0 else []))
    response=dict(schema="hepta.renewal.private-fma-graph-probe.v1",graph=dict(nodes=nodes),
        source_authority_granted=False,weight_writes=0,production_promotions=0)
    return graph,hidden,scores,logits,response


class ComparatorControls(unittest.TestCase):
    def test_complete_source_graph_and_words(self):
        work={};r=C.compare(*fixture(),work)
        self.assertTrue(r["parity_pass"]);self.assertEqual(work["matched_state_comparisons"],2)
        self.assertEqual(r["hidden"]["compared_words"],98)
        self.assertFalse(r["exact_envelope_recomputed"])

    def test_changed_hidden_fee_and_policy_remain_failed(self):
        graph,hidden,scores,logits,response=fixture()
        response["graph"]["nodes"][0]["hidden"][4]=.25000000000000006
        response["graph"]["nodes"][0]["continuations"][0]["outcomes"][0]["fee"]=5e-324
        response["graph"]["nodes"][0]["policy_action"]=1
        r=C.compare(graph,hidden,scores,logits,response,{})
        self.assertFalse(r["parity_pass"])
        self.assertEqual(r["hidden"]["mismatched_words"],1)
        self.assertEqual(r["hidden"]["max_ulp_distance"],1)
        self.assertEqual(r["failures"]["positive_edges"]["count"],1)
        self.assertEqual(r["failures"]["policy_action"]["count"],1)

    def test_signed_zero_state_is_not_approximately_aligned(self):
        graph,hidden,scores,logits,response=fixture()
        node=response["graph"]["nodes"][0];node["state"]["charges"]=-0.
        node["state_bits_sha256"]=C.digest(C.state_bytes(node["state"]))
        r=C.compare(graph,hidden,scores,logits,response,{})
        self.assertFalse(r["parity_pass"]);self.assertFalse(r["initial_state_equal"])
        self.assertEqual(len(r["missing_state_sha256"]),1);self.assertEqual(len(r["extra_state_sha256"]),1)

    def test_draft_refuses_before_input_access_or_native(self):
        raw=(HERE/"PROTOCOL.json").read_bytes()
        with self.assertRaisesRegex(ValueError,"still DRAFT"):
            run.execute({},hashlib.sha256(raw).hexdigest())


if __name__=="__main__":unittest.main()
