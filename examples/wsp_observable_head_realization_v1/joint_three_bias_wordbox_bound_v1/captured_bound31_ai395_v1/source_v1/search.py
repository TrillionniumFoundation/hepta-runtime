"""Bound-only branch and bound; only full checked batches change coverage."""
from copy import deepcopy
from fractions import Fraction as F
import gzip
from common import need,canonical
from wordbox import possible_actions,key
from bound_certificate import verify_upper_rows,verify_partition,decode_box,rational
from bounded_oracle import upper
from numeric_midpoint_branch import split_numeric_midpoint,STRATEGY_ID
from limits import WORLD_ORDER,LAWS,MAX_BATCHES,MAX_NODES,EXTRA_CAPS

def charge(c,k,n=1):
    need(type(n) is int and n>0 and k in EXTRA_CAPS,"fixed extra operation")
    v=c.get(k,0)+n;need(v<=EXTRA_CAPS[k],"predeclared extra operation cap");c[k]=v
def serialized_box(box):return [[str(lo),str(hi)] for lo,hi in box]

class Search:
    def __init__(self,worlds,auth,pins,c,evidence,check,clock):
        self.worlds=worlds;self.auth=auth;self.pins=pins;self.c=c
        self.ev=evidence;self.check=check;self.clock=clock
        self.box=auth["box"];self.lower=auth["lower"]
        self.tree={"root":"0","nodes":{"0":{"box":serialized_box(self.box),
            "upper":str(auth["prior_upper"]),"bound":["certificate","prior_headfree"],
            "kind":"frontier"}}}
        self.bounds={"prior_headfree":(self.box,auth["prior_upper"])}
        self.refs={"prior_headfree":{"kind":"retained_independently_checked_headfree_authority",
            "input":pins["roles"]["headfree_results"],
            "independent_ref":auth["authority_receipt"]["prior_upper_independent_ref"]}}
        self.evaluated=set();self.next_id=1;self.committed=0;self.splits=0
        self.last=None;self.summary=None;self.active=None
        self.checkpoint(self.tree,self.bounds,self.refs,0,0)
    def checkpoint(self,tree,bounds,refs,version,splits):
        self.check();charge(self.c,"coverage_checks")
        checked=verify_partition(tree,self.box,bounds,self.lower,MAX_NODES)
        need(checked["frontier"]<=32 and len(tree["nodes"])<=63 and splits<=31,
             "fixed complete partition bounds")
        self.check();before=self.clock()
        saved=self.ev.save(f"private/COVERAGE_{version:03d}.json",{
            "schema":"captured-three-bias-complete-cover-v1","tree":tree,
            "root_domain":serialized_box(self.box),"lower_exact":str(self.lower),
            "checked_bounds":{k:{"box":serialized_box(v[0]),"upper_exact":str(v[1]),
                                "evidence":refs[k]} for k,v in bounds.items()},
            "verified_partition":checked,"committed_batches_proposed":version,
            "splits_proposed":splits,"counts_after_complete_verification":dict(self.c),
            "computation_accepted_before_persistence":before,
            "scope":"captured prefix only; prior authorities explicitly inherited"})
        # A slow fsync can leave an uncommitted but retained proposed checkpoint.
        # The previous in-memory committed cover stays authoritative on failure.
        self.check()
        self.last={"path":f"private/COVERAGE_{version:03d}.json","identity":saved,
                   "accepted_after_fsync":self.clock(),"version":version}
        self.summary=checked
    def select(self):
        todo=[(rational(n["upper"]),int(k),k) for k,n in self.tree["nodes"].items()
              if n["kind"]=="frontier" and k not in self.evaluated]
        if not todo:return None
        return min(todo,key=lambda z:(-z[0],z[1]))[2]
    def step(self,node_id):
        self.check();charge(self.c,"batches_started")
        batch=self.c["batches_started"];node=self.tree["nodes"][node_id]
        box=decode_box(node["box"]);parent_upper=rational(node["upper"])
        bid=f"batch_{batch:03d}";self.active={"batch":batch,"node":node_id}
        self.ev.save("intents/"+bid+".json",{"node":node_id,"box":serialized_box(box),
            "maximum_new_oracle_DP":64,"counts_before":dict(self.c),
            "no_candidate_or_weight_edit":True,"incumbent_fixed":True})
        roots=[];cases={};batch_rows=0
        for w in WORLD_ORDER:
            self.check();data=self.worlds[w];allowed=[]
            for i,s in enumerate(data["views"]):
                if i%32==0:self.check()
                charge(self.c,"possible_state_intents")
                charge(self.c,"possible_RNE_intent_upper",6)
                aa=possible_actions(s,box)
                charge(self.c,"possible_state_completed")
                charge(self.c,"possible_RNE_completed",6)
                allowed.append(aa)
            allowed=tuple(allowed)
            for law in LAWS:
                self.check();self.active={"batch":batch,"node":node_id,"world":w,"law":law}
                def intent(ledger):
                    self.ev.save("intents/"+bid+"_"+w+"_"+law+".json",{
                        "node":node_id,"world":w,"law":law,"box":serialized_box(box),
                        "source_roles":data["source_roles"],"cumulative_intents":ledger,
                        "maximum_new_state_updates":len(allowed),"native_or_model_calls":0})
                result=upper(data["laws"][law],allowed,self.c,self.check,intent)
                proof=verify_upper_rows(data["laws"][law],allowed,result["values_exact"],tight=True)
                charge(self.c,"upper_verifier_rows",proof["substitution_rows"])
                charge(self.c,"upper_verifier_inequalities",proof["inequalities"])
                if proof["edge_products"]:
                    charge(self.c,"upper_verifier_edge_products",proof["edge_products"])
                need(str(proof["root"])==result["root_exact"],"verified complete root")
                self.check()
                report={"schema":"captured-box-relaxed-Bellman-certificate-v1",
                    "batch":batch,"node":node_id,"world":w,"law":law,
                    "box":serialized_box(box),"allowed_actions":allowed,
                    "state_order_sha256":data["state_order_sha256"],
                    "mask_sha256":data["mask_sha256"],"source_roles":data["source_roles"],
                    "oracle":result,"verification":{**proof,"root":str(proof["root"])},
                    "possible_action_source":"unchanged qualified wordbox.py",
                    "deployment_or_weight_candidate":False}
                pin=self.ev.raw("private/"+bid+"_"+w+"_"+law+".json.gz",
                    gzip.compress(canonical(report),compresslevel=1,mtime=0))
                self.check()
                cases[w+"/"+law]=pin;roots.append(proof["root"])
                batch_rows+=len(allowed)
        need(len(roots)==64 and batch_rows==30132,"complete fixed64-law batch")
        computed=sum(roots,F(0))/64
        need(computed<=parent_upper,"relaxation monotonicity against inherited upper")
        inc=tuple(key(x) for x in self.auth["incumbent_words"][:3])
        if all(lo<=inc[j]<=hi for j,(lo,hi) in enumerate(box)):
            need(computed>=self.lower,"incumbent belongs to this checked box")
        certificate=self.ev.save("private/"+bid+"_SUMMARY.json",{
            "node":node_id,"box":serialized_box(box),"upper_exact":str(computed),
            "original_64_order":[w+"/"+l for w in WORLD_ORDER for l in LAWS],
            "case_pins":cases,"full_rows":batch_rows,"new_oracle_DP":64,
            "nonrecursive_verifier_second_DP":0,"counts":dict(self.c)})
        proposed=deepcopy(self.tree);bounds=dict(self.bounds);refs=dict(self.refs)
        bounds[bid]=(box,computed);refs[bid]={"path":"private/"+bid+"_SUMMARY.json","identity":certificate}
        nn=proposed["nodes"][node_id]
        nn["upper"]=str(computed);nn["bound"]=["certificate",bid]
        next_id=self.next_id;splits=self.splits
        if computed<=self.lower:
            nn["kind"]="pruned"
        elif any(lo<hi for lo,hi in box):
            cut=split_numeric_midpoint(box)
            left,right=str(next_id),str(next_id+1);next_id+=2;splits+=1
            need(len(proposed["nodes"])+2<=MAX_NODES and splits<=31,"fixed node/split cap")
            nn.update(kind="split",axis=cut["axis"],cut=str(cut["cut"]),children=[left,right])
            for child,bb in ((left,cut["left"]),(right,cut["right"])):
                proposed["nodes"][child]={"box":serialized_box(bb),"upper":str(computed),
                    "bound":["parent"],"kind":"frontier"}
        else:
            nn["kind"]="frontier"
        self.checkpoint(proposed,bounds,refs,self.committed+1,splits)
        # Promote only the fully checked, durably saved cover.
        self.tree,self.bounds,self.refs=proposed,bounds,refs
        self.evaluated.add(node_id);self.next_id=next_id
        self.committed+=1
        if splits>self.splits:charge(self.c,"integer_splits")
        self.splits=splits;charge(self.c,"batches_committed")
        self.active=None
    def run(self):
        for _ in range(MAX_BATCHES):
            if self.summary["gap"]=="0":return "EXACT_GAP_CLOSED"
            node_id=self.select()
            if node_id is None:return "NO_UNEVALUATED_FRONTIER_LEAF"
            self.step(node_id)
        return "FIXED_31_BATCH_CAP_REACHED"
    def retained(self):
        need(self.last is not None and self.summary is not None,"complete retained initial cover")
        return {"last_committed_cover":self.last,"certificate":self.summary,
                "completed_batches":self.committed,"splits":self.splits,
                "pending_partial_case":self.active,"strategy":STRATEGY_ID,
                "uncomputed_children_keep_parent_upper":True,
                "lower_improvements":0,"risk_feasible_region_optimum_claimed":False,
                "all_Actor_box_invariance_claimed":False}
