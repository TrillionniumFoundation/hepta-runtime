"""Same-root 31-batch critical splitting with exact all-state-mask memoization.
Only complete64-case certificates change coverage; no lower/candidate updates.
"""
from copy import deepcopy
from fractions import Fraction as F
import gzip
from common import need,canonical
from wordbox import possible_actions,key
from bound_certificate import verify_upper_rows,verify_partition,decode_box,rational
from bounded_oracle import upper
from critical_split import select_rows,split_critical,STRATEGY_ID
from action_mask_memo import ActionMaskMemo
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
        self.memo=ActionMaskMemo(lambda name,n=1:charge(self.c,name,n))
        for w in WORLD_ORDER:
            d=worlds[w]
            for law in LAWS:
                self.memo.register(w,law,len(d["views"]),{
                    "source_roles":d["source_roles"],
                    "state_order_sha256":d["state_order_sha256"],
                    "original_legal_mask_sha256":d["mask_sha256"],
                    "target":"original normalized stored probability/expected edge fee/terminal reward",
                    "qualified_kernel":"bound_certificate.verify_upper_rows and bounded_oracle.upper",
                    "prepared_rows_immutable_during_this_run":True})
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
            "scope":"captured prefix only; same original root and fixed incumbent",
            "external_frontier_or_cache_imported":False})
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
            "maximum_new_oracle_DP":64,"maximum_extra_critical_RNE":3072,
            "counts_before":dict(self.c),"no_candidate_or_weight_edit":True,
            "incumbent_fixed":True,"external_cache_entries":0})
        roots=[];cases={};batch_rows=0;new_dp=0;hits=0
        allowed_worlds={};oracles={}
        for w in WORLD_ORDER:
            self.check();data=self.worlds[w];allowed=[]
            for i,state in enumerate(data["views"]):
                if i%32==0:self.check()
                charge(self.c,"possible_state_intents")
                charge(self.c,"possible_RNE_intent_upper",6)
                aa=possible_actions(state,box)
                charge(self.c,"possible_state_completed")
                charge(self.c,"possible_RNE_completed",6)
                allowed.append(aa)
            allowed=tuple(allowed);allowed_worlds[w]=allowed;oracles[w]={}
            for law in LAWS:
                self.check();charge(self.c,"oracle_case_requests")
                self.active={"batch":batch,"node":node_id,"world":w,"law":law}
                token,cached,memo_meta=self.memo.lookup(w,law,allowed)
                intent_path="intents/"+bid+"_"+w+"_"+law+".json"
                if cached is None:
                    def intent(ledger):
                        self.ev.save(intent_path,{"node":node_id,"world":w,"law":law,
                            "box":serialized_box(box),"source_roles":data["source_roles"],
                            "cumulative_DP_intents":ledger,
                            "maximum_new_state_updates":len(allowed),
                            "memo":memo_meta,"new_oracle_DP_intent":1,
                            "native_or_model_calls":0})
                    result=upper(data["laws"][law],allowed,self.c,self.check,intent)
                    new_dp+=1
                else:
                    self.ev.save(intent_path,{"node":node_id,"world":w,"law":law,
                        "box":serialized_box(box),"source_roles":data["source_roles"],
                        "counts_before_reverification":dict(self.c),
                        "maximum_new_state_updates":0,"memo":memo_meta,
                        "new_oracle_DP_intent":0,
                        "complete_nonrecursive_substitution_still_required":True,
                        "native_or_model_calls":0})
                    result=cached;hits+=1
                charge(self.c,"upper_verifier_calls_started")
                proof=verify_upper_rows(data["laws"][law],allowed,result["values_exact"],tight=True)
                charge(self.c,"upper_verifier_calls_completed")
                charge(self.c,"upper_verifier_rows",proof["substitution_rows"])
                charge(self.c,"upper_verifier_inequalities",proof["inequalities"])
                if proof["edge_products"]:
                    charge(self.c,"upper_verifier_edge_products",proof["edge_products"])
                need(str(proof["root"])==result["root_exact"],"verified complete root")
                need(len(result["relaxed_witness_actions"])==len(allowed) and
                     all(type(a) is int and a in allowed[i]
                         for i,a in enumerate(result["relaxed_witness_actions"])),
                     "retained origin witness extent and legality")
                if cached is not None:charge(self.c,"memo_hits_reverified")
                self.check()
                report={"schema":"captured-box-relaxed-Bellman-certificate-v2",
                    "batch":batch,"node":node_id,"world":w,"law":law,
                    "box":serialized_box(box),"allowed_actions":allowed,
                    "state_order_sha256":data["state_order_sha256"],
                    "mask_sha256":data["mask_sha256"],"source_roles":data["source_roles"],
                    "oracle":result,"verification":{**proof,"root":str(proof["root"])},
                    "memo":memo_meta,"new_oracle_DP":int(cached is None),
                    "possible_action_source":"unchanged qualified wordbox.py",
                    "deployment_or_weight_candidate":False,
                    "chosen_witness_feasibility_used_for_pruning":False}
                case_path="private/"+bid+"_"+w+"_"+law+".json.gz"
                pin=self.ev.raw(case_path,gzip.compress(canonical(report),compresslevel=1,mtime=0))
                self.check()
                if cached is None:
                    self.memo.insert(token,result,{"path":case_path,"identity":pin,
                        "world":w,"law":law,"batch":batch,"node":node_id,
                        "verified_tight_before_storage":True})
                cases[w+"/"+law]=pin;roots.append(proof["root"])
                batch_rows+=len(allowed);oracles[w][law]=result
        need(len(roots)==64 and batch_rows==30132 and new_dp+hits==64,
             "complete fixed64-law batch, every hit reverified")
        computed=sum(roots,F(0))/64
        need(computed<=parent_upper,"relaxation monotonicity against inherited upper")
        inc=tuple(key(x) for x in self.auth["incumbent_words"][:3])
        if all(lo<=inc[j]<=hi for j,(lo,hi) in enumerate(box)):
            need(computed>=self.lower,"incumbent belongs to this checked box")
        cut=None
        if computed>self.lower and any(lo<hi for lo,hi in box):
            account=lambda name,n=1:charge(self.c,name,n)
            selected=select_rows(self.worlds,allowed_worlds,oracles,
                                 self.auth["lower_roots"],box,account,self.check)
            cut=split_critical(box,selected,account,self.check)
        split_report=({"attempted":False,"reason":"PRUNED_OR_SINGLETON"} if cut is None else
                      {"attempted":True,**cut["diagnostic"]})
        certificate=self.ev.save("private/"+bid+"_SUMMARY.json",{
            "node":node_id,"box":serialized_box(box),"upper_exact":str(computed),
            "original_64_order":[w+"/"+l for w in WORLD_ORDER for l in LAWS],
            "case_pins":cases,"full_substitution_rows":batch_rows,
            "new_oracle_DP":new_dp,"memo_hits":hits,
            "nonrecursive_verifier_second_DP":0,"split":split_report,
            "cache_after_batch":self.memo.report(),"counts":dict(self.c)})
        proposed=deepcopy(self.tree);bounds=dict(self.bounds);refs=dict(self.refs)
        bounds[bid]=(box,computed)
        refs[bid]={"path":"private/"+bid+"_SUMMARY.json","identity":certificate}
        nn=proposed["nodes"][node_id]
        nn["upper"]=str(computed);nn["bound"]=["certificate",bid]
        next_id=self.next_id;splits=self.splits
        if computed<=self.lower:
            nn["kind"]="pruned"
        elif cut is not None:
            left,right=str(next_id),str(next_id+1);next_id+=2;splits+=1
            need(len(proposed["nodes"])+2<=MAX_NODES and splits<=31,"fixed node/split cap")
            nn.update(kind="split",axis=cut["axis"],cut=str(cut["cut"]),children=[left,right])
            for child,bb in ((left,cut["left"]),(right,cut["right"])):
                proposed["nodes"][child]={"box":serialized_box(bb),"upper":str(computed),
                    "bound":["parent"],"kind":"frontier"}
        else:
            nn["kind"]="frontier"
        self.checkpoint(proposed,bounds,refs,self.committed+1,splits)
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
                "memo":self.memo.report(),
                "comparison_start":"same original root, same prior U and AXIS1 L; fresh empty cache",
                "historical_31_frontier_or_values_imported":False,
                "uncomputed_children_keep_parent_upper":True,
                "lower_improvements":0,"risk_feasible_region_optimum_claimed":False,
                "all_Actor_box_invariance_claimed":False,
                "single_relaxed_witness_conflict_prunes":0}
