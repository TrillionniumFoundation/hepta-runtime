"""Ten bounded synthetic qualifications only; no real inputs, NumPy or Actor."""
from pathlib import Path
from fractions import Fraction as F
import argparse, copy, hashlib, json, os, resource, signal, sys, time

def run_cases():
    from bank_common import canonical,digest,word,sha,fresh_counts
    from actor_capture import capture_world,BaselineMismatch
    from bank_evaluate import prepare_world,terminal_flip_theorem
    from route_bank7 import route_original_return
    import finite_value as finite
    import risk
    cases=[];toy={"predict_calls":0,"value_passes":0,"occupancy_passes":0,"risk_passes":0}
    def passed(name):cases.append(name)
    def need(x,msg):
        if not x:raise AssertionError(msg)
    def reject(fn,typ=ValueError):
        try:fn()
        except typ:return
        raise AssertionError("required rejection missing")
    old={"q":[0.,-1.,-2.,-3.,-.5,.5],"belief":.75,"logit":1.,
         "mass":[.5,.5],"bank":[.25]+[.5]*8}
    mask6=[True,False,False,False,True,True]
    mask5=[True,True,False,True,True,True]
    r=route_original_return(old,5,mask5,"BANK7_T6")
    need(b"".join(map(word,r["scores"]))==b"".join(map(word,old["q"])) and
         r["action"]==5 and not r["terminal_recomputed"],"prefix exact")
    passed("T6_prefix_words_unchanged")
    r=route_original_return(old,6,mask6,"BANK7_T6")
    need(r["action"]==0 and r["routed_belief"]==.5 and r["neural_logit"]==1.,
         "STOP first-index tie and typed original logit")
    passed("deadline_tie_and_output_type")
    invalid=copy.deepcopy(old);invalid["bank"][7]=float.fromhex("0x1.0000000000001p+0")
    reject(lambda:route_original_return(invalid,6,mask6,"BANK7_ALL"))
    need(route_original_return(invalid,5,mask5,"BANK7_T6")["scores"]==old["q"],
         "inactive bank does not replace neural probability")
    passed("raw_probability_rejected_without_clamp")
    class MemoryOutput:
        def __init__(self):self.files={}
        def save(self,name,obj):
            need(name not in self.files,"toy create-only");self.files[name]=copy.deepcopy(obj)
            return {"bytes":len(canonical(obj)),"sha256":digest(obj)}
    class FakeActor:
        def __init__(self,result):self.result=result
        def predict(self,public,state):
            toy["predict_calls"]+=1;return copy.deepcopy(self.result)
    class Reader:
        def __init__(self,objects):self.objects=objects
        def read(self,name):return copy.deepcopy(self.objects[name])
    def capture_fixture(change_score=False,reverse_digest=False):
        name="iid_00";state={"tick":6,"terminal":False};public={"id":"synthetic-only"}
        keys=[canonical(state)];score_hash=sha(b"".join(map(word,old["q"])))
        rep=sha(b"".join(map(word,old["mass"]))+b"".join(map(word,old["bank"])))
        if reverse_digest:
            rep=sha(b"".join(map(word,old["bank"]))+b"".join(map(word,old["mass"])))
        allarms=("A","Q26","B35","Q26_B35")
        fw={"actions":{a:[5] for a in allarms},"scores":{a:[old["q"]] for a in allarms},
            "returned_belief":{a:[old["belief"]] for a in allarms},
            "returned_logit":{a:[old["logit"]] for a in allarms},
            "returned_representation_sha256":{a:rep for a in allarms},
            "complete_original_predict_calls":4,"separate_hidden_audit_calls":0,
            "full_non_head_content_unchanged_verified_before_generation":True,
            "internal_hidden_activation_capture_claim":False,"first_legal_index_tie":True}
        import struct
        report={"states":1,"state_order_sha256":digest(keys),"public_sha256":digest(public),
            "world_id":public["id"],"split":"iid","mask_sha256":sha(bytes(mask6)),
            "full_forward":{"scores_sha256":{"A":score_hash},
                            "actions_sha256":{"A":sha(struct.pack("<q",5))}}}
        x={"schema":"additional-frozen-fit53-new-graph-v1","states":[state],"state_keys":keys,
           "public":public,"masks":[mask6]}
        objects={"worlds/"+name+".json":report,"private/"+name+"/INPUTS.json":x,
                 "private/"+name+"/FORWARD.json":fw}
        actual=copy.deepcopy(old)
        if change_score:actual["q"][1]=float.fromhex("-0x1.0000000000001p+0")
        return FakeActor(actual),Reader(objects),{"public":public,"split":"iid"}
    actor,reader,schedule=capture_fixture();memory=MemoryOutput();counts=fresh_counts()
    data,_=capture_world(actor,lambda p,s:mask6,{"n_grid":0},reader,"iid_00",
                         schedule,counts,memory,lambda:None)
    need(data["complete"] and counts["actual_predict_completed"]==1,"synthetic capture")
    passed("complete_original_capture_interface")
    for name,kwargs in (("one_word_baseline_failure",{"change_score":True}),
                        ("combined_mass_then_bank_order_failure",{"reverse_digest":True})):
        actor,reader,schedule=capture_fixture(**kwargs);memory=MemoryOutput();counts=fresh_counts()
        reject(lambda:capture_world(actor,lambda p,s:mask6,{"n_grid":0},reader,"iid_00",
                                     schedule,counts,memory,lambda:None),BaselineMismatch)
        need("private/CAPTURE_PARTIAL_iid_00.json.gz" in memory.files and
             counts["actual_predict_completed"]==1,"failed capture retained once")
        passed(name)
    raw={"edges":[[[[1.,1,.1]],[],[]],[[],[],[]]],
         "terminal_rewards":[[0.,0.,0.,0.,-.5,.5],
                             [0.,0.,0.,0.,-.5,float.fromhex("0x1.0000000000001p-1")]],
         "posterior":[.75,.75],"probability_sum_error_max":0.}
    x={"public":{},"states":[{"tick":5,"charges":.2},{"tick":6,"charges":.3}],
       "masks":[[True,True,False,False,True,True],mask6],
       "raw":{law:copy.deepcopy(raw) for law in ("learned","independent")}}
    w=prepare_world(x);law="learned";old_actions=[1,4];new_actions=[1,5]
    finite.validate_graph(w,law)
    base=finite.values(w,law,old_actions,"normalized")
    values=finite.values(w,law,new_actions,"normalized");toy["value_passes"]+=2
    occ,d,adv=finite.occupancy(w,law,new_actions,base,values);toy["occupancy_passes"]+=1
    expected_delta=F(raw["terminal_rewards"][1][5])-F(raw["terminal_rewards"][1][4])
    need(d==[F(1),F(1)] and values[0]-base[0]==expected_delta and
         F(occ["root_delta_via_candidate_occupancy_exact"])==expected_delta,
         "exact candidate occupancy and antichain substitution")
    passed("normalized_values_PDI_and_terminal_substitution")
    cost={"risk_distribution_passes":0,"risk_mixture_terms":0}
    rr,metrics,cdf=risk.evaluate(w,law,new_actions,values,finite,cost);toy["risk_passes"]+=1
    root=metrics[0]
    need(F(root["expected_fee_roundoff_eta_exact"])!=0 and
         F(root["expected_terminal_reward_roundoff_correction_exact"])!=0,
         "both independent finite-word corrections are exercised")
    need(F(root["absolute_terminal_charge"]["mean"])==F(1,2)-F(.3) and
         F(root["absolute_terminal_charge"]["lower_CVaR_5_percent"])==-1-F(.3),
         "Bernoulli expected payoff and worst5percent, not posterior point reward")
    passed("Bernoulli_tail_with_eta_and_reward_roundoff")
    unnormalized=copy.deepcopy(w)
    unnormalized["raw"][law]["edges"][0][0]=[[.5,1,.1]]
    unnormalized["raw"][law]["probability_sum_error_max"]=.5
    norm=finite.values(unnormalized,law,new_actions,"normalized")
    literal=finite.values(unnormalized,law,new_actions,"raw_words");toy["value_passes"]+=2
    need(norm==values and literal[0]!=values[0],"normalization distinct from literal mass")
    passed("raw_vs_normalized_probability")
    bad=copy.deepcopy(w);bad["raw"][law]["edges"][0][0]=[[1.,0,.1]]
    reject(lambda:finite.validate_graph(bad,law))
    good=terminal_flip_theorem(w,law,new_actions,old_actions)
    harmful=terminal_flip_theorem(w,law,old_actions,new_actions)
    stop=terminal_flip_theorem(w,law,[1,0],old_actions)
    need(good["sufficient_all_changed_terminal_FSD_condition"] and
         not harmful["sufficient_all_changed_terminal_FSD_condition"] and
         not stop["sufficient_all_changed_terminal_FSD_condition"] and stop["STOP_changes"]==1,
         "conditional flip proof excludes harmful and STOP cases")
    passed("acyclic_graph_and_conditional_FSD_boundaries")
    need(len(cases)==10 and toy=={"predict_calls":3,"value_passes":4,
                                "occupancy_passes":1,"risk_passes":1},"fixed qualification work")
    return {"status":"PASS","cases":cases,"toy_counts":toy,"real_model_calls":0,
            "real_graph_calls":0,"real_parameter_reads":0,"real_hidden_reads":0,
            "qualification_not_actual_bank_experiment":True}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--source-seal-sha256",required=True)
    ap.add_argument("--out",required=True)
    args=ap.parse_args()
    started,cpu0=time.monotonic(),time.process_time()
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
    resource.setrlimit(resource.RLIMIT_CPU,(5,5))
    def alarm(*_):raise TimeoutError("qualification8s alarm")
    signal.signal(signal.SIGALRM,alarm);signal.alarm(8)
    here=Path(__file__).resolve().parent
    out=Path(args.out);out.mkdir(exist_ok=False)
    def save(name,obj):
        with (out/name).open("x") as f:
            json.dump(obj,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")
            f.flush();os.fsync(f.fileno())
    save("STARTED.json",{"schema":"bank7-synthetic-qualification-start-v1",
         "source_seal_sha256":args.source_seal_sha256,"real_input_roles":0,
         "fixed_cases":10,"CPU_limit_seconds":5,"outer_owner_limit_seconds":10})
    result={"status":"FAILED","real_model_calls":0,"real_graph_calls":0}
    try:
        raw=(here/"SOURCE_SEAL.json").read_bytes()
        assert hashlib.sha256(raw).hexdigest()==args.source_seal_sha256
        seal=json.loads(raw)
        for name,pin in seal["files"].items():
            raw=(here/name).read_bytes()
            assert len(raw)==pin["bytes"] and hashlib.sha256(raw).hexdigest()==pin["sha256"],name
        sys.path.insert(0,str(here))
        result=run_cases()
    except BaseException as exc:
        result.update(status="FAILED",error_type=type(exc).__name__,error=str(exc))
    result.update(schema="bank7-synthetic-qualification-result-v1",
        source_seal_sha256=args.source_seal_sha256,
        elapsed_seconds=time.monotonic()-started,CPU_seconds=time.process_time()-cpu0)
    save("RESULTS.json",result);signal.alarm(0)
    return 0 if result["status"]=="PASS" else 1

if __name__=="__main__":
    raise SystemExit(main())
