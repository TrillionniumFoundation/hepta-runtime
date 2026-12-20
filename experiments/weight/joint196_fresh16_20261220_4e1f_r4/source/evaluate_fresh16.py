"""One reviewed fresh16 comparison of frozen full models. No fitting or old main."""
import os,time
BOOT_WALL=time.monotonic()
from pathlib import Path
from fractions import Fraction as F
import argparse,gzip,hashlib,io,json,signal,sys,traceback
from fresh16_support import ROOT,THREAD_KEYS,need,canonical,sha,parse,read_pin,Evidence,Budget,exact,release_gate
for _k in THREAD_KEYS:os.environ[_k]="1"
sys.dont_write_bytecode=True

def preflight(path,expected):
    raw=Path(path).read_bytes();need(sha(raw)==expected,"requested protocol SHA")
    p=parse(raw);arms=release_gate(p,ROOT)
    need(not (ROOT/"run").exists(),"new output directory; no replay")
    fixed={"worlds":16,"states_per_world":5461,"states_total":87376,"actor_calls":87376*len(arms),
      "law_graph_calls":32,"value_passes":32*len(arms),"value_state_updates":174752*len(arms),
      "all_law_edges":699008,"science_cpu_seconds":600,"science_wall_seconds":900,"finalization_seconds":30,
      "rss_bytes":2147483648,"address_space_bytes":4294967296,"minimum_free_output_bytes":2147483648,
      "maximum_output_bytes":268435456}
    need(all(p["limits"].get(k)==v for k,v in fixed.items()),"fixed resource and call caps")
    verification={}
    for role in ("source_manifest_pin","input_manifest_pin"):
        manifest=parse(read_pin(p[role]));rows=manifest["files"]
        need(len({x["path"] for x in rows})==len(rows),"unique manifest paths")
        for item in rows:read_pin(item)
        verification[role+"_files"]=len(rows)
    decision=parse(read_pin(p["candidate_decision_pin"]))
    need(decision["status"]=="FINAL_PRE_ENTROPY_ARM_DECISION" and decision["arms"]==arms,"final candidate roster")
    need(decision["prior_cap_failed_not_used"]is True,"failed cap endpoint excluded")
    need(decision["lp_strict_candidate_accepted"]==("accepted_lp" in arms),"LP acceptance matches fixed arm set")
    read_pin(decision["lp_original_terminal_result_pin"])
    environment=parse(read_pin(p["cloud_preference_evidence_pin"]))
    need(p["execution_environment_selected_by_root"] is True and environment["selected_environment"]==p["execution_environment"]=="isolated_local_executor","original root environment selection")
    review=parse(read_pin(p["root_review_pin"]))
    need(review["status"]=="APPROVED_FOR_ONE_FROZEN_FRESH16_EVALUATION","pre-entropy root review")
    for role in ("source_manifest_pin","input_manifest_pin","numeric_profile_pin","candidate_decision_pin","cloud_preference_evidence_pin"):
        need(review[role+"_sha256"]==p[role]["sha256"],"review binds original frozen preparation")
    need(set(p["models"])==set(arms),"complete model mapping")
    models={}
    for arm in arms:
        with gzip.GzipFile(fileobj=io.BytesIO(read_pin(p["models"][arm]))) as stream:raw=stream.read(2097153)
        need(len(raw)<=2097152,"bounded checkpoint");models[arm]=parse(raw)
    if "accepted_lp" in arms:need(decision["accepted_candidate_sha256"]==p["models"]["accepted_lp"]["sha256"],"one accepted LP candidate")
    body=lambda m:canonical({k:v for k,v in m.items() if k!="network"})
    need(all(body(m)==body(models["parent"]) for m in models.values()),"identical core/tables/confusion")
    known=[parse(x) for x in read_pin(p["known_ledger_pin"]).splitlines()]
    need(len(known)==4080 and all(type(x)is str for x in known) and len(set(known))==4080,"full unique4080")
    need(read_pin(p["known_mirror_pin"])==b"".join(hashlib.sha256(s.encode()).digest() for s in known),"exact full-string mirror")
    cov=parse(read_pin(p["design33_coverage_pin"]))
    need(cov["original_covered"]==33 and cov["new_unique_signatures_added_before_any_entropy"]==0,"original33 coverage")
    need(cov["final_ledger"]["sha256"]==p["known_ledger_pin"]["sha256"],"coverage binds actual exclusion file")
    profile=parse(read_pin(p["numeric_profile_pin"]))
    fs=os.statvfs(ROOT);verification["free_bytes"]=fs.f_bavail*fs.f_frsize
    need(verification["free_bytes"]>=2147483648,"free disk before entropy")
    need(0<len(profile["affinity"])<=2 and set(profile["affinity"])<=set(os.sched_getaffinity(0)),"available frozen affinity")
    return p,arms,models,frozenset(known),profile,verification

def aggregate(worlds,arms):
    out={}
    for split in ("iid","ood"):
        group=[w for w in worlds if w["split"]==split];need(len(group)==8,"complete eight worlds")
        out[split]={}
        for law in ("learned","independent"):
            out[split][law]={}
            for arm in arms:
                roots=[w["laws"][law][arm]["root"] for w in group]
                r={"n_worlds":8,"mean_root_utility":exact(sum(roots,F(0))/8),"versus":{}}
                for baseline in ("parent","reference"):
                    ds=[w["laws"][law][arm]["root"]-w["laws"][law][baseline]["root"] for w in group]
                    r["versus"][baseline]={"mean_root_delta":exact(sum(ds,F(0))/8),"positive_worlds":sum(d>0 for d in ds),
                      "negative_worlds":sum(d<0 for d in ds),"equal_worlds":sum(d==0 for d in ds),"worst_root_delta":exact(min(ds)),
                      "all_state_negative_count":sum(w["laws"][law][arm]["versus"][baseline]["negative"] for w in group),
                      "all_state_minimum_delta":exact(min(w["laws"][law][arm]["versus"][baseline]["minimum"] for w in group)),
                      "changed_actions":sum(w["action_changes"][arm][baseline] for w in group)}
                out[split][law][arm]=r
    return out

def main(args):
    p,arms,models,known,expected,checks=preflight(args.protocol,args.expected_protocol_sha256)
    from pinned_parent_death_guard import install
    parent_guard=install(args.supervisor_pid)
    launch=parse((ROOT/"LAUNCH_INTENT.private.json").read_bytes())
    need(launch["supervisor_pid"]==args.supervisor_pid and launch["protocol_sha256"]==args.expected_protocol_sha256,"original supervisor")
    os.sched_setaffinity(0,expected["affinity"])
    c={k:0 for k in ("scientific_entropy_calls_started","scientific_entropy_calls_completed","default_rng_calls","rng_choice_calls",
      "proposal_calls_started","proposal_calls_completed","worlds_enumerated","states_total","actor_instances","context_policy_instances",
      "oracle_instances","law_graph_calls","actor_predict_calls_started","actor_predict_calls_completed","worlds_completed",
      "state_value_comparisons","optimizer_calls","autograd_backward_calls")}
    e=Evidence(p["output"],p["limits"]["maximum_output_bytes"]-1048576)
    budget=Budget(p["limits"],BOOT_WALL);results=[];partial=[];current_world=current_arm=None
    def terminated(_s,_f):raise RuntimeError("supervisor stop; no further science")
    signal.signal(signal.SIGTERM,terminated)
    try:
        import numpy as np
        import scipy
        from scipy.linalg import expm
        from pinned_numeric_profile import RoundingGuard
        from fresh16_profile import observe_profile
        from pinned_proposal_adapter import original_single_proposal
        from fresh16_sampling import sample
        sys.path.insert(0,str(ROOT/"inputs/vendor"))
        from original import load_context
        from fixed_value_core import prepare_law,evaluate
        guard=RoundingGuard()
        need(canonical(observe_profile(np,scipy,guard))==canonical(expected),"observed numerical profile")
        pins=parse((ROOT/"inputs/original_sources/ORIGINAL_SOURCE_PINS.json").read_bytes())
        pins={k:{q:v[q] for q in ("bytes","sha256")} for k,v in pins.items()};context_counts={}
        ctx,Actor,planning,law_graph,generator_raw=load_context(np,ROOT/"inputs/original_sources",pins,context_counts)
        model_for_law=ctx.NumpyPolicy(models["parent"]);c["context_policy_instances"]=1
        ownlaw=planning["OwnTableLaw"](model_for_law,ctx)
        actors={arm:Actor(models[arm]) for arm in arms};c["actor_instances"]=len(arms)
        draw,signature,proposal_id=original_single_proposal(generator_raw)
        need(canonical(observe_profile(np,scipy,guard))==canonical(expected),"profile after source loading")
        e.save("IDENTITY_BEFORE_ENTROPY.json",{"protocol_sha256":args.expected_protocol_sha256,"arms":arms,
          "model_pins":p["models"],"checks":checks,"context_load_counts":context_counts,"proposal_identity":proposal_id,
          "parent_guard":parent_guard,"numeric_profile_sha256":p["numeric_profile_pin"]["sha256"],"counts":dict(c)})
        budget.check();e.save("ENTROPY_INTENT.json",{"bytes":131072,"allowed_calls":1,"incomplete_intent_means_no_redraw":True})
        c["scientific_entropy_calls_started"]+=1;tape=os.urandom(131072);c["scientific_entropy_calls_completed"]+=1
        tid=e.raw("private/ENTROPY_TAPE.bin",tape)
        e.save("ENTROPY_COMPLETE.json",{**tid,"seed_bytes":16,"byteorder":"big","signed":False,"bit_generator":"PCG64"})
        pi=0
        def record(row):
            nonlocal pi
            e.save("private/proposals/"+format(pi,"04d")+".json",row);pi+=1
        rows,sampling=sample(np,ctx,tape,known,draw,signature,record,budget,p["namespace"],c)
        e.save("SAMPLING_RECEIPT.json",sampling)
        e.raw("private/ALL_WORLDS_BEFORE_ANY_ACTOR_FORWARD.json.gz",gzip.compress(canonical(rows),mtime=0))
        def njson(x):
            if isinstance(x,np.ndarray):return x.tolist()
            if isinstance(x,np.generic):return x.item()
            raise TypeError(type(x))
        for wi,row in enumerate(rows):
            budget.check();guard.check();current_world=wi;public=row["public"];prefix="private/world_"+format(wi,"02d")+"/"
            state_map=planning["enumerate_states"](ctx,public,True,5461)
            states=sorted(state_map.values(),key=lambda s:s["tick"])
            keys=[canonical(s).decode() for s in states];indices={k:i for i,k in enumerate(keys)}
            need(len(indices)==len(states),"complete unique states")
            masks=[ctx.legal(public,s) for s in states];root=indices[canonical(ctx.initial(public)).decode()]
            c["worlds_enumerated"]+=1;c["states_total"]+=len(states)
            need(c["worlds_enumerated"]<=16 and c["states_total"]<=87376,"world/state caps")
            raw_laws={};laws={}
            for name,law in (("learned",ownlaw),("independent",ctx.law)):
                oracle=ctx.Oracle(public,law,models["parent"]["confusion"]);c["oracle_instances"]+=1;c["law_graph_calls"]+=1
                raw=json.loads(json.dumps(law_graph(ctx,public,states,indices,oracle),default=njson,sort_keys=True,separators=(",",":"),allow_nan=False))
                raw_laws[name]=raw;laws[name]=prepare_law(raw,states,masks,c)
            need(c["law_graph_calls"]<=32 and c["all_action_edges_validated"]<=699008,"two-law edge cap")
            e.raw(prefix+"INPUTS.json.gz",gzip.compress(canonical({"public":public,"states":states,"masks":masks,"root":root,"raw_laws":raw_laws}),mtime=0))
            actions={}
            for arm in arms:
                budget.check();current_arm=arm;partial=[]
                e.save(prefix+arm+"_BEFORE_FORWARD.json",{"states":len(states),"counts":dict(c)})
                for state in states:
                    if c["actor_predict_calls_started"]%64==0:budget.check()
                    c["actor_predict_calls_started"]+=1;need(c["actor_predict_calls_started"]<=p["limits"]["actor_calls"],"Actor cap")
                    pred=actors[arm].predict(public,state);c["actor_predict_calls_completed"]+=1
                    need(set(pred)=={"q","belief","logit","mass","bank"},"original complete prediction");partial.append(pred)
                arrays={n:np.asarray([v[n] for v in partial],dtype=np.float64) for n in ("q","belief","logit","mass","bank")}
                need(all(np.isfinite(a).all() for a in arrays.values()) and arrays["q"].shape==(len(states),6),"finite six-action forward")
                selected=np.argmax(np.where(np.asarray(masks,dtype=bool),arrays["q"],-np.inf),axis=1)
                actions[arm]=selected.astype(np.int64).tolist();memory=io.BytesIO()
                np.savez_compressed(memory,**arrays,actions=selected,legal_masks=np.asarray(masks,dtype=bool))
                e.raw(prefix+arm+"_ORIGINAL_FORWARD.npz",memory.getvalue());partial=[]
            values={}
            for name,law in laws.items():
                values[name]={}
                for arm in arms:
                    budget.check();values[name][arm]=evaluate(law,actions[arm],c,p["limits"]["value_passes"],p["limits"]["value_state_updates"])
            guard.check();budget.check()
            changes={a:{b:sum(x!=y for x,y in zip(actions[a],actions[b])) for b in ("parent","reference")} for a in arms}
            reports={}
            for name in ("learned","independent"):
                reports[name]={}
                for arm in arms:
                    v={"root":values[name][arm][root],"versus":{}}
                    for baseline in ("parent","reference"):
                        ds=[x-y for x,y in zip(values[name][arm],values[name][baseline])];c["state_value_comparisons"]+=len(ds)
                        v["versus"][baseline]={"negative":sum(x<0 for x in ds),"minimum":min(ds)}
                    reports[name][arm]=v
            encoded={name:{arm:[[hex(v.numerator),hex(v.denominator)] for v in vs] for arm,vs in byarm.items()} for name,byarm in values.items()}
            e.raw(prefix+"ALL_EXACT_VALUES.json.gz",gzip.compress(canonical({"encoding":"signed numerator hex, positive denominator hex","values":encoded}),mtime=0))
            results.append({"split":row["split"],"index":row["index"],"laws":reports,"action_changes":changes})
            c["worlds_completed"]+=1
            e.save(prefix+"WORLD_COMPLETE.json",{"split":row["split"],"index":row["index"],"states":len(states),
              "public_sha256":sha(canonical(public)),"state_order_sha256":sha(canonical(keys)),"root":root,"action_changes":changes,
              "root_utility":{name:{arm:exact(vs[root]) for arm,vs in byarm.items()} for name,byarm in values.items()},
              "output_bytes_before_receipt":e.total,"counts":dict(c)})
            current_world=current_arm=None;del encoded,values,laws,raw_laws,state_map;budget.check()
        need(c["worlds_completed"]==16 and c["law_graph_calls"]==32,"complete worlds/laws")
        need(c["actor_predict_calls_started"]==c["actor_predict_calls_completed"]==c["states_total"]*len(arms),"one Actor forward per state/arm")
        need(c["fresh_value_passes"]==32*len(arms) and c["fresh_value_updates"]==c["states_total"]*2*len(arms),"one DP per world/law/arm")
        need(c["scientific_entropy_calls_started"]==c["scientific_entropy_calls_completed"]==1,"one original tape")
        need(canonical(observe_profile(np,scipy,guard))==canonical(expected),"profile after all computation")
        for pin in p["models"].values():read_pin(pin)
        need(sha(Path(args.protocol).read_bytes())==args.expected_protocol_sha256,"protocol unchanged")
        summary=aggregate(results,arms);budget.check()
        e.save("RESULT.json",{"status":"COMPLETE_WORKER_PENDING_SUPERVISOR_ACCOUNTING","protocol_sha256":args.expected_protocol_sha256,
          "arms":arms,"counts":c,"context_load_counts":context_counts,"preflight":checks,"sampling":sampling,"aggregate":summary,
          "worker_cpu_seconds":time.process_time(),"worker_wall_seconds":time.monotonic()-BOOT_WALL,"quality_admission":False,
          "scope":"Four domain/law endpoints, n=8 worlds each. Descriptive simulation only; no Trader future data or production changes."},final=True)
        e.save("MANIFEST.json",{"files":dict(e.files),"bytes_before_manifest":e.total,"self_excluded":True},final=True)
        return 0
    except BaseException as error:
        if partial:
            try:e.raw("private/PARTIAL_CURRENT_FORWARD.json.gz",gzip.compress(json.dumps({"world":current_world,"arm":current_arm,"predictions":partial,"incomplete":True},default=njson,sort_keys=True,separators=(",",":"),allow_nan=False).encode(),mtime=0),final=True)
            except BaseException:pass
        e.save("FAILURE.json",{"status":"INCOMPLETE","type":type(error).__name__,"message":str(error)[:4096],
          "traceback":traceback.format_exc()[-12000:],"world":current_world,"arm":current_arm,"counts":c,
          "worker_cpu_seconds":time.process_time(),"worker_wall_seconds":time.monotonic()-BOOT_WALL,"no_redraw":True},final=True)
        e.save("PARTIAL_MANIFEST.json",{"files":dict(e.files),"bytes_before_manifest":e.total,"incomplete":True},final=True)
        raise
if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--protocol",required=True);ap.add_argument("--expected-protocol-sha256",required=True)
    ap.add_argument("--supervisor-pid",required=True,type=int);args=ap.parse_args();raise SystemExit(main(args))
