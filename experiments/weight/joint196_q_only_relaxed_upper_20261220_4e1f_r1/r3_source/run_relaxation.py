#!/usr/bin/env python3
from pathlib import Path
from fractions import Fraction as F
from collections import Counter
import gzip, json, os, resource, signal, sys, time, traceback, zipfile
from support import ROOT,require,validate_bindings,write_once,frac,pair,read_forward,digest,canonical
from relaxation_core import solve
from fixed_value_core import prepare_law,verify_baseline
from pinned_parent_death_guard import install

def main():
    supervisor=int(sys.argv[1]);require(os.getppid()==supervisor,"original supervisor")
    guard=install(supervisor)
    resource.setrlimit(resource.RLIMIT_CPU,(29,30))
    resource.setrlimit(resource.RLIMIT_AS,(1073741824,1073741824))
    resource.setrlimit(resource.RLIMIT_FSIZE,(67108864,67108864))
    signal.alarm(40)
    p,binding=validate_bindings()
    require(p["limits"]=={"cpu_seconds":30,"wall_seconds":45,"worker_wall_seconds":40,
        "address_space_bytes":1073741824,"output_bytes":67108864,
        "optimal_dp_passes":16,"optimal_state_updates":6054},"fixed limits")
    start=time.monotonic();cpu=time.process_time()
    counts={"original_Actor_calls":0,"RNG_calls":0,"new_worlds":0,"new_parameters":0,
        "optimizer_calls":0,"gradient_steps":0,"worlds_completed":0,"states_total":0,
        "cached_action_mask_rows":0,"baseline_residual_rows":0,"r3_upper_bound_rows":0,
        "optimal_dp_passes":0,"optimal_state_updates":0}
    write_once(ROOT/"run/STARTED.json",{"event_key":p["event_key"],"bindings":binding,
        "parent_guard":guard,"posthoc":True,"counts":counts.copy()})
    reports=[];current=None
    try:
        prefix=json.loads((ROOT/"PREFIX_CONTRACT.json").read_bytes())
        require(prefix["old_event_remains_incomplete"] is True and prefix["completed_worlds"]==list(range(8)) and prefix["remaining_worlds"]==list(range(8,16)),"strict disjoint continuation scope")
        prior_failure=json.loads((ROOT/"R2_FAILURE.json").read_bytes())
        prior_supervisor=json.loads((ROOT/"R2_SUPERVISOR.json").read_bytes())
        require(prior_failure["world"]==8 and prior_failure["counts"]["optimal_dp_passes"]==16 and prior_failure["counts"]["optimal_state_updates"]==6340 and prior_failure["counts"]["worlds_completed"]==8,"exact prior terminal extent")
        require(prior_supervisor["status"]=="INCOMPLETE" and prior_supervisor["identity_recheck_error"] is None and prior_supervisor["exit_code"]==1,"prior error and successful identity recheck retained")
        old_manifest=json.loads((ROOT/"ORIGINAL_MANIFEST.json").read_bytes())
        require(json.loads((ROOT/"ORIGINAL_SUPERVISOR.json").read_bytes())["status"]=="COMPLETE","original Fresh complete")
        with zipfile.ZipFile(ROOT/"ORIGINAL_FRESH_COMPLETED.private.zip") as z:
            for rec in json.loads((ROOT/"INPUT_BINDINGS.json").read_bytes())["files"]:
                b=Path(rec["path"]).read_bytes()
                require(z.read(rec["archive_member"])==b,"original completed archive bytes")
                require(old_manifest["files"][rec["original_manifest_key"]]=={"bytes":len(b),"sha256":digest(b)},"original scientific manifest")
        for wi in range(8,16):
            current=wi;wroot=ROOT/"inputs"/("world_"+format(wi,"02d"))
            data=json.loads(gzip.decompress((wroot/"INPUTS.json.gz").read_bytes()))
            saved=json.loads(gzip.decompress((wroot/"ALL_EXACT_VALUES.json.gz").read_bytes()))
            receipt=json.loads((wroot/"WORLD_COMPLETE.json").read_bytes())
            states,masks,root=data["states"],data["masks"],data["root"];n=len(states)
            split="iid" if wi<8 else "ood"
            require(receipt["states"]==n and receipt["root"]==root and receipt["split"]==split and receipt["index"]==wi-8,"original world receipt")
            require(0<=root<n,"original root")
            actions={};relaxed=None;terminals=None
            for arm in ("parent","r3"):
                act,allowed,t=read_forward(wroot/(arm+"_ORIGINAL_FORWARD.npz"),masks,n,counts)
                actions[arm]=act
                if arm=="r3":relaxed,terminals=allowed,t
            out={"world":wi,"split":split,"states":n,"root":root,"laws":{}}
            for lname in ("learned","independent"):
                law=prepare_law(data["raw_laws"][lname],states,masks,counts)
                old={arm:[frac(x) for x in saved["values"][lname][arm]] for arm in ("parent","r3")}
                for arm in ("parent","r3"):
                    require(len(old[arm])==n,"complete saved value")
                    verify_baseline(law,actions[arm],old[arm],counts)
                write_once(ROOT/"run"/("BEFORE_DP_"+format(wi,"02d")+"_"+lname+".json"),
                    {"world":wi,"law":lname,"counts":counts.copy()})
                require(counts["optimal_dp_passes"]<16 and counts["optimal_state_updates"]+n<=6054,"remaining OOD work cap")
                upper,best=solve(law,relaxed,counts)
                for i,u in enumerate(upper):
                    require(u>=old["r3"][i],"relaxation must dominate original R3")
                    counts["r3_upper_bound_rows"]+=1
                gaps=[old["parent"][i]-upper[i] for i in range(n)]
                losses=[i for i,g in enumerate(gaps) if g>0]
                root_gap=gaps[root]
                out["laws"][lname]={"unavoidable_loss_states":len(losses),
                    "equal_to_parent_states":sum(g==0 for g in gaps),
                    "upper_above_parent_states":sum(g<0 for g in gaps),
                    "max_unavoidable_loss":max([F(0)]+gaps),
                    "root_parent":old["parent"][root],"root_r3":old["r3"][root],
                    "root_relaxed_upper":upper[root],
                    "root_unavoidable_loss":max(F(0),root_gap),
                    "root_parent_minus_upper":root_gap,
                    "root_optimal_relaxed_action":best[root],
                    "fixed_root_terminal":terminals[root],
                    "root_allowed_actions":relaxed[root]}
                details={"world":wi,"law":lname,"root":root,
                    "state_order_sha256":receipt["state_order_sha256"],
                    "upper_values":[pair(u) for u in upper],"relaxed_actions":best,
                    "fixed_best_terminals":terminals,"allowed_actions":relaxed,
                    "unavoidable_indices":losses,"parent_minus_upper":[pair(g) for g in gaps],
                    "scope":"law-specific necessary upper bound; no shared Q weights constructed"}
                write_once(ROOT/"run/private"/("world_"+format(wi,"02d"))/(lname+"_UPPER.private.json.gz"),
                           gzip.compress(canonical(details),mtime=0))
            reports.append(out);counts["worlds_completed"]+=1;counts["states_total"]+=n
            write_once(ROOT/"run"/("WORLD_"+format(wi,"02d")+"_COMPLETE.json"),out)
        expected={"worlds_completed":8,"states_total":3027,"cached_action_mask_rows":6054,
            "baseline_residual_rows":12108,"r3_upper_bound_rows":6054,
            "optimal_dp_passes":16,"optimal_state_updates":6054}
        for k,v in expected.items():require(counts[k]==v,"complete count: "+k)
        aggregates={}
        for split in ("ood",):
            for lname in ("learned","independent"):
                rows=[w["laws"][lname] for w in reports if w["split"]==split]
                require(len(rows)==8,"8 original worlds per domain")
                aggregates[split+"/"+lname]={"worlds":8,
                    "unavoidable_loss_states":sum(r["unavoidable_loss_states"] for r in rows),
                    "max_unavoidable_loss":max(r["max_unavoidable_loss"] for r in rows),
                    "root_unavoidable_loss_worlds":sum(r["root_unavoidable_loss"]>0 for r in rows),
                    "max_root_unavoidable_loss":max(r["root_unavoidable_loss"] for r in rows),
                    "root_positive_bound_worlds":sum(r["root_parent_minus_upper"]<0 for r in rows),
                    "root_equal_bound_worlds":sum(r["root_parent_minus_upper"]==0 for r in rows)}
        _,endbinding=validate_bindings();require(endbinding==binding,"release/preparation unchanged")
        signal.alarm(0)
        result={"status":"COMPLETE_PENDING_SUPERVISOR","event_key":p["event_key"],
            "posthoc":True,"counts":counts,"aggregate":aggregates,"worlds":reports,
            "continuation":{"old_event_still_incomplete":True,"only_previously_unstarted_worlds":list(range(8,16)),"previously_completed_DP_repeated":0},
            "binding_before":binding,"binding_after":endbinding,
            "inner_wall_seconds":time.monotonic()-start,"inner_cpu_seconds":time.process_time()-cpu,
            "claim":"Every finite original Q-only policy is pointwise bounded above by this law-specific relaxation.",
            "not_claimed":["existence of a shared 147-parameter realizing policy","one policy optimizing both laws",
                "fresh validation","new weight candidate","production improvement"],
            "quality_admission":False}
        write_once(ROOT/"run/RESULT.json",result)
        manifest={}
        for f in sorted((ROOT/"run").rglob("*")):
            if f.is_file():manifest[str(f.relative_to(ROOT/"run"))]={"bytes":f.stat().st_size,"sha256":digest(f.read_bytes())}
        write_once(ROOT/"run/MANIFEST.json",{"files":manifest,"self_excluded":True})
        print(json.dumps({"status":result["status"],"counts":counts},sort_keys=True))
        return 0
    except BaseException as err:
        write_once(ROOT/"run/FAILURE.json",{"status":"INCOMPLETE","world":current,
            "exception":type(err).__name__,"message":str(err),"counts":counts.copy(),
            "traceback":traceback.format_exc()[-8000:],"no_retry":True})
        raise

if __name__=="__main__":
    raise SystemExit(main())

