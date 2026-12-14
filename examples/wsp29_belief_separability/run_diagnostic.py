"""Frozen old1004 Belief49 reachability diagnosis, with no model installation."""
from pathlib import Path
from fractions import Fraction as F
import argparse
import copy
import datetime
import gzip
import hashlib
import json
import os
import platform
import struct
import sys
import time
import numpy as np
import scipy
import certificate as cert
import diagnose

HERE=Path(__file__).resolve().parent

def sha(raw):return hashlib.sha256(raw).hexdigest()

def write(path,value):
    with path.open("x") as f:
        json.dump(value,f,indent=2,sort_keys=True,allow_nan=False);f.write("\n")

def compressed(path,value):
    raw=cert.canonical(value).encode()
    with path.open("xb") as f:f.write(gzip.compress(raw,mtime=0))
    return dict(bytes=path.stat().st_size,sha256=sha(path.read_bytes()))

def terminal_label(mask,rewards):
    """Expected point-law rewards only; no epsilon or realized trajectory label."""
    if len(mask)!=6 or any(type(v) is not bool for v in mask):
        raise ValueError("six explicit boolean mask entries required")
    legal=[a for a in (0,4,5) if mask[a]]
    if any(a not in rewards or not isinstance(rewards[a],F) for a in legal):
        raise ValueError("exact legal terminal rewards required")
    best=max((rewards[a] for a in legal),default=None)
    target=[a for a in legal if rewards[a]==best]
    result=dict(terminal_optimal_set=target,all_legal_terminal_rewards={str(a):str(rewards[a]) for a in legal},
        full_policy_action_target=False)
    if not mask[4] or not mask[5]:
        return dict(result,role="excluded_submits_not_both_legal",label=None,
            gap_exact=None,optimal_submit_set=[])
    gap=rewards[5]-rewards[4]
    if gap==0:
        return dict(result,role="zero_gap_tie",label=None,gap_exact="0",optimal_submit_set=[4,5])
    return dict(result,role="strict_terminal_direction",label=1 if gap>0 else -1,
        gap_exact=str(gap),optimal_submit_set=[5] if gap>0 else [4])

def bind(args,protocol):
    for name,expected in protocol["source_sha256"].items():
        if sha((HERE/name).read_bytes())!=expected:raise ValueError("scientific source differs: "+name)
    if sha((HERE/"QUALIFICATION.json").read_bytes())!=protocol["qualification_sha256"]:
        raise ValueError("qualification identity differs")
    if list(sys.version_info[:2])!=protocol["python_major_minor"] or np.__version__!=protocol["numpy"] or scipy.__version__!=protocol["scipy"]:
        raise ValueError("frozen numerical version differs")
    if diagnose.backend_identity()!=protocol["backend_identity"]:
        raise ValueError("bundled HiGHS identity differs")
    if len(os.sched_getaffinity(0))!=1:raise ValueError("one scientific CPU affinity required")
    root=args.research_root.resolve(strict=True)
    for name,expected in protocol["source_binding"]["research_files"].items():
        if sha((root/name).read_bytes())!=expected:raise ValueError("research source differs: "+name)
    historical=root/"fit53_historical/value_edit"
    for name,expected in protocol["source_binding"]["historical_files"].items():
        if sha((historical/name).read_bytes())!=expected:raise ValueError("historical source differs: "+name)
    return root,historical

def prepare(root,historical,protocol):
    sys.path.insert(0,str(root/"guard_weight_compile"))
    import run_compile as compile_ref
    if Path(compile_ref.__file__).resolve()!=(root/"guard_weight_compile/run_compile.py").resolve():
        raise ValueError("source module shadowing")
    follow,audit=compile_ref.follow,compile_ref.audit
    original=(historical/"inputs/fit_53_A.json.gz").read_bytes()
    base=json.loads(gzip.decompress(original))
    if sha(follow.canonical(base).encode())!=protocol["baseline_canonical_sha256"]:
        raise ValueError("complete original checkpoint identity differs")
    ctx=audit.p.load_context(historical/"vendor/frozen_joint")
    ActualPolicy=compile_ref.actual_policy_class(ctx)
    schedules={r["public"]["id"]:r["public"] for r in json.loads((root/"fresh_law_audit/FRESH_SCHEDULES.json").read_text())}
    previous=json.loads((root/"robust_law_followup/RESULTS.json").read_text())
    worlds=[compile_ref.prepare_world(ctx,ActualPolicy,base,schedules[row["world_id"]],row) for row in previous["worlds"]]
    if [w["public"]["id"] for w in worlds]!=protocol["world_ids"] or sum(len(w["states"]) for w in worlds)!=1004:
        raise ValueError("fixed two-world state population differs")
    for world,expected in zip(worlds,protocol["world_identity"],strict=True):
        if world["baseline_arithmetic_action_mismatches"]!=0:
            raise ValueError("baseline complete-forward qualification differs")
        if world["H"].shape!=(expected["states"],49) or not np.isfinite(world["H"]).all() or not np.all(world["H"][:,-1]==1.):
            raise ValueError("actual augmented hidden48 schema differs")
        if sha(world["H"].tobytes())!=expected["features_sha256"]:
            raise ValueError("actual original hidden features differ")
        if set(world["points"])!={"learned","independent"}:
            raise ValueError("known point-law names differ")
        for law,graph in world["points"].items():
            if follow.graph_digest(graph)!=expected["known_graph_sha256"][law]:
                raise ValueError("known point graph identity differs")
    theta=ctx.head(base)
    if theta.shape!=(4,49) or not np.isfinite(theta).all():
        raise ValueError("actual four-row head schema differs")
    return worlds,theta[3].copy(),original

def time_metadata(public,state):
    tick=int(state["tick"]);target=int(public["target_tick"])
    pending=copy.deepcopy(state.get("pending"))
    history=copy.deepcopy(state.get("history",[]))
    return dict(current_tick=tick,target_tick=target,deadline=int(public["deadline"]),
        remaining_ticks=target-tick,elapsed_binary64_hex=struct.pack("<d",float(state["elapsed"])).hex(),
        remaining_declared_duration_exact=str(sum((F(float(x)) for x in public["duration"][tick:target]),F(0))),
        pending_source_tick=None if pending is None else pending["source_tick"],
        pending_due_tick=None if pending is None else pending["due_tick"],
        history_observation_ticks=[x["observation_tick"] for x in history],
        target_semantics="sign at fixed target_tick, including an early submit",
        read_semantics="observation at completion/observation_tick",
        repair_semantics="decoder recovery; no new physical reset assumption")

def build_dataset(worlds,parent):
    features=[];states=[];law_rows={law:[] for law in ("learned","independent")}
    counts={law:{role:0 for role in ("strict_terminal_direction","zero_gap_tie",
        "excluded_submits_not_both_legal")} for law in law_rows}
    counts_by_world=[]
    for wi,world in enumerate(worlds):
        world_counts={law:{role:0 for role in counts[law]} for law in counts}
        for si,(state,mask,row) in enumerate(zip(world["states"],world["masks"],world["H"],strict=True)):
            x=tuple(F(float(v)) for v in row)
            if len(x)!=49 or x[-1]!=1:raise ValueError("hidden48+bias schema")
            mask=[bool(v) for v in mask]
            if any(type(v) is not bool for v in mask):raise ValueError("boolean mask")
            context=dict(public=world["public"],state=state,mask=mask)
            context_sha=cert.digest(context)
            state_record=dict(global_state_index=len(states),world_index=wi,state_index=si,
                world_id=world["public"]["id"],state=copy.deepcopy(state),mask=mask,
                context_sha256=context_sha,time=time_metadata(world["public"],state),
                feature_math_sha256=cert.digest([str(v) for v in x]),
                feature_binary64_sha256=sha(np.asarray(row,dtype="<f8").tobytes()),
                feature_binary64_le_hex=np.asarray(row,dtype="<f8").tobytes().hex(),labels={})
            for law in law_rows:
                rewards={}
                for action in (0,4,5):
                    if not mask[action]:continue
                    local=world["action_map"][si].index(action)
                    entry=world["points"][law][si][local]
                    if entry.edges or entry.reward_lower!=entry.reward_upper:
                        raise ValueError("terminal point reward schema differs")
                    reward=entry.reward_lower
                    if reward!=F(float(world["raw"][law]["terminal_rewards"][si,action])):
                        raise ValueError("point reward differs from frozen binary64 expectation")
                    rewards[action]=reward
                label=terminal_label(mask,rewards)
                counts[law][label["role"]]+=1;world_counts[law][label["role"]]+=1
                state_record["labels"][law]=label
                if label["label"] is not None:
                    law_rows[law].append(dict(global_state_index=len(states),law=law,
                        label=label["label"],gap_exact=label["gap_exact"],
                        context_sha256=context_sha,world_id=world["public"]["id"],
                        state_index=si,time=state_record["time"],mask=mask,
                        optimal_submit_set=label["optimal_submit_set"],
                        terminal_optimal_set=label["terminal_optimal_set"]))
            features.append(x);states.append(state_record)
        counts_by_world.append(dict(world_id=world["public"]["id"],states=len(world["states"]),laws=world_counts))
    if len(states)!=1004:raise ValueError("old1004 extent")
    problem_rows=dict(learned=law_rows["learned"],independent=law_rows["independent"],
        joint=law_rows["learned"]+law_rows["independent"])
    private=dict(schema="wsp29-private-frozen-belief-dataset-v1",
        feature_encoding="49 binary64 little-endian words; exact mathematical values via Fraction",
        public_worlds=[w["public"] for w in worlds],states=states,
        parent_b_binary64_le_hex=np.asarray(parent,dtype="<f8").tobytes().hex(),
        strict_problem_rows=problem_rows,
        point_law_scope="exact stored terminal reward expectations; not an exact unrounded CTMC exponential")
    public=dict(states=len(states),label_counts=counts,by_world=counts_by_world,
        features_bitwise_sha256=sha(b"".join(bytes.fromhex(s["feature_binary64_le_hex"]) for s in states)),
        features_mathematical_sha256=cert.digest([[str(v) for v in x] for x in features]),
        metadata_sha256=cert.digest([{k:v for k,v in s.items() if k!="feature_binary64_le_hex"} for s in states]),
        problem_row_counts={name:len(rows) for name,rows in problem_rows.items()},
        problem_label_sha256={name:cert.digest(rows) for name,rows in problem_rows.items()},
        signed_zero_same_mathematical_feature=True,law_is_input_feature=False,
        zero_gap_rows_receive_no_direction_label=True)
    return features,problem_rows,private,public

def run(args,protocol):
    root,historical=bind(args,protocol)
    before=time.perf_counter()
    write(args.output/"RUN_STARTED.json",dict(schema="wsp29-run-started-v1",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        protocol_sha256=sha(args.protocol.read_bytes()),pid=os.getpid(),
        original_checkpoint_read_or_forward_started=False,
        scientific_problem_order=protocol["problem_order"],
        private_output_allowlist=protocol["private_output_allowlist"]))
    worlds,parent,original=prepare(root,historical,protocol)
    features,problem_rows,dataset,population=build_dataset(worlds,parent)
    private_receipts={"DATASET.json.gz":compressed(args.private_output/"DATASET.json.gz",dataset)}
    write(args.output/"POPULATION.json",population)
    results={};call_count=0
    for name in protocol["problem_order"]:
        records=problem_rows[name]
        X=[features[r["global_state_index"]] for r in records]
        labels=[r["label"] for r in records]
        def before_solve():
            nonlocal call_count
            call_count+=1
            if call_count>3:raise ValueError("scientific LP call budget exceeded")
            write(args.output/("BEFORE_SOLVE_"+name+".json"),dict(problem=name,
                call_number=call_count,rows=len(records),width=49,
                solver_options=protocol["solver_options"],
                utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                max_calls_this_problem=1,post_result_tuning_permitted=False))
        result,witness=diagnose.diagnose(X,labels,records,49,protocol,
            parent_beta=parent,before_solve=before_solve)
        witness=dict(schema="wsp29-private-exact-witness-v1",problem=name,
            protocol_sha256=sha(args.protocol.read_bytes()),row_metadata=records,**witness)
        filename="WITNESS_"+name+".json.gz"
        private_receipts[filename]=compressed(args.private_output/filename,witness)
        result.update(problem=name,source_checkpoint="unchanged mother A",
            data_role="already exposed old1004 development")
        write(args.output/("RESULT_"+name+".json"),result);results[name]=result
    if (historical/"inputs/fit_53_A.json.gz").read_bytes()!=original:
        raise AssertionError("source checkpoint bytes changed")
    actual_names={p.name for p in args.private_output.iterdir()}
    if actual_names!=set(protocol["private_output_allowlist"]):
        raise ValueError("unexpected private evidence member")
    expected_calls=sum(bool(problem_rows[name]) for name in protocol["problem_order"])
    if call_count!=expected_calls:raise AssertionError("LP call count differs")
    result=dict(schema="wsp29-belief-separability-results-v1",status="diagnosis_complete",
        protocol_sha256=sha(args.protocol.read_bytes()),population=population,problems=results,
        scientific_lp_calls=call_count,wall_seconds=time.perf_counter()-before,
        source_checkpoint_unchanged=True,private_artifact_receipts=private_receipts,
        original_model_forward_purpose="reconstruct and bind frozen H; no new B installed",
        no_parameter_edit=True,new_holdout=False,unknown_law_coverage=False,
        original_shared_value_problem_impossibility_claim=False,
        complete_policy_improvement_or_profit_claim=False,production_adoption=False)
    write(args.output/"RESULTS.json",result)
    files={p.name:dict(bytes=p.stat().st_size,sha256=sha(p.read_bytes()))
        for p in sorted(args.output.iterdir()) if p.is_file()}
    write(args.output/"MANIFEST.json",dict(schema="wsp29-public-run-manifest-v1",files=files,
        private_artifacts_not_embedded=True))
    write(args.output/"COMPLETE.json",dict(status="complete",
        results_sha256=sha((args.output/"RESULTS.json").read_bytes()),
        manifest_sha256=sha((args.output/"MANIFEST.json").read_bytes())))
    return dict(status=result["status"],scientific_lp_calls=call_count,
        decisions={name:item["status"] for name,item in results.items()})

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--research-root",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--private-output",type=Path,required=True)
    p.add_argument("--protocol",type=Path,default=HERE/"PROTOCOL_FROZEN.json")
    args=p.parse_args();protocol=json.loads(args.protocol.read_text())
    if protocol["schema"]!="wsp29-frozen-belief-separability-v1":raise ValueError("wrong protocol")
    args.output=args.output.resolve();args.private_output=args.private_output.resolve()
    if (args.output==args.private_output or args.output in args.private_output.parents
        or args.private_output in args.output.parents):
        raise ValueError("public and private evidence directories must be disjoint")
    if HERE==args.private_output or HERE in args.private_output.parents:
        raise ValueError("private evidence must be outside scientific source directory")
    os.umask(0o077)
    args.output.mkdir(parents=True,exist_ok=False,mode=0o700)
    args.private_output.mkdir(parents=True,exist_ok=False,mode=0o700)
    try:
        summary=run(args,protocol)
    except Exception as error:
        write(args.output/"FAILURE.json",dict(status="failed",exception=type(error).__name__,
            message=str(error),repeated_or_repaired=False))
        raise
    print(json.dumps(summary,sort_keys=True))

if __name__=="__main__":main()

