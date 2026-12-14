"""One reconstruction of the frozen old1004 inputs; no solver or native gate."""
from pathlib import Path
import argparse
import datetime
import gzip
import hashlib
import json
import os
import sys
import time
import numpy as np
import scipy
from profile_runtime import profile

HERE=Path(__file__).resolve().parent

def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)
def write(path,value):
    with path.open("x") as f:json.dump(value,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")
def compressed(path,value):
    with path.open("xb") as f:f.write(gzip.compress(canonical(value).encode(),mtime=0))

def bind(args,protocol):
    for name,expected in protocol["source_sha256"].items():
        if sha((HERE/name).read_bytes())!=expected:raise ValueError("diagnostic source differs: "+name)
    if (list(sys.version_info[:2])!=protocol["python_major_minor"] or
        np.__version__!=protocol["numpy"] or scipy.__version__!=protocol["scipy"]):
        raise ValueError("declared numeric package version differs")
    if len(os.sched_getaffinity(0))!=1:raise ValueError("one CPU affinity required")
    root=args.research_root.resolve(strict=True)
    for name,expected in protocol["source_binding"]["research_files"].items():
        if sha((root/name).read_bytes())!=expected:raise ValueError("research source differs: "+name)
    historical=root/"fit53_historical/value_edit"
    for name,expected in protocol["source_binding"]["historical_files"].items():
        if sha((historical/name).read_bytes())!=expected:raise ValueError("historical source differs: "+name)
    return root,historical

def array_identity(value):
    a=np.asarray(value)
    finite=bool(np.isfinite(a).all())
    return dict(shape=list(a.shape),dtype=a.dtype.str,strides=list(a.strides),
        c_contiguous=bool(a.flags.c_contiguous),native_bytes_sha256=sha(a.tobytes()),
        finite=finite,maximum_absolute=float(np.max(np.abs(a))) if a.size and finite else None)

def point_graph_record(graph):
    return [[dict(reward_lower=str(a.reward_lower),reward_upper=str(a.reward_upper),
        edges=[dict(child=e.child,lower=str(e.lower),upper=str(e.upper),fee=str(e.fee))
               for e in a.edges]) for a in row] for row in graph]

def observed_world(world,expected,ctx,follow,index,private_output):
    states=world["states"];keys=[follow.canonical(s) for s in states]
    root_observed=follow.canonical(states[0]);root_expected=follow.canonical(ctx.initial(world["public"]))
    state_hash=sha(follow.canonical(keys).encode())
    action_map_hash=sha(follow.canonical(world["action_map"]).encode())
    mask_actions=[np.flatnonzero(mask).tolist() for mask in world["masks"]]
    mask_action_hash=sha(follow.canonical(mask_actions).encode())
    H=array_identity(world["H"]);target=array_identity(world["target"])
    graphs={}
    private_graphs=dict(schema="wsp30-private-world-graph-observations-v1",
        world_id=world["public"]["id"],public=world["public"],states=states,
        action_map=world["action_map"],graphs={})
    arrays=dict(H=np.asarray(world["H"],dtype="<f8"),
        scores=np.asarray(world["base_scores"],dtype="<f8"),
        target=np.asarray(world["target"],dtype="<i8"),
        baseline_actions=np.asarray(world["baseline_actions"],dtype="<i8"),
        checked_actions=np.asarray(world["frozen_actions"],dtype="<i8"),
        masks=np.asarray(world["masks"],dtype=np.bool_))
    for law,graph in world["points"].items():
        digest=follow.graph_digest(graph)
        raw=world["raw"][law]
        posterior=np.asarray(raw["posterior"],dtype="<f8")
        terminal=np.asarray(raw["terminal_rewards"],dtype="<f8")
        arrays[law+"__posterior"]=posterior
        arrays[law+"__terminal_rewards"]=terminal
        private_graphs["graphs"][law]=dict(normalized_point_graph=point_graph_record(graph),
            raw_edges=[[[[float(p).hex(),int(child),float(fee).hex()] for p,child,fee in action]
                for action in row] for row in raw["edges"]])
        graphs[law]=dict(observed_sha256=digest,
            expected_sha256=expected["known_graph_sha256"][law],
            matches_frozen_wsp28=digest==expected["known_graph_sha256"][law],
            posterior=array_identity(posterior),terminal_rewards=array_identity(terminal),
            raw_probability_sum_error_max=float(raw["probability_sum_error_max"]))
    if set(graphs)!={"learned","independent"}:raise ValueError("point law names differ")
    if any(a.dtype.hasobject for a in arrays.values()):raise ValueError("object array forbidden")
    with (private_output/("WORLD_"+str(index)+".npz")).open("xb") as f:
        np.savez_compressed(f,**arrays)
    compressed(private_output/("GRAPH_"+str(index)+".json.gz"),private_graphs)
    checks=dict(states=len(states)==expected["states"],
        world_id=world["public"]["id"]==expected["world_id"],
        root_state=root_observed==root_expected,
        state_order=state_hash==world["old_results"]["topological_state_order_sha256"],
        action_map=action_map_hash==world["old_results"]["action_map_sha256"],
        masks_decoded_as_actions=mask_action_hash==world["old_results"]["action_map_sha256"],
        target=target["native_bytes_sha256"]==expected["fixed_target_action_sha256"],
        H=H["native_bytes_sha256"]==expected["features_sha256"],
        learned_graph=graphs["learned"]["matches_frozen_wsp28"],
        independent_graph=graphs["independent"]["matches_frozen_wsp28"])
    return dict(world_id=world["public"]["id"],states=len(states),matches=checks,
        state_order_observed_sha256=state_hash,
        state_order_expected_sha256=world["old_results"]["topological_state_order_sha256"],
        root_observed_sha256=sha(root_observed.encode()),root_expected_sha256=sha(root_expected.encode()),
        action_map_observed_sha256=action_map_hash,
        action_map_expected_sha256=world["old_results"]["action_map_sha256"],
        mask_action_map_observed_sha256=mask_action_hash,
        H=dict(H,expected_sha256=expected["features_sha256"]),
        target=dict(target,expected_sha256=expected["fixed_target_action_sha256"]),
        scores=array_identity(world["base_scores"]),masks=array_identity(world["masks"]),
        baseline_actions=array_identity(world["baseline_actions"]),
        checked_actions=array_identity(world["frozen_actions"]),
        original_actual_vs_checked_action_mismatches=world["baseline_arithmetic_action_mismatches"],
        original_actual_vs_checked_score_max_absolute=world["original_forward_vs_checked_score_max"],
        graphs=graphs,
        cross_platform_numeric_error=dict(status="unavailable_reference_arrays_not_supplied",
            absolute_error=None,relative_error=None,ulp_distance=None,
            hashes_cannot_determine_error_magnitude=True),
        original_score_difference_is_within_this_platform_not_cross_platform=True,
        all_declared_identities_match=all(checks.values()),
        private_arrays_are_observations_not_a_replacement_for_frozen_inputs=True)

def reconstruct(args,protocol,progress):
    root,historical=bind(args,protocol)
    sys.path.insert(0,str(root/"guard_weight_compile"))
    import run_compile as compile_ref
    if Path(compile_ref.__file__).resolve()!=(root/"guard_weight_compile/run_compile.py").resolve():
        raise ValueError("source module shadowing")
    follow,audit=compile_ref.follow,compile_ref.audit
    original=(historical/"inputs/fit_53_A.json.gz").read_bytes()
    base=json.loads(gzip.decompress(original))
    if sha(follow.canonical(base).encode())!=protocol["baseline_canonical_sha256"]:
        raise ValueError("mother A canonical identity differs")
    ctx=audit.p.load_context(historical/"vendor/frozen_joint")
    ActualPolicy=compile_ref.actual_policy_class(ctx)
    schedules={x["public"]["id"]:x["public"] for x in json.loads(
        (root/"fresh_law_audit/FRESH_SCHEDULES.json").read_text())}
    previous=json.loads((root/"robust_law_followup/RESULTS.json").read_text())
    if [w["world_id"] for w in previous["worlds"]]!=protocol["world_ids"]:
        raise ValueError("original world order differs")
    observed=[]
    for index,(old,expected) in enumerate(zip(previous["worlds"],protocol["world_identity"],strict=True)):
        progress.update(stage="original_prepare_world",world_index=index)
        progress["prepare_world_calls"]+=1
        write(args.output/("BEFORE_PREPARE_"+str(index)+".json"),dict(
            world_id=old["world_id"],call_number=progress["prepare_world_calls"],
            utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),retry_permitted=False))
        # This is the sole reconstruction call for this world. Its source,
        # internal arithmetic, assertions and return values are unchanged.
        world=compile_ref.prepare_world(ctx,ActualPolicy,base,schedules[old["world_id"]],old)
        progress["prepare_world_completed"]+=1
        record=observed_world(world,expected,ctx,follow,index,args.private_output)
        write(args.output/("WORLD_"+str(index)+".json"),record);observed.append(record)
    if (historical/"inputs/fit_53_A.json.gz").read_bytes()!=original:
        raise ValueError("mother A bytes changed")
    progress["stage"]="observations_complete"
    return dict(worlds=observed,total_states=sum(w["states"] for w in observed),
        all_frozen_identities_match=all(w["all_declared_identities_match"] for w in observed),
        mother_checkpoint_unchanged=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--research-root",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--private-output",type=Path,required=True)
    p.add_argument("--protocol",type=Path,default=HERE/"PROTOCOL_FROZEN.json")
    args=p.parse_args();protocol=json.loads(args.protocol.read_text())
    if protocol["schema"]!="wsp30-frozen-platform-identity-diagnostic-v1":
        raise ValueError("wrong protocol")
    args.output=args.output.resolve();args.private_output=args.private_output.resolve()
    if (args.output==args.private_output or args.output in args.private_output.parents
        or args.private_output in args.output.parents):
        raise ValueError("public and private outputs must be disjoint")
    if HERE==args.private_output or HERE in args.private_output.parents:
        raise ValueError("private snapshots must be outside scientific source directory")
    os.umask(0o077)
    args.output.mkdir(parents=True,exist_ok=False,mode=0o700)
    args.private_output.mkdir(parents=True,exist_ok=False,mode=0o700)
    progress=dict(stage="source_validation",prepare_world_calls=0,prepare_world_completed=0,
        native_calls=0,lp_calls=0,candidate_optimization_calls=0,
        additional_forward_calls_outside_original_prepare_world=0,checkpoint_writes=0)
    write(args.output/"RUN_STARTED.json",dict(
        protocol_sha256=sha(args.protocol.read_bytes()),
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        scientific_question="separate and record existing frozen input identities",
        no_frozen_expected_hash_replacement=True))
    started=time.perf_counter();failure=None;observations=None
    try:observations=reconstruct(args,protocol,progress)
    except Exception as error:
        failure=dict(exception=type(error).__name__,message=str(error),progress=dict(progress))
        write(args.output/"FAILURE.json",failure)
    runtime_public,runtime_private=profile()
    write(args.private_output/"RUNTIME_PROFILE.json",runtime_private)
    write(args.output/"NUMERIC_PROFILE.json",runtime_public)
    private_files={f.name:dict(bytes=f.stat().st_size,sha256=sha(f.read_bytes()))
        for f in sorted(args.private_output.iterdir()) if f.is_file()}
    if not set(private_files)<=set(protocol["private_output_allowlist"])-{"SNAPSHOT_MANIFEST.json"}:
        raise ValueError("unexpected private output file")
    if failure is None and set(private_files)!=(set(protocol["private_output_allowlist"])-{"SNAPSHOT_MANIFEST.json"}):
        raise ValueError("incomplete successful private observations")
    snapshot=dict(schema="wsp30-private-platform-snapshot-v1",
        protocol_sha256=sha(args.protocol.read_bytes()),
        baseline_canonical_sha256=protocol["baseline_canonical_sha256"],
        world_ids=protocol["world_ids"],files=private_files,
        frozen_scientific_inputs_replaced=False,successfully_completed=failure is None)
    write(args.private_output/"SNAPSHOT_MANIFEST.json",snapshot)
    result=dict(schema="wsp30-platform-identity-diagnostic-results-v1",
        status="observations_complete" if failure is None else "diagnostic_failed",
        protocol_sha256=sha(args.protocol.read_bytes()),
        frozen_wsp28_integration_protocol_sha256=protocol["wsp28_integration_protocol_sha256"],
        frozen_wsp29_protocol_sha256=protocol["wsp29_protocol_sha256"],
        observations=observations,progress=progress,failure=failure,
        wall_seconds=time.perf_counter()-started,
        private_snapshot_manifest_sha256=sha((args.private_output/"SNAPSHOT_MANIFEST.json").read_bytes()),
        numeric_profile_sha256=sha((args.output/"NUMERIC_PROFILE.json").read_bytes()),
        reason_for_identity_difference="not inferred from package or libc version alone",
        cross_platform_ulp_or_error_comparison_performed=False,
        frozen_expected_hashes_replaced=False,original_failed_run_rewritten=False,
        native_validation_or_model_improvement_claim=False,production_adoption=False)
    write(args.output/"RESULTS.json",result)
    files={f.name:dict(bytes=f.stat().st_size,sha256=sha(f.read_bytes()))
        for f in sorted(args.output.iterdir()) if f.is_file()}
    write(args.output/"MANIFEST.json",dict(schema="wsp30-public-diagnostic-manifest-v1",
        files=files,private_snapshot_contains_arrays_not_public_output=True))
    write(args.output/"COMPLETE.json",dict(status=result["status"],
        results_sha256=sha((args.output/"RESULTS.json").read_bytes())))
    print(json.dumps(dict(status=result["status"],progress=progress,
        all_frozen_identities_match=None if observations is None else observations["all_frozen_identities_match"])))
    if failure is not None:raise SystemExit(1)

if __name__=="__main__":main()

