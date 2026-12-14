"""Audit an existing full incumbent, then one unchanged-problem warm MILP."""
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
import sys
import time
import traceback
import numpy as np
import scipy
import bridge
HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path,value):
    with path.open("x") as stream:
        json.dump(value,stream,indent=2,sort_keys=True,allow_nan=False)
        stream.write("\n")


def compressed(path,value):
    data = bridge.canonical(value).encode()
    with path.open("xb") as stream:
        stream.write(gzip.compress(data,mtime=0))
    return sha(path.read_bytes())


def source_binding(args,protocol):
    for name,expected in protocol["code_sha256"].items():
        if sha((HERE/name).read_bytes()) != expected:
            raise ValueError("scientific source differs: "+name)
    if sha((HERE/"QUALIFICATION.json").read_bytes()) != protocol["qualification_sha256"]:
        raise ValueError("synthetic qualification identity differs")
    if list(sys.version_info[:2]) != protocol["python_major_minor"] or np.__version__ != protocol["numpy"] or scipy.__version__ != protocol["scipy"]:
        raise ValueError("frozen interpreter/numeric version differs")
    if bridge.backend_identity() != protocol["backend_identity"]:
        raise ValueError("bundled backend identity differs")
    if not hasattr(os,"sched_getaffinity") or len(os.sched_getaffinity(0)) != 1:
        raise ValueError("scientific child must use the original one-CPU affinity")
    root = args.research_root.resolve()
    for name,expected in protocol["source_binding"]["research_files"].items():
        if sha((root/name).read_bytes()) != expected:
            raise ValueError("bound research file differs: "+name)
    historical = root/"fit53_historical/value_edit"
    for name,expected in protocol["source_binding"]["historical_files"].items():
        if sha((historical/name).read_bytes()) != expected:
            raise ValueError("bound historical file differs: "+name)
    raw = args.incumbent.read_bytes()
    if sha(raw) != protocol["incumbent"]["gzip_sha256"]:
        raise ValueError("private incumbent gzip identity differs")
    return root,historical,raw


def prepare_old_worlds(root,historical,base,protocol):
    sys.path.insert(0,str(root/"guard_weight_compile"))
    import run_compile as compile_ref
    follow,audit = compile_ref.follow,compile_ref.audit
    ctx = audit.p.load_context(historical/"vendor/frozen_joint")
    ActualPolicy = compile_ref.actual_policy_class(ctx)
    schedules = {x["public"]["id"]:x["public"] for x in json.loads((root/"fresh_law_audit/FRESH_SCHEDULES.json").read_text())}
    previous = json.loads((root/"robust_law_followup/RESULTS.json").read_text())
    worlds = [compile_ref.prepare_world(ctx,ActualPolicy,base,schedules[row["world_id"]],row)
              for row in previous["worlds"]]
    if len(worlds)!=2 or {w["public"]["id"] for w in worlds}!=set(protocol["original_protocol"]["world_ids"]):
        raise ValueError("old world identities differ")
    if sum(len(w["states"]) for w in worlds)!=1004 or any(w["baseline_arithmetic_action_mismatches"] for w in worlds):
        raise ValueError("old1004 baseline qualification differs")
    target_values = []
    for world in worlds:
        if set(world["points"])!={"learned","independent"}:
            raise ValueError("known-law identities differ")
        if follow.canonical(world["states"][0])!=follow.canonical(ctx.initial(world["public"])):
            raise ValueError("initial state identity differs")
        baseline = [world["action_map"][i].index(int(a)) for i,a in enumerate(world["baseline_actions"])]
        target = [world["action_map"][i].index(int(a)) for i,a in enumerate(world["target"])]
        world["baseline_values"] = {law:follow.exact_values(graph,baseline) for law,graph in world["points"].items()}
        world["oldguard_values"] = {law:follow.value_report(graph,world["raw"][law],target,baseline,world["action_map"])
                                   for law,graph in world["points"].items()}
        world["oldguard_exact_values"] = {law:follow.exact_values(graph,target) for law,graph in world["points"].items()}
        target_values.append(world["oldguard_exact_values"])
    return compile_ref,ctx,ActualPolicy,follow,worlds,target_values


def original_problem_identity(problem,worlds,follow,protocol):
    expected,report = protocol["original_problem"],problem["report"]
    names = ("variables","binary_variables","constraints","nonzero_coefficients","counts",
             "exact_known_law_retention_action_prunes","matrix_bundle_sha256")
    for name in names:
        if report[name] != expected[name]:
            raise ValueError("original full problem identity differs: "+name)
    features = [sha(w["H"].tobytes()) for w in worlds]
    graphs = [{law:follow.graph_digest(g) for law,g in w["points"].items()} for w in worlds]
    if features!=expected["features_sha256"] or graphs!=expected["point_graph_sha256"]:
        raise ValueError("original features or point graphs differ")
    if bridge.matrix_identity(problem)!=expected["matrix_bundle_sha256"]:
        raise ValueError("original represented matrix storage identity differs")
    return dict(**report,features_sha256=features,point_graph_sha256=graphs,
                original_wsp25_problem_identical=True,no_objective_constraint_added=True)


def audit_existing(args,protocol,refs,base,incumbent,ctx,ActualPolicy,follow,worlds,values,compile_ref,problem):
    theta,recovered = ctx.head(base),ctx.head(incumbent)
    if theta.shape!=(4,49) or recovered.shape!=(4,49) or not np.isfinite(recovered).all():
        raise ValueError("candidate head schema differs")
    outside = copy.deepcopy(incumbent)
    outside["network"]["w2"],outside["network"]["b2"] = base["network"]["w2"],base["network"]["b2"]
    if outside!=base or not np.array_equal(recovered[3].view(np.uint64),theta[3].view(np.uint64)):
        raise ValueError("existing incumbent changed outside Q147 support")
    actual_delta = refs.certificate.actual_delta(theta[:3].ravel(),recovered[:3].ravel())
    _,rows,rhs,_,_,affine_setup = refs.margin.affine_problem(worlds,theta[:3],compile_ref)
    ideal = refs.certificate.certify(rows,147,rhs,actual_delta,F(protocol["original_protocol"]["search_box"]),
                                    F(protocol["original_protocol"]["search_margin"]))
    if ideal["signed_margin_exact"] != protocol["incumbent"]["expected_signed_margin_exact"]:
        raise ValueError("recomputed ideal incumbent margin differs from WSP26")
    original_forward = refs.margin.original_validation(incumbent,worlds,ActualPolicy,follow,
                                                      F(protocol["original_protocol"]["actual_margin_gate"]))
    for world in worlds:
        expected = protocol["incumbent"]["worlds"][world["public"]["id"]]
        if sha(world["target"].tobytes())!=expected["target_action_sha256"]:
            raise ValueError("fixed incumbent action identity differs")
        for law,value in world["oldguard_values"].items():
            if value["exact_value_sha256"]!=expected["exact_value_sha256"][law]:
                raise ValueError("fixed incumbent known-law value identity differs")
    x,semantic,construction = bridge.construct(problem,worlds,actual_delta,
        [w["target"] for w in worlds],values)
    audit,details = bridge.audit_vector(problem,x,F(protocol["warmstart_tolerance"]))
    with (args.private_output/"INITIAL_X.f64le").open("xb") as stream:
        stream.write(x.astype("<f8").tobytes())
    witness_sha = compressed(args.private_output/"INCUMBENT_SEMANTIC_VECTOR.json.gz",
        dict(problem_matrix_sha256=bridge.matrix_identity(problem),semantic_vector=[str(v) for v in semantic],
             numerical_vector_sha256=construction["float_vector_sha256"]))
    detail_sha = compressed(args.private_output/"INITIAL_ENCODING_DETAILS.json.gz",details)
    roundtrip_dir = args.private_output/"seed_roundtrip"
    roundtrip_dir.mkdir()
    _,_,roundtrip = refs.margin.serialize_candidate(x[:147],base,theta,ctx,follow,roundtrip_dir)
    reconstructs = roundtrip["candidate_canonical_sha256"]==protocol["incumbent"]["canonical_sha256"]
    mean = sum((items[law][0] for items in values for law in items),F(0))/(len(worlds)*2)
    squared = sum((v*v for v in actual_delta),F(0))
    cap_pass = squared<=F(protocol["original_protocol"]["earlier_frobenius_cap"])**2
    gate = bool(ideal["required_margin_proved"] and original_forward["all_execution_gates_pass"]
                and audit["within_declared_warmstart_tolerance"] and reconstructs and cap_pass)
    report = dict(schema="wsp27-existing-incumbent-preflight-v1",all_preflight_gates_pass=gate,
        construction=construction,encoded_problem_audit=audit,ideal_affine_certificate=ideal,
        ideal_affine_setup=affine_setup,original_full_forward=original_forward,
        float_increment_reconstructs_same_serialized_incumbent=reconstructs,
        float_increment_roundtrip=roundtrip,exact_old_frobenius_cap_pass=bool(cap_pass),
        actual_delta_squared_exact=str(squared),mean_known_law_root_value_exact=str(mean),
        private_semantic_witness_sha256=witness_sha,private_all_encoding_details_sha256=detail_sha,
        original_candidate_canonical_sha256=protocol["incumbent"]["canonical_sha256"],
        original_problem_matrix_sha256=bridge.matrix_identity(problem),
        no_source_weight_mutation=True,no_optimization_performed_in_preflight=True)
    return x,mean,report


def validate_solver_candidate(x,args,protocol,refs,problem,worlds,base,ctx,ActualPolicy,follow,initial_mean):
    audit,details = bridge.audit_vector(problem,x,F(protocol["warmstart_tolerance"]))
    detail_sha = compressed(args.private_output/"FINAL_ENCODING_DETAILS.json.gz",details)
    with (args.private_output/"FINAL_X.f64le").open("xb") as stream:
        stream.write(np.asarray(x,dtype="<f8").tobytes())
    target = args.private_output/"solver_candidate"
    target.mkdir()
    _,_,serialized = refs.margin.serialize_candidate(np.asarray(x[:147]),base,ctx.head(base),ctx,follow,target)
    validation = refs.validator.validate_candidate(x,worlds,problem["variable_map"],ctx.head(base),base,
        ctx,ActualPolicy,follow,protocol["original_protocol"],target)
    if validation["candidate_canonical_sha256"]!=serialized["candidate_canonical_sha256"]:
        raise ValueError("original validator and serialized candidate identity differ")
    mean = sum((worlds[i]["baseline_values"][law][0]+F(evaluation["root_delta_exact"])
                for i,world in enumerate(validation["worlds"])
                for law,evaluation in world["evaluations"].items()),F(0))/(len(worlds)*2)
    incumbent_comparison = []
    for i,entry in enumerate(validation["worlds"]):
        world,mapping = worlds[i],problem["variable_map"][i]
        rows = {}
        for law,evaluation in entry["evaluations"].items():
            root_change = F(evaluation["root_delta_exact"])-F(world["oldguard_values"][law]["root_delta_exact"])
            row = dict(root_change_from_oldguard_exact=str(root_change),
                       state_deltas_available=entry["actual_vs_selected_mismatches"]==0)
            if row["state_deltas_available"]:
                local = [int(np.argmax(np.asarray(x)[z])) for z in mapping["z"]]
                actual_values = follow.exact_values(world["points"][law],local)
                value_hash = sha(follow.canonical([str(v) for v in actual_values]).encode())
                if value_hash!=evaluation["exact_value_sha256"]:
                    raise ValueError("selected/actual exact value identity differs")
                differences = [a-b for a,b in zip(actual_values,world["oldguard_exact_values"][law])]
                if differences[0]!=root_change:
                    raise ValueError("oldguard-relative root accounting differs")
                row.update(all_state_negative_count=sum(d<0 for d in differences),
                    all_state_zero_count=sum(d==0 for d in differences),
                    all_state_positive_count=sum(d>0 for d in differences),
                    all_state_min_delta_exact=str(min(differences)),
                    interpretation="selected actions equal actual complete-forward actions; exact known point-law comparison")
            rows[law] = row
        incumbent_comparison.append(dict(world_id=entry["world_id"],laws=rows))
    accepted = bool(audit["within_declared_warmstart_tolerance"] and
                    validation["all_declared_gates_pass"] and mean>=initial_mean)
    return dict(schema="wsp27-postsearch-original-validation-v1",
        encoded_problem_audit=audit,original_wsp25_validator=validation,serialized_candidate=serialized,
        private_all_encoding_details_sha256=detail_sha,
        actual_mean_known_law_root_value_exact=str(mean),
        change_from_initial_incumbent_exact=str(mean-initial_mean),
        actual_mean_not_below_initial=mean>=initial_mean,
        all_postsearch_gates_pass=accepted,comparison_to_input_oldguard=incumbent_comparison,
        all_state_retention_baseline="original mother checkpoint A, not input oldguard",
        oldguard_state_comparisons_are_report_only=True,
        decision=("validated_known_law_improvement" if mean>initial_mean else "validated_equal_known_root_value")
                 if accepted else "rejected_solver_candidate",
        no_production_adoption=True,no_new_holdout=True)


def run(args,progress):
    start_cpu,start_wall = time.process_time(),time.perf_counter()
    protocol_bytes = (HERE/"PROTOCOL_FROZEN.json").read_bytes()
    protocol = json.loads(protocol_bytes)
    root,historical,incumbent_raw = source_binding(args,protocol)
    write(args.output/"RUN_STARTED.json",dict(schema="wsp27-one-warmstart-run-v1",
        protocol_sha256=sha(protocol_bytes),utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        python=sys.version,platform=platform.platform(),numpy=np.__version__,scipy=scipy.__version__,
        cpu_affinity=sorted(os.sched_getaffinity(0)),source_identities_verified=True,
        private_complete_fit53_checkpoint_input=True,
        private_incumbent_gzip_sha256=sha(incumbent_raw),
        real_backend_run_budget=1,new_worlds=False,new_holdout=False))
    refs = bridge.references()
    original_raw = (historical/"inputs/fit_53_A.json.gz").read_bytes()
    base,incumbent = json.loads(gzip.decompress(original_raw)),json.loads(gzip.decompress(incumbent_raw))
    if sha(bridge.canonical(base).encode())!=protocol["original_protocol"]["baseline_canonical_sha256"]:
        raise ValueError("original complete A checkpoint identity differs")
    if sha(bridge.canonical(incumbent).encode())!=protocol["incumbent"]["canonical_sha256"]:
        raise ValueError("complete private incumbent canonical identity differs")
    progress["stage"] = "original_old1004_features_and_point_graphs"
    compile_ref,ctx,ActualPolicy,follow,worlds,values = prepare_old_worlds(root,historical,base,protocol)
    original = protocol["original_protocol"]
    problem = refs.planner.prepare(worlds,ctx.head(base)[:3],F(original["search_box"]),F(original["search_margin"]))
    setup = original_problem_identity(problem,worlds,follow,protocol)
    write(args.output/"ORIGINAL_PROBLEM.json",setup)
    progress["stage"] = "existing_full_incumbent_semantics_and_all_encoded_rows"
    initial,initial_mean,preflight = audit_existing(args,protocol,refs,base,incumbent,ctx,
        ActualPolicy,follow,worlds,values,compile_ref,problem)
    write(args.output/"INCUMBENT_PREFLIGHT.json",preflight)
    solver_report,post = None,None
    if preflight["all_preflight_gates_pass"]:
        progress["stage"] = "pinned_same_problem_backend_setup"
        def before_run(record):
            write(args.output/"BACKEND_PRE_RUN.json",dict(**record,protocol_sha256=sha(protocol_bytes),
                verified_preflight_sha256=sha((args.output/"INCUMBENT_PREFLIGHT.json").read_bytes()),
                event="immediately before the one backend run invocation"))
            progress["stage"] = "single_120_second_warm_milp"
            progress["scientific_backend_run_attempts"] = 1
        solution,solver_report = bridge.warm_solve(problem,initial,protocol["backend_options"],
                                                  protocol["backend_identity"],before_run)
        write(args.output/"SEARCH.json",solver_report)
        if solution is not None:
            progress["stage"] = "same_original_postsearch_validation"
            post = validate_solver_candidate(solution,args,protocol,refs,problem,worlds,
                                               base,ctx,ActualPolicy,follow,initial_mean)
            write(args.output/"POSTSEARCH_VALIDATION.json",post)
    if bridge.matrix_identity(problem)!=protocol["original_problem"]["matrix_bundle_sha256"]:
        raise ValueError("original problem mutated")
    if args.incumbent.read_bytes()!=incumbent_raw or (historical/"inputs/fit_53_A.json.gz").read_bytes()!=original_raw:
        raise ValueError("source checkpoint changed")
    status = "incumbent_gate_rejected" if not preflight["all_preflight_gates_pass"] else "completed_one_warmstart_search"
    return dict(schema="wsp27-existing-incumbent-and-warmstart-result-v1",status=status,
        protocol_sha256=sha(protocol_bytes),original_problem=setup,
        incumbent_preflight=preflight,search=solver_report,postsearch=post,
        scientific_backend_run_attempts=progress["scientific_backend_run_attempts"],
        existing_incumbent_remains_separately_verified=preflight["all_preflight_gates_pass"],
        source_models_unchanged=True,original_matrix_unchanged=True,
        original_cold_run_repeated=False,new_cold_control=False,new_holdout=False,new_worlds=False,
        objective_lower_constraint_added=False,unknown_law_coverage=False,
        formal_global_optimality_certificate=False,native_hia_write_performed=False,production_adoption=False,
        total_cpu_seconds=time.process_time()-start_cpu,total_wall_seconds=time.perf_counter()-start_wall)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--research-root",type=Path,required=True)
    parser.add_argument("--incumbent",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--private-output",type=Path,required=True)
    args = parser.parse_args()
    output,private = args.output.resolve(),args.private_output.resolve()
    repository = next((p for p in HERE.parents if (p/".git").exists()),None)
    if output.exists() or private.exists() or output.is_relative_to(private) or private.is_relative_to(output):
        raise ValueError("fresh separate public/private outputs required")
    if private.is_relative_to(HERE) or (repository is not None and private.is_relative_to(repository)):
        raise ValueError("private vectors/models must remain outside public source repository")
    args.output,args.private_output = output,private
    output.mkdir(parents=True,exist_ok=False);private.mkdir(parents=True,exist_ok=False)
    progress = dict(stage="source_binding",scientific_backend_run_attempts=0)
    try:
        report = run(args,progress)
        write(output/"RESULTS.json",report)
        files = {p.name:dict(bytes=p.stat().st_size,sha256=sha(p.read_bytes()))
                 for p in sorted(output.iterdir()) if p.is_file()}
        write(output/"MANIFEST.json",dict(schema="wsp27-public-execution-manifest-v1",
            protocol_sha256=report["protocol_sha256"],files=files,private_arrays_excluded=True))
        write(output/"COMPLETE.json",dict(status="complete",protocol_sha256=report["protocol_sha256"],
            results_sha256=sha((output/"RESULTS.json").read_bytes()),
            manifest_sha256=sha((output/"MANIFEST.json").read_bytes()),
            scientific_backend_run_attempts=report["scientific_backend_run_attempts"]))
        print(json.dumps(dict(status=report["status"],
            scientific_backend_run_attempts=report["scientific_backend_run_attempts"],
            incumbent_gate=report["incumbent_preflight"]["all_preflight_gates_pass"],
            new_candidate=None if report["postsearch"] is None else report["postsearch"]["decision"])),flush=True)
    except BaseException as error:
        write(output/"FAILURE.json",dict(status="failed_closed",**progress,
            error_type=type(error).__name__,message=str(error),traceback=traceback.format_exc(),
            protocol_sha256=sha((HERE/"PROTOCOL_FROZEN.json").read_bytes()),
            no_retry=True,no_repair=True,source_models_not_overwritten=True))
        raise


if __name__=="__main__":
    main()

