"""Cloud-only integration of the frozen WSP26 candidate with native row gates.

This module never solves an LP or edits a checkpoint. Public output contains
only identities, aggregate residuals/counts and original full-forward summaries.
No parameter words, row coefficient arrays or per-row numeric margins are saved.
"""
from pathlib import Path
from fractions import Fraction as F
import argparse
import copy
import datetime
import gzip
import hashlib
import importlib.util
import json
import os
import platform
import sys
import time
import numpy as np
import scipy
from api import (NativeAffineMargin,bind_target,point_row,encode_row,
                 decode_valid_packet,decode_output,sha)
import contract as c
import reference

HERE=Path(__file__).resolve().parent

def write(path,value):
    with path.open("x") as f:
        json.dump(value,f,indent=2,sort_keys=True,allow_nan=False);f.write("\n")

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)

def references():
    paths={"certificate":HERE/"vendor/certificate.py",
           "wsp28_margin_reference":HERE/"vendor/run_margin.py"}
    result={}
    for name,path in paths.items():
        if name in sys.modules:
            if Path(sys.modules[name].__file__).resolve()!=path.resolve():
                raise ValueError("reference module shadowing")
            result[name]=sys.modules[name]
            continue
        spec=importlib.util.spec_from_file_location(name,path)
        module=importlib.util.module_from_spec(spec);sys.modules[name]=module
        spec.loader.exec_module(module);result[name]=module
    return result["certificate"],result["wsp28_margin_reference"]

def bind(args,protocol,kernel):
    for name,expected in protocol["source_sha256"].items():
        if sha((HERE/name).read_bytes())!=expected:
            raise ValueError("frozen integration source differs: "+name)
    for name,expected in kernel["source_sha256"].items():
        if sha((HERE/name).read_bytes())!=expected:
            raise ValueError("frozen kernel source differs: "+name)
    if sha((HERE/"PROTOCOL_FROZEN.json").read_bytes())!=protocol["kernel_protocol_sha256"]:
        raise ValueError("kernel protocol differs")
    if sha((HERE/"evidence/qualification.json").read_bytes())!=protocol["qualification_sha256"]:
        raise ValueError("kernel qualification differs")
    if list(sys.version_info[:2])!=protocol["python_major_minor"] or np.__version__!=protocol["numpy"] or scipy.__version__!=protocol["scipy"]:
        raise ValueError("original numerical runtime version differs")
    if len(os.sched_getaffinity(0))!=protocol["required_cpu_affinity_count"]:
        raise ValueError("one scientific CPU affinity required")
    root=args.research_root.resolve(strict=True)
    source=protocol["source_binding"]
    for name,expected in source["research_files"].items():
        if sha((root/name).read_bytes())!=expected:
            raise ValueError("bound research source differs: "+name)
    historical=root/"fit53_historical/value_edit"
    for name,expected in source["historical_files"].items():
        if sha((historical/name).read_bytes())!=expected:
            raise ValueError("bound historical source differs: "+name)
    raw=args.incumbent.read_bytes()
    if sha(raw)!=protocol["candidate"]["private_checkpoint_gzip_sha256"]:
        raise ValueError("private input gzip identity differs")
    target=bind_target(args.target,kernel)
    return root,historical,raw,target

def prepare(root,historical,protocol):
    sys.path.insert(0,str(root/"guard_weight_compile"))
    import run_compile as compile_ref
    follow,audit=compile_ref.follow,compile_ref.audit
    raw=(historical/"inputs/fit_53_A.json.gz").read_bytes()
    base=json.loads(gzip.decompress(raw))
    if sha(follow.canonical(base).encode())!=protocol["baseline_canonical_sha256"]:
        raise ValueError("original parent checkpoint differs")
    ctx=audit.p.load_context(historical/"vendor/frozen_joint")
    ActualPolicy=compile_ref.actual_policy_class(ctx)
    schedules={x["public"]["id"]:x["public"] for x in json.loads((root/"fresh_law_audit/FRESH_SCHEDULES.json").read_text())}
    previous=json.loads((root/"robust_law_followup/RESULTS.json").read_text())
    worlds=[compile_ref.prepare_world(ctx,ActualPolicy,base,schedules[row["world_id"]],row)
            for row in previous["worlds"]]
    if len(worlds)!=2 or [w["public"]["id"] for w in worlds]!=protocol["world_ids"]:
        raise ValueError("old world identity/order differs")
    if sum(len(w["states"]) for w in worlds)!=1004 or any(w["baseline_arithmetic_action_mismatches"] for w in worlds):
        raise ValueError("old1004 baseline qualification differs")
    for world,expected in zip(worlds,protocol["oldguard_identity"],strict=True):
        if set(world["points"])!={"learned","independent"}:
            raise ValueError("known point laws differ")
        if follow.canonical(world["states"][0])!=follow.canonical(ctx.initial(world["public"])):
            raise ValueError("root state identity differs")
        if sha(world["target"].tobytes())!=expected["fixed_target_action_sha256"] or sha(world["H"].tobytes())!=expected["features_sha256"]:
            raise ValueError("fixed action/feature identity differs")
        baseline=[world["action_map"][i].index(int(a)) for i,a in enumerate(world["baseline_actions"])]
        target=[world["action_map"][i].index(int(a)) for i,a in enumerate(world["target"])]
        world["oldguard_values"]={}
        for law,graph in world["points"].items():
            if follow.graph_digest(graph)!=expected["known_graph_sha256"][law]:
                raise ValueError("known graph identity differs")
            report=follow.value_report(graph,world["raw"][law],target,baseline,world["action_map"])
            if report["exact_value_sha256"]!=expected["exact_value_sha256"][law] or report["all_state_negative_count"]!=0:
                raise ValueError("fixed oldguard value/retention differs")
            world["oldguard_values"][law]=report
    return compile_ref,follow,ctx,ActualPolicy,base,worlds,raw

def candidate_identity(candidate,base,ctx,follow,cert,protocol):
    if sha(follow.canonical(candidate).encode())!=protocol["candidate"]["candidate_canonical_sha256"]:
        raise ValueError("candidate canonical identity differs")
    theta,recovered=ctx.head(base),ctx.head(candidate)
    if theta.shape!=(4,49) or recovered.shape!=(4,49) or not np.isfinite(recovered).all():
        raise ValueError("candidate head schema differs")
    outside=copy.deepcopy(candidate)
    outside["network"]["w2"],outside["network"]["b2"]=base["network"]["w2"],base["network"]["b2"]
    if outside!=base or not np.array_equal(theta[3].view(np.uint64),recovered[3].view(np.uint64)):
        raise ValueError("candidate changed outside Q147")
    delta=cert.actual_delta(theta[:3].ravel(),recovered[:3].ravel())
    summary=dict(actual_delta_linf_exact=str(max(map(abs,delta))),
        actual_delta_squared_exact=str(sum((d*d for d in delta),F(0))),
        changed_words=int(np.count_nonzero(theta.view(np.uint64)!=recovered.view(np.uint64))))
    for name,value in summary.items():
        if value!=protocol["candidate"][name]:raise ValueError("candidate norm/support identity differs")
    if max(map(abs,delta))>F(protocol["search_box"]):
        raise ValueError("candidate actual parameter box invalid")
    if sum((d*d for d in delta),F(0))>F(protocol["frobenius_cap"])**2:
        raise ValueError("candidate actual Frobenius cap invalid")
    return theta,delta,summary

def native_rows(A,rhs,delta,margin,native,progress):
    counters=dict(rows=len(A),terms_per_row=147,native_calls=0,host_domain_refusals=0,
        native_refusals=0,native_acceptances=0,original_acceptances=0,
        conservative_rejections=0,false_acceptances=0,oracle_mismatches=0,
        enclosure_failures=0,width_bound_failures=0)
    packet_hash=hashlib.sha256();output_hash=hashlib.sha256();private_digest=hashlib.sha256()
    min_exact=min_lower=min_upper=None
    max_width=max_lower_gap=max_upper_gap=F(0)
    width_bound=F(147*17,16*c.COEFFICIENT_SCALE)+F(1,c.MARGIN_SCALE)
    failures=[]
    for index,(coefficients,b) in enumerate(zip(A,rhs,strict=True)):
        coefficients=[F(float(a)) for a in coefficients]
        if len(coefficients)!=147:raise ValueError("unexpected affine row width")
        value=b-sum((a*d for a,d in zip(coefficients,delta,strict=True)),F(0))
        min_exact=value if min_exact is None else min(min_exact,value)
        original_accept=value>=margin
        counters["original_acceptances"]+=int(original_accept)
        try:
            packet=encode_row(point_row(coefficients,delta,b,margin))
        except (ValueError,TypeError,OverflowError):
            counters["host_domain_refusals"]+=1
            if len(failures)<20:failures.append(dict(row=index,kind="host_domain_refusal"))
            private_digest.update(canonical(dict(row=index,kind="host_domain_refusal",exact_margin=str(value))).encode()+b"\n")
            continue
        packet_hash.update(index.to_bytes(8,"little")+packet)
        status,output=native.raw(packet)
        counters["native_calls"]+=1;progress["native_calls"]+=1
        output_hash.update(index.to_bytes(8,"little")+status.to_bytes(8,"little")+output)
        if status!=c.OUTPUT_BYTES:
            counters["native_refusals"]+=1
            if output!=b"\xa5"*c.OUTPUT_BYTES:raise ValueError("refusal changed output")
            if len(failures)<20:failures.append(dict(row=index,kind="native_refusal",status=status))
            private_digest.update(canonical(dict(row=index,kind="native_refusal",status=status)).encode()+b"\n")
            continue
        actual=decode_output(output)
        expected=reference.bounds(decode_valid_packet(packet))
        oracle=actual==expected
        contained=actual["lower"]<=value<=actual["upper"]
        width=actual["upper"]-actual["lower"]
        counters["oracle_mismatches"]+=int(not oracle)
        counters["enclosure_failures"]+=int(not contained)
        counters["width_bound_failures"]+=int(width>width_bound)
        counters["native_acceptances"]+=int(actual["accepted"])
        counters["false_acceptances"]+=int(actual["accepted"] and not original_accept)
        counters["conservative_rejections"]+=int(original_accept and not actual["accepted"])
        min_lower=actual["lower"] if min_lower is None else min(min_lower,actual["lower"])
        min_upper=actual["upper"] if min_upper is None else min(min_upper,actual["upper"])
        max_width=max(max_width,width)
        max_lower_gap=max(max_lower_gap,value-actual["lower"])
        max_upper_gap=max(max_upper_gap,actual["upper"]-value)
        if (not oracle or not contained or width>width_bound or not actual["accepted"]) and len(failures)<20:
            failures.append(dict(row=index,kind="oracle_enclosure_width_or_gate_failure",
                oracle_equal=oracle,contained=contained,width_bound_pass=width<=width_bound,
                native_accepted=actual["accepted"]))
        private_digest.update(canonical(dict(row=index,packet_sha256=sha(packet),
            exact_margin=str(value),native_lower=str(actual["lower"]),
            native_upper=str(actual["upper"]),native_accepted=actual["accepted"])).encode()+b"\n")
    passed=(counters["native_calls"]==len(A) and counters["native_acceptances"]==len(A)
        and all(counters[k]==0 for k in ("host_domain_refusals","native_refusals",
            "false_acceptances","oracle_mismatches","enclosure_failures","width_bound_failures")))
    return dict(**counters,all_native_primal_margin_gates_pass=passed,
        original_exact_minimum_margin=None if min_exact is None else str(min_exact),
        native_global_minimum_enclosure=None if min_lower is None else [str(min_lower),str(min_upper)],
        maximum_interval_width_exact=str(max_width),minimal_point_width_bound_exact=str(width_bound),
        maximum_lower_conservatism_exact=str(max_lower_gap),maximum_upper_conservatism_exact=str(max_upper_gap),
        packet_stream_sha256=packet_hash.hexdigest(),native_output_stream_sha256=output_hash.hexdigest(),
        undisclosed_row_detail_sha256=private_digest.hexdigest(),failure_examples_without_numeric_rows=failures,
        per_row_numeric_margins_published=False,uses_exact_rhs_not_nearest_binary64_rhs=True)

def run(args,progress):
    start=time.perf_counter()
    raw=(HERE/"INTEGRATION_PROTOCOL_FROZEN.json").read_bytes();protocol=json.loads(raw)
    kernel=json.loads((HERE/"PROTOCOL_FROZEN.json").read_bytes())
    root,historical,candidate_bytes,target=bind(args,protocol,kernel)
    write(args.output/"RUN_STARTED.json",dict(schema="wsp28-cloud-primal-row-integration-start-v1",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),protocol_sha256=sha(raw),
        kernel_protocol_sha256=protocol["kernel_protocol_sha256"],
        private_complete_fit53_input=True,new_holdout=False,lp_calls=0,
        python=platform.python_version(),numpy=np.__version__,scipy=scipy.__version__,
        target_image_sha256=kernel["native_image_sha256"]))
    cert,margin_ref=references()
    progress["stage"]="prepare_only_frozen_old1004"
    compile_ref,follow,ctx,ActualPolicy,base,worlds,base_bytes=prepare(root,historical,protocol)
    candidate=json.loads(gzip.decompress(candidate_bytes))
    theta,delta,identity=candidate_identity(candidate,base,ctx,follow,cert,protocol)
    fixed=margin_ref.fixed_terminal_checks(worlds)
    if fixed!=protocol["fixed_terminal_precheck"]:raise ValueError("fixed terminal precheck differs")
    A,rows,rhs,nearest,metas,setup=margin_ref.affine_problem(worlds,theta[:3],compile_ref)
    for name,expected in protocol["affine_identity"].items():
        if setup[name]!=expected:raise ValueError("fixed affine problem identity differs: "+name)
    progress["stage"]="native_1500_editable_rows"
    native=NativeAffineMargin(target)
    native_report=native_rows(A,rhs,delta,F(protocol["required_margin"]),native,progress)
    exact_min=F(native_report["original_exact_minimum_margin"])
    if str(min(F(1),exact_min))!=protocol["expected_capped_margin_exact"]:
        raise ValueError("actual candidate affine margin differs from WSP26")
    write(args.output/"NATIVE_ROWS.json",native_report)
    progress["stage"]="original_complete_forward_and_two_known_laws"
    validation=margin_ref.original_validation(candidate,worlds,ActualPolicy,follow,
        F(protocol["actual_margin_gate"]))
    for row,expected in zip(validation["worlds"],protocol["forward_identity"],strict=True):
        if row["world_id"]!=expected["world_id"]:raise ValueError("full-forward world order differs")
        for name in ("actual_action_sha256","target_action_sha256","actual_editable_margin_exact"):
            if row[name]!=expected[name]:raise ValueError("original full-forward identity differs: "+name)
        for law,digest in expected["exact_value_sha256"].items():
            if row["evaluations"][law]["exact_value_sha256"]!=digest:
                raise ValueError("original full-forward exact value identity differs")
    if (historical/"inputs/fit_53_A.json.gz").read_bytes()!=base_bytes or args.incumbent.read_bytes()!=candidate_bytes:
        raise ValueError("input checkpoint bytes changed")
    if sha((target/"affine_margin.so").read_bytes())!=kernel["native_image_sha256"]:
        raise ValueError("native image changed during integration")
    return dict(schema="wsp28-actual-candidate-native-primal-row-integration-v1",
        status="completed",protocol_sha256=sha(raw),
        kernel_protocol_sha256=protocol["kernel_protocol_sha256"],
        qualification_sha256=protocol["qualification_sha256"],
        native_image_sha256=kernel["native_image_sha256"],
        candidate_canonical_sha256=protocol["candidate"]["candidate_canonical_sha256"],
        candidate_identity=identity,affine_identity=setup,fixed_terminal_precheck=fixed,
        native_rows=native_report,original_complete_forward=validation,
        all_declared_gates_pass=bool(native_report["all_native_primal_margin_gates_pass"]
            and validation["all_execution_gates_pass"] and fixed["pass_original_tie_rule"]),
        source_checkpoint_bytes_unchanged=True,candidate_checkpoint_bytes_unchanged=True,
        scientific_lp_calls=0,new_candidate_generation=False,new_holdout=False,
        data_role="exposed old1004 frozen candidate numerical integration; no new capability experiment",
        private_complete_fit53_checkpoint_input=True,private_weight_arrays_published=False,
        native_scope="bounded integer primal affine-margin row verifier only",
        host_scope="provenance, Fraction outward encoding, fixed-terminal checks, complete model forward and two known-law values",
        global_optimality_proved=False,full_model_native=False,production_adoption=False,
        total_wall_seconds=time.perf_counter()-start)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--research-root",required=True,type=Path)
    parser.add_argument("--incumbent",required=True,type=Path)
    parser.add_argument("--target",required=True,type=Path)
    parser.add_argument("--output",required=True,type=Path)
    args=parser.parse_args()
    args.output=args.output.resolve()
    args.output.mkdir(parents=True,exist_ok=False)
    progress=dict(stage="bind_frozen_sources_and_private_input",native_calls=0,scientific_lp_calls=0)
    code=0
    try:
        result=run(args,progress)
        write(args.output/"RESULTS.json",result)
        progress["stage"]="completed"
        state="pass" if result["all_declared_gates_pass"] else "completed_with_rejection"
    except Exception as exc:
        code=2;state="failed"
        write(args.output/"FAILURE.json",dict(schema="wsp28-integration-failure-v1",
            exception=type(exc).__name__,message=str(exc),progress=progress,
            no_retry=True,no_parameter_edit=True,no_optimization=True,
            production_adoption=False))
    files=[dict(path=p.name,bytes=p.stat().st_size,sha256=sha(p.read_bytes()))
           for p in sorted(args.output.iterdir()) if p.is_file()]
    write(args.output/"MANIFEST.json",dict(schema="wsp28-public-integration-output-manifest-v1",
        files=files,no_private_arrays=True,per_row_numeric_margins_published=False))
    write(args.output/"COMPLETE.json",dict(schema="wsp28-integration-complete-v1",
        status=state,manifest_sha256=sha((args.output/"MANIFEST.json").read_bytes()),
        native_calls=progress["native_calls"],scientific_lp_calls=0))
    print(json.dumps(dict(status=state,native_calls=progress["native_calls"],scientific_lp_calls=0)))
    raise SystemExit(code)

if __name__=="__main__":main()

