"""Current-snapshot B signs plus one independent-law capacity LP; no model execution."""
from pathlib import Path
from fractions import Fraction as F
import argparse, datetime, gzip, json, os, sys, time
from common import bound, canonical, parse, sha, write
import certificate as cert
import postprocess, supervise_lp

def compressed(path,value):
    raw=gzip.compress(canonical(value).encode(),mtime=0)
    with path.open("xb") as stream: stream.write(raw)
    return dict(bytes=len(raw),sha256=sha(raw))

def by_world(margins,records,worlds):
    answer=[]
    for wi,w in enumerate(worlds):
        values=[F(m) for m,r in zip(margins,records,strict=True) if r["world_index"]==wi]
        answer.append(dict(world_id=w["world_id"],strict_rows=len(values),
            positive_rows=sum(v>0 for v in values),zero_rows=sum(v==0 for v in values),
            negative_rows=sum(v<0 for v in values),minimum_margin_exact=str(min(values))))
    return answer

def bind(args,p):
    here=Path(__file__).resolve().parent
    for name,expected in p["source_sha256"].items(): bound(here/name,expected)
    bound(here/"QUALIFICATION.json",p["qualification_sha256"])
    if (p["schema"]!="wsp35-frozen-snapshot-belief-capacity-v1"
            or p["science_budget"]["total_lp_calls_max"]!=1
            or p["science_budget"]["learned_lp_calls"]!=0 or p["science_budget"]["joint_lp_calls"]!=0):
        raise ValueError("wrong frozen scope")
    if list(os.sched_getaffinity(0))!=[0] or list(sys.version_info[:2])!=[3,12]:
        raise ValueError("CPU or Python")
    bound(Path(sys.executable),p["python_executable_sha256"])
    if any(os.environ.get(k)!="1" for k in ("OMP_NUM_THREADS","OPENBLAS_NUM_THREADS","MKL_NUM_THREADS")):
        raise ValueError("thread environment")

def run(args,p,progress):
    bind(args,p)
    started=time.perf_counter()
    write(args.output/"RUN_STARTED.json",dict(schema="wsp35-run-started-v1",
        protocol_sha256=args.protocol_sha256,utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        pid=os.getpid(),scientific_lp_call_budget=1,model_calls=0,hidden_recomputations=0))
    import load_snapshot
    import numpy as np
    if np.__version__!=p["numpy"]: raise ValueError("NumPy identity")
    features,rows,parent,dataset,population,original=load_snapshot.load(p,args.snapshot,args.baseline)
    progress.update(stage="snapshot_loaded",checkpoint_loads=1,states=1004,npz_arrays_materialized=8)
    compressed(args.private_output/"DATASET.json.gz",dataset)
    write(args.output/"POPULATION.json",population)
    originals={};witnesses={}
    for law in ("learned","independent"):
        X=[features[r["global_state_index"]] for r in rows[law]]
        G=cert.rows(X,[r["label"] for r in rows[law]],49)
        report,witness=cert.positive(G,parent,49)
        originals[law]=dict(exact=report,
            by_world=by_world(witness["margin_exact"],rows[law],p["world_identity"]),
            law=law,source="unchanged mother A B",lp_calls=0,
            capacity_infeasibility_claim=False,complete_predict_machine_sign_claim=False)
        witnesses[law]=witness
    write(args.output/"ORIGINAL_B.json",originals)
    compressed(args.private_output/"WITNESS_original_B.json.gz",
        dict(protocol_sha256=args.protocol_sha256,laws=witnesses,rows=rows))
    progress["stage"]="original_B_diagnosed"
    records=rows["independent"]
    X=[features[r["global_state_index"]] for r in records];labels=[r["label"] for r in records]
    G=cert.rows(X,labels,49)
    data=dict(protocol_sha256=args.protocol_sha256,law="independent",width=49,
        G=[[str(v) for v in row] for row in G])
    data["exact_G_sha256"]=cert.digest(data["G"])
    input_path=args.private_output/"INPUT_independent.json.gz"
    identity=compressed(input_path,data)
    progress["stage"]="one_independent_worker"
    triple,supervisor=supervise_lp.run_once(args.protocol,args.protocol_sha256,p,input_path,
        identity["sha256"],args.private_output/"NUMERIC_independent.json",args.output,args.private_output,progress)
    progress.update(stage="exact_certificate_verification",solver_returns=supervisor["confirmed_solver_returns"],
        solver_call_upper_bound=supervisor["solver_call_upper_bound"])
    result,witness=postprocess.diagnose_fixed(X,labels,records,49,p,parent,triple)
    if result["original_parent_direction"]!=originals["independent"]["exact"]:
        raise AssertionError("original-B exact report consistency")
    compressed(args.private_output/"WITNESS_independent.json.gz",
        dict(protocol_sha256=args.protocol_sha256,row_metadata=records,**witness))
    write(args.output/"INDEPENDENT_CAPACITY.json",result)
    if bound(args.baseline,p["baseline_gzip_sha256"])!=original:
        raise AssertionError("mother bytes changed")
    bound(args.snapshot,p["snapshot"]["archive_sha256"])
    progress["stage"]="diagnosis_complete"
    full=dict(schema="wsp35-snapshot-belief-capacity-results-v1",status="diagnosis_complete",
        protocol_sha256=args.protocol_sha256,population=population,original_B=originals,
        independent_capacity=result,supervisor=supervisor,progress=progress,
        source_checkpoint_unchanged=True,snapshot_unchanged=True,new_holdout=False,
        installed_B=False,model_forward_calls=0,hidden_recomputations=0,native_calls=0,
        learned_lp_calls=0,joint_lp_calls=0,complete_policy_value_or_profit_claim=False,
        global_NDU_infeasibility_claim=False,original_WSP28_or_WSP29_pass_claim=False,
        cross_platform_error_bound_claim=False,production_adoption=False,
        numerical_result_accepted=supervisor["disposition"]=="accepted_inside_numerical_window",
        wall_seconds=time.perf_counter()-started,
        runtime=dict(python=sys.version,numpy=np.__version__,cpu_affinity=list(os.sched_getaffinity(0))))
    write(args.output/"RESULTS.json",full)
    private_files={}
    for path in sorted(args.private_output.iterdir()):
        if not path.is_file() or path.is_symlink(): raise ValueError("private artifact domain")
        raw=path.read_bytes();private_files[path.name]=dict(bytes=len(raw),sha256=sha(raw))
    if (not set(private_files)<=set(p["private_output_allowlist"])
            or not set(p["private_required_complete"])<=set(private_files)):
        raise ValueError("private member allowlist")
    write(args.private_output/"MANIFEST.json",dict(schema="wsp35-private-manifest-v1",files=private_files))
    public_files={f.name:dict(bytes=f.stat().st_size,sha256=sha(f.read_bytes()))
        for f in sorted(args.output.iterdir()) if f.is_file()}
    write(args.output/"MANIFEST.json",dict(schema="wsp35-public-manifest-v1",files=public_files))
    write(args.output/"COMPLETE.json",dict(status="diagnosis_complete",
        results_sha256=sha((args.output/"RESULTS.json").read_bytes()),
        public_manifest_sha256=sha((args.output/"MANIFEST.json").read_bytes()),
        private_manifest_sha256=sha((args.private_output/"MANIFEST.json").read_bytes())))
    return dict(status=full["status"],independent_capacity=result["status"],
        solver_returns=progress["solver_returns"],solver_call_upper_bound=progress["solver_call_upper_bound"])

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ("protocol","snapshot","baseline","output","private-output"):
        ap.add_argument("--"+name,type=Path,required=True)
    ap.add_argument("--protocol-sha256",required=True)
    args=ap.parse_args()
    for name in ("protocol","snapshot","baseline","output","private_output"):
        setattr(args,name,getattr(args,name).absolute())
    if (args.output==args.private_output or args.output in args.private_output.parents
            or args.private_output in args.output.parents):
        raise ValueError("disjoint output directories required")
    if args.output.exists() or args.private_output.exists(): raise ValueError("output already exists")
    os.umask(0o077)
    args.output.mkdir(parents=True,mode=0o700);args.private_output.mkdir(parents=True,mode=0o700)
    progress=dict(stage="started",checkpoint_loads=0,states=0,npz_arrays_materialized=0,
        model_forward_calls=0,hidden_recomputations=0,native_calls=0,numeric_worker_launch_attempts=0,numeric_workers_started=0,
        solver_returns=0,solver_call_upper_bound=0,parameter_writes=0,original_prepare_calls=0)
    try:
        p=parse(bound(args.protocol,args.protocol_sha256));summary=run(args,p,progress)
    except Exception as error:
        write(args.output/"FAILURE.json",dict(status="failed",exception=type(error).__name__,
            message=str(error),progress=progress,no_retry=True))
        raise
    print(json.dumps(summary,sort_keys=True),flush=True)

if __name__=="__main__": main()
