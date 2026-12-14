"""Seal a source-only WSP35 protocol after the bounded pure-arithmetic qualification."""
from pathlib import Path
import argparse, datetime, hashlib, json

CODE_FILES=("certificate.py","diagnose.py","common.py","snapshot_io.py","semantics.py",
    "postprocess.py","load_snapshot.py","lp_worker.py","supervise_lp.py","run_capacity.py",
    "host_launcher.py","qualify.py","freeze_protocol.py")

def sha(data): return hashlib.sha256(data).hexdigest()
def write(path,value):
    with path.open("x") as f: json.dump(value,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")

def main():
    here=Path(__file__).resolve().parent
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output",type=Path,default=here/"PROTOCOL_FROZEN.json")
    args=ap.parse_args()
    design=json.loads((here/"PROTOCOL_DESIGN.json").read_text())
    qualification=json.loads((here/"QUALIFICATION.json").read_text())
    hashes={n:sha((here/n).read_bytes()) for n in CODE_FILES}
    if (qualification["status"]!="passed" or qualification["source_sha256"]!=hashes
            or qualification["actual_lp_calls"]!=0 or qualification["actual_model_calls"]!=0
            or qualification["actual_snapshot_arrays_loaded"]!=0):
        raise ValueError("qualified exact source identity")
    old=design["source_reuse"]["unchanged_files"]
    if any(hashes[n]!=expected for n,expected in old.items()):
        raise ValueError("unchanged qualified certificate/solver source")
    source_hashes=dict(hashes)
    source_hashes["PROTOCOL_DESIGN.json"]=sha((here/"PROTOCOL_DESIGN.json").read_bytes())
    inp,env=design["inputs"],design["environment"]
    p=dict(schema="wsp35-frozen-snapshot-belief-capacity-v1",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        source_sha256=source_hashes,qualification_sha256=sha((here/"QUALIFICATION.json").read_bytes()),
        old_wsp29_qualification_sha256=design["provenance"]["wsp29_existing_qualification_sha256"],
        snapshot=inp["snapshot"],baseline_gzip_bytes=inp["baseline"]["gzip_bytes"],
        baseline_gzip_sha256=inp["baseline"]["gzip_sha256"],
        baseline_canonical_sha256=inp["baseline"]["canonical_sha256"],
        world_ids=inp["world_order"],
        world_identity=[dict(world_id=w["world_id"],states=w["states"],
            snapshot_H_sha256=w["snapshot_H_sha256"],known_graph_sha256=w["known_graph_sha256"],
            original_frozen_H_sha256=w["original_frozen_H_sha256_retained_as_historical_mismatch"])
            for w in inp["world_identity"]],
        expected_label_pairs_by_world=design["expected_label_pairs_by_world"],
        solver_options=dict(presolve=True,time_limit=30.0),
        reconstruction_limits=dict(max_support=1004,max_equations=50,max_fraction_bits=65536,wall_seconds=30.0),
        reconstruction_wall_scope="soft row/reduction guard, not a preemptive 30-second operation limit",
        numpy=env["numpy"],scipy=env["scipy"],backend_identity=env["backend_identity"],
        python_executable_sha256=env["python_sha256"],deps_path=env["deps_path"],
        science_budget=dict(total_lp_calls_max=1,learned_lp_calls=0,joint_lp_calls=0,
            independent_lp_calls_if_nonempty=1,original_B_laws=["learned","independent"],
            model_forward_calls=0,hidden_recomputations=0,native_calls=0,prepare_calls=0,
            parameter_installations=0,new_holdout=0,max_reconstruction_attempts=1,
            numerical_result_window_seconds=30.0,worker_initialization_seconds=30.0,
            scientific_child_seconds=180.0,operator_seconds=240.0),
        private_output_allowlist=["DATASET.json.gz","WITNESS_original_B.json.gz",
            "INPUT_independent.json.gz","NUMERIC_independent.json","LP_WORKER.stderr.log",
            "WITNESS_independent.json.gz"],
        private_required_complete=["DATASET.json.gz","WITNESS_original_B.json.gz",
            "INPUT_independent.json.gz","LP_WORKER.stderr.log","WITNESS_independent.json.gz"],
        positive_rule="exact Fraction signs of actual stored binary64 beta; no solver tolerance",
        negative_rule="lambda>=0, sum=1, every coordinate of G^T lambda exactly zero",
        joint_law_problem_solved=False,old_WSP29_retried=False,old_expected_hashes_changed=False,
        complete_policy_or_NDU_gain_claim=False,new_holdout=False,installed_B=False,
        scientific_execution_started_before_freeze=False,no_retry=True,
        design_sha256=source_hashes["PROTOCOL_DESIGN.json"])
    write(args.output,p)
    print(json.dumps(dict(protocol_path=str(args.output),bytes=args.output.stat().st_size,
        sha256=sha(args.output.read_bytes()),science_calls=0),sort_keys=True))

if __name__=="__main__": main()
