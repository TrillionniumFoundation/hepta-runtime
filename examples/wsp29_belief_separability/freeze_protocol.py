"""Freeze WSP29 only after synthetic qualification; never loads a checkpoint."""
from pathlib import Path
import argparse
import copy
import datetime
import hashlib
import json

HERE=Path(__file__).resolve().parent
CODE=("certificate.py","diagnose.py","run_diagnostic.py","qualify.py",
      "freeze_protocol.py","fetch_source_bundle.py")

def sha(data):return hashlib.sha256(data).hexdigest()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--previous-protocol",type=Path,
        default=HERE.with_name("wsp26_fixed_policy_margin")/"PROTOCOL_FROZEN.json")
    p.add_argument("--previous-results",type=Path,
        default=HERE.with_name("wsp26_fixed_policy_margin")/"evidence/cloud/run/RESULTS.json")
    p.add_argument("--output",type=Path,default=HERE/"PROTOCOL_FROZEN.json")
    args=p.parse_args()
    previous_raw=args.previous_protocol.read_bytes()
    previous=json.loads(previous_raw)
    result_raw=args.previous_results.read_bytes();result=json.loads(result_raw)
    if sha(previous_raw)!="164375bf13a39099c4537bd67db6ef8bc1c057cdd38357c5f64d6ac9d0000d31":
        raise ValueError("previous WSP26 protocol identity differs")
    if sha(result_raw)!="f278edb78a02559dc0352f5305b6a6b0d69b40099c3bd02622da7b41a2380492":
        raise ValueError("previous public world/H/graph identity receipt differs")
    qual_raw=(HERE/"QUALIFICATION.json").read_bytes();qual=json.loads(qual_raw)
    if (qual["status"]!="pass" or qual["checkpoint_reads"]!=0 or
        qual["model_forward_calls"]!=0 or qual["real_lp_solver_calls"]!=0 or
        qual["synthetic_lp_solver_calls"]!=1):
        raise ValueError("required synthetic-only qualification differs")
    sources={name:sha((HERE/name).read_bytes()) for name in CODE}
    if qual["source_sha256"]!=sources:raise ValueError("source changed after qualification")
    if sources["fetch_source_bundle.py"]!="fe700d2a7ff713123c216dd9a125deb33105e58709807d0a03318eccf550e1e6":
        raise ValueError("original source fetcher differs")
    if qual["numpy"]!="2.3.5" or qual["scipy"]!="1.17.0" or not qual["python"].startswith("3.12."):
        raise ValueError("frozen numerical environment differs")
    identity=qual["backend_identity"]
    if (identity["module_sha256"]!="7661f5a0433c6ab11b6612393f2e8100c7e9e4a05baf724aa861ff051343eb5e"
        or identity["highs_version"]!="1.8.0" or identity["highs_git_hash"]!="222cce7"):
        raise ValueError("fixed SciPy bundled solver identity differs")
    world_identity=[{k:copy.deepcopy(row[k]) for k in
        ("world_id","states","features_sha256","known_graph_sha256")}
        for row in result["fixed_oldguard_values"]]
    if sum(w["states"] for w in world_identity)!=1004:
        raise ValueError("wrong original world population")
    theory=HERE.with_name("wsp19_checkpoint_research")/"neuron/belief_linear_diagnostic/THEORY.zh-CN.md"
    protocol=dict(schema="wsp29-frozen-belief-separability-v1",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        user_date="2026-12-14 America/New_York",
        source_sha256=sources,qualification_sha256=sha(qual_raw),
        previous_wsp26_protocol_sha256=sha(previous_raw),
        previous_world_identity_receipt_sha256=sha(result_raw),
        theory_reference="wsp19_checkpoint_research/neuron/belief_linear_diagnostic/THEORY.zh-CN.md",
        theory_reference_sha256=sha(theory.read_bytes()),
        source_binding=copy.deepcopy(previous["source_binding"]),
        baseline_canonical_sha256=previous["baseline_canonical_sha256"],
        world_ids=previous["world_ids"],world_identity=world_identity,states=1004,
        python_major_minor=[3,12],numpy="2.3.5",scipy="1.17.0",backend_identity=identity,
        scientific_cpu_affinity=1,
        frozen_feature_model="mother A hidden48 plus explicit bias1; finite binary64 coefficients as exact real values",
        target="sign of exact difference between frozen point-graph submit1 and submit0 expected terminal rewards",
        target_precision="exact Fractions of stored binary64 point-law expectations, not exact unrounded CTMC probabilities",
        eligibility="both submit actions legal; strictly nonzero exact gap",
        zero_gap_rule="no +/- target; record complete optimal terminal/submit sets and time/mask metadata",
        time_semantics="fixed target_tick=deadline6; pending source and observation due times retained; no invented reset",
        metadata="full original public/state, masks, target/time fields, gap and bitwise/mathematical H identities retained privately",
        problem_order=["learned","independent","joint"],
        problem_definitions=dict(
            learned="one shared B across both old worlds under learned point law",
            independent="one shared B across both old worlds under independent point law",
            joint="one shared B across both worlds and both law-label sets; law is not an input feature"),
        width=49,max_rows_per_problem=2008,
        LP="max t subject to y_i*[h_i,1]*beta >= t, -1<=beta_j<=1, -1<=t<=1",
        normalization_box_is_edit_budget=False,
        homogeneous_equivalence="nonempty finite targets strictly separable iff unit-box capped optimum is strictly positive",
        solver="scipy.optimize.linprog(method='highs')",
        solver_options=dict(time_limit=30.,presolve=True),
        solver_numeric_defaults_retained=True,
        real_lp_call_budget=3,per_nonempty_problem_lp_calls=1,
        alias_check_order="exact mathematical feature equality before the one prescribed LP; +/-0 equal",
        alias_does_not_skip_nonempty_lp=True,
        positive_rule="actual returned binary64 beta or existing parent B, exactly interpreted with Fraction; all signed margins strictly >0",
        positive_normalization="divide exactly by max(1,infinity norm); cap achievable t at1",
        negative_rule="exact lambda>=0,sum(lambda)=1,G^T lambda=0; no approximate residual accepted",
        negative_priority=["two-row exact opposite-label alias","already exact normalized numerical dual",
                           "one fixed-support exact RREF reconstruction"],
        dual_support="strictly positive max(0,-ineqlin.marginals); no threshold, exact normalize",
        dual_upper="U=min(1,||G^T lambda||1) for any exact normalized nonnegative lambda; positive U never proves nonseparability",
        missing_or_zero_dual="upper cap1 only; unresolved unless a positive or alias certificate exists",
        reconstruction="one exact RREF, original support order, first nonzero row pivot; free variables fixed to original normalized dual values",
        reconstruction_limits=dict(max_support=2008,max_equations=50,max_fraction_bits=65536,wall_seconds=30.),
        reconstruction_wall_limit_scope="checked at row/reduction boundaries, not a hard external kill deadline",
        reconstruction_failure="negative reconstructed lambda, inconsistent support or resource limit => unresolved; never new support/free values/retry",
        no_solver_retry=True,no_label_tuning=True,no_hyperparameter_search=True,
        baseline_inspection="parent B exact sign errors are descriptive; its already existing direction can serve as a positive witness",
        no_new_B_installation=True,no_new_candidate_model_forward=True,no_training_comparison=True,
        new_holdout=False,data_role="already exposed old1004 development; no new32 schedules",
        unknown_law_coverage=False,complete_policy_value_claim=False,production_adoption=False,
        original_shared_value_problem_impossibility_claim=False,
        cross_law_scope="conflicting oracle direction labels can be incompatible without making common retained-value policy problem infeasible",
        machine_scope="ideal real affine logit signs; no claim about finite-precision sigmoid, argmax or winning over continuation actions",
        private_output_allowlist=["DATASET.json.gz","WITNESS_learned.json.gz",
                                  "WITNESS_independent.json.gz","WITNESS_joint.json.gz"],
        public_output="source identities, counts, statuses, exact scalar bounds, witness hashes; no feature/head/dual vectors",
        private_checkpoint_upload=False,
        source_bundle_contains_historical_public_synthetic_baseline=True,
        scientific_execution_started=False)
    with args.output.open("x") as f:
        json.dump(protocol,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")
    print(json.dumps(dict(status="frozen",protocol_sha256=sha(args.output.read_bytes()),
        source_count=len(sources),real_lp_call_budget=3)))

if __name__=="__main__":main()

