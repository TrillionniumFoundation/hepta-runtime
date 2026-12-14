"""Freeze one incumbent-gated warm search after small synthetic qualification."""
from pathlib import Path
import argparse
import copy
import datetime
import hashlib
import json
import bridge

HERE = Path(__file__).resolve().parent
CODE = ("bridge.py","run_incumbent.py","freeze_protocol.py","test_qualification.py",
    "fetch_source_bundle.py","vendor/wsp25/planner.py","vendor/wsp25/run_planner.py",
    "vendor/wsp26/certificate.py","vendor/wsp26/run_margin.py")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wsp25-root",type=Path,default=HERE.with_name("wsp25_known_law_weight_planner"))
    parser.add_argument("--wsp26-root",type=Path,default=HERE.with_name("wsp26_fixed_policy_margin"))
    parser.add_argument("--output",type=Path,default=HERE/"PROTOCOL_FROZEN.json")
    args = parser.parse_args()
    old_bytes = (args.wsp25_root/"PROTOCOL_FROZEN.json").read_bytes()
    old = json.loads(old_bytes)
    problem_bytes = (args.wsp25_root/"evidence/run/PROBLEM.json").read_bytes()
    problem = json.loads(problem_bytes)
    result_bytes = (args.wsp26_root/"evidence/cloud/run/RESULTS.json").read_bytes()
    result = json.loads(result_bytes)
    prior_protocol = (args.wsp26_root/"PROTOCOL_FROZEN.json").read_bytes()
    prior = json.loads(prior_protocol)
    if sha(old_bytes)!="3b38a8872eba37a1a8e6732f53691be4aa2c13f264abe18a1b166c8d400a7425":
        raise ValueError("original WSP25 protocol changed")
    if sha(result_bytes)!="f278edb78a02559dc0352f5305b6a6b0d69b40099c3bd02622da7b41a2380492":
        raise ValueError("designated WSP26 result changed")
    if result["protocol_sha256"]!=sha(prior_protocol) or not result["candidate"]["all_requested_gates_pass"]:
        raise ValueError("designated incumbent did not pass its original protocol")
    if not result["affine_margin_certificate"]["required_margin_proved"] or not result["source_model_unchanged"]:
        raise ValueError("designated exact incumbent/source gate failed")
    if (problem["variables"],problem["binary_variables"],problem["constraints"])!=(5943,3788,21368):
        raise ValueError("original complete problem dimensions differ")
    if problem["matrix_bundle_sha256"]!="4918ad7fec0dc0a3188e648c5d830c0cbad1eae42780f36eec88898fb3dea7da":
        raise ValueError("original full matrix identity differs")
    for group,protocol,names in (("wsp25",old,("planner.py","run_planner.py")),
                                 ("wsp26",prior,("certificate.py","run_margin.py"))):
        for name in names:
            if sha((HERE/"vendor"/group/name).read_bytes())!=protocol["code_sha256"][name]:
                raise ValueError("reused scientific reference source changed")
    qbytes = (HERE/"QUALIFICATION.json").read_bytes()
    q = json.loads(qbytes)
    if q["status"]!="pass" or q["real_checkpoint_reads"]!=0 or q["real_model_forward_calls"]!=0 or q["real_problem_solver_calls"]!=0:
        raise ValueError("synthetic-only qualification failed")
    for name,expected in q["source_sha256"].items():
        if sha((HERE/name).read_bytes())!=expected:
            raise ValueError("source changed after qualification: "+name)
    backend = bridge.backend_identity()
    if backend!=q["backend_identity"] or backend["module_sha256"]!="7661f5a0433c6ab11b6612393f2e8100c7e9e4a05baf724aa861ff051343eb5e":
        raise ValueError("qualified original bundled backend changed")
    worlds = {}
    for world in result["actual_full_forward"]["worlds"]:
        if not world["all_execution_gates_pass"] or world["target_action_mismatches"]!=0:
            raise ValueError("original full incumbent forward did not pass")
        worlds[world["world_id"]] = dict(target_action_sha256=world["target_action_sha256"],
            exact_value_sha256={law:row["exact_value_sha256"] for law,row in world["evaluations"].items()})
    protocol = dict(schema="wsp27-frozen-incumbent-gated-warmstart-v1",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        original_wsp25_protocol_sha256=sha(old_bytes),original_wsp25_problem_sha256=sha(problem_bytes),
        original_protocol=old,original_problem=problem,
        source_binding=copy.deepcopy(old["source_binding"]),
        code_sha256={name:sha((HERE/name).read_bytes()) for name in CODE},
        qualification_sha256=sha(qbytes),python_major_minor=[3,12],numpy="2.3.5",scipy="1.17.0",
        backend_identity=backend,
        backend_options=dict(time_limit=120.0,mip_rel_gap=0.0,mip_max_nodes=100000,
                             presolve="on",log_to_console=False),
        incumbent=dict(canonical_sha256=result["candidate"]["candidate_canonical_sha256"],
            gzip_sha256=result["candidate"]["private_checkpoint_gzip_sha256"],
            original_wsp26_protocol_sha256=sha(prior_protocol),original_wsp26_results_sha256=sha(result_bytes),
            expected_signed_margin_exact=result["affine_margin_certificate"]["signed_margin_exact"],
            worlds=worlds,input_schema="complete fit53 derived canonical JSON checkpoint, gzip"),
        private_complete_fit53_checkpoint_input=True,private_input_binding_is_separate_from_public_source_fetch=True,
        warmstart_tolerance="1/100000000",required_scientific_cpu_affinity_count=1,
        objective="unchanged original mean known-law root value",
        preparation="147 exact serialized parameter differences, each state onehot, all point-law policy values",
        representation="exact semantic vector rounded once to float64; original checkpoint must reconstruct from rounded Q increment",
        preflight=["same original matrix/variables/feature/graph identities",
            "same Q-only checkpoint support and exact affine incumbent margin",
            "original complete NumpyPolicy old1004 decisions/margin/known-law retention",
            "all 21368 represented rows, all variable bounds and integer domains within 1e-8",
            "exact Fraction stored-matrix residual independently within 1e-8",
            "rounded initial increment serializes to same private incumbent SHA"],
        strict_exact_encoded_feasibility_reported_separately=True,
        model_echo="read HighsLp after passModel; byte-check objective, bounds and CSC values plus integer kinds",
        seed_submission="complete HighsSolution.col_value then setSolution; kOk alone is not feasibility",
        scientific_backend_run_budget=1,conditional_on_all_preflight_gates=True,
        original_cold_run_repeated=False,no_new_cold_control=True,no_retry=True,no_repair=True,
        additional_objective_constraint=False,undeclared_numeric_options_changed=False,
        global_optimality_claim=False,relative_gap_requested_zero=True,
        absolute_gap_default_retained=backend["preserved_defaults"]["mip_abs_gap"],
        postsearch="audit same encoding; original WSP25 complete serialized validator; exact mean known-law value compared to original incumbent",
        postsearch_mean_nonregression_gate=True,postsearch_gate_is_not_an_added_MILP_constraint=True,
        all_state_retention_baseline="original mother checkpoint A",
        oldguard_relative_report="per world/law root delta and, when selected actions match actual forward, per-state positive/zero/negative counts; report only",
        public_outputs=["RUN_STARTED.json","ORIGINAL_PROBLEM.json","INCUMBENT_PREFLIGHT.json",
            "BACKEND_PRE_RUN.json","SEARCH.json","POSTSEARCH_VALIDATION.json","RESULTS.json",
            "MANIFEST.json","COMPLETE.json","FAILURE.json"],
        private_outputs=["INITIAL_X.f64le","INCUMBENT_SEMANTIC_VECTOR.json.gz","INITIAL_ENCODING_DETAILS.json.gz",
            "seed_roundtrip/CANDIDATE.json.gz","FINAL_X.f64le","FINAL_ENCODING_DETAILS.json.gz",
            "solver_candidate/CANDIDATE.json.gz","solver_candidate/CANDIDATE_PATCH.json"],
        source_scope="old1004 only; later32 worlds are not loaded",
        new_holdout=False,unknown_law_coverage=False,production_adoption=False,native_hia_solver_or_write_claim=False,
        qualification_scope="one tiny synthetic backend run plus hand oracle/encoding refusals; no real model execution",
        scientific_execution_started=False)
    with args.output.open("x") as stream:
        json.dump(protocol,stream,indent=2,sort_keys=True,allow_nan=False);stream.write("\n")
    print(json.dumps(dict(status="frozen",protocol_sha256=sha(args.output.read_bytes()),
                          matrix_sha256=problem["matrix_bundle_sha256"])))


if __name__=="__main__":
    main()

