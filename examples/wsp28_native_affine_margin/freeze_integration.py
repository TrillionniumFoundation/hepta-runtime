"""Freeze a cloud-only fixed-candidate integration; no model files are read."""
import argparse
import hashlib
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent
FILES=("run_checkpoint.py","freeze_integration.py","fetch_source_bundle.py",
       "vendor/certificate.py","vendor/run_margin.py")

def sha(raw):return hashlib.sha256(raw).hexdigest()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wsp26",type=Path,default=HERE.with_name("wsp26_fixed_policy_margin"))
    args=parser.parse_args()
    out=HERE/"INTEGRATION_PROTOCOL_FROZEN.json"
    if out.exists():raise ValueError("integration already frozen")
    source=args.wsp26.resolve(strict=True)
    old_raw=(source/"PROTOCOL_FROZEN.json").read_bytes();old=json.loads(old_raw)
    result_raw=(source/"evidence/cloud/run/RESULTS.json").read_bytes();result=json.loads(result_raw)
    if sha(old_raw)!="164375bf13a39099c4537bd67db6ef8bc1c057cdd38357c5f64d6ac9d0000d31":
        raise ValueError("unexpected WSP26 source protocol")
    if sha(result_raw)!="f278edb78a02559dc0352f5305b6a6b0d69b40099c3bd02622da7b41a2380492":
        raise ValueError("unexpected WSP26 result")
    kernel_raw=(HERE/"PROTOCOL_FROZEN.json").read_bytes();kernel=json.loads(kernel_raw)
    qraw=(HERE/"evidence/qualification.json").read_bytes();q=json.loads(qraw)
    if q["protocol_sha256"]!=sha(kernel_raw) or q["status"]!="pass":
        raise ValueError("native qualification does not bind frozen kernel")
    if q["source_sha256"]!=kernel["source_sha256"]:
        raise ValueError("qualification source identity differs")
    if q["native_image_sha256"]!=kernel["native_image_sha256"] or q["build_receipt_sha256"]!=kernel["build_receipt_sha256"]:
        raise ValueError("qualification executable identity differs")
    for name,digest in kernel["source_sha256"].items():
        if sha((HERE/name).read_bytes())!=digest:raise ValueError("kernel source changed")
    worlds=[dict(world_id=w["world_id"],states=w["states"],
        fixed_target_action_sha256=w["fixed_target_action_sha256"],
        features_sha256=w["features_sha256"],known_graph_sha256=w["known_graph_sha256"],
        exact_value_sha256={law:v["exact_value_sha256"] for law,v in w["evaluations"].items()})
        for w in result["fixed_oldguard_values"]]
    forward=[dict(world_id=w["world_id"],actual_action_sha256=w["actual_action_sha256"],
        target_action_sha256=w["target_action_sha256"],
        actual_editable_margin_exact=w["actual_editable_margin_exact"],
        exact_value_sha256={law:v["exact_value_sha256"] for law,v in w["evaluations"].items()})
        for w in result["actual_full_forward"]["worlds"]]
    identity_keys=("A_sha256","editable_comparisons","exact_rhs_sha256","exact_row_width",
        "fixed_terminal_comparisons","numerical_rhs_rounding","numerical_rhs_sha256",
        "row_metadata_sha256","strict_tie_comparisons","t_coefficient","weak_tie_comparisons")
    protocol=dict(schema="wsp28-frozen-wsp26-native-primal-integration-v1",
        source_sha256={n:sha((HERE/n).read_bytes()) for n in FILES},
        kernel_protocol_sha256=sha(kernel_raw),qualification_sha256=sha(qraw),
        source_binding=old["source_binding"],baseline_canonical_sha256=old["baseline_canonical_sha256"],
        original_wsp26_protocol_sha256=sha(old_raw),original_wsp26_results_sha256=sha(result_raw),
        candidate=result["candidate"],oldguard_identity=worlds,forward_identity=forward,
        world_ids=[w["world_id"] for w in worlds],
        affine_identity={k:result["problem"][k] for k in identity_keys},
        expected_capped_margin_exact=result["affine_margin_certificate"]["signed_margin_exact"],
        fixed_terminal_precheck=result["fixed_terminal_precheck"],
        search_box=old["target_box"],frobenius_cap=old["earlier_frobenius_cap"],
        required_margin=old["required_margin"],actual_margin_gate=old["actual_margin_gate"],
        python_major_minor=old["python_major_minor"],numpy=old["numpy"],scipy=old["scipy"],
        required_cpu_affinity_count=1,expected_rows=1500,terms_per_row=147,old_states=1004,
        coefficient_encoding="Fraction of each stored binary64 A element, outward Q29",
        delta_encoding="Fraction(new stored word)-Fraction(old stored word), outward Q29",
        rhs_encoding="exact_rhs(term,theta,0), outward Q58; never nearest numerical LP RHS",
        threshold_encoding="ceil(required_margin*2^58)",interval_kernel_native=True,
        complete_forward_host=True,exact_known_law_values_host=True,
        private_complete_fit53_checkpoint_input=True,
        public_outputs=["RUN_STARTED.json","NATIVE_ROWS.json","RESULTS.json","FAILURE.json","MANIFEST.json","COMPLETE.json"],
        private_weight_arrays_published=False,per_row_numeric_margins_published=False,
        no_new_candidate=True,no_parameter_edit=True,scientific_lp_calls=0,
        no_new_schedule=True,no_new_holdout=True,no_automatic_retry=True,
        new_capability_claim=False,full_model_native=False,global_optimality=False,
        production_adoption=False,scientific_integration_started=False)
    with out.open("x") as f:json.dump(protocol,f,indent=2,sort_keys=True);f.write("\n")
    print(json.dumps(dict(protocol_sha256=sha(out.read_bytes()),source_files=len(FILES),
        qualification_sha256=sha(qraw),actual_checkpoint_reads=0,actual_forward_calls=0)))

if __name__=="__main__":main()

