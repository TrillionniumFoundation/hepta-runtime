# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit source/aggregate allowlist; never publish private scientific bodies."""
import json
from pathlib import Path
from exact_contract import PROFILE,PROFILE_SHA,canonical,pin
from generate_exact_hia import source_text


def clean(value):
    if type(value) is dict:
        return {k:clean(v) for k,v in value.items() if k not in ("id","uri","target_slot","path","error")}
    if type(value) is list:
        return [clean(v) for v in value]
    return value


def main():
    here=Path(__file__).resolve().parent
    prior={"PUBLISH_MANIFEST.json":"916cd3855e7355c2b82befcceb22f438c405d1acdae53bffbd1ebded4ecda84e",
        "revision2/PUBLISH_MANIFEST_R2.json":"e2b8592d91d56641fc068b329f153180c54f4483c73190603c56d6337b270c9d",
        "recursive_v1/PUBLISH_MANIFEST_RECURSIVE_V1.json":"9d816bd2453a6e22e31db58544d11594a4c50306e4b79a30c31993438f934b48",
        "cloud_bootstrap_v1/PUBLISH_MANIFEST_PREFLIGHT_V2.json":"a37dccee04a6341e0ed6754caaa5d84f2b01291c21cfebaa7479fa8823c4a7d2",
        "confirmation_owner_v1/PUBLISH_MANIFEST_CONFIRM256_V1.json":"fdeadaa05ba248b7c8ed170736e21d470ea655a84883a6a8687e99e235499e87",
        "risk53_native_v1/PUBLISH_MANIFEST_RISK53_V1.json":"1b833216dcd0129457d167713a5471a479959628757157125e19b35fae85f0aa",
        "risk159_owner_v1/PUBLISH_MANIFEST_RISK159_V1.json":"4aef6a3cac091a5ceafc4922e1ad834174b5fadffa07a7862bea84e87cc939d3"}
    for name,sha in prior.items():
        assert pin((here.parent/name).read_bytes())["sha256"]==sha
    receipt_sources={"smoke_v1.json":"qualification_smoke_v1/RESULT.json",
        "native_v1.json":"qualification_native_v1/RESULT.json","source_v1.json":"qualification_source_v1/RESULT.json",
        "inline_limit_failed_v1.json":"qualification_owner_v1/RESULT.json",
        "vm_steps_failed_v2.json":"qualification_owner_v2/RESULT.json",
        "vm_steps_reconciliation.json":"qualification_owner_v2/RECONCILIATION.json",
        "owner_v3.json":"qualification_owner_v3/RESULT.json",
        "complete_first_world.json":"qualification_owner_v3/COMPLETE_FIRST_WORLD.json"}
    records={name:json.loads((here/path).read_bytes()) for name,path in receipt_sources.items()}
    assert records["owner_v3.json"]["completed"] and records["owner_v3.json"]["total_native_calls"]==7
    assert records["native_v1.json"]["native_calls"]==53 and records["smoke_v1.json"]["native_calls"]==1
    assert records["vm_steps_reconciliation.json"]["native_calls"]==0
    assert records["inline_limit_failed_v1.json"]["admission_native_calls_interval"]==[0,0]
    for name,expected in records["owner_v3.json"]["source_pins"].items():
        assert pin((here/name).read_bytes())==expected
    review_raw=(here.parent.parent/"math/RISK53_EXACT512_READONLY_REVIEW.json").read_bytes()
    review=json.loads(review_raw)
    assert review["completed"] and not review["blocking_defect_found"]
    assert {k:review["source"][k] for k in ("bytes","sha256")}==pin((here/"generate_exact_hia.py").read_bytes())
    out=here/"publish"
    out.mkdir(exist_ok=False)
    for name,path in receipt_sources.items():
        raw=(here/path).read_bytes()
        value=clean(records[name])
        value["complete_source_receipt"]=pin(raw)
        if "error" in records[name]:
            value["error_text_redacted"]=True
        (out/name).write_bytes(canonical(value))
    review=clean(review)
    review["complete_source_receipt"]=pin(review_raw)
    (out/"independent_arithmetic_review.json").write_bytes(canonical(review))
    program=source_text().encode()
    assert pin(program)==records["native_v1.json"]["build"]["source"]
    (here/"exact512_argmax.hia").write_bytes(program)
    (here/"PROFILE.json").write_bytes(canonical(PROFILE))
    measured=[(name,value) for name,value in records.items() if "self_cpu_seconds" in value]
    costs=dict(schema="hepta.risk53.exact512-cost-summary.v1",actual_native_calls=61,
        formal_worker_calls=sum(value.get("formal_worker_calls",0) for _,value in measured),
        observed_self_cpu_seconds=sum(v["self_cpu_seconds"] for _,v in measured),
        observed_child_cpu_seconds_subtotal=sum(v.get("child_cpu_seconds",0) for _,v in measured),
        observed_wall_seconds_sum=sum(v["wall_seconds"] for _,v in measured),
        missing_child_cpu_measurements=[name for name,v in measured if "child_cpu_seconds" not in v],
        failed_attempts_retained=True,failed_attempt_native_calls=0,
        new_Actor_calls=0,new_teacher_DPs=0,new_weights=0,new_worlds=0,gradient_steps=0,
        native_parameter_word_assignments=0,quality_admission_operations=0,
        external_model_cost=None,uninstrumented_review_and_preparation_cost=None,
        complete_search_cost=False,compute_benefit_proved=False,
        scope="sum of retained instrumented script executions, including failures and read-only reconciliation; not total agent elapsed time",
        source_receipts={name:pin((here/receipt_sources[name]).read_bytes()) for name,_ in measured})
    (out/"COSTS.json").write_bytes(canonical(costs))
    selected=["README.md","ARITHMETIC_PROOF.md","PROFILE.json","INPUT_BIT_LENGTHS.json","exact512_argmax.hia",
        "exact_contract.py","generate_exact_hia.py","exact_native.py","qualify_exact.py","source_evidence.py",
        "exact_observer.py","qualify_owner.py","reconcile_admission.py","publish_package.py"]
    selected += ["publish/"+name for name in receipt_sources]
    selected += ["publish/independent_arithmetic_review.json","publish/COSTS.json"]
    base="experiments/weight/hia_ndu_owner_20261225_7b12/risk53_exact_v1/"
    entries=[dict(local=str(here/name),repository_path=base+name,**pin((here/name).read_bytes())) for name in selected]
    manifest=dict(schema="hepta.wsp.publish-allowlist.v1",repository="hepta-runtime",files=entries,
        count=len(entries),bytes=sum(x["bytes"] for x in entries),profile_sha256=PROFILE_SHA,
        scope="bounded exact rational native fallback on all 31 unresolved original rows; complete 396-row read-only observation",
        actual_native_calls=61,complete_original_rows=396,old_interval_certificates_preserved=365,
        exact_fallback_rows=31,unresolved_after_exact=0,
        formal_owner_batch_scope="exactly the 31 unresolved rows of the pinned 396-row source",
        completed_formal_admission_case_rows=[31,32,1],native_only_maximum_row_qualification=512,
        formal_512_row_VM_admission_completed=False,private_scientific_bodies_excluded=True,
        compiler_copy_excluded=True,databases_and_native_stores_excluded=True,
        prior_publish_manifests_unchanged=True,prior_manifest_pins=prior,
        production_applied=False,model_quality_improvement_claim=False,statistical_confidence_claim=False)
    target=here/"PUBLISH_MANIFEST_EXACT512_V1.json"
    with target.open("xb") as handle:
        handle.write(canonical(manifest))
    print(json.dumps(dict(manifest=str(target),**pin(target.read_bytes()),
        files=len(entries),payload_bytes=manifest["bytes"],actual_native_calls=61),sort_keys=True))


if __name__=="__main__":
    main()
