# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Freeze only source and aggregate qualification; exclude private scientific bodies."""
import json
import math
from pathlib import Path
from risk_contract import PROFILE, PROFILE_SHA, canonical, pin
from generate_risk_hia import source_text

RECEIPTS = {
    "smoke_v0.json": "qualification_smoke_v0/RESULT.json",
    "native_v1.json": "qualification_native_v1/RESULT.json",
    "lease_preflight_failed_v1.json": "qualification_lease_v1/FAILED_PREFLIGHT.json",
    "lease_v2.json": "qualification_lease_v2/RESULT.json",
    "preparation_v1.json": "qualification_preparation_v1/RESULT.json",
    "actual_owner_v1.json": "qualification_actual_owner_v1/RESULT.json",
    "teacher_ev_v1.json": "qualification_actual_owner_v1/expected_next_absolute.json",
    "parent_q0_v1.json": "qualification_actual_owner_v1/student_normalized.json",
    "native_v2.json": "qualification_native_v2/RESULT.json",
    "precision_guard_failed_v0.json": "qualification_precision_v0/FAILED.json",
    "precision_v1.json": "qualification_precision_v1/RESULT.json",
}


def clean(value):
    if type(value) is dict:
        return {k:(Path(v).name if k == "file" and type(v) is str and v.startswith("/") else clean(v))
                for k,v in value.items() if k not in ("uri", "id", "target_slot")}
    if type(value) is list:
        return [clean(v) for v in value]
    return value


def main():
    here = Path(__file__).resolve().parent
    out = here/"publish"
    out.mkdir(exist_ok=False)
    loaded = {}
    for name, original in RECEIPTS.items():
        raw = (here/original).read_bytes()
        loaded[name] = json.loads(raw)
        result = clean(loaded[name])
        result["complete_source_receipt"] = pin(raw)
        (out/name).write_bytes(canonical(result))
    current = loaded["native_v2.json"]
    assert current["completed"] and current["profile_sha256"] == PROFILE_SHA
    assert current["build"]["source"] == pin(source_text().encode())
    (here/"PROFILE.json").write_bytes(canonical(PROFILE))
    (here/"risk53_interval.hia").write_text(source_text())
    runs = [("smoke_v0.json", 1), ("native_v1.json", 109),
            ("lease_preflight_failed_v1.json", 0), ("lease_v2.json", 9),
            ("preparation_v1.json", 0), ("actual_owner_v1.json", 2),
            ("native_v2.json", 109), ("precision_guard_failed_v0.json", 0), ("precision_v1.json", 0)]
    costs = [dict(receipt=name, actual_native_calls=count,
                  **{key:loaded[name].get(key) for key in ("self_cpu_seconds", "child_cpu_seconds", "wall_seconds")})
             for name,count in runs]
    ledger = dict(schema="hepta.risk53.recorded-costs.v1", runs=costs,
        actual_native_calls=sum(v["actual_native_calls"] for v in costs),
        recorded_self_cpu_seconds=math.fsum(v["self_cpu_seconds"] or 0 for v in costs),
        recorded_child_cpu_seconds=math.fsum(v["child_cpu_seconds"] or 0 for v in costs),
        recorded_wall_seconds=math.fsum(v["wall_seconds"] or 0 for v in costs),
        missing_values_are_unknown_not_zero=True, total_research_cpu_unknown=True,
        includes_all_retained_native_attempts=True, unmeasured_setup_and_source_audits=True,
        decoder_only_calls=396, new_Actor_calls=0, new_teacher_DPs=0, new_weights=0,
        gradient_steps=0, new_worlds=0, production_parameter_commits=0,
        admission_calls_explanation="three completed cases times baseline and candidate, plus three direct lease calls")
    assert ledger["actual_native_calls"] == 230
    (out/"COSTS.json").write_bytes(canonical(ledger))
    selected = ["README.md", "ARITHMETIC_PROOF.md", "PROFILE.json", "risk53_interval.hia",
        "risk_contract.py", "generate_risk_hia.py", "hia_builder.py", "native_kernel.py",
        "qualify_risk_native.py", "qualify_lease.py", "prepare_evidence.py", "risk_observer.py",
        "qualify_actual_owner.py", "qualify_precision_limits.py", "publish_package.py"]
    selected += ["publish/"+name for name in RECEIPTS] + ["publish/COSTS.json"]
    base = "experiments/weight/hia_ndu_owner_20261225_7b12/risk53_native_v1/"
    entries = [dict(local=str(here/name), repository_path=base+name, **pin((here/name).read_bytes()))
               for name in selected]
    manifest = dict(schema="hepta.wsp.publish-allowlist.v1", repository="hepta-runtime",
        files=entries, count=len(entries), bytes=sum(v["bytes"] for v in entries),
        scope="bounded native risk transform and complete old-first-world read-only owner observation",
        profile_sha256=PROFILE_SHA, actual_native_calls=230, private_scientific_bodies_excluded=True,
        databases_and_native_stores_excluded=True, compiler_copy_excluded=True,
        production_applied=False, quality_improvement_claim=False, statistical_confidence_claim=False,
        prior_publish_manifests_unchanged=True)
    target = here/"PUBLISH_MANIFEST_RISK53_V1.json"
    with target.open("xb") as handle:
        handle.write(canonical(manifest))
    print(json.dumps(dict(manifest=str(target), **pin(target.read_bytes()), files=len(entries),
                          payload_bytes=manifest["bytes"]), sort_keys=True))


if __name__ == "__main__":
    main()
