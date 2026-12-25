# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Publish new source and aggregate receipts, never candidate tensors or stores."""
import json
from pathlib import Path
from parameter_contract import canonical, pin


def clean(value):
    if type(value) is dict:
        return {k:clean(v) for k,v in value.items() if k not in ("uri","id","target_slot")}
    if type(value) is list:
        return [clean(v) for v in value]
    return value


def main():
    here = Path(__file__).resolve().parent
    out = here/"publish"
    out.mkdir(exist_ok=False)
    receipt_sources = {"RESULT.json":"qualification_v1/RESULT.json",
        "DECISIONS.json":"qualification_v1/DECISIONS.json",
        "INPUT_FREEZE_FAILED.json":"parameter_freeze_failed_v0/FAILED.json"}
    for name,source in receipt_sources.items():
        raw = (here/source).read_bytes()
        result = clean(json.loads(raw))
        if type(result) is list:
            result = dict(decisions=result)
        result["complete_source_receipt"] = pin(raw)
        (out/name).write_bytes(canonical(result))
    selected = ["README.md","parameter_contract.py","freeze_parameters.py","profile_owner.py",
        "quality_contract.py","quality_gate.py","admitted_runtime.py","qualify_owner.py","publish_package.py"]
    selected += ["parameter_freeze_v1/"+name for name in
        ("CONTROL_PROFILE.json","FROZEN_PARAMETER_IDENTITIES.json","QUALITY_POLICY.json","FROZEN_EVIDENCE.json")]
    selected += ["publish/"+name for name in receipt_sources]
    base = "experiments/weight/hia_ndu_owner_20261225_7b12/risk159_owner_v1/"
    entries = [dict(local=str(here/name),repository_path=base+name,**pin((here/name).read_bytes())) for name in selected]
    manifest = dict(schema="hepta.wsp.publish-allowlist.v1",repository="hepta-runtime",files=entries,
        count=len(entries),bytes=sum(v["bytes"] for v in entries),
        scope="actual two-residual-candidate rejection and fixed-control-profile rollback on old177 evidence",
        actual_native_calls=36,private_parameter_and_PMF_bodies_excluded=True,
        databases_and_native_stores_excluded=True,compiler_copy_excluded=True,
        original_e6_policy_restored=False,production_applied=False,prior_publish_manifests_unchanged=True)
    target = here/"PUBLISH_MANIFEST_RISK159_V1.json"
    with target.open("xb") as handle:
        handle.write(canonical(manifest))
    print(json.dumps(dict(manifest=str(target),**pin(target.read_bytes()),files=len(entries),payload_bytes=manifest["bytes"]),sort_keys=True))


if __name__ == "__main__":
    main()
