# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Allowlist only new source and aggregate receipts; never raw model/state files."""
import json
from pathlib import Path
from confirmation_contract import pin, wire


def clean(value):
    if type(value) is dict:
        return {k:clean(v) for k,v in value.items() if k not in ("uri", "id", "target_slot")}
    if type(value) is list:
        return [clean(v) for v in value]
    return value


def main():
    here = Path(__file__).resolve().parent
    out = here/"publish"
    out.mkdir(exist_ok=False)
    for name in ("RESULT.json", "DECISION.json"):
        raw = (here/"qualification_v1"/name).read_bytes()
        result = clean(json.loads(raw))
        result["complete_source_receipt"] = pin(raw)
        (out/name).write_bytes(wire(result))
    selected = ["confirmation_contract.py", "bootstrap_gate.py", "qualify_confirmation_owner.py",
                "publish_package.py", "FROZEN_INPUTS.json", "README.md", "publish/RESULT.json", "publish/DECISION.json"]
    base = "experiments/weight/hia_ndu_owner_20261225_7b12/confirmation_owner_v1/"
    entries = []
    for name in selected:
        path = here/name
        entries.append(dict(local=str(path), repository_path=base+name, **pin(path.read_bytes())))
    manifest = dict(schema="hepta.wsp.publish-allowlist.v1", files=entries, count=len(entries),
        bytes=sum(x["bytes"] for x in entries), repository="hepta-runtime",
        scope="new source and aggregated approximate-bootstrap rejection/rollback evidence",
        source_bodies_and_weights_excluded=True, databases_and_native_stores_excluded=True,
        production_applied=False, population_coverage_verified=False,
        prior_publish_manifests_unchanged=True)
    target = here/"PUBLISH_MANIFEST_CONFIRM256_V1.json"
    target.write_bytes(wire(manifest))
    print(json.dumps(dict(manifest=str(target), **pin(target.read_bytes()), files=len(entries), payload_bytes=manifest["bytes"])))


if __name__ == "__main__":
    main()
