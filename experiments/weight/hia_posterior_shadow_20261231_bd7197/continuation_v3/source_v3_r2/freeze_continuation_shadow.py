# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Metadata-only source/input freezes for explicitly composite-origin shadow."""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import continuation_shadow_contract as C

def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--sources-only", action="store_true")
    parser.add_argument("--inputs")
    parser.add_argument("--output-freeze", required=True)
    args = parser.parse_args()
    C.need(args.sources_only is (args.inputs is None),
           "Choose source-only freeze or an exact complete input manifest")
    before = C.source_identity()
    if args.sources_only:
        value = dict(schema="hepta.posterior-continuation-shadow.source-freeze.v3",
                     utc=datetime.now(timezone.utc).isoformat(), source_files=before,
                     protocol_sha256=C.PROTOCOL_SHA, decision_rule_sha256=C.RULE_SHA,
                     original_shadow_files=C.ORIGINAL_SOURCE_FILES,
                     source_review_required_before_execution=True,
                     episode_records_decoded=0, model_or_head_calls=0,
                     native_calls=0, new_candidates=0, production_adoptions=0)
    else:
        manifest, _raw, meta = C.load_inputs(args.inputs)
        C.need(C.digest(Path(args.inputs).read_bytes()) == meta["input_manifest_sha256"],
               "Input manifest changed during metadata freeze")
        value = dict(schema="hepta.posterior-continuation-shadow.source-input-freeze.v3",
                     utc=datetime.now(timezone.utc).isoformat(), source_files=before,
                     inputs=manifest, input_manifest_sha256=meta["input_manifest_sha256"],
                     protocol_sha256=C.PROTOCOL_SHA, decision_rule_sha256=C.RULE_SHA,
                     metadata_checks_passed=True,
                     origin_kind=meta["origin_kind"],
                     fresh_execution_id=meta["science_execution_id"],
                     physical_continuation=meta["physical_continuation"],
                     cumulative_accounting=meta["cumulative_accounting"],
                     fixed_candidates=2, episode_records_decoded=0,
                     model_or_head_calls=0, native_calls=0, new_seeds=0,
                     new_candidates=0, production_adoptions=0,
                     execution_requires_separate_root_authorization=True)
    C.need(C.source_identity() == before, "Source changed during metadata freeze")
    raw = C.json_bytes(value)
    C.create(args.output_freeze, raw)
    print(C.json_bytes(dict(path=str(Path(args.output_freeze).resolve()), bytes=len(raw),
                            sha256=C.digest(raw), episode_records_decoded=0,
                            model_or_head_calls=0, native_calls=0)).decode(), end="")

if __name__ == "__main__":
    main()
