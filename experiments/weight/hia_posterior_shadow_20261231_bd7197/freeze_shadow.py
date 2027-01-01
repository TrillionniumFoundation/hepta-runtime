# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Metadata-only source/input freeze after the independent fresh review.

Reads/hash-checks admitted assets, but never decodes an episode, calls a native
library, imports NumPy, advances a model state, or creates a candidate.
"""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import shadow_contract as C


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--inputs", required=True)
    parser.add_argument("--output-freeze", required=True)
    args = parser.parse_args()
    before = C.source_identity()
    manifest, _raw, metadata = C.load_inputs(args.inputs)
    C.need(C.source_identity() == before, "Source changed during metadata freeze")
    C.need(C.digest(Path(args.inputs).read_bytes()) == metadata["input_manifest_sha256"],
           "Input manifest changed during metadata freeze")
    value = dict(schema="hepta.posterior-shadow.source-input-freeze.v1",
                 utc=datetime.now(timezone.utc).isoformat(),
                 source_files=before, inputs=manifest,
                 input_manifest_sha256=metadata["input_manifest_sha256"],
                 protocol_sha256=C.PROTOCOL_SHA, decision_rule_sha256=C.RULE_SHA,
                 metadata_checks_passed=True, fresh_execution_id=metadata["science_execution_id"],
                 fixed_candidates=2, episode_records_decoded=0, model_or_head_calls=0,
                 native_calls=0, new_seeds=0, new_candidates=0, production_adoptions=0,
                 execution_requires_separate_root_authorization=True)
    raw = C.json_bytes(value)
    C.create(args.output_freeze, raw)
    print(C.json_bytes(dict(path=str(Path(args.output_freeze).resolve()), bytes=len(raw),
                            sha256=C.digest(raw), episode_records_decoded=0,
                            model_or_head_calls=0, native_calls=0)).decode(), end="")


if __name__ == "__main__":
    main()
