# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read and bind already fitted tensors before any native owner transaction."""
import argparse
import json
import os
from pathlib import Path
import time
from parameter_contract import *


def save(path, value):
    with path.open("xb") as handle:
        handle.write(canonical(value))
        handle.flush()
        os.fsync(handle.fileno())


def main():
    p = argparse.ArgumentParser()
    for name in ("science", "fit", "output"):
        p.add_argument("--"+name, type=Path, required=True)
    args = p.parse_args()
    wall, cpu = time.monotonic(), time.process_time()
    protocol_raw = (args.science/"PROTOCOL.json").read_bytes()
    assert pin(protocol_raw)["sha256"] == PROTOCOL_SHA
    protocol = json.loads(protocol_raw)
    for name, expected in protocol["source_files"].items():
        assert pin((args.science/name).read_bytes()) == expected
    freeze_raw = (args.fit/"FITTED_PARAMETERS_FROZEN.json").read_bytes()
    assert pin(freeze_raw)["sha256"] == FIT_FREEZE_SHA
    fitted = json.loads(freeze_raw)
    assert fitted["all_parameter_candidates_complete"] is True
    assert fitted["independent_law_consumed"] is False
    assert fitted["protocol"] == pin(protocol_raw)
    assert fitted["eta"] == protocol["risk"]["eta"]
    profile = control_profile(protocol)
    candidates = {}
    for label, (name, expected_sha) in PARAMETERS.items():
        raw = (args.fit/name).read_bytes()
        assert fitted[label[:-3]]["sha256"] == expected_sha
        candidates[label] = dict(tensor=parameter_info(raw, expected_sha),
            combined_policy=policy_identity(profile, expected_sha))
    parent = dict(label="analytic_terminal_only", tensor=pin(PARENT_BYTES),
                  combined_policy=policy_identity(profile, PARENT_SHA))
    receipt = dict(schema="hepta.wsp.risk159.owner-input-freeze.v1", completed=True,
        scientific_protocol=pin(protocol_raw), original_parameter_freeze=pin(freeze_raw),
        control_profile=pin(canonical(profile)), parent=parent, candidates=candidates,
        quality_statistics_not_yet_admitted=True, no_statistical_inference=True,
        original_e6_is_only_a_separate_comparator=True, new_weight_fits=0,
        model_forward_calls=0, gradient_steps=0, new_worlds=0, native_calls=0,
        source_pins={name:pin((Path(__file__).parent/name).read_bytes()) for name in
                     ("parameter_contract.py", "freeze_parameters.py")},
        self_cpu_seconds=time.process_time()-cpu, wall_seconds=time.monotonic()-wall)
    args.output.mkdir(parents=True, exist_ok=False)
    save(args.output/"CONTROL_PROFILE.json", profile)
    save(args.output/"FROZEN_PARAMETER_IDENTITIES.json", receipt)
    print(json.dumps(dict(receipt=pin(canonical(receipt)), profile=receipt["control_profile"],
        parent_sha256=PARENT_SHA, candidates={k:v["tensor"]["sha256"] for k,v in candidates.items()}), sort_keys=True))


if __name__ == "__main__":
    main()
