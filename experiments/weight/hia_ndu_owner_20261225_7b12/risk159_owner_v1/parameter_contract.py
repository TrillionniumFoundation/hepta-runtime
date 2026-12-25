# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed control profile plus residual-tensor identities; no quality inference."""
from fractions import Fraction as F
import hashlib
import json
import struct

PROTOCOL_SHA = "d4614bd44dfef980d168f26dac99e2c5ce0b63cf0618ff9917ff99ce12e20cbe"
FIT_FREEZE_SHA = "54fe6890069910a27ebc66ffcbb7ab898f795925691eac55c3e8d2e3d71c6c42"
BASE_MODEL_SHA = "da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d"
BASE_HEAD_SHA = "f51f30195db1ed5d3fe5cc9903889ae67948ae2c33e58be3a71048ff49ee0033"
PARAMETERS = {
    "direct159": ("DIRECT159.f64le", "da6c6fc5d9555f5d2198ecd46b06b717e06c2302f48c68ba0d6446835542477c"),
    "adam159": ("ADAM159.f64le", "1c011f446a58189be3f054507024ec35d372476fae67eb0913b22e559e1f108d"),
}
WORDS = 159
PARENT_BYTES = b"\0" * (8*WORDS)
PARENT_SHA = hashlib.sha256(PARENT_BYTES).hexdigest()
RADIUS = F(708199901541993, 1125899906842624)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def control_profile(protocol):
    # The original scientific source format terminates canonical JSON with LF.
    if hashlib.sha256(canonical(protocol)+b"\n").hexdigest() != PROTOCOL_SHA:
        raise ValueError("exact frozen scientific protocol required")
    risk = protocol["risk"]
    assert protocol["parent"]["sha256"] == BASE_MODEL_SHA
    assert protocol["fit"]["dimensions"] == [3,53]
    assert risk["current_cost_convention"] == "V includes current and future c; target=(E[V_next]-U0_base)/A"
    return dict(schema="hepta.wsp.risk159.fixed-control-profile.v1",
        parent_label="analytic_terminal_only", parent_is_original_e6=False,
        base_model_sha256=BASE_MODEL_SHA, base_readout_sha256=BASE_HEAD_SHA,
        scientific_protocol_sha256=PROTOCOL_SHA, dataset=protocol["dataset"],
        source_pins={name:protocol["source_files"][name] for name in
                     ("policy.py", "prepare_teacher.py", "risk_graph.py", "CONTRACT.zh.md")},
        risk=risk, parameter_dtype="little-endian IEEE754 binary64",
        parameter_shape=[3,53], parameter_order="C row-major WAIT,READ,REPAIR",
        feature_columns={"H48":[0,47], "bias":48, "canonical_fee":49,
                         "remaining_tick_divided_by_6":50, "rho_over_A":51, "A":52},
        forward="q0.copy if all delta == 0.0; otherwise q0 + delta @ phi",
        normalization="student continuation already normalized; no additional cost or scale",
        posterior_source="original E6 learned analytic core; independent law only evaluates",
        action_order=["STOP","WAIT","READ","REPAIR","SUBMIT_0","SUBMIT_1"],
        mask_and_tie="original six-action mask; strict greater, lowest-index tie",
        parent_zero_words=WORDS, control_profile_changes_supported=False,
        original_encoder_and_Belief_unchanged=True, production_applied=False)


def policy_identity(profile, parameter_sha256):
    return dict(control_profile_sha256=digest(profile), residual_tensor_sha256=parameter_sha256,
                base_model_sha256=BASE_MODEL_SHA, base_readout_sha256=BASE_HEAD_SHA)


def parameter_info(raw, expected_sha):
    if len(raw) != 8*WORDS or hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError("exact frozen 3x53 tensor required")
    words = struct.unpack("<159Q", raw)
    if any(word & 0x7ff0000000000000 == 0x7ff0000000000000 for word in words):
        raise ValueError("nonfinite parameter word")
    values = [F.from_float(value) for value in struct.unpack("<159d", raw)]
    squared = sum((v*v for v in values), F(0))
    if squared > RADIUS*RADIUS:
        raise ValueError("candidate exceeds the original joint radius")
    return dict(**pin(raw), words=WORDS, changed_positive_zero_words=sum(word != 0 for word in words),
                exact_norm_squared=str(squared), original_radius_respected=True)
