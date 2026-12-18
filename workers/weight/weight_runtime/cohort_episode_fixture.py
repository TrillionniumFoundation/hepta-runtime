"""Closed synthetic two-step F32 episode provider for owner qualification only.

This provider is intentionally small and has no Hepta Neuron / market quality
claim. Both policies are parsed from their full immutable safetensors snapshots
and every visited state performs the same two-output linear forward.
"""
from __future__ import annotations
import hashlib
import json
import math
import struct

FIXTURE = {
    "schema": "hepta.weight.synthetic-two-step-episode.v1",
    "observations": [[1, 1], [1, -1]],
    "first_action_0": {"terminal_utility": 0},
    "first_action_1": {"next_state": "flip_second_feature"},
    "second_action_0": {"terminal_utility": -1},
    "second_action_1": {"terminal_utility": 1},
    "tie_rule": "first_maximum",
    "seed_rule": "second_feature_is_1_if_seed_even_else_minus_1",
    "utility_bounds": [-1, 1],
    "units": "synthetic_complete_episode_reward",
}
TENSOR_MAP = {
    "weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]},
    "bias": {"dtype": "F32", "shape": [2], "data_offsets": [16, 24]},
}
COUNTERS = {"episodes": 0, "forwards": 0, "checkpoint_parses": 0}


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


OBJECTIVE = {"aggregation": "mean_complete_episode_utility",
             "task": "synthetic_two_step_f32_v1",
             "fixture_sha256": digest(FIXTURE),
             "units": FIXTURE["units"]}


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("DUPLICATE_TENSOR_HEADER")
        value[key] = item
    return value


def parameters(raw):
    if not isinstance(raw, bytes) or not 32 <= len(raw) <= 8192:
        raise ValueError("SYNTHETIC_CHECKPOINT_BYTES")
    n, = struct.unpack("<Q", raw[:8])
    if not 2 <= n <= 4096 or len(raw) != 8 + n + 24:
        raise ValueError("SYNTHETIC_HEADER_LENGTH")
    header = json.loads(raw[8:8+n], object_pairs_hook=_unique)
    if header != TENSOR_MAP:
        raise ValueError("SYNTHETIC_TENSOR_MAP")
    values = struct.unpack("<6f", raw[8+n:])
    if not all(math.isfinite(x) and abs(x) <= 16 for x in values):
        raise ValueError("SYNTHETIC_WEIGHT_DOMAIN")
    COUNTERS["checkpoint_parses"] += 1
    return values


def _f32(value):
    return struct.unpack("<f", struct.pack("<f", value))[0]


def episode(raw, seed):
    if type(seed) is not int or not 0 <= seed < 2**128:
        raise ValueError("SYNTHETIC_SEED")
    values = parameters(raw)
    def action(second):
        COUNTERS["forwards"] += 1
        logits = [_f32(_f32(_f32(values[2*i]) + _f32(values[2*i+1] * second)) + values[4+i])
                  for i in range(2)]
        return 1 if logits[1] > logits[0] else 0
    feature = 1 if seed % 2 == 0 else -1
    COUNTERS["episodes"] += 1
    if action(feature) == 0:
        return 0
    return 1 if action(-feature) == 1 else -1


def evaluate(baseline, candidate, seed, objective):
    if objective != OBJECTIVE:
        raise ValueError("SYNTHETIC_OBJECTIVE_MISMATCH")
    return {"baseline_utility": str(episode(baseline, seed)),
            "candidate_utility": str(episode(candidate, seed))}
