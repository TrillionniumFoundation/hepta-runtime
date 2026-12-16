# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Host source/artifact binding around the HIA planner; no inference or activation."""
import copy
import json
import math
import struct
import contract as c
from reference import evaluate, apply_word_patch

MAX_JSON_BYTES = 16 * 1024 * 1024

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def unique(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate model key")
        result[name] = value
    return result

def require(ok, text):
    if not ok:
        raise ValueError(text)

def physical_head(model):
    require(type(model) is dict, "model object")
    require(model.get("schema") == "joint-policy-v1" and model.get("family") == "renewal"
        and model.get("head_dimensions") == [85, 48, 4]
        and model.get("public_dimensions") == 43, "exact frozen fit53 renewal schema")
    n = model.get("network")
    require(type(n) is dict and set(n) == {"w1", "b1", "w2", "b2"}, "exact four network fields")
    for name, rows, cols in (("w1", 48, 85), ("w2", 4, 48)):
        require(type(n[name]) is list and len(n[name]) == rows
            and all(type(r) is list and len(r) == cols for r in n[name]), "exact matrix shape")
    require(type(n["b1"]) is list and len(n["b1"]) == 48
        and type(n["b2"]) is list and len(n["b2"]) == 4, "exact bias shape")
    numbers = [v for name in ("w1", "w2") for row in n[name] for v in row] + n["b1"] + n["b2"]
    require(all(type(v) in (int, float) and math.isfinite(v) for v in numbers), "finite binary64 network")
    head = [v for row, bias in zip(n["w2"], n["b2"], strict=True) for v in (*row, bias)]
    return struct.pack("<196d", *head)

def decode_parent(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_JSON_BYTES, "bounded original JSON bytes")
    value = json.loads(raw, object_pairs_hook=unique,
        parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON constant")))
    head = physical_head(value)
    return value, canonical(value), head

def verify_layout_sources(sources):
    """Hashes only; never imports/executes the supplied original source bytes."""
    layout = c.layout()
    require(type(sources) is dict and set(sources) == set(layout["source_pins"]), "all exact semantic sources")
    identities = {}
    for name, pin in layout["source_pins"].items():
        raw = sources[name]
        require(type(raw) is bytes and len(raw) == pin["bytes"] and c.sha(raw) == pin["sha256"],
            "original source-layout identity mismatch: " + name)
        identities[name] = {"bytes": len(raw), "sha256": c.sha(raw)}
    return identities

def parse_hex(value):
    require(type(value) is str and len(value) == 16
        and all(x in "0123456789abcdef" for x in value), "lowercase fixed16 raw word hex")
    return int(value, 16)

def bind_request(parent_json, semantic_sources, boxes):
    sources = verify_layout_sources(semantic_sources)
    model, original_canonical, head = decode_parent(parent_json)
    require(type(boxes) is list and len(boxes) == 3, "three ordered named action boxes")
    bounds = []
    for box, action in zip(boxes, c.layout()["editable"], strict=True):
        require(type(box) is dict and set(box) == {"action", "name", "bias_word", "lower_hex", "upper_hex"},
            "exact interval fields")
        require(type(box["action"]) is int and type(box["bias_word"]) is int
            and box["action"] == action["action"] and box["name"] == action["name"]
            and box["bias_word"] == action["bias_word"], "action/physical-layout disagreement")
        bounds.append((parse_hex(box["lower_hex"]), parse_hex(box["upper_hex"])))
    old = c.words(head)
    request = c.request([old[i] for i in c.BIAS_INDICES], bounds)
    # Bounds deliberately remain input to the native domain validator. No host projection is used here.
    binding = {"schema": "fit53-hia-f64-bias-plan-binding-v1",
        "layout_sha256": c.LAYOUT_SHA256, "source_pins": sources,
        "parent_raw_json_sha256": c.sha(parent_json), "parent_canonical_sha256": c.sha(original_canonical),
        "parent_head_sha256": c.sha(head), "request_sha256": c.sha(request),
        "source_layout_authenticated_by_hash": True,
        "requires_external_checkpoint_encoder_state_decoder_objective_owner_binding": True,
        "model_quality_verified": False, "production_adoption": False}
    return head, request, binding

def finish_plan(parent_json, request, raw_return, output):
    """Check native full-width return, exact plan/inverse and full canonical reconstruction."""
    require(type(raw_return) is int and raw_return == c.RESULT_BYTES, "full u64 native success, not truncated status")
    model, before, head = decode_parent(parent_json)
    status, expected = evaluate(head, request, c.RESULT_BYTES)
    require(status == c.RESULT_BYTES and type(output) is bytes and output == expected,
        "independent exact output and inverse check")
    candidate_head = apply_word_patch(head, output[:c.PATCH_BYTES])
    require(apply_word_patch(candidate_head, output[c.PATCH_BYTES:]) == head, "whole196 inverse")
    values = struct.unpack("<196d", candidate_head)
    candidate = copy.deepcopy(model)
    for row, index in enumerate(c.BIAS_INDICES):
        candidate["network"]["b2"][row] = values[index]
    require(physical_head(candidate) == candidate_head, "canonical layout reconstructs the exact head")
    restored = copy.deepcopy(candidate)
    restored["network"]["b2"] = model["network"]["b2"]
    require(canonical(restored) == before, "no other model field changed")
    old, new = c.words(head), c.words(candidate_head)
    require(all(old[i] == new[i] for i in range(c.HEAD_WORDS) if i not in c.BIAS_INDICES), "193 protected words")
    candidate_raw = canonical(candidate)
    return candidate_raw, {
        "schema": "fit53-hia-f64-bias-plan-result-v1",
        "parent_head_sha256": c.sha(head), "candidate_head_sha256": c.sha(candidate_head),
        "candidate_canonical_sha256": c.sha(candidate_raw),
        "forward_patch_sha256": c.sha(output[:72]), "inverse_patch_sha256": c.sha(output[72:]),
        "changed_words": sum(a != b for a, b in zip(old, new, strict=True)),
        "protected_words": 193, "belief_row_words_unchanged": True,
        "host_exact_inverse_check": True, "native_patch_execution_performed_here": False,
        "model_quality_verified": False, "production_adoption": False}
