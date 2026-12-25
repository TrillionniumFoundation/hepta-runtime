# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Frozen approximate-bootstrap evidence; no population-coverage promotion."""
from fractions import Fraction as F
import gzip
from hashlib import sha256
import json
import math
from pathlib import Path
import struct

SCOPE = "fresh256-paired-approximate-bootstrap-owner-engineering"
PARENT_SHA = "f51f30195db1ed5d3fe5cc9903889ae67948ae2c33e58be3a71048ff49ee0033"
CANDIDATE_SHA = "77a540587db8bd91398e10c8cbf82a6931eb6fc63052a4b20f1c0ac8e7b60cb0"
AGGREGATE_SHA = "1c7b14900a96565d16e72834018e900ed3e261ccc42495737690c6cc0c4c90fa"
STATISTICS_SHA = "238d02121244a331ab0c4151f19c5e666502cd6ce01bc56653b8f18fadecfe2b"
PROTOCOL_SHA = "8c869926689bbaaa5789d0ceac555fb3b0e869facdbf163ba3a553f33444455e"
ORIGIN = {"mean": "0", "cvar": "0", "calls": "7"}


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def pin(raw):
    return dict(bytes=len(raw), sha256=sha256(raw).hexdigest())


def digest(value):
    return sha256(wire(value)).hexdigest()


def read(path, expected_sha=None):
    path = Path(path)
    if path.is_symlink() or path.stat().st_size > 4 << 20:
        raise ValueError("bounded pinned source required")
    a = path.stat()
    raw = path.read_bytes()
    b = path.stat()
    if (a.st_ino, a.st_size, a.st_mtime_ns) != (b.st_ino, b.st_size, b.st_mtime_ns):
        raise ValueError("source changed while reading")
    if expected_sha is not None and sha256(raw).hexdigest() != expected_sha:
        raise ValueError("source SHA256 differs: " + path.name)
    return raw


def policy():
    return dict(schema="hepta.wsp.confirm256-bootstrap-policy.v1", scope=SCOPE,
        law_names=["learned", "independent"], production_adoption=False,
        population_coverage_verified=False,
        compute_price=dict(kind="research_hypothesis", edit_cost="0", production_price_known=False),
        numerical_evidence_kind="MC-expanded approximate paired bootstrap intervals",
        wire_semantics="paired differences embedded in a fixed affine origin, not absolute model statistics",
        wire_origin=ORIGIN, required_model_heads=[PARENT_SHA, CANDIDATE_SHA],
        numeric_policy=dict(gamma=[1,4], call_price=[1,100], epsilon="0",
            mean_delta_floor="0", risk_delta_ceiling="0", calls_delta_ceiling="0",
            edit_cost_ceiling="0", required_flags=7))


def recover(aggregate_path, confirmation_work, math_inputs):
    work, inputs = Path(confirmation_work), Path(math_inputs)
    aggregate_raw = read(aggregate_path, AGGREGATE_SHA)
    original_raw = read(work/"science/STATISTICS_RESULT.json", STATISTICS_SHA)
    aggregate, original = json.loads(aggregate_raw), json.loads(original_raw)
    if aggregate != original:
        raise ValueError("published aggregate differs from original complete statistics")
    result_raw = read(work/"science/RESULT.json")
    result = json.loads(result_raw)
    protocol_raw = read(work/"CONFIRMATION256_PROTOCOL.json", PROTOCOL_SHA)
    protocol = json.loads(protocol_raw)
    assert result["completed"] is True and result["statistics"]["sha256"] == STATISTICS_SHA
    assert result["statistics"]["bytes"] == len(original_raw)
    assert result["protocol"] == pin(protocol_raw)
    assert protocol["worlds"] == aggregate["worlds"] == 256 and aggregate["completed"] is True
    assert aggregate["production_adoption"] is False and protocol["production_adoption"] is False
    assert aggregate["inference"]["bootstrap_population_coverage_is_approximate"] is True
    assert aggregate["inference"]["no_production_adoption_from_empirical_bootstrap"] is True
    assert aggregate["inference"]["numerical_enclosures_are_not_population_intervals"] is True
    assert aggregate["bootstrap"]["approximate_bootstrap"] is True
    assert aggregate["bootstrap"]["replicates"] == protocol["inference"]["bootstrap_replicates"] == 20000
    assert aggregate["bootstrap"]["paired_worlds"] is True
    assert aggregate["bootstrap"]["both_laws_share_indices"] is True
    assert protocol["research_NDU"] == dict(amortized_edit_cost="0", c="1/100", gamma="1/4", physical_compute_price="UNKNOWN")
    assert protocol["hard_budgets_vs_E6"] == dict(calls_delta_max="0", mean_delta_min="0", pooled_CVaR_delta_max="0")
    identity_raw = read(work/"science/MODEL_CANONICAL_IDENTITIES.json")
    identities = json.loads(identity_raw)
    assert identities["completed"] is True
    heads, model_pins = {}, {}
    for name, expected, file in (("e6", PARENT_SHA, "parent_head196.f64le"),
                                 ("target012", CANDIDATE_SHA, "target012_head196.f64le")):
        head = read(inputs/file, expected)
        assert len(head) == 196*8
        model_source = protocol["models"][name]
        model_raw = read(work/model_source["file"], model_source["sha256"])
        assert len(model_raw) == model_source["bytes"]
        model = json.loads(gzip.decompress(model_raw))
        model_id = identities["models"][name]
        assert pin(wire(model)+b"\n") == model_id["canonical_model"]
        tensors = model["network"]
        words = [v for row in tensors["w2"] for v in row] + tensors["b2"]
        assert len(words) == 196 and all(math.isfinite(v) for v in words)
        assert struct.pack("<196d", *words) == head
        assert pin(head[:1536]) == {k:model_id["network"]["w2"][k] for k in ("bytes", "sha256")}
        assert pin(head[1536:]) == {k:model_id["network"]["b2"][k] for k in ("bytes", "sha256")}
        heads[expected] = head
        model_pins[name] = dict(source=model_source, canonical_model=model_id["canonical_model"], readout=pin(head))
    left, right = (identities["models"][key] for key in ("e6", "target012"))
    assert all(left[k] == right[k] for k in ("canonical_core", "canonical_nominal", "canonical_confusion"))
    assert all(left["network"][k] == right["network"][k] for k in ("w1", "b1"))
    intervals = {}
    for law in ("learned", "independent"):
        values = {}
        for metric, field in (("mean", "mean"), ("pooled_CVaR95", "cvar"), ("calls", "calls")):
            label = law+"/target012_minus_e6/"+metric
            pair = aggregate["inference"]["intervals"][label]["MC_expanded_approximate_interval"]
            assert type(pair) is list and len(pair) == 2 and all(type(v) is float and math.isfinite(v) for v in pair)
            exact = [F.from_float(v) for v in pair]
            assert exact[0] <= exact[1]
            values[field] = dict(json_pointer="/inference/intervals/"+label.replace("/", "~1")+"/MC_expanded_approximate_interval",
                                 binary64_hex=[v.hex() for v in pair], exact_binary64_rationals=list(map(str, exact)))
        intervals[law] = values
    evidence = dict(schema="hepta.wsp.confirm256-bootstrap-evidence.v1", scope=SCOPE,
        worlds=256, paired_model_heads=[PARENT_SHA, CANDIDATE_SHA], source_models=model_pins,
        original_statistics=pin(original_raw), published_aggregate=pin(aggregate_raw),
        parsed_aggregate_exactly_equals_original=True, confirmation_result=pin(result_raw),
        confirmation_protocol=pin(protocol_raw), model_identity_receipt=pin(identity_raw),
        bootstrap=aggregate["bootstrap"], MC_order_statistic_ranks=aggregate["inference"]["MC_order_statistic_ranks"],
        family_alpha=aggregate["inference"]["family_alpha"], scalar_family=aggregate["inference"]["scalar_family"],
        intervals=intervals, risk_definition="paired difference of pooled loss-CVaR95 on the complete uniform 256-world mixture",
        approximate_population_coverage_only=True, population_coverage_verified=False,
        production_adoption=False, production_price_known=False, new_evaluation_performed=False)
    return heads, policy(), evidence
