"""Independent read-only review of four preserved dependency scenarios.

No import of the component, NumPy, SciPy, Torch, Actor, or native code.
"""
import argparse
import ast
import gzip
import hashlib
import json
import math
import struct
import time
from pathlib import Path


def wire(x):
    return (json.dumps(x, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def pin(b):
    return {"bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()}


def read(path, expected=None):
    b = Path(path).read_bytes()
    if expected is not None:
        assert pin(b) == expected
    return b


def jread(path, expected=None):
    return json.loads(read(path, expected))


def artifact(path, expected=None):
    return json.loads(gzip.decompress(read(path, expected)))


def words(x):
    if isinstance(x, list):
        return b"".join(words(v) for v in x)
    assert type(x) in (int, float) and math.isfinite(x)
    return struct.pack("<d", float(x))


def projection(a):
    return {"family": a["family"], "n_grid": a["n_grid"], "coordinates": a["coordinates"],
            "confusion": a["confusion"], "network": a["network"],
            "tables": sorted(a["core"]["tables"], key=lambda t: (t["dt"], t["drive"]))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    cpu, wall = time.process_time(), time.monotonic()
    root = a.root
    freeze_raw = read(root / "FROZEN_PROTOCOL.private.json")
    freeze = json.loads(freeze_raw)
    for name, ident in freeze["files"].items():
        read(root / name, ident)
    for name, ident in freeze["inputs"].items():
        read(root / "inputs" / name, ident)
    protocol = jread(root / "PROTOCOL.json")
    source_raw = read(root / "e6_dependency.py")
    tree = ast.parse(source_raw)
    assigns = {target.id: node.value for node in tree.body if isinstance(node, ast.Assign)
               for target in node.targets if isinstance(target, ast.Name)}
    source_pins = ast.literal_eval(assigns["SOURCE_PINS"])
    assert source_pins == protocol["sources"]
    for name, ident in source_pins.items():
        read(root / "sources" / name, ident)
    tol = ast.literal_eval(assigns["TOL"])
    assert tol == {"physical_abs": 2e-14, "generator_abs": 2e-12, "transition_abs": 2e-11}
    parent = artifact(root / "inputs/CHECKPOINT.private.json.gz", freeze["inputs"]["CHECKPOINT.private.json.gz"])
    b17 = artifact(root / "inputs/BELIEF17.private.json.gz", freeze["inputs"]["BELIEF17.private.json.gz"])
    raw_only = artifact(root / "qualification_v1/RAW_METADATA_ONLY.private.json.gz")
    engineering = artifact(root / "qualification_v1/ENGINEERING_PHYSICS_CANDIDATE.private.json.gz")
    public_raw = read(root / "qualification_v1/RESULT.public.json")
    public = json.loads(public_raw)
    private = jread(root / "qualification_v1/RESULT.private.json", public["private_result"])
    assert public["frozen_protocol"] == pin(freeze_raw)
    assert int(freeze["frozen_ns"]) < int(private["started_ns"]) < int(private["finished_ns"])
    assert public["status"] == private["status"] == "passed"
    assert public["quality_proved"] is False and public["functional_improvement_claim"] is False
    cases = private["cases"]
    assert len(cases) == len(public["cases"]) == 4
    for c in cases:
        assert jread(root / "qualification_v1" / (c["name"] + ".private.json")) == c
        assert c["status"] == "passed"
    expected = {"law_rebuilds": 3, "generator_calls": 9, "matrix_exponentials": 36,
                "Actor_calls": 0, "world_evaluations": 0, "explicit_RNG_calls": 0}
    assert public["counters"] == expected
    assert {k: sum(c["counter_delta"][k] for c in cases) for k in expected} == expected
    p0 = cases[0]["observation"]
    assert p0["input"]["canonical_JSON_with_newline"] == pin(wire(parent))
    assert p0["inspection"]["execution_projection"] == pin(wire(projection(parent)))
    assert p0["inspection"]["quality_proved"] is False
    assert p0["inspection"]["raw_to_table_numerical_consistency_verified"] is False
    assert all(v == 0 for v in p0["inspection"]["workload_counters"].values())
    cli = jread(root / "qualification_v1/INSPECT.stdout.private.json")
    assert cli == p0["inspection"]
    assert jread(root / "qualification_v1/INSPECT.invocation.private.json")["exit_code"] == 0
    assert read(root / "qualification_v1/INSPECT.stderr.private.log") == b""
    assert wire(parent["core"]) == wire(b17["core"])
    assert all(wire(parent[k]) == wire(b17[k]) for k in parent if k != "network")
    changed = []
    for k in parent["network"]:
        before, after = words(parent["network"][k]), words(b17["network"][k])
        assert len(before) == len(after)
        changed.extend((k, i // 8) for i in range(0, len(before), 8) if before[i:i+8] != after[i:i+8])
    assert len(changed) == 17
    assert all((k == "w2" and 144 <= i < 192) or (k == "b2" and i == 3) for k, i in changed)
    h = cases[1]["observation"]["preflight"]
    assert h["parent"] == pin(wire(parent)) and h["candidate"] == pin(wire(b17))
    assert h["status"] == "head_edit_inherits_exact_unchanged_core"
    assert h["baseline_dependency_consistency_verified_in_this_call"] is False
    assert h["ready_for_isolated_evaluation"] is True and h["quality_proved"] is False
    assert wire(projection(raw_only)) == wire(projection(parent))
    assert all(wire(parent[k]) == wire(raw_only[k]) for k in parent if k != "core")
    assert all(wire(parent["core"][k]) == wire(raw_only["core"][k]) for k in parent["core"] if k != "raw")
    expected_raw = list(parent["core"]["raw"])
    expected_raw[2] = float(expected_raw[2]) + .25
    assert words(raw_only["core"]["raw"]) == words(expected_raw)
    assert words(engineering["core"]["raw"]) == words(expected_raw)
    m = cases[2]["observation"]["preflight"]
    external = jread(root / "qualification_v1/UNTRUSTED_SELF_REPORT.private.json")
    assert external["quality_proved"] is True
    assert m["candidate"] == pin(wire(raw_only)) and m["external_evidence_identity"] == pin(wire(external))
    assert m["status"] == "rejected_no_executable_change"
    assert m["external_evidence_authoritative"] is False and m["ready_for_isolated_evaluation"] is False
    assert m["functional_repair_proved"] is False and m["live_rebuild_performed"] is False
    assert all(wire(parent[k]) == wire(engineering[k]) for k in parent if k != "core")
    assert wire(projection(engineering)) != wire(projection(parent))
    e = cases[3]["observation"]["preflight"]
    assert e["candidate"] == pin(wire(engineering)) and e["parent"] == pin(wire(parent))
    assert e["changed_top_fields"] == ["core"]
    assert e["changed_core_fields"] == ["generators", "physical", "raw", "tables"]
    assert e["ready_for_isolated_evaluation"] is True and e["quality_proved"] is False
    assert e["functional_repair_proved"] is False and e["external_evidence_authoritative"] is False
    contexts = [(dt, drive) for dt in (.25, .5, .75, 1.5) for drive in (-1, 0, 1)]
    matrix_words_read = 0
    for model in (parent, raw_only, engineering):
        assert set(model["core"]["generators"]) == {"-1", "0", "1"}
        assert sorted((float(t["dt"]), int(t["drive"])) for t in model["core"]["tables"]) == contexts
        for matrix in list(model["core"]["generators"].values()) + [t["matrix"] for t in model["core"]["tables"]]:
            assert len(matrix) == 33 and all(len(row) == 33 for row in matrix)
            assert len(words(matrix)) == 33 * 33 * 8
            matrix_words_read += 33 * 33
    maxima = []
    for check in (p0["dependency_check"], e["dependency_check"]):
        assert check["tolerances"] == tol and check["passed"] is True
        assert set(check["physical_errors"]) == set(parent["core"]["physical"])
        assert set(check["generator_errors"]) == {"-1", "0", "1"}
        assert [(t["dt"], t["drive"]) for t in check["table_errors"]] == contexts
        maximum = {"physical_abs": max(check["physical_errors"].values()),
                   "generator_abs": max(check["generator_errors"].values()),
                   "transition_abs": max(t["max_abs_error"] for t in check["table_errors"])}
        assert maximum == check["maximum_errors"] and all(0 <= maximum[k] <= tol[k] for k in tol)
        assert check["live_rebuild"]["source_pins"] == source_pins
        assert check["quality_proved"] is False and check["source_pin_alone_is_proof"] is False
        maxima.append(maximum)
    cost = jread(root / "COMPLETE_PROCESS_COST.public.json")
    assert cost["exit_code"] == 0 and cost["wrapper_error"] is None
    for name in ("QUALIFICATION.stdout.private.json", "QUALIFICATION.stderr.private.log"):
        read(root / name, cost[name])
    assert read(root / "QUALIFICATION.stderr.private.log") == b""
    result = {
        "schema": "hepta.wsp.e6-dependency-independent-saved-review.v1", "passed": True,
        "component": pin(source_raw), "frozen_source_files_checked": len(freeze["files"]),
        "producer_public_result": pin(public_raw), "frozen_protocol": pin(freeze_raw),
        "saved_scenarios": 4, "actual_B17_changed_F64_words": 17,
        "stored_matrix_words_read": matrix_words_read,
        "full_core_identity_checked": True, "raw_only_execution_projection_identity_checked": True,
        "external_passed_evidence_did_not_authorize_repair": True,
        "parent_reported_dependency_maxima": maxima[0],
        "engineering_reported_dependency_maxima": maxima[1],
        "producer_rebuild_counts": expected,
        "producer_complete_process_CPU_seconds": cost["CPU_total_seconds"],
        "source_mapping_verdict": "Matches pinned learned-boundary joint exporter, immutable NumPy consumer and additional Rust admission; not a generic serialized-model dependency proof.",
        "evidence_limit": "Read all stored candidate matrices and source of complete matrix comparisons. Baseline live replay arrays were not separately retained, so their numerical error maxima are saved source-bound observations, not independently recomputed expm results.",
        "quality_limit": "Engineering materialization and recheck use the same independent-law implementation; consistency is not solver independence, original Torch bit recovery, global error certification, model quality or production authorization.",
        "new_numpy_or_scipy_imports": 0, "new_generators": 0, "new_matrix_exponentials": 0,
        "new_Actor_calls": 0, "new_worlds": 0, "new_entropy": 0,
        "CPU_seconds": time.process_time() - cpu, "wall_seconds": time.monotonic() - wall,
        "review_source": pin(Path(__file__).read_bytes()),
    }
    a.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"passed": True, "CPU_seconds": result["CPU_seconds"], "new_matrix_exponentials": 0}))


if __name__ == "__main__":
    main()
