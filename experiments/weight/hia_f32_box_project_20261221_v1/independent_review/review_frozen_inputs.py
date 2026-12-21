"""Independently verify frozen pins, all wire cases, and full expected outputs."""
from pathlib import Path
import ast
import hashlib
import json
import struct
import time
from independent_wire_reference import expected_output, zero_search_counter

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = ROOT / "native_f32_box/repo/experiments/weight/hia_f32_box_project_20261221_v1"
PROTOCOL_SHA = "1a08537347b56fc885d65c38d2a865c276d4b1e951ab6c2a36fef23e08ae8360"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    out = {}
    for k, v in pairs:
        assert k not in out
        out[k] = v
    return out


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique)


def verified(base, record):
    rel = Path(record["path"])
    assert not rel.is_absolute() and ".." not in rel.parts
    path = base / rel
    assert path.is_file() and not path.is_symlink()
    raw = path.read_bytes()
    assert len(raw) == record["bytes"] and sha(raw) == record["sha256"], str(path)
    return raw


def main():
    started = time.perf_counter()
    protocol_raw = (BASE / "PROTOCOL_FROZEN.json").read_bytes()
    assert sha(protocol_raw) == PROTOCOL_SHA
    p = parse(protocol_raw)
    counts = {}
    for key, base in (("driver_files", BASE), ("source_files", BASE / "source"),
                      ("compiler_files", Path(p["compiler_root"])), ("input_files", Path(p["input_root"]))):
        for record in p[key]:
            raw = verified(base, record)
            if record["path"].endswith(".py"):
                ast.parse(raw)
        counts[key] = len(p[key])
    for record in p["host_files"].values():
        raw = Path(record["path"]).read_bytes()
        assert (len(raw), sha(raw)) == (record["bytes"], record["sha256"])
    core = parse((HERE / "CORE_STATIC_REVIEW.json").read_bytes())
    for item in core["source_files"]:
        verified(BASE, item)
    reference_review = parse((HERE / "INDEPENDENT_REFERENCE_RESULT.json").read_bytes())
    assert sha((HERE / "independent_reference.py").read_bytes()) == reference_review["reference_sha256"]
    inputs = Path(p["input_root"])
    manifest = parse(verified(inputs, p["input_manifest"]))
    assert len(manifest["cases"]) == p["target_call_cap"] == 39
    reports, coordinates, accepted = [], 0, 0
    retained_expected = HERE / "expected_native_private"
    retained_expected.mkdir(exist_ok=False)
    for case in manifest["cases"]:
        wire, binding, output = [verified(inputs, case[k]) for k in ("wire", "binding", "output")]
        code, computed, metadata = expected_output(wire, binding, case["output_bytes"])
        assert code == case["expected_return"], case["name"]
        report = {"ordinal": case["ordinal"], "name": case["name"], "expected_core_return": code,
                  "wire_sha256": sha(wire), "binding_sha256": sha(binding),
                  "frozen_output_sha256": sha(output)}
        if code:
            assert output == b"\xa5" * case["output_bytes"], case["name"]
            report["complete_rejection_sentinel_verified"] = True
        else:
            assert zero_search_counter(computed) == output, case["name"]
            assert metadata["valid_case_body_sha_matches_header"]
            assert metadata["rows"] == case["physical_rows"]
            path = retained_expected / f'case{case["ordinal"]:03d}.expected.private'
            with path.open("xb") as f:
                f.write(computed)
            report.update(metadata)
            report["complete_independent_expected_sha256"] = sha(computed)
            report["independent_expected_path"] = str(path.relative_to(HERE))
            coordinates += metadata["rows"]
            accepted += 1
        reports.append(report)
    assert accepted == 3 and coordinates == 1183
    actual = manifest["cases"][-1]
    assert actual["name"] == "existing49-stored-theta-compatibility" and actual["physical_rows"] == 49
    old = parse((HERE / "INDEPENDENT_REFERENCE_RESULT.json").read_bytes())
    assert manifest["existing49_stored_words_sha256"] == p["existing49_stored_words_sha256"] == old["saved_B49_words_sha256"]
    geometry = manifest["host_reference_geometry"]
    for key, previous in (("independent_reference_squared", "full196_independent_R_norm2"),
                          ("parent_update_squared", "full196_parent_L2_norm2")):
        rational = old[previous]
        assert geometry[key] == [int(rational["numerator"]), int(rational["denominator"])]
    assert geometry["dimensions"] == 196 and geometry["edited_dimensions"] == 49
    assert geometry["unedited_words_unchanged"] and geometry["native_geometry_claim"] is False
    original_count = 0
    for name, record in manifest["original_private_inputs"].items():
        source = Path(record["path"]).read_bytes()
        assert (len(source), sha(source)) == (record["bytes"], record["sha256"])
        assert source == (inputs / ("original_" + name + ".private")).read_bytes()
        original_count += 1
    result = {"status": "PASS_FROZEN_INPUTS_AND_FULL_EXPECTATIONS_NO_NATIVE_RUN",
              "protocol_sha256": PROTOCOL_SHA, "generated_source_sha256": p["generated_source"]["sha256"],
              "review_script_sha256": sha(Path(__file__).read_bytes()),
              "independent_scalar_reference_sha256": sha((HERE / "independent_reference.py").read_bytes()),
              "independent_wire_reference_sha256": sha((HERE / "independent_wire_reference.py").read_bytes()),
              "pin_counts": counts, "host_file_pins": len(p["host_files"]), "original_private_copies_verified": original_count,
              "cases_checked": 39, "valid_cases": accepted, "rejection_cases": 39-accepted,
              "coordinate_outputs_independently_checked": coordinates,
              "complete_output_comparisons": 39, "all_valid_body_commitments_match": True,
              "all_source_review_snapshots_unchanged": True, "cases": reports,
              "new_native_calls": 0, "new_model_calls": 0, "new_training_calls": 0,
              "new_checkpoint_artifacts": 0, "new_unexposed_samples": 0,
              "wall_seconds": time.perf_counter()-started}
    (HERE / "FROZEN_INPUT_REVIEW.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "cases"}))


if __name__ == "__main__":
    main()
