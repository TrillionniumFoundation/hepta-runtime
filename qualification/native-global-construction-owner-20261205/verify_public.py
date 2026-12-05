"""Verify this public source projection and anonymous arithmetic; no models."""
from fractions import Fraction
import hashlib
import json
from pathlib import Path


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def checked_file(root, item):
    relative = Path(item["path"])
    assert not relative.is_absolute() and ".." not in relative.parts
    raw = (root / relative).read_bytes()
    assert len(raw) == item["bytes"] and digest(raw) == item["sha256"]
    return raw


def identity(root, domain, items, inherited=None):
    result = hashlib.sha256(domain)
    if inherited is not None:
        word = inherited.encode("ascii")
        result.update(len(word).to_bytes(8, "little"))
        result.update(word)
    for item in items:
        word = item["path"].encode()
        raw = checked_file(root, item)
        result.update(len(word).to_bytes(8, "little"))
        result.update(word)
        result.update(len(raw).to_bytes(8, "little"))
        result.update(raw)
    return result.hexdigest()


def main():
    scope = Path(__file__).resolve().parent
    root = scope.parent.parent
    public = json.loads((scope / "PUBLIC_FILES.json").read_text())
    assert public["schema"] == "hepta.global-q32.native-construction.public-projection.v1"
    paths = [item["path"] for item in public["files"]]
    assert len(paths) == len(set(paths))
    for item in public["files"]:
        checked_file(root, item)
    pins = json.loads((scope / "SOURCE_IDENTITIES.json").read_text())
    assert len(pins["inherited"]) == 30 and len(pins["global"]) == 28
    inherited = identity(root, b"hepta.policy-delta-guard-source.v1\0", pins["inherited"])
    assert inherited == pins["inherited_identity"]
    native = identity(root, b"hepta.global-q32.native-owner-source.v1\0", pins["global"], inherited)
    assert native == pins["global_identity"]
    summary = json.loads((scope / "VALIDATION_SUMMARY.json").read_text())
    assert summary["compiled_implementation_sha256"] == native
    assert summary["build"]["focused_test_counts"] == [142, 59, 2]
    assert summary["build"]["commands_completed"] == 8 and summary["build"]["test_retries"] == 0
    assert summary["actual_owner"]["tool_calls"] == 15 and summary["actual_owner"]["rpc_calls"] == 19
    assert summary["actual_owner"]["checks_passed"] == 239
    assert summary["actual_owner"]["baseline_encodes"] == 936
    assert summary["actual_owner"]["candidate_encodes"] == 0
    assert summary["actual_owner"]["native_constructions"] == 3
    assert summary["actual_owner"]["independent_proofs"] == 3
    assert summary["capabilities"]["runtime_native_construction"] is True
    assert summary["capabilities"]["arbitrary_weight_space_global_optimum"] is False
    assert summary["capabilities"]["production_deployment"] is False
    controls = json.loads((scope / "ANONYMOUS_CONTROLS.json").read_text())
    assert controls["checkpoint_used"] is False and controls["private_graph_used"] is False
    names = controls["qualifying_test_names"]
    assert len(names) == len(set(names)) == 29
    total = len(paths) + 58
    for row in controls["two_step_promise"]["points"]:
        cost = Fraction(row["cost"])
        wait = (Fraction(5, 16) + cost / 4 if cost <= 1
                else Fraction(21, 16) - 3 * cost / 4 if cost <= Fraction(7, 4)
                else Fraction(0))
        submit = min(cost, Fraction(1)) - cost / 2
        assert wait == Fraction(row["wait"]) and submit == Fraction(row["submit"])
        winner = 0 if max(wait, submit) == 0 else 1 if wait >= submit else 4
        assert winner == row["action"]
        total += 3
    left, right = [Fraction(0), Fraction(1)], [Fraction(1), Fraction(0)]
    assert min(left) + min(right) == 0
    assert min(a + b for a, b in zip(left, right)) == 1
    assert Fraction(controls["two_step_promise"]["correct_continuation_value"]) == Fraction(5, 16)
    assert Fraction(controls["two_step_promise"]["unqualified_baseline_fallback_value"]) == Fraction(-1, 4)
    total += 4
    print(json.dumps({"status": "PASS", "public_files": len(paths),
                      "checked_file_bindings_and_anonymous_assertions": total,
                      "compiled_implementation_sha256": native,
                      "model_calls": 0, "rust_calls": 0, "owner_calls": 0,
                      "private_evidence_reverified": False,
                      "new_ci_qualified": False}, sort_keys=True))


if __name__ == "__main__":
    main()
