"""Mechanical checks of saved results and candidate support; no new fitting."""
from pathlib import Path
import gzip
import hashlib
import json
import numpy as np

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "fit53_historical" / "value_edit"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def load(path):
    return json.loads(path.read_text())

def head(model):
    return np.c_[np.asarray(model["network"]["w2"]), np.asarray(model["network"]["b2"])]

def main():
    protocol_bytes = (HERE / "PROTOCOL_FROZEN.json").read_bytes()
    protocol = json.loads(protocol_bytes)
    results = load(HERE / "RESULTS.json")
    started = load(HERE / "RUN_STARTED.json")
    fitting = load(HERE / "FITTING.json")
    assert sha(protocol_bytes) == started["protocol_sha256"] == results["protocol_sha256"]
    assert sha((HERE / "run_audit.py").read_bytes()) == started["run_source_sha256"]
    assert sha((HERE / "FITTING.json").read_bytes()) == results["fitting_sha256"]
    assert sha((HERE / "FRESH_SCHEDULES.json").read_bytes()) == results["schedules_sha256"]
    assert not (HERE / "FAILURE.txt").exists()
    for relative, expected in protocol["source_sha256"].items():
        assert sha((SOURCE / relative).read_bytes()) == expected
    rows = [load(path) for path in sorted((HERE / "worlds").glob("*.json"))]
    assert len(rows) == 16 and len({row["world_id"] for row in rows}) == 16
    assert sum(row["full_states"] for row in rows) == 7773
    matched_actions = 0
    conditional_failures = 0
    for split in ("iid", "ood"):
        split_rows = [row for row in rows if row["split"] == split]
        assert len(split_rows) == 8
        aggregate = results["aggregate"][split]
        assert aggregate["full_states"] == sum(row["full_states"] for row in split_rows)
        for law in ("learned", "independent"):
            for name, aggregate_arm in aggregate["laws"][law]["arms"].items():
                saved = [row["results"][law]["arms"][name] for row in split_rows]
                assert abs(aggregate_arm["mean_root_utility"] - np.mean([x["root_utility"] for x in saved])) < 1e-15
                assert aggregate_arm["all_state_negative_count"] == sum(x["all_state_negative_count"] for x in saved)
                conditional_failures += int(not aggregate_arm["all_state_nonregression_pass"])
            for row in split_rows:
                block = row["results"][law]
                assert block["A_recursive_exact_match"]
                base = block["arms"]["A/learned_head"]["root_utility"]
                for entry in block["arms"].values():
                    assert abs(entry["root_delta_from_A"] - (entry["root_utility"] - base)) < 1e-15
                    assert abs(entry["terminal_probability"] - 1) < 2e-11
                    assert entry["root_utility"] <= block["evaluator_law_DP_root_utility"] + 2e-12
                for belief in protocol["factorial"]["beliefs"]:
                    a = block["arms"]["direct_ridge/" + belief]
                    b = block["arms"]["gd_20000/" + belief]
                    assert a["selected_actions_sha256"] == b["selected_actions_sha256"]
                    assert a["all_state_values_sha256"] == b["all_state_values_sha256"]
                    matched_actions += 1
                if law == "learned":
                    assert block["arms"]["own_law_exact_DP"]["all_state_negative_count"] == 0
    direct = fitting["arms"]["direct_ridge"]
    assert direct["objective"] <= min(v["objective"] for v in fitting["arms"].values()) + 1e-15
    assert direct["gradient_residual_linf"] < 1e-14
    base_model = json.loads(gzip.decompress((SOURCE / "inputs/fit_53_A.json.gz").read_bytes()))
    base_head = head(base_model)
    candidates = []
    for name in ("direct_ridge", "gd_2000", "gd_20000"):
        data = gzip.decompress((HERE / "private" / (name + "_checkpoint.json.gz")).read_bytes())
        model = json.loads(data)
        assert sha(data) == fitting["arms"][name]["serialized_checkpoint_sha256"]
        theta = head(model)
        assert np.count_nonzero(theta.view(np.uint64) != base_head.view(np.uint64)) == 147
        assert np.array_equal(theta[3].view(np.uint64), base_head[3].view(np.uint64))
        model["network"]["w2"] = base_model["network"]["w2"]
        model["network"]["b2"] = base_model["network"]["b2"]
        assert model == base_model
        candidates.append(name)
    record = dict(status="PASS", protocol_sha256=sha(protocol_bytes),
                  finite_worlds=16, finite_states=7773,
                  direct_gd20000_action_and_value_hash_comparisons=matched_actions,
                  candidates_verified_only_147_words=candidates,
                  aggregate_scope_cases_failing_nonregression=conditional_failures,
                  limits="Saved-result consistency and support review. Not independent implementation of the entire task or a native-runtime arithmetic test.")
    path = HERE / "MECHANICAL_REVIEW.json"
    with path.open("x") as stream:
        json.dump(record, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps(record))

if __name__ == "__main__":
    main()
