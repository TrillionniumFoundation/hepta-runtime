#!/usr/bin/env python3
"""Independently reanalyse published decimal records; never load a model.

Input data belong to the cited authors. This analysis uses only the standard
library and does not import, copy, or execute the Scalpel implementation.
"""

import csv
import hashlib
import io
import itertools
import json
import math
import os
from pathlib import Path
import resource
import signal
import sys
import time
from fractions import Fraction as F

INPUT_SHA = "48d2ebc8d9abfbda21d86a38604f907c5b34df66f791e8b83f22ab3c8b255b75"
COMMIT = "19c04564c2de42edf12aab33b10c87553faca448"
EXPECTED = {
    "results.csv": (11413, "1ed911049ed93d3275b1345f6533f61bec7d921b6cd34e0c3fffb58e19fda4f7"),
    "round3_results.csv": (15428, "18aff18de3b316f80dce1baf3c43c851976b4d1b3bdec36bfab25367fa4368aa"),
    "unk_results.csv": (11181, "6ea890ed919917d0c5944d7a8a85b202d899e31552b00e44743d9f283a79988b"),
    "summary.json": (15084, "b5c586c38dec36a1daace6aee43a5e15ade357628f7135eccc1f186078c93eee"),
    "round3_summary.json": (9245, "68dd71caa321f2f8700fbc6120658ac0f3bdbd0a8ce79649fa69da6d6a781713"),
    "unk_summary.json": (2269, "abfe5e703a35a84a8cbbda87aa275754e95ddc97f2c5d157f7b286c242f00456"),
}
TOL = F("0.000000000002")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def rational(x):
    return {"numerator": x.numerator, "denominator": x.denominator, "float": float(x)}


def average(xs):
    return sum(xs, F(0)) / len(xs)


def two_sided_sign(pos, neg):
    n = pos + neg
    return min(F(1), F(2 * sum(math.comb(n, j) for j in range(min(pos, neg) + 1)), 2 ** n))


def describe(keys, xs):
    p, n, z = (sum(x > 0 for x in xs), sum(x < 0 for x in xs), sum(x == 0 for x in xs))
    return {
        "n": len(xs), "mean_pp": rational(average(xs)),
        "minimum_pp": rational(min(xs)), "maximum_pp": rational(max(xs)),
        "positive": p, "negative": n, "zero": z,
        "two_sided_sign_p_exact": rational(two_sided_sign(p, n)),
        "negative_model_ids": [list(k) for k, x in zip(keys, xs) if x < 0],
    }


def parse_csv(content):
    rows = list(csv.DictReader(io.StringIO(content, newline="")))
    require(len(rows) == 50, "expected 50 rows")
    keyed = {(r["arch"], int(r["seed"])): r for r in rows}
    require(len(keyed) == 50, "duplicate model id")
    arches = {k[0] for k in keyed}
    require(len(arches) == 10, "expected 10 architectures")
    require(set(keyed) == {(a, s) for a in arches for s in range(5)}, "unbalanced seed panel")
    return keyed


def close(a, b, label):
    require(abs(F(str(a)) - F(str(b))) <= TOL, "published rounding mismatch: " + label)


def main():
    started = time.monotonic()
    require(len(sys.argv) == 4, "usage: audit.py packet.json output_dir GO_commit")
    require(len(sys.argv[3]) == 40 and all(c in "0123456789abcdef" for c in sys.argv[3]), "full GO commit required")
    allowed = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {allowed[0]})
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (12, 12))
    signal.alarm(20)
    source = Path(__file__).read_bytes()
    inp = Path(sys.argv[1]).read_bytes()
    require(hashlib.sha256(inp).hexdigest() == INPUT_SHA, "input packet identity")
    packet = json.loads(inp)
    require(packet["repository"] == "Adamonia/scalpel-weight-editing-for-patchrnn", "source repository")
    require(packet["commit"] == COMMIT, "source commit")
    require(len(packet["files"]) == 6, "input file count")
    inputs = {}
    source_refs = []
    for item in packet["files"]:
        name, content = item["path"], item["content"]
        require(name in EXPECTED and name not in inputs, "input path/duplicate")
        raw = content.encode("utf-8")
        identity = (len(raw), hashlib.sha256(raw).hexdigest())
        require(identity == EXPECTED[name], "source file identity " + name)
        require(item["bytes"] == identity[0] and item["sha256"] == identity[1], "packet identity " + name)
        require(item["source_path"] == "experiments/retrain_kit/out/" + name, "source path")
        inputs[name] = content
        source_refs.append({k: item[k] for k in ("path", "source_path", "blob", "bytes", "sha256")})
    old = parse_csv(inputs["results.csv"])
    r3 = parse_csv(inputs["round3_results.csv"])
    unk = parse_csv(inputs["unk_results.csv"])
    keys = sorted(old)
    require(set(keys) == set(r3) == set(unk), "paired model ids differ")
    arch_meta = {}
    cross_checks = 0
    max_delta_rounding_error = F(0)
    for k in keys:
        o, r, u = old[k], r3[k], unk[k]
        meta = (int(o["heads"]), int(o["layers"]))
        require(meta == (int(u["heads"]), int(u["layers"])), "architecture metadata mismatch")
        require(k[0] not in arch_meta or arch_meta[k[0]] == meta, "architecture changes by seed")
        arch_meta[k[0]] = meta
        for a, b in [(o["f1"], r["f1_E0"]), (o["f1"], u["f1_base"]), (r["f1_E1"], u["f1_zero"]), (r["f1_R"], u["f1_round3"]), (r["f1_E1"], r["f1_E1_raw"]), (r["f1_R"], r["f1_R_raw"])]:
            require(F(a) == F(b), "cross-table exact decimal mismatch " + str(k))
            cross_checks += 1
        require(int(r["n_test"]) == 7608, "test row count")
        require(int(r["n_rows_changed_E1"]) == int(r["n_untrained"]), "E1 count identity")
        differences = [
            (o, "gain_f1", "zero_f1", "f1"),
            (r, "d_f1_R_vs_E0", "f1_R", "f1_E0"),
            (r, "d_f1_R_vs_E1", "f1_R", "f1_E1"),
            (r, "d_f1_E1_vs_E0", "f1_E1", "f1_E0"),
            (u, "d_unk_vs_zero", "f1_unk", "f1_zero"),
            (u, "d_unk_vs_base", "f1_unk", "f1_base"),
            (u, "d_unk_vs_round3", "f1_unk", "f1_round3"),
        ]
        for table, d, a, b in differences:
            err = abs(F(table[d]) - (F(table[a]) - F(table[b])))
            max_delta_rounding_error = max(max_delta_rounding_error, err)
            require(err <= TOL, "stored difference rounding error")
    require(set(arch_meta.values()) == {(h, l) for h in (1, 2, 4, 8, 16) for l in (1, 2)}, "complete head/layer factorial required")
    vectors = {
        "original_zero_minus_base": [F(old[k]["zero_f1"]) - F(old[k]["f1"]) for k in keys],
        "round3_zero_minus_base": [F(r3[k]["f1_E1"]) - F(r3[k]["f1_E0"]) for k in keys],
        "round3_recipe_minus_base": [F(r3[k]["f1_R"]) - F(r3[k]["f1_E0"]) for k in keys],
        "round3_recipe_minus_matched_zero": [F(r3[k]["f1_R"]) - F(r3[k]["f1_E1"]) for k in keys],
        "unk_minus_base": [F(unk[k]["f1_unk"]) - F(unk[k]["f1_base"]) for k in keys],
        "unk_minus_matched_zero": [F(unk[k]["f1_unk"]) - F(unk[k]["f1_zero"]) for k in keys],
        "unk_minus_round3_recipe": [F(unk[k]["f1_unk"]) - F(unk[k]["f1_round3"]) for k in keys],
        "round3_zero_minus_original_zero": [F(r3[k]["f1_E1"]) - F(old[k]["zero_f1"]) for k in keys],
    }
    comparisons = {name: describe(keys, xs) for name, xs in vectors.items()}
    means = {name: rational(average([F(unk[k][name]) for k in keys])) for name in ("f1_base", "f1_zero", "f1_round3", "f1_unk")}
    # The complete balanced 2 x 5 design makes the head and layer regressors
    # orthogonal. Compute the head slope directly; enumerate all 5!^2 block
    # permutations, using exact fractions of the published decimal numbers.
    gain_by_model = dict(zip(keys, vectors["original_zero_minus_base"]))
    arch_gain = {a: average([gain_by_model[(a, s)] for s in range(5)]) for a in arch_meta}
    cells = {arch_meta[a]: arch_gain[a] for a in arch_meta}
    centered = (-2, -1, 0, 1, 2)
    by_layer = [[cells[(h, l)] for h in (1, 2, 4, 8, 16)] for l in (1, 2)]
    contributions = [[sum((c * y for c, y in zip(centered, perm)), F(0)) for perm in itertools.permutations(row)] for row in by_layer]
    observed = sum((sum((c * y for c, y in zip(centered, row)), F(0)) for row in by_layer), F(0))
    enumerated = [abs(a + b) for a in contributions[0] for b in contributions[1]]
    n_extreme = sum(x >= abs(observed) for x in enumerated)
    author_tolerance_extreme = sum(x >= abs(observed) - 20 * F("0.000000000001") for x in enumerated)
    exact_p = F(n_extreme, 14400)
    author_tolerance_p = F(author_tolerance_extreme, 14400)
    layer_differences = [cells[(h, 2)] - cells[(h, 1)] for h in (1, 2, 4, 8, 16)]
    trend = {
        "slope_pp_per_log2_heads": rational(observed / 20),
        "layer2_minus_layer1_mean_pp": rational(average(layer_differences)),
        "blocked_permutations": 14400, "exact_extreme_count": n_extreme,
        "p_two_sided_no_tolerance": rational(exact_p),
        "author_slope_comparison_tolerance": "1e-12 pp per log2 heads",
        "author_tolerance_extreme_count": author_tolerance_extreme,
        "p_two_sided_author_tolerance": rational(author_tolerance_p),
        "layer_effect_two_sided_sign_p": rational(two_sided_sign(sum(x > 0 for x in layer_differences), sum(x < 0 for x in layer_differences))),
        "slope_source": "Recomputed zero_f1 - f1, exact decimal fractions; no imported regression implementation.",
        "exchangeability_limitation": "10 architecture cells; shared data and deliberately chosen architectures do not establish population exchangeability or causal effects of head count.",
    }
    summaries = {n: json.loads(inputs[n]) for n in ("summary.json", "round3_summary.json", "unk_summary.json")}
    author_unk = summaries["unk_summary.json"]
    author_r3 = summaries["round3_summary.json"]
    require(author_unk["complete"] is True and author_unk["n_pairs"] == 50, "author panel status")
    require(author_r3["recipe"] == {"edit": "E3", "k": 3, "recenter": False}, "recipe identity")
    for name, result in means.items():
        close(result["float"], author_unk["mean_f1"][name], name)
    for own, author in [
        ("unk_minus_matched_zero", author_unk["primary_unk_minus_zero"]),
        ("unk_minus_base", author_unk["secondary"]["unk_minus_base"]),
        ("unk_minus_round3_recipe", author_unk["secondary"]["unk_minus_round3"]),
    ]:
        result = comparisons[own]
        close(result["mean_pp"]["float"], author["mean"], own)
        require((result["positive"], result["negative"], result["zero"]) == (author["n_positive"], author["n_negative"], author["n_zero"]), "author sign counts")
        close(result["two_sided_sign_p_exact"]["float"], author["p_sign_two_sided"], own + " sign p")
    for own, author_key in [("round3_recipe_minus_base", "recipe_vs_E0_f1"), ("round3_recipe_minus_matched_zero", "recipe_vs_E1_f1"), ("round3_zero_minus_base", "E1_vs_E0_f1")]:
        author = author_r3["groups"]["overall"][author_key]
        close(comparisons[own]["mean_pp"]["float"], author["mean"], own)
        require(comparisons[own]["positive"] == author["n_runs_improved"], "author R3 positive count")
    author_trend = summaries["summary.json"]["trend"]["gain_f1"]
    close(observed / 20, author_trend["heads_slope_arch_level"]["slope_per_log2_heads_mean_of_strata"], "head slope")
    close(author_tolerance_p, author_trend["heads_slope_arch_level"]["p_perm_two_sided"], "permutation p at author's tolerance")
    close(average(layer_differences), author_trend["layer_effect_arch_level"]["mean_diff"], "layer difference")
    counts = [{"model_id": list(k), "original": int(old[k]["n_untrained"]), "round3": int(r3[k]["n_untrained"]), "difference": int(old[k]["n_untrained"]) - int(r3[k]["n_untrained"])} for k in keys]
    changed = [r for r in counts if r["difference"] != 0]
    result = {
        "schema": "wsp-scalpel-published-number-audit-v1", "status": "PASS_PUBLISHED_RECORD_REANALYSIS_ONLY",
        "source_repository": packet["repository"], "source_commit": COMMIT,
        "source_refs": source_refs, "source_code_sha256": hashlib.sha256(source).hexdigest(),
        "input_packet_sha256": INPUT_SHA, "execution_GO_commit": sys.argv[3],
        "panel": {"models": 50, "architectures": 10, "seeds_per_architecture": 5, "exact_cross_table_metric_equalities": cross_checks},
        "max_stored_difference_rounding_error_pp": rational(max_delta_rounding_error),
        "paired_comparisons": comparisons, "matched_panel_mean_f1_percent": means, "original_zero_head_trend": trend,
        "source_definition_discrepancy": {
            "rows_with_untrained_count_difference": len(changed),
            "distinct_count_triples": sorted({(r["original"], r["round3"], r["difference"]) for r in counts}),
            "original_zero_recenter": "Per-evaluation median margin-change subtraction in analyse_seeds.py.",
            "round3_zero_recenter": False,
            "untrained_count_cause": "UNRESOLVED: margin recentering cannot alter token set size; raw bundles and run logs are absent from the repository.",
            "equating_original_zero_and_round3_zero_allowed": False,
        },
        "author_reported_bootstrap_not_recomputed": {
            "unk_minus_round3_recipe_ci95_pp": author_unk["secondary"]["unk_minus_round3"]["ci95_bootstrap"],
            "unk_minus_matched_zero_ci95_pp": author_unk["primary_unk_minus_zero"]["ci95_bootstrap"],
            "equivalence_test": "NONE. A CI containing zero does not demonstrate equivalence; no prespecified equivalence margin is available here.",
        },
        "actual_work": {"csv_rows": 150, "source_file_hashes": 6, "exact_blocked_permutations": 14400, "model_loads": 0, "forwards": 0, "training_steps": 0, "LLM_calls": 0, "bootstrap_repetitions": 0, "provider_jobs": 0},
        "limits": {"cpu_affinity": sorted(os.sched_getaffinity(0)), "address_space_bytes": 256 * 1024 * 1024, "cpu_seconds_cap": 12, "wall_seconds_cap": 20},
        "scope_limitations": [
            "These are authors' published aggregate measurements, not a new checkpoint or session reproduction.",
            "Exact arithmetic means exact for serialized decimal records, not exact original confusion matrices or logits.",
            "50 models share one data set and form a selected architecture panel, not 50 independent tasks.",
            "No claim of equality, generic superiority to training, global NDU optimum, or Hepta deployment gain.",
            "No data or code from the noncommercial Scalpel implementation are embedded into Hepta production code.",
        ],
        "elapsed_seconds": time.monotonic() - started,
    }
    out = Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=False)
    raw = (json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
    (out / "RESULT.json").write_bytes(raw)
    receipt = {"status": result["status"], "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "elapsed_seconds": result["elapsed_seconds"], "native_model_training_provider_calls": 0, "permutations": 14400}
    (out / "COMPLETE.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
