"""Fixed component/random ablations of the released WeightCode SCAN program.

This is a new diagnostic experiment, not a new LLM discovery or a paper baseline.
The full published program and its headline scores were known before this plan.
All arms are reported, with no candidate selection on the evaluation data.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import itertools
import json
import os
import platform
import resource
import subprocess
import sys
import time
from pathlib import Path

for _var in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[_var] = "4"

ROOT = Path(__file__).resolve().parent / "weightcode_scan_reproduction"
sys.path.insert(0, str(ROOT))
import numpy as np

from weightcode.baselines.instance_io import load_instance
from weightcode.common.identity import params_sha256
from weightcode.evalkit.metrics import rows_right, token_accuracy
from weightcode.evalkit.scanskill import seq_predictions
from weightcode.examples.replay import session_limits
from weightcode.examples.scan import CHILD_SHA256, INSTANCE_ID, SESSION_ID, TEST_SHA256, test_rows
from weightcode.patch import apply_patch_file

REPLAY = ROOT / "out/scan/runs/20261214T011755.281585Z/replay"
HF = ROOT / "out/scan/downloads/hf"
TENSORS = ("tok_emb.weight", "head.weight", "head.bias")
OUT = ROOT / "out/scan_ablations"


def dump(path, value):
    Path(path).write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def load_models():
    inst = load_instance(HF / "weights/instances" / INSTANCE_ID)
    child = apply_patch_file(inst.params, REPLAY / "patch/derived_patch.json",
                             session_limits(HF / "records/sessions" / SESSION_ID), inst.params_sha256).child
    assert params_sha256(child) == CHILD_SHA256
    assert tuple(k for k in inst.params if np.any(inst.params[k] != child[k])) == TENSORS
    return inst, child


def describe(base, candidate):
    result = {"params_sha256": params_sha256(candidate), "n_changed": 0, "tensors": {}}
    for name in TENSORS:
        delta = candidate[name].astype(np.float64) - base[name].astype(np.float64)
        n = int(np.count_nonzero(delta))
        result["n_changed"] += n
        result["tensors"][name] = {
            "n_changed": n, "delta_l2": float(np.linalg.norm(delta)),
            "relative_l2": float(np.linalg.norm(delta) / np.linalg.norm(base[name].astype(np.float64))),
        }
    for name in base:
        if name not in TENSORS:
            assert np.array_equal(candidate[name], base[name]), name
    return result


def score(inst, candidate, parts, base_readouts):
    readout, arrays = {}, {}
    for part, data in parts.items():
        pred = seq_predictions(inst.forward, candidate, data["x"], data["y"])
        right = rows_right(data["y"], pred)
        if part not in base_readouts:
            base_readouts[part] = (pred.copy(), right.copy())
        base_pred, base_right = base_readouts[part]
        readout[part] = {
            "n": int(len(right)), "correct": int(right.sum()), "exact_match": float(right.mean()),
            "token_accuracy": token_accuracy(data["y"], pred),
            "fixed": int(np.count_nonzero(~base_right & right)),
            "broken": int(np.count_nonzero(base_right & ~right)),
            "prediction_changed_rows": int(np.count_nonzero(np.any(pred != base_pred, axis=1))),
        }
        arrays[part + "_correct"] = right
        arrays[part + "_prediction"] = pred
    return readout, arrays


def freeze_plan(inst):
    OUT.mkdir(parents=True, exist_ok=False)
    plan = {
        "schema": "wsp.scan.diagnostic.plan.v1", "frozen_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "git_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "base_params_sha256": inst.params_sha256, "published_child_params_sha256": CHILD_SHA256,
        "test_sha256": TEST_SHA256, "component_order": list(TENSORS),
        "component_arms": ["".join(map(str, bits)) for bits in itertools.product((0, 1), repeat=3)],
        "random_control_seeds": [0, 1, 2],
        "random_control": "Gaussian direction on the exact published nonzero support, separately scaled to each published tensor delta L2; no selection",
        "evaluation": "Official reconstructed held-out 2568 new and 1000 old commands, official NumPy forward, every fixed arm reported",
        "gradient_experiment": {
            "status": "New experiment; not a paper-matched baseline",
            "arms": ["evidence_only", "rule_augmented"], "seed": 0,
            "optimizer": "Adam", "learning_rate": 0.01, "betas": [0.9, 0.999], "eps": 1e-8,
            "weight_decay": 0.0, "steps": 100, "batch": "full", "dtype": "float32",
            "support": "exact 257 scalar positions changed by the published program; gradient mask and immutable-outside-support check",
            "loss": "mean cross entropy at all 48 OUT positions including END; ignore target -1",
            "evidence_only_data": "The editor-visible 64 old replay commands and the one jump primitive command",
            "rule_augmented_data": "The same 65 evidence commands plus 128 rule-generated composed-jump commands: default_rng(0).permutation(V_check rows)[:128]",
            "rule_augmented_disclosure": "V_check is deliberately repurposed as training for this separate diagnostic. No V_check/selection-score search; V_select unused. This arm has additional explicit composed-jump labels and is not exposure-matched.",
            "selection": "No search, no early stopping, evaluate only fixed step 100; no tuning from held-out results",
            "comparison_limit": "No universal superiority claim, no matched end-to-end discovery budget, one model and one seed per gradient arm",
        },
        "prior_knowledge": "Published program, mechanism, full-child score and support were known before this new ablation plan. This is not a blind preregistered reproduction of discovery.",
        "resources": {"device": "CPU", "threads": 4, "editor_api_calls": 0},
    }
    dump(OUT / "plan.json", plan)
    digest = hashlib.sha256((OUT / "plan.json").read_bytes()).hexdigest()
    (OUT / "plan.sha256").write_text(digest + "\n")
    return plan, digest


def main():
    start = time.perf_counter()
    inst, child = load_models()
    plan, plan_sha = freeze_plan(inst)
    new, old = test_rows(ROOT / "out/scan/downloads/scan", inst.private)
    parts = {"new": new, "old": old}
    base, result, saved, reads = inst.params, [], {}, {}
    candidates = []
    for bits in itertools.product((0, 1), repeat=3):
        cand = dict(base)
        for name, enabled in zip(TENSORS, bits):
            if enabled:
                cand[name] = child[name]
        candidates.append(("components_" + "".join(map(str, bits)), cand))
    for seed in plan["random_control_seeds"]:
        rng = np.random.default_rng(seed)
        cand = dict(base)
        for name in TENSORS:
            mask = base[name] != child[name]
            delta = child[name].astype(np.float64) - base[name].astype(np.float64)
            vec = rng.normal(size=int(mask.sum()))
            vec *= np.linalg.norm(delta) / np.linalg.norm(vec)
            value = base[name].copy()
            value[mask] = (value[mask].astype(np.float64) + vec).astype(np.float32)
            cand[name] = value
        candidates.append((f"random_support_norm_seed{seed}", cand))
    for label, cand in candidates:
        t0 = time.perf_counter()
        row = {"arm": label, **describe(base, cand)}
        row["metrics"], arrays = score(inst, cand, parts, reads)
        row["wall_seconds"] = time.perf_counter() - t0
        result.append(row)
        saved.update({label + "__" + key: value for key, value in arrays.items()})
        dump(OUT / "results.partial.json", {"plan_sha256": plan_sha, "arms": result})
        print(json.dumps(row), flush=True)
    assert params_sha256(base) == inst.params_sha256
    restored = dict(child)
    for name in TENSORS:
        restored[name] = base[name].copy()
    rollback = {"restored_sha256": params_sha256(restored), "expected_sha256": inst.params_sha256,
                "exact": params_sha256(restored) == inst.params_sha256,
                "method": "Restore original values exactly; do not subtract a floating-point delta"}
    assert rollback["exact"]
    full = next(row for row in result if row["arm"] == "components_111")
    assert full["params_sha256"] == CHILD_SHA256 and full["n_changed"] == 257
    assert full["metrics"]["new"]["correct"] == 2563 and full["metrics"]["old"]["correct"] == 996
    np.savez_compressed(OUT / "per_case.npz", **saved)
    usage = resource.getrusage(resource.RUSAGE_SELF)
    cost = {"wall_seconds": time.perf_counter() - start, "user_cpu_seconds": usage.ru_utime,
            "system_cpu_seconds": usage.ru_stime, "max_rss_kib": usage.ru_maxrss,
            "python": platform.python_version(), "numpy": np.__version__, "device": "CPU", "threads": 4,
            "editor_api_calls": 0}
    dump(OUT / "result.json", {"plan_sha256": plan_sha, "arms": result, "rollback": rollback, "cost": cost,
         "limitations": ["Replay of a published deterministic program, not fresh LLM discovery",
                         "One official SCAN checkpoint, not HeptaTrader", "Three random controls are diagnostic, not a population estimate",
                         "Gradient results are separate and added only after the frozen trajectories finish"]})
    print(json.dumps({"done": True, "rollback": rollback, "cost": cost}), flush=True)


if __name__ == "__main__":
    main()
