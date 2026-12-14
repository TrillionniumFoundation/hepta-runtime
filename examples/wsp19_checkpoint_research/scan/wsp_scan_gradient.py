"""Frozen small-budget same-support gradient comparisons; explicitly a new study.

Run after wsp_scan_ablation.py has written its plan. This code does not select
any hyperparameter or checkpoint using evaluation results.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import platform
import resource
import sys
import time
from pathlib import Path

for _var in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[_var] = "4"

from wsp_scan_ablation import ROOT, OUT, TENSORS, load_models, dump, describe, score
import numpy as np
import torch
import torch.nn.functional as F

from weightcode.common.identity import params_sha256
from weightcode.data import scan as S
from weightcode.examples.scan import test_rows
from weightcode.models import transformer as T

GOUT = ROOT / "out/scan_gradients"


def main():
    start = time.perf_counter()
    plan_bytes = (OUT / "plan.json").read_bytes()
    plan_sha = hashlib.sha256(plan_bytes).hexdigest()
    assert plan_sha == (OUT / "plan.sha256").read_text().strip()
    plan = json.loads(plan_bytes)
    cfg = plan["gradient_experiment"]
    assert cfg["steps"] == 100 and cfg["learning_rate"] == 0.01 and cfg["seed"] == 0
    GOUT.mkdir(parents=True, exist_ok=False)
    torch.set_num_threads(4)
    torch.set_num_interop_threads(1)
    torch.use_deterministic_algorithms(True)
    torch.manual_seed(cfg["seed"])
    inst, published = load_models()
    base = inst.params
    masks = {name: base[name] != published[name] for name in TENSORS}
    assert sum(int(mask.sum()) for mask in masks.values()) == 257
    evidence = inst.evidence
    x65 = np.concatenate([evidence["x_prim"], evidence["x_old"]])
    y65 = np.concatenate([evidence["y_prim"], evidence["y_old"]])
    assert x65.shape[0] == 65
    built = S.build_condition_splits(ROOT / "out/scan/downloads/scan", "addprim_jump")
    extra = built.private["V_check"]
    take = np.random.default_rng(cfg["seed"]).permutation(len(extra["x"]))[:128]
    fits = {
        "evidence_only": {"x": x65, "y": y65},
        "rule_augmented": {"x": np.concatenate([x65, extra["x"][take]]),
                           "y": np.concatenate([y65, extra["y"][take]])},
    }
    sealed_rows = {row.tobytes() for row in built.sealed["x"]}
    for label, arrays in fits.items():
        assert not any(row.tobytes() in sealed_rows for row in arrays["x"]), label
        np.savez_compressed(GOUT / (label + "_fit.npz"), **arrays)
    prerecord = {
        "plan_sha256": plan_sha, "started_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "training_data_sha256": {label: params_sha256(arrays) for label, arrays in fits.items()},
        "training_counts": {label: len(arrays["x"]) for label, arrays in fits.items()},
        "extra_V_check_indices": take.tolist(), "extra_command_ids": extra["idx"][take].tolist(),
        "sealed_row_overlap": 0, "support_size": 257,
        "label": "new small-budget diagnostic, not an official paper baseline",
        "config": cfg,
    }
    dump(GOUT / "training_manifest.json", prerecord)
    candidates, trained = {}, []
    for label, arrays in fits.items():
        t0 = time.perf_counter()
        torch.manual_seed(cfg["seed"])
        model = T.build_seq_model(T.config_from_params(base, n_heads=4, pad_id=0))
        T.load_seq_params(model, base)
        model.eval()
        x = torch.from_numpy(np.ascontiguousarray(arrays["x"], dtype=np.int64))
        y = torch.from_numpy(np.ascontiguousarray(arrays["y"], dtype=np.int64))
        with torch.no_grad():
            torch_logits = model(torch.from_numpy(np.ascontiguousarray(x65, dtype=np.int64))).numpy()
        ref_logits = inst.forward(base, x65)
        diff = float(np.max(np.abs(torch_logits.astype(np.float64) - ref_logits.astype(np.float64))))
        # Same relative float32 criterion as official weightcode.models.export.PARITY_TOL.
        tolerance = 1e-4 * max(1.0, float(np.max(np.abs(ref_logits))))
        assert diff <= tolerance, (diff, tolerance)
        parity = {"max_abs_diff": diff, "allowed_max_abs_diff": tolerance,
                  "prediction_match": bool(np.array_equal(torch_logits.argmax(-1), ref_logits.argmax(-1))),
                  "source": "weightcode/models/export.py PARITY_TOL=1e-4, scaled to max(1,max_abs_logit)",
                  "rows": 65}
        named = dict(model.named_parameters())
        mask_torch = {name: torch.from_numpy(mask.copy()) for name, mask in masks.items()}
        base_torch = {name: torch.from_numpy(base[name].copy()) for name in TENSORS}
        for name, parameter in named.items():
            parameter.requires_grad_(name in TENSORS)
        optimizer = torch.optim.Adam([named[name] for name in TENSORS], lr=cfg["learning_rate"],
                                     betas=tuple(cfg["betas"]), eps=cfg["eps"], weight_decay=0.0, foreach=False)
        trajectory = []
        for step in range(1, cfg["steps"] + 1):
            optimizer.zero_grad(set_to_none=True)
            logits = model(x)
            loss = F.cross_entropy(logits.reshape(-1, logits.shape[-1]), y.reshape(-1), ignore_index=-1)
            assert bool(torch.isfinite(loss))
            loss.backward()
            for name in TENSORS:
                assert named[name].grad is not None
                named[name].grad.mul_(mask_torch[name])
            optimizer.step()
            with torch.no_grad():
                for name in TENSORS:
                    named[name][~mask_torch[name]] = base_torch[name][~mask_torch[name]]
            trajectory.append({"step": step, "pre_update_loss": float(loss.detach())})
            if step % 20 == 0:
                print(json.dumps({"training_arm": label, **trajectory[-1]}), flush=True)
        with torch.no_grad():
            final_logits = model(x)
            final_loss = F.cross_entropy(final_logits.reshape(-1, final_logits.shape[-1]), y.reshape(-1), ignore_index=-1)
            pred = final_logits.argmax(-1)
            fit_em = float(torch.all((pred == y) | (y == -1), dim=1).float().mean())
        child = T.export_seq_params(model)
        for name in base:
            mask = masks.get(name, np.zeros(base[name].shape, dtype=bool))
            assert np.array_equal(child[name][~mask], base[name][~mask]), name
        candidates[label] = child
        np.savez_compressed(GOUT / (label + "_edited_tensors.npz"), **{name: child[name] for name in TENSORS})
        training_record = {"arm": label, "parity": parity, "fit_n": len(arrays["x"]),
                           "fit_exact_match": fit_em, "fit_loss": float(final_loss), "trajectory": trajectory,
                           "training_wall_seconds": time.perf_counter() - t0, **describe(base, child)}
        trained.append(training_record)
        dump(GOUT / (label + "_training.json"), training_record)
        print(json.dumps({key: value for key, value in training_record.items() if key != "trajectory"}), flush=True)
    # Only now read evaluation labels and score the fixed final models.
    new, old = test_rows(ROOT / "out/scan/downloads/scan", inst.private)
    parts, base_readouts, per_case = {"new": new, "old": old}, {}, {}
    base_metrics, arrays = score(inst, base, parts, base_readouts)
    per_case.update({"base__" + key: value for key, value in arrays.items()})
    for row in trained:
        t0 = time.perf_counter()
        label = row["arm"]
        row["metrics"], arrays = score(inst, candidates[label], parts, base_readouts)
        row["evaluation_wall_seconds"] = time.perf_counter() - t0
        per_case.update({label + "__" + key: value for key, value in arrays.items()})
        dump(GOUT / "results.partial.json", {"plan_sha256": plan_sha, "base_metrics": base_metrics, "arms": trained})
        print(json.dumps({"arm": label, "metrics": row["metrics"], "evaluation_wall_seconds": row["evaluation_wall_seconds"]}), flush=True)
    assert params_sha256(base) == inst.params_sha256
    np.savez_compressed(GOUT / "per_case.npz", **per_case)
    usage = resource.getrusage(resource.RUSAGE_SELF)
    cost = {"wall_seconds": time.perf_counter() - start, "user_cpu_seconds": usage.ru_utime,
            "system_cpu_seconds": usage.ru_stime, "max_rss_kib": usage.ru_maxrss,
            "python": platform.python_version(), "numpy": np.__version__, "torch": torch.__version__,
            "device": "CPU", "threads": 4, "editor_api_calls": 0}
    dump(GOUT / "result.json", {"plan_sha256": plan_sha, "base_metrics": base_metrics, "arms": trained, "cost": cost,
        "limitations": ["Single checkpoint and fixed hyperparameters; no superiority-to-best-training conclusion",
                        "Support inherited from known published edit, not independently located",
                        "Rule-augmented arm has 128 additional explicit composed-jump labels; not exposure-matched",
                        "Evidence-only arm lacks composed-jump labels; semantic rule exploitation differs from the program",
                        "Training and evaluation costs exclude the original base training and original LLM program discovery"]})
    print(json.dumps({"done": True, "cost": cost}), flush=True)


if __name__ == "__main__":
    main()
