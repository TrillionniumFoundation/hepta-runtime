"""Pinned upstream primitive reproduction and controlled numerical stress tests.

This is not a HeptaTrader checkpoint experiment or a reproduction of the paper's
LLM/WeightBench headline score. The subject is the unchanged upstream NumPy code.
All model evaluations in this harness are logged; the editor is allowed recorded
states. The Adam arm optimizes the same frozen-gate quadratic, not an end-to-end
training run. No production artifact is modified.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import platform
import sys
import time

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "upstream" / "src"))
import numpy as np
import scipy
from scipy.special import expit
import wsp_toolkit as wsp

PROTOCOL = {
    "seed_count": 24,
    "seed_start": 1729,
    "input_dim": 16,
    "hidden_dim": 32,
    "target_magnitude": 0.5,
    "retention_mse_max": 0.01,
    "background_weight": 2.5,
    "selection_checks_per_arm": 8,
    "upstream_alphas": [0, .03, .06, .12, .25, .5, 1, 2],
    "closed_form_ridges": [0, 1e-6, 1e-5, 1e-4, 1e-3, 1e-2, .1, 1],
    "adam_grid": [[r, lr] for r in [1e-4, 1e-2] for lr in [.005, .02, .08, .2]],
    "adam_steps": [256, 2048],
    "train_n_positive_negative_background": [16, 32, 32],
    "validation_n_positive_background": [64, 64],
    "test_n_positive_background": [256, 256],
    "ood_positive_shift": .5,
    "split_rule": "Independent seeded draws; no test or OOD values used by the editor or selector.",
    "interpretation": "Controlled SwiGLU primitive experiment; no inference about real model quality or cost savings.",
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_sources() -> list[dict]:
    manifest = json.loads((ROOT / "source_manifest.json").read_text())
    entries = [(ROOT / "upstream" / e["path"], e["blob_sha"])
               for e in manifest["upstream"]["files"]]
    entries.append((ROOT / "weightbench" / manifest["guard"]["path"],
                    manifest["guard"]["blob_sha"]))
    result = []
    for path, expected in entries:
        payload = path.read_bytes()
        actual = hashlib.sha1(b"blob " + str(len(payload)).encode() + b"\0" + payload).hexdigest()
        if actual != expected:
            raise ValueError(f"Upstream bytes changed: {path} {actual} != {expected}")
        result.append({"path": str(path.relative_to(ROOT)), "git_blob_sha1": actual,
                       "sha256": sha256(path), "bytes": len(payload)})
    return result


def states(rng, n, positive, positive_shift=2.0):
    x = rng.normal(0, .6, (n, PROTOCOL["input_dim"]))
    x[:, 0] = 1.0
    x[:, 1] += positive_shift if positive else -1.0
    return x


def swiglu(x, wg, wu, wd):
    g = x @ wg.T
    return ((g * expit(g)) * (x @ wu.T)) @ wd.T


def exact_design(x, wg, wd, v):
    g = x @ wg.T
    s = g * expit(g)
    return wd[None, :, :] * s[:, None, :] * (x @ v)[:, None, None]


def metrics(ap, ab, u, target):
    ep = np.einsum("ndm,m->nd", ap, u) - target
    eb = np.einsum("ndm,m->nd", ab, u)
    pmse = float(np.mean(np.sum(ep * ep, axis=1)))
    bmse = float(np.mean(np.sum(eb * eb, axis=1)))
    return {"positive_mse": pmse, "background_drift_mse": bmse,
            "objective": pmse + PROTOCOL["background_weight"] * bmse}


def adam_quadratic(H, b, ridge, lr, steps):
    u = np.zeros_like(b)
    m = np.zeros_like(b)
    v = np.zeros_like(b)
    for step in range(1, steps + 1):
        g = 2 * (H @ u - b + ridge * u)
        m = .9 * m + .1 * g
        v = .999 * v + .001 * g * g
        u -= lr * (m / (1 - .9 ** step)) / (np.sqrt(v / (1 - .999 ** step)) + 1e-8)
    return u


def select(candidates, ap, ab, target):
    checked = []
    for spec, u in candidates:
        met = metrics(ap, ab, u, target)
        checked.append({"spec": spec, "metrics": met,
                        "retention_pass": met["background_drift_mse"] <= PROTOCOL["retention_mse_max"]})
    admissible = [i for i, r in enumerate(checked)
                  if r["retention_pass"] and r["metrics"]["objective"] < .25]
    if not admissible:
        return np.zeros_like(candidates[0][1]), {"selected": None, "checks": checked, "kept_baseline": True}
    index = min(admissible, key=lambda i: checked[i]["metrics"]["objective"])
    return candidates[index][1], {"selected": index, "checks": checked, "kept_baseline": False}


def seed_run(seed):
    rng = np.random.default_rng(seed)
    d, m = PROTOCOL["input_dim"], PROTOCOL["hidden_dim"]
    wg = rng.normal(0, .3, (m, d))
    wu = rng.normal(0, .2, (m, d))
    wd = rng.normal(0, .2, (d, m))
    target = rng.normal(size=d)
    target /= np.linalg.norm(target)
    target *= PROTOCOL["target_magnitude"]
    hp = states(rng, 16, True)
    hn = states(rng, 32, False)
    hb = states(rng, 32, False)
    vp, vb = states(rng, 64, True), states(rng, 64, False)
    tp, tb = states(rng, 256, True), states(rng, 256, False)
    op = states(rng, 256, True, PROTOCOL["ood_positive_shift"])
    args = dict(h_pos=hp, h_neg=hn, h_bg=hb, w_gate=wg, w_up=wu,
                w_down=wd, target_dir=target, target_norm=1.0)
    started = time.perf_counter()
    upstream = wsp.residual_rank1_edit(alpha=1.0, **args)
    no_protect = wsp.residual_rank1_edit(alpha=1.0, bg_protect_strength=0.0, **args)
    upstream_seconds = time.perf_counter() - started
    key = upstream["v"].astype(np.float64)
    assert np.array_equal(upstream["v"], no_protect["v"])
    ap = exact_design(hp, wg, wd, key)
    ab = exact_design(np.concatenate([hn, hb]), wg, wd, key)
    avp, avb = exact_design(vp, wg, wd, key), exact_design(vb, wg, wd, key)
    atp, atb = exact_design(tp, wg, wd, key), exact_design(tb, wg, wd, key)
    aop = exact_design(op, wg, wd, key)
    H = (np.einsum("ndm,ndk->mk", ap, ap) / len(hp)
         + PROTOCOL["background_weight"] * np.einsum("ndm,ndk->mk", ab, ab) / len(ab))
    b = np.einsum("ndm,d->m", ap, target) / len(hp)
    test_u = upstream["u"].astype(np.float64)
    dx = swiglu(tp, wg, wu + np.outer(test_u, key), wd) - swiglu(tp, wg, wu, wd)
    predicted = np.einsum("ndm,m->nd", atp, test_u)
    exactness = float(np.max(np.abs(dx - predicted)))
    if exactness > 1e-10:
        raise AssertionError("Exact frozen-gate design did not match explicit forward differences")
    methods = {}
    saved = dict(w_gate=wg, w_up=wu, w_down=wd, target=target, hp=hp, hn=hn,
                 hb=hb, vp=vp, vb=vb, tp=tp, tb=tb, op=op, fixed_key=key, H=H, b=b)
    arms = {
        "upstream_rank1": [(a, a * upstream["u"].astype(np.float64)) for a in PROTOCOL["upstream_alphas"]],
        "upstream_without_bg_protection": [(a, a * no_protect["u"].astype(np.float64)) for a in PROTOCOL["upstream_alphas"]],
    }
    times = {"upstream_rank1": upstream_seconds / 2,
             "upstream_without_bg_protection": upstream_seconds / 2}
    started = time.perf_counter()
    arms["exact_frozen_gate_ridge"] = [(r, np.linalg.solve(H + (r + 1e-12) * np.eye(m), b))
                                       for r in PROTOCOL["closed_form_ridges"]]
    times["exact_frozen_gate_ridge"] = time.perf_counter() - started
    for steps in PROTOCOL["adam_steps"]:
        started = time.perf_counter()
        name = f"adam_same_quadratic_{steps}"
        arms[name] = [(dict(ridge=r, learning_rate=lr), adam_quadratic(H, b, r, lr, steps))
                      for r, lr in PROTOCOL["adam_grid"]]
        times[name] = time.perf_counter() - started
    for name, candidates in arms.items():
        u, selection = select(candidates, avp, avb, target)
        methods[name] = {"selection": selection, "test": metrics(atp, atb, u, target),
                         "ood": metrics(aop, atb, u, target), "optimizer_wall_seconds": times[name],
                         "u_l2": float(np.linalg.norm(u)), "delta_l2": float(np.linalg.norm(np.outer(u, key)))}
        saved[name + "_selected_u"] = u
    np.savez_compressed(ROOT / "raw_inputs" / f"seed_{seed}.npz", **saved)
    return {"seed": seed, "exact_forward_delta_max_error": exactness,
            "baseline": {"positive_mse": .25, "background_drift_mse": 0, "objective": .25},
            "methods": methods}


def nullspace_stress():
    # Full-rank background: taking the smallest 35% eigenvectors does not create
    # a true nullspace. The unchanged upstream function is intentionally invoked.
    kb = np.diag([.1, .2, .4, .5, .8, 1, 1.2, 1.5])
    ke = np.array([[1., 0, 0, 0, 0, 0, 0, 0]])
    vd = np.array([[1., -.5]])
    out = wsp.nullspace_linear_patch(ke, vd, kb, null_frac=.35, ridge=.01)
    dw = out["delta_w"].astype(np.float64)
    exact_bg = kb @ dw.T
    np.savez_compressed(ROOT / "raw_inputs" / "nullspace_full_rank.npz",
                        k_bg=kb, k_edit=ke, v_delta=vd, delta=dw)
    return {"background_rank": int(np.linalg.matrix_rank(kb)),
            "input_dim": kb.shape[1], "true_nullity": 0,
            "upstream_diagnostics": out["diagnostics"],
            "background_drift_frobenius": float(np.linalg.norm(exact_bg)),
            "max_abs_background_change": float(np.max(np.abs(exact_bg))),
            "conclusion": "The default low-eigenvalue projector is not an exact preservation guarantee."}


def summarize(rows):
    summary = {}
    for name in rows[0]["methods"]:
        metrics_by_seed = [r["methods"][name] for r in rows]
        entry = {}
        for split in ["test", "ood"]:
            vals = np.array([r[split]["objective"] for r in metrics_by_seed])
            bg = np.array([r[split]["background_drift_mse"] for r in metrics_by_seed])
            mean = float(vals.mean())
            sem = float(vals.std(ddof=1) / math.sqrt(len(vals)))
            entry[split] = {"objective_mean": mean, "objective_se": sem,
                            "background_mse_mean": float(bg.mean()),
                            "background_retention_failures": int(np.sum(bg > .01)),
                            "improvement_vs_baseline_percent": 100 * (.25 - mean) / .25}
        entry["retained_edit_count"] = sum(not r["selection"]["kept_baseline"] for r in metrics_by_seed)
        entry["optimizer_seconds_mean"] = float(np.mean([r["optimizer_wall_seconds"] for r in metrics_by_seed]))
        summary[name] = entry
    paired = {}
    exact = np.array([r["methods"]["exact_frozen_gate_ridge"]["test"]["objective"] for r in rows])
    for name in rows[0]["methods"]:
        vals = np.array([r["methods"][name]["test"]["objective"] for r in rows])
        diff = vals - exact
        paired[name] = {"objective_minus_exact_mean": float(diff.mean()),
                        "paired_se": float(diff.std(ddof=1) / math.sqrt(len(diff))),
                        "exact_lower_count": int(np.sum(diff > 1e-10))}
    return {"arms": summary, "paired_vs_exact": paired}


def main():
    os.makedirs(ROOT / "raw_inputs", exist_ok=True)
    (ROOT / "protocol.json").write_text(json.dumps(PROTOCOL, indent=2) + "\n")
    hashes = verify_sources()
    rows = [seed_run(seed) for seed in range(PROTOCOL["seed_start"], PROTOCOL["seed_start"] + PROTOCOL["seed_count"])]
    result = {"protocol": PROTOCOL,
              "environment": {"python": sys.version, "numpy": np.__version__, "scipy": scipy.__version__,
                              "platform": platform.platform(), "blas_threads": os.environ.get("OPENBLAS_NUM_THREADS")},
              "source_verification": hashes, "nullspace_stress": nullspace_stress(),
              "summary": summarize(rows), "rows": rows,
              "limits": ["Synthetic controlled inputs, not a real checkpoint or financial task.",
                         "Upstream original unit/guard tests are a separate result in upstream_test.log.",
                         "Adam receives the exact cached quadratic, not an end-to-end network training loop.",
                         "Primitive construction and evaluation use all the declared recorded states; no zero-data claim.",
                         "Wall times exclude data collection and LLM planning and do not establish practical compute advantage.",
                         "The exact ridge arm is our mathematical adaptation, not an upstream paper result."]}
    (ROOT / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"summary": result["summary"], "nullspace_stress": result["nullspace_stress"],
                      "source_files_verified": len(hashes),
                      "max_exactness_error": max(r["exact_forward_delta_max_error"] for r in rows)}, indent=2))


if __name__ == "__main__":
    main()
