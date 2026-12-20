"""Reproduce published WSP primitives and check their acceptance semantics.

This is an upstream numerical/tool-interface verification, not a HeptaTrader
performance experiment. It uses frozen public sources and controlled arrays.
Use --full-upstream-tests to replay the unmodified official SDK/CLI/MCP tests.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
from pathlib import Path
import subprocess
import sys
import time

import numpy as np
import scipy

ROOT = Path(__file__).resolve().parent
COMMIT = "ca2afba7a241038b22952af3921e6131fb4e285f"
REPO = ROOT / f"wsp-toolkit-{COMMIT}"
OUT = ROOT / "results"
sys.path.insert(0, str(REPO / "src"))
import wsp_toolkit as wsp


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def contract_observations():
    np.savez(OUT / "budget_base.npz", W=np.eye(4, dtype=np.float32))
    np.savez(OUT / "budget_exceeding_delta.npz", W=np.eye(4, dtype=np.float32))
    budget = wsp.inspect_delta_patch(
        OUT / "budget_exceeding_delta.npz", OUT / "budget_base.npz",
        max_l0=0.1, max_rank=1)
    identity = np.eye(4, dtype=np.float32)
    patch = wsp.nullspace_linear_patch(
        k_edit=identity[0:1], v_delta=np.array([[1.0]], dtype=np.float32),
        k_bg=identity, null_frac=0.5, ridge=1e-2)
    delta = patch["delta_w"]
    result = {
        "scope": "Controlled numerical contracts, not HeptaTrader performance",
        "upstream_commit": COMMIT, "budget_check": budget,
        "full_rank_background": {
            "background_rank": int(np.linalg.matrix_rank(identity)), "input_dim": 4,
            "exact_protected_nonzero_edit_feasible": False,
            "returned_delta": delta.tolist(), "diagnostics": patch["diagnostics"],
            "background_max_absolute_output_drift": float(np.max(np.abs(identity @ delta.T))),
            "requested_output_delta": 1.0,
            "achieved_edit_delta": float((identity[0:1] @ delta.T)[0, 0]),
        },
        "gradient_updates": 0, "optimizer_steps": 0, "environment_rollouts": 0,
    }
    assert budget["ok"] and not budget["within_l0_budget"] and not budget["within_rank_budget"]
    assert result["full_rank_background"]["background_max_absolute_output_drift"] > 0.9
    return result


def film_folding_verification():
    """Independent NumPy implementation of ICRL Eq. 6, not its experiment."""
    seed = 20261220
    rng = np.random.default_rng(seed)
    rows = []
    max_all = 0.0
    for dtype in (np.float32, np.float64):
        for scale in (0.01, 0.3, 3.0):
            widths = (17, 64, 64, 6)
            weights, biases = [], []
            gains, shifts = [], []
            for d_in, d_out in zip(widths, widths[1:]):
                weights.append(rng.normal(0, scale, (d_out, d_in)).astype(dtype))
                biases.append(rng.normal(0, scale, d_out).astype(dtype))
                gains.append(rng.normal(0, 0.2, d_out).astype(dtype))
                shifts.append(rng.normal(0, 0.2, d_out).astype(dtype))
            x = rng.normal(0, 1, (1024, widths[0])).astype(dtype)
            unfolded = x.copy()
            for i, (w, b, g, beta) in enumerate(zip(weights, biases, gains, shifts)):
                unfolded = (unfolded @ w.T + b) * (1 + g) + beta
                if i < 2:
                    unfolded = np.tanh(unfolded)
            folded = x.copy()
            for i, (w, b, g, beta) in enumerate(zip(weights, biases, gains, shifts)):
                wf = (1 + g[:, None]) * w
                bf = (1 + g) * b + beta
                folded = folded @ wf.T + bf
                if i < 2:
                    folded = np.tanh(folded)
            abs_error = float(np.max(np.abs(unfolded - folded)))
            scale_out = float(max(np.max(np.abs(unfolded)), 1.0))
            bound = 2e-5 * scale_out if dtype is np.float32 else 1e-12 * scale_out
            assert abs_error <= bound
            rows.append({"dtype": np.dtype(dtype).name, "weight_scale": scale,
                         "probes": len(x), "max_abs_error": abs_error,
                         "relative_to_max_output": abs_error / scale_out,
                         "acceptance_abs_tolerance": bound})
            max_all = max(max_all, abs_error)
    return {
        "source": "https://arxiv.org/html/2612.24990v1 (Equation 6)",
        "scope": "Only the FiLM algebraic folding identity on synthetic arrays",
        "official_code_used": False,
        "official_benchmark_reproduced": False,
        "seed": seed, "rows": rows,
        "max_abs_error_all": max_all,
        "gradient_updates": 0, "optimizer_steps": 0,
        "environment_rollouts": 0,
        "condition": "Context gains and shifts must stay fixed for the compiled interval; regenerate at a refresh or reset boundary.",
    }


def run_upstream_tests():
    env = os.environ.copy()
    env.update({"WEIGHTBENCH_DIR": str(ROOT / "weightbench"),
                "OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1",
                "PYTHONUNBUFFERED": "1"})
    begin = time.perf_counter()
    command = [sys.executable, "tests/test_wsp_toolkit_guard.py"]
    result = subprocess.run(command, cwd=REPO, env=env, capture_output=True,
                            text=True, timeout=240)
    (OUT / "upstream_tests.stdout.log").write_text(result.stdout)
    (OUT / "upstream_tests.stderr.log").write_text(result.stderr)
    receipt = {"command": command, "cwd": str(REPO), "exit_code": result.returncode,
               "elapsed_seconds": time.perf_counter() - begin,
               "all_passed": result.returncode == 0 and "ALL WSP-STDLIB SDK, CLI & MCP GUARD TESTS PASSED!" in result.stdout,
               "stdout_sha256": sha(OUT / "upstream_tests.stdout.log"),
               "stderr_sha256": sha(OUT / "upstream_tests.stderr.log"),
               "test_source_sha256": sha(REPO / "tests/test_wsp_toolkit_guard.py"),
               "guard_source_sha256": sha(ROOT / "weightbench/weightbench/harness/agent_guard.py")}
    assert receipt["all_passed"], result.stdout + result.stderr
    return receipt


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--full-upstream-tests", action="store_true")
    args = parser.parse_args()
    OUT.mkdir(exist_ok=True)
    result = {"source_commit": COMMIT,
              "environment": {"python": sys.version, "platform": platform.platform(),
                              "numpy": np.__version__, "scipy": scipy.__version__},
              "contract_observations": contract_observations(),
              "film_folding": film_folding_verification()}
    if args.full_upstream_tests:
        result["upstream_tests"] = run_upstream_tests()
    (OUT / "reproduction_receipt.json").write_text(json.dumps(result, indent=2))
    (OUT / "toolkit_contract_observations.json").write_text(json.dumps(result["contract_observations"], indent=2))
    (OUT / "icrl_film_folding.json").write_text(json.dumps(result["film_folding"], indent=2))
    print(json.dumps({"saved":str(OUT / "reproduction_receipt.json"),
                      "upstream_tests":result.get("upstream_tests"),
                      "folding_max_abs_error":result["film_folding"]["max_abs_error_all"]},indent=2))


if __name__ == "__main__":
    main()
