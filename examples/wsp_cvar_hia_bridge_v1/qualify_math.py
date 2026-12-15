"""Small exact counterexamples; no graph/model/native or provider execution."""

import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time
from fractions import Fraction as F


def main():
    started = time.monotonic()
    resource.setrlimit(resource.RLIMIT_AS, (128 * 1024 * 1024, 128 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (3, 3))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    signal.alarm(10)
    root = Path(__file__).resolve().parent
    # Import only the root-authored sibling after checking its frozen identity.
    plan = json.loads((root / "GO.json").read_text())
    for name, identity in plan["sources"].items():
        raw = (root / name).read_bytes()
        assert len(raw) == identity["bytes"]
        assert hashlib.sha256(raw).hexdigest() == identity["sha256"]
    assert len(sys.argv) == 2 and len(sys.argv[1]) == 40
    assert all(c in "0123456789abcdef" for c in sys.argv[1])
    sys.path.insert(0, str(root))
    import tail_math as t
    cases = []
    stop = [(0, 1)]
    fair = [(-1, F(1, 2)), (1, F(1, 2))]
    assert t.lower_tail(stop) == 0 and t.lower_tail(fair) == -1
    assert sum(v * p for v, p in fair) == 0
    cases.append("equal_mean_does_not_imply_equal_CVaR")
    rare = [(-1, F(1, 100)), (1, F(99, 100))]
    assert t.lower_tail(rare) == F(3, 5)
    optimum, eta = t.finite_threshold_optimum(rare)
    assert optimum == F(3, 5) and eta == 1
    cases.append("atomic_quantile_boundary_splits_mass")
    assert (t.lower_tail([(-1, 1)]) + t.lower_tail([(1, 1)])) / 2 == 0
    assert t.lower_tail(fair) == -1
    cases.append("pooled_CVaR_differs_from_average_law_CVaR")
    gain = [(-1, F(1, 25)), (1, F(24, 25))]
    assert sum(v * p for v, p in gain) > 0 and t.lower_tail(gain) == F(-3, 5)
    cases.append("positive_mean_gain_can_have_strict_tail_loss")
    assert t.hinge_objective(rare, -1) == -1 < t.lower_tail(rare)
    cases.append("one_threshold_upper_is_not_global_upper")
    shift = F(7, 13)
    assert t.lower_tail([(v + shift, p) for v, p in rare]) == t.lower_tail(rare) + shift
    cases.append("deterministic_charge_shift")
    assert t.terminal_negative_shortfall(5, F(99, 100), 0, 1) == F(-1, 50)
    assert t.terminal_negative_shortfall(4, F(99, 100), 0, 1) == F(-99, 50)
    assert t.terminal_negative_shortfall(0, F(1, 2), F(1, 5), 1) == F(-6, 5)
    cases.append("law_posterior_and_CallPut_direction")
    # This is a synthetic mathematical word, never a purported native return.
    scale = F(1, 16)
    raw = round(F(-1, 50) * scale * t.S)
    conditional = t.conditional_q32_threshold_bounds(raw, F(1, 2 * t.S), scale, 1)
    assert F(conditional["fixed_threshold_objective_lower"]) <= F(3, 5) <= F(conditional["fixed_threshold_objective_upper"])
    assert conditional["global_CVaR_upper"] is None and conditional["adoption_eligible"] is False
    cases.append("conditional_scaled_rounding_interval_only")
    refusals = 0
    for fn in (
        lambda: t.atoms([(0, F(1, 2))]),
        lambda: t.atoms([(0, -1), (1, 2)]),
        lambda: t.lower_tail(stop, 0),
        lambda: t.conditional_q32_threshold_bounds(0, 0, 0, 0),
    ):
        try:
            fn()
        except ValueError:
            refusals += 1
        else:
            raise AssertionError("invalid input accepted")
    assert refusals == 4
    result = {
        "schema": "wsp-cvar-bridge-math-qualification-v1", "status": "PASS_EXACT_SMALL_MATH_ONLY",
        "GO_commit": sys.argv[1], "sources": plan["sources"], "cases": cases, "refusals": refusals,
        "conditional_word_is_synthetic": True, "conditional_interval_example": conditional,
        "native_calls": 0, "checkpoint_loads": 0, "model_calls": 0, "solver_calls": 0,
        "graph_or_value_DP_passes": 0, "training_steps": 0, "provider_jobs": 0,
        "candidate_quality_or_production_qualification": False,
        "elapsed_seconds": time.monotonic() - started,
    }
    out = root / "evidence_actual_v1"
    out.mkdir(exist_ok=False)
    raw = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    (out / "RESULT.json").write_bytes(raw)
    print(json.dumps({"status": result["status"], "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "elapsed_seconds": result["elapsed_seconds"]}))


if __name__ == "__main__":
    main()
