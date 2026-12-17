"""Independent exact-arithmetic qualification of the proposed e-process.

No model/checkpoint or empirical utility observations are loaded. Finite null
enumeration is a verification aid; the unlimited-domain guarantee is the proof.
"""
import argparse
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import time

from eprocess_reference import (
    Config, DomainError, INVALID, U64_MAX, initial_code, layout, run_path,
    slot_alpha_bits, status_code, step_encoded, step_fraction, step_q,
)


def ratio(value):
    return f"{value.numerator}/{value.denominator}"


def null_vertices(bound, gain):
    """All vertices of p>=0, sum(p)=1, sum(q*p)<=gain on integer support."""
    vertices = [((q, Fraction(1)),) for q in range(-bound, gain + 1)]
    for low in range(-bound, gain):
        for high in range(gain + 1, bound + 1):
            vertices.append(((low, Fraction(high - gain, high - low)),
                             (high, Fraction(gain - low, high - low))))
    return vertices


def exact_null_config(bound, gain, precision, bits, horizon):
    initial, threshold, cap = layout(bound, gain, precision, bits)
    vertices = null_vertices(bound, gain)
    for vertex in vertices:
        assert sum(p for _, p in vertex) == 1
        assert all(p > 0 for _, p in vertex)
        assert sum(p * q for q, p in vertex) <= gain

    # The rational spelling is the oracle, not the integer implementation.
    transitions = []
    step_checks = mean_checks = 0
    for capital in range(cap + 1):
        row = []
        for q in range(-bound, bound + 1):
            exact = step_fraction(capital, q, bound, gain, precision, bits)
            assert step_q(capital, q, bound, gain, precision, bits) == exact
            row.append(exact)
            step_checks += 1
        transitions.append(row)
        for vertex in vertices:
            expected = sum(p * row[q + bound] for q, p in vertex)
            assert expected <= capital
            mean_checks += 1

    # Dynamic programming permits an adversary to select a different valid
    # conditional null distribution at every capital and every remaining time.
    # A linear objective on this finite probability polytope attains a vertex.
    values = [Fraction(int(s >= threshold)) for s in range(cap + 1)]
    bound_probability = Fraction(1, 1 << bits)
    probabilities = [values[initial]]
    for remaining in range(1, horizon + 1):
        next_values = [Fraction(0)] * (cap + 1)
        for capital in range(threshold, cap + 1):
            next_values[capital] = Fraction(1)
        for capital in range(1, threshold):
            row = transitions[capital]
            next_values[capital] = max(
                sum(p * values[row[q + bound]] for q, p in vertex)
                for vertex in vertices
            )
        values = next_values
        assert values[initial] <= bound_probability
        assert values[initial] >= probabilities[-1]
        probabilities.append(values[initial])
    return {
        "B": bound, "G": gain, "k": precision, "m": bits,
        "horizon": horizon, "vertices": len(vertices),
        "max_crossing_probability": ratio(values[initial]),
        "alpha": ratio(bound_probability),
        "ratio_to_alpha": ratio(values[initial] / bound_probability),
        "all_horizons_verified": True,
    }, step_checks, mean_checks


def boundary_checks():
    checked = 0
    bound_values = (1, 2, 3, 4095, 4096)
    exponents = ((0, 1), (0, 49), (1, 48), (24, 25), (48, 1))
    for bound in bound_values:
        for gain in sorted({0, 1, bound // 2, bound}):
            for precision, bits in exponents:
                initial, threshold, cap = layout(bound, gain, precision, bits)
                assert initial_code(bound, gain, precision, bits) == initial
                for capital in sorted({0, 1, initial, threshold - 1, threshold, cap}):
                    for q in sorted({-bound, -bound + 1, 0, bound - 1, bound}):
                        expected = step_fraction(capital, q, bound, gain, precision, bits)
                        assert step_q(capital, q, bound, gain, precision, bits) == expected
                        assert status_code(capital, bound, gain, precision, bits) == int(capital >= threshold)
                        checked += 1
                assert step_encoded(cap + 1, bound, bound, gain, precision, bits) == INVALID
                assert step_encoded(cap, 2 * bound + 1, bound, gain, precision, bits) == INVALID
    invalid_parameters = [
        (0, 0, 0, 1), (4097, 0, 0, 1), (1, 2, 0, 1),
        (1, 0, 0, 0), (1, 0, 0, 50), (1, 0, 50, 1),
        (1, 0, 49, 1), (1, 0, U64_MAX, U64_MAX),
        (U64_MAX, U64_MAX, 0, 1), (True, 0, 0, 1),
        (1.0, 0, 0, 1), (1, -1, 0, 1),
    ]
    for args in invalid_parameters:
        assert initial_code(*args) == INVALID
        assert status_code(0, *args) == 2
        assert step_encoded(0, 0, *args) == INVALID
    for position in range(6):
        for invalid_value in (True, -1, 1.0, None, U64_MAX + 1):
            args = [1, 1, 1, 0, 0, 1]
            args[position] = invalid_value
            assert step_encoded(*args) == INVALID
    for q in (True, -2, 2, 0.0, None):
        try:
            step_q(1, q, 1, 0, 0, 1)
        except DomainError:
            pass
        else:
            raise AssertionError("invalid signed q accepted")
    assert step_q(0, 4096, 4096, 0, 48, 1) == 0
    assert step_q((1 << 49) + 1, 4096, 4096, 0, 48, 1) == (1 << 49) + 1
    return {"valid_boundary_transitions": checked,
            "invalid_parameter_fixtures": len(invalid_parameters),
            "wrong_type_or_u64_fixtures": 30,
            "signed_q_rejections": 5,
            "maximum_product": str(((1 << 49) + 1) * 8192),
            "maximum_product_below_signed_i64": ((1 << 49) + 1) * 8192 < 1 << 63}


def power_and_protocol_examples():
    bits = 6
    p = Fraction(3, 4)
    positive_mean = p - (1 - p)
    assert positive_mean == Fraction(1, 2)
    exact_power = p ** bits
    all_positive = run_path([1] * bits, Config(1, 0, 12, bits))
    assert all_positive["status"] == "ACCEPT" and all_positive["steps"] == bits
    ruined = run_path([1, -1, 1], Config(1, 0, 12, bits))
    assert ruined["status"] == "BANKRUPT" and ruined["steps"] == 2

    # No factor is zero, but the five-step population geometric mean is <1.
    nonzero_log_argument = Fraction(5, 4) ** 4 * Fraction(1, 4)
    assert nonzero_log_argument == Fraction(625, 1024) < 1
    assert Fraction(4, 5) * 1 + Fraction(1, 5) * -3 == Fraction(1, 5)

    stall = run_path([2] * 100, Config(2, 1, 0, 1))
    assert stall["status"] == "NOT_CROSSED" and set(stall["capital"]) == {1}
    assert Fraction(4, 3) ** 2 < 2 <= Fraction(4, 3) ** 3
    rounding_ruin = run_path([-1], Config(2, 0, 0, 1))
    assert rounding_ruin["status"] == "BANKRUPT"

    sharp_null = Fraction(1, 1 << bits)
    ten_free_restarts = 1 - (1 - sharp_null) ** 10
    assert ten_free_restarts > sharp_null
    return {
        "positive_mean_ruin": {"B": 1, "G": 0, "P_q_plus_one": ratio(p),
                              "mean_q": ratio(positive_mean), "m": bits,
                              "infinite_horizon_acceptance_power": ratio(exact_power),
                              "reason": "acceptance requires the first m observations all +1"},
        "no_zero_factor_negative_log_growth": {
            "B": 4, "G": 0, "P_plus_one": "4/5", "P_minus_three": "1/5",
            "mean_q": "1/5", "five_times_expected_log_is_log_of": ratio(nonzero_log_argument),
            "expected_log_negative": True},
        "precision_stall": {"B": 2, "G": 1, "k": 0, "m": 1, "q_constant": 2,
                            "exact_product_crosses_at": 3,
                            "integer_capital_invariant": 1, "checked_steps": 100},
        "precision_only_ruin": {"B": 2, "G": 0, "k": 0, "q": -1,
                                "exact_factor": "1/2", "integer_capital": 0},
        "free_restart_counterexample": {"m": bits, "one_slot_alpha": ratio(sharp_null),
                                        "ten_unbudgeted_restarts_acceptance": ratio(ten_free_restarts),
                                        "limit_acceptance": 1},
        "duplicated_sample_counterexample": {"m": bits,
            "one_fair_sign_duplicated_m_times_acceptance": "1/2",
            "claimed_but_invalid_alpha": ratio(sharp_null)},
        "G_equals_B": "every factor <=1, so no initial capital reaches the higher threshold",
    }


def slot_checks():
    rows = []
    for global_bits in (1, 4, 10, 20):
        total = Fraction(0)
        for index in range(1, 1001):
            bits = slot_alpha_bits(global_bits, index, 0)
            alpha = Fraction(1, 1 << bits)
            envelope = Fraction(1, (1 << global_bits) * index * (index + 1))
            assert alpha <= envelope
            total += alpha
        target = Fraction(1, 1 << global_bits)
        assert total <= target
        rows.append({"b": global_bits, "slots": 1000, "sum_alpha": ratio(total),
                     "global_budget": ratio(target)})
    assert slot_alpha_bits(4, 1, 44) == 5
    for args in ((4, 2, 44), (1, 0, 0), (1, 1, 49), (True, 1, 0)):
        try:
            slot_alpha_bits(*args)
        except DomainError:
            pass
        else:
            raise AssertionError("invalid/over-budget slot admitted")
    return {"partial_sums": rows, "native_budget_rejections": 4}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise RuntimeError("refuse to overwrite a previous qualification")
    start = time.monotonic()
    rows = []
    transition_checks = expectation_checks = 0
    for bound in range(1, 5):
        for gain in range(bound + 1):
            for precision in range(4):
                for bits in range(1, 5):
                    result, transitions, expectations = exact_null_config(
                        bound, gain, precision, bits, 10)
                    rows.append(result)
                    transition_checks += transitions
                    expectation_checks += expectations
    # The fair +/-1 null is sharp at or beyond horizon m, for every tested k.
    sharp = [row for row in rows if row["B"] == 1 and row["G"] == 0]
    assert len(sharp) == 16
    assert all(row["ratio_to_alpha"] == "1/1" for row in sharp)
    source_files = ("eprocess_reference.py", "verify_eprocess.py")
    root = Path(__file__).parent
    result = {
        "schema": "hepta.ndu.paired-mean-eprocess.exact-qualification.v1",
        "ok": True,
        "claims": {"exact_rational_checks": True, "adaptive_null_vertex_enumeration": True,
                   "sampling_simulation_used": False, "historical_checkpoint_used": False,
                   "deployed_quality_gate": False, "infinite_domain_proved_by_enumeration": False},
        "configuration_count": len(rows), "finite_horizon": 10,
        "conditional_null_domain": {"B": [1, 4], "G": "[0,B]", "k": [0, 3], "m": [1, 4]},
        "rational_integer_transition_comparisons": transition_checks,
        "exact_one_step_conditional_expectation_checks": expectation_checks,
        "maximum_null_probability_over_alpha": max(Fraction(r["ratio_to_alpha"]) for r in rows).__str__(),
        "boundary_checks": boundary_checks(),
        "power_and_protocol_counterexamples": power_and_protocol_examples(),
        "alpha_slot_checks": slot_checks(),
        "configuration_results": rows,
        "source_sha256": {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
                          for name in source_files},
        "wall_seconds": time.monotonic() - start,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: result[key] for key in
        ("ok", "configuration_count", "rational_integer_transition_comparisons",
         "exact_one_step_conditional_expectation_checks", "wall_seconds")}))


if __name__ == "__main__":
    main()

