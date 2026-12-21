"""Exact descriptive interactions of one frozen seven-factor correct-count table."""
from fractions import Fraction
from math import factorial

GROUPS = ("input", "cell_bias", "gain_logits", "links", "initial", "readout", "offset")
ROWS = 1495
N = 7
SIZE = 1 << N


def require(ok, message):
    if not ok:
        raise ValueError(message)


def rational(value):
    x = Fraction(value)
    return {"numerator": x.numerator, "denominator": x.denominator}


def subsets(mask):
    current = mask
    while True:
        yield current
        if current == 0:
            break
        current = (current - 1) & mask


def analyze(values, counters):
    require(len(values) == SIZE, "128 fixed coalitions")
    require(all(type(x) is int and 0 <= x <= ROWS for x in values), "bounded integer correct counts")
    counters["input_coalitions"] = SIZE
    counters["mobius_subtractions"] = 0
    counters["independent_mobius_signed_terms"] = 0
    counters["inverse_zeta_additions"] = 0
    counters["shapley_dividend_terms"] = 0
    counters["independent_shapley_marginals"] = 0
    counters["pair_backgrounds"] = 0
    counters["pair_table_lookups"] = 0
    mobius = list(values)
    for i in range(N):
        bit = 1 << i
        for mask in range(SIZE):
            if mask & bit:
                mobius[mask] -= mobius[mask ^ bit]
                counters["mobius_subtractions"] += 1
    for mask in range(SIZE):
        independent = 0
        for sub in subsets(mask):
            independent += (-1 if (mask.bit_count() - sub.bit_count()) & 1 else 1) * values[sub]
            counters["independent_mobius_signed_terms"] += 1
        require(independent == mobius[mask], "independent subset-formula Mobius equality")
    reconstructed = list(mobius)
    for i in range(N):
        for mask in range(SIZE):
            if mask & (1 << i):
                reconstructed[mask] += reconstructed[mask ^ (1 << i)]
                counters["inverse_zeta_additions"] += 1
    require(reconstructed == values, "all-coalition exact inverse")
    shapley = []
    phi_values = []
    for i, name in enumerate(GROUPS):
        dividend = Fraction(0)
        marginal = Fraction(0)
        for mask in range(1, SIZE):
            if mask & (1 << i):
                dividend += Fraction(mobius[mask], mask.bit_count())
                counters["shapley_dividend_terms"] += 1
        for background in range(SIZE):
            if not background & (1 << i):
                order = background.bit_count()
                weight = Fraction(factorial(order) * factorial(N - order - 1), factorial(N))
                marginal += weight * (values[background | (1 << i)] - values[background])
                counters["independent_shapley_marginals"] += 1
        require(dividend == marginal, "two exact Shapley definitions agree")
        phi_values.append(dividend)
        shapley.append({"group_index": i, "group": name, "correct_count_units": rational(dividend),
                        "accuracy_units": rational(dividend / ROWS),
                        "independent_weighted_marginal_units": rational(marginal)})
    require(sum(phi_values, Fraction(0)) == values[-1] - values[0], "Shapley efficiency")
    pairs = []
    for i in range(N):
        for j in range(i + 1, N):
            bits = (1 << i) | (1 << j)
            differences = []
            for background in range(SIZE):
                if background & bits:
                    continue
                difference = (values[background | bits] - values[background | (1 << i)]
                              - values[background | (1 << j)] + values[background])
                differences.append({"background_mask": background, "second_difference": difference})
                counters["pair_backgrounds"] += 1
                counters["pair_table_lookups"] += 4
            require(len(differences) == 32, "all 32 backgrounds for each pair")
            data = [x["second_difference"] for x in differences]
            mean = Fraction(sum(data), 32)
            pairs.append({"group_indices": [i, j], "groups": [GROUPS[i], GROUPS[j]],
                          "definition": "uniform_background_mean_second_finite_difference",
                          "backgrounds": 32, "mean_correct_count_units": rational(mean),
                          "mean_accuracy_units": rational(mean / ROWS),
                          "positive": sum(x > 0 for x in data), "negative": sum(x < 0 for x in data),
                          "zero": sum(x == 0 for x in data), "minimum": min(data), "maximum": max(data),
                          "all_background_differences": differences})
    order_sums = []
    distributions = []
    histogram = {}
    for value in values:
        histogram[value] = histogram.get(value, 0) + 1
    for order in range(N + 1):
        masks = [mask for mask in range(SIZE) if mask.bit_count() == order]
        if order:
            total = sum(mobius[mask] for mask in masks)
            order_sums.append({"order": order, "terms": len(masks), "sum_correct_count_units": total,
                               "sum_accuracy_units": rational(Fraction(total, ROWS)),
                               "positive": sum(mobius[mask] > 0 for mask in masks),
                               "negative": sum(mobius[mask] < 0 for mask in masks),
                               "zero": sum(mobius[mask] == 0 for mask in masks)})
        counts = [values[mask] for mask in masks]
        distributions.append({"order": order, "coalitions": len(masks), "minimum_correct": min(counts),
                              "maximum_correct": max(counts), "sum_correct": sum(counts),
                              "mean_correct": rational(Fraction(sum(counts), len(counts)))})
    require(sum(x["sum_correct_count_units"] for x in order_sums) == values[-1] - values[0],
            "all nonempty dividends sum to endpoint difference")
    expected = {"input_coalitions": 128, "mobius_subtractions": 448,
                "independent_mobius_signed_terms": 2187, "inverse_zeta_additions": 448,
                "shapley_dividend_terms": 448, "independent_shapley_marginals": 448,
                "pair_backgrounds": 672, "pair_table_lookups": 2688}
    require(all(counters.get(k) == v for k, v in expected.items()), "complete fixed arithmetic counts")
    return {"rows": ROWS, "groups_low_to_high": list(GROUPS), "coalitions": SIZE,
            "baseline_correct": values[0], "aligned_teacher_correct": values[-1],
            "endpoint_correct_difference": values[-1] - values[0],
            "endpoint_accuracy_difference": rational(Fraction(values[-1] - values[0], ROWS)),
            "mobius_empty_baseline": mobius[0], "order_sums": order_sums, "shapley": shapley,
            "uniform_pair_interactions": pairs,
            "coalition_table": [{"mask": mask, "name": "mask_%03d" % mask,
                                 "order": mask.bit_count(), "rows": ROWS, "correct": values[mask],
                                 "accuracy": rational(Fraction(values[mask], ROWS)),
                                 "mobius_correct_count_units": mobius[mask]} for mask in range(SIZE)],
            "coalition_correct_histogram": [{"correct": k, "coalitions": histogram[k]} for k in sorted(histogram)],
            "coalition_distribution_by_order": distributions,
            "exact_checks": {"direct_subset_mobius": True, "all128_inverse": True,
                             "independent_shapley": True, "efficiency": True, "order_sum": True},
            "chosen_candidate": None, "deployment_admission": False,
            "interpretation": "Descriptive fixed-development performance interactions, not physical-mechanism causal identification."}
