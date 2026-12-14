"""Independent small-sample statistics for a pinned published metric archive.

Only standard statistical definitions are implemented here. No upstream
Scalpel modules are imported or copied, and no model is constructed.
"""
from __future__ import annotations

from itertools import combinations, permutations
from math import comb
from fractions import Fraction

import numpy as np


def exact_sign_probability(positive, negative):
    total = int(positive) + int(negative)
    if total == 0:
        return None
    numerator = 2 * sum(comb(total, j) for j in range(min(positive, negative) + 1))
    return min(Fraction(1), Fraction(numerator, 1 << total))


def variation_ratio(values, groups):
    """One-way between/within sums of squares, with ordinary ANOVA df."""
    values = np.asarray(values, dtype=np.float64)
    groups = np.asarray(groups)
    names = np.unique(groups)
    average = values.mean()
    total_ss = np.square(values - average).sum()
    between_ss = sum(
        int(np.count_nonzero(groups == name))
        * (values[groups == name].mean() - average) ** 2
        for name in names
    )
    within_ss = total_ss - between_ss
    if within_ss <= 1e-12 or len(values) <= len(names):
        raise ValueError("non-degenerate ANOVA required by this frozen archive")
    statistic = (between_ss / (len(names) - 1)) / (within_ss / (len(values) - len(names)))
    return float(statistic), float(between_ss / total_ss)


def shuffled_group_test(values, groups, generator, draws):
    """Preserve the author-declared RNG call order, evaluate draws in a batch."""
    values = np.asarray(values, dtype=np.float64)
    groups = np.asarray(groups)
    observed, share = variation_ratio(values, groups)
    shuffled = np.stack([generator.permutation(groups) for _ in range(draws)])
    grand = values.mean()
    total_ss = np.square(values - grand).sum()
    between = np.zeros(draws, dtype=np.float64)
    for name in np.unique(groups):
        count = int(np.count_nonzero(groups == name))
        draw_means = np.sum((shuffled == name) * values[None, :], axis=1) / count
        between += count * np.square(draw_means - grand)
    k = len(np.unique(groups))
    statistics = (between / (k - 1)) / ((total_ss - between) / (len(values) - k))
    hits = int(np.count_nonzero(statistics >= observed - 1e-12))
    return {
        "F": observed,
        "between_variance_fraction": share,
        "permutation_exceedances": hits,
        "permutation_draws": draws,
        "p": (hits + 1) / (draws + 1),
    }


def architecture_partition_test(means, left, right):
    names = list(left) + list(right)
    observed = abs(np.mean([means[x] for x in left]) - np.mean([means[x] for x in right]))
    hit = total = 0
    for selected in combinations(names, len(left)):
        complement = [name for name in names if name not in selected]
        difference = abs(np.mean([means[x] for x in selected]) - np.mean([means[x] for x in complement]))
        hit += difference >= observed - 1e-12
        total += 1
    return {"p": hit / total, "exceedances": int(hit), "partitions": total}


def linear_slope(x, y):
    x = np.asarray(x, dtype=np.float64)
    y = np.asarray(y, dtype=np.float64)
    centered = x - x.mean()
    return float(np.dot(centered, y - y.mean()) / np.dot(centered, centered))


def architecture_trend(rows, metric, architectures):
    response = np.array([float(r[metric]) for r in rows], dtype=np.float64)
    heads = np.array([architectures[r["arch"]][0] for r in rows])
    layers = np.array([architectures[r["arch"]][1] for r in rows])
    design = np.column_stack((np.ones(len(rows)), np.log2(heads), layers == 2))
    coefficients, _, rank, _ = np.linalg.lstsq(design, response, rcond=None)
    residual = response - design @ coefficients
    r2 = 1 - np.square(residual).sum() / np.square(response - response.mean()).sum()
    names = list(architectures)
    means = {name: float(np.mean([float(r[metric]) for r in rows if r["arch"] == name])) for name in names}
    actual_slopes = []
    possible_slopes = []
    for layer in (1, 2):
        members = [name for name in names if architectures[name][1] == layer]
        x = np.array([np.log2(architectures[name][0]) for name in members])
        y = np.array([means[name] for name in members])
        actual_slopes.append(linear_slope(x, y))
        possible_slopes.append(np.array([linear_slope(x[list(order)], y) for order in permutations(range(len(x)))]))
    observed = float(np.mean(actual_slopes))
    combined = (possible_slopes[0][:, None] + possible_slopes[1][None, :]) / 2
    exceed = int(np.count_nonzero(np.abs(combined) >= abs(observed) - 1e-12))
    layer_difference = {}
    for h in sorted(set(heads.tolist())):
        one = next(name for name in names if architectures[name] == (h, 1))
        two = next(name for name in names if architectures[name] == (h, 2))
        layer_difference[str(h)] = means[two] - means[one]
    values = np.array(list(layer_difference.values()))
    positive = int(np.count_nonzero(values > 0))
    negative = int(np.count_nonzero(values < 0))
    sign = exact_sign_probability(positive, negative)
    return {
        "run_coefficients": [float(x) for x in coefficients],
        "run_design_rank": int(rank),
        "run_r2": float(r2),
        "architecture_slope": observed,
        "stratum_slopes": actual_slopes,
        "architecture_slope_p": exceed / int(combined.size),
        "architecture_permutations": int(combined.size),
        "layer_differences": layer_difference,
        "layer_mean_difference": float(values.mean()),
        "layer_positive": positive,
        "layer_nonzero": positive + negative,
        "layer_sign_p": None if sign is None else float(sign),
    }


def paired_distribution(values, labels, architecture_order, *, draws, seed):
    differences = np.asarray(values, dtype=np.float64)
    rng = np.random.default_rng(seed)
    boot_means = differences[rng.integers(0, len(differences), size=(draws, len(differences)))].mean(axis=1)
    positive = int(np.count_nonzero(differences > 0))
    negative = int(np.count_nonzero(differences < 0))
    sign = exact_sign_probability(positive, negative)
    per_arch = {}
    labels = np.asarray(labels)
    for name in architecture_order:
        selected = differences[labels == name]
        per_arch[name] = {
            "mean": float(selected.mean()), "sd": float(selected.std(ddof=1)),
            "n": int(len(selected)), "positive": int(np.count_nonzero(selected > 0)),
            "negative": int(np.count_nonzero(selected < 0)),
        }
    arch_means = np.array([per_arch[name]["mean"] for name in architecture_order])
    arch_rng = np.random.default_rng(seed)
    arch_boot = arch_means[arch_rng.integers(0, len(arch_means), size=(draws, len(arch_means)))].mean(axis=1)
    arch_positive = int(np.count_nonzero(arch_means > 0))
    arch_negative = int(np.count_nonzero(arch_means < 0))
    arch_sign = exact_sign_probability(arch_positive, arch_negative)
    return {
        "n_pairs": int(len(differences)),
        "mean_pp": float(differences.mean()),
        "sd_pp": float(differences.std(ddof=1)),
        "minimum_pp": float(differences.min()), "maximum_pp": float(differences.max()),
        "median_pp": float(np.median(differences)),
        "run_bootstrap_ci95_pp": [float(x) for x in np.percentile(boot_means, [2.5, 97.5], method="linear")],
        "positive": positive, "negative": negative, "zero": int(len(differences) - positive - negative),
        "run_sign_p": None if sign is None else float(sign),
        "run_sign_p_exact": None if sign is None else str(sign),
        "architecture_sensitivity": {
            "units": int(len(arch_means)),
            "bootstrap_ci95_pp": [float(x) for x in np.percentile(arch_boot, [2.5, 97.5], method="linear")],
            "positive": arch_positive, "negative": arch_negative,
            "sign_p": None if arch_sign is None else float(arch_sign),
            "sign_p_exact": None if arch_sign is None else str(arch_sign),
            "interpretation": "sensitivity across this fixed architecture grid; not a random architecture population or test-example interval",
        },
        "by_architecture": per_arch,
    }


def holm_adjust(p_values):
    effective = {key: 1.0 if value is None else value for key, value in p_values.items()}
    ordered = sorted(effective, key=lambda key: (effective[key], key))
    adjusted = {}
    running = 0.0
    for position, key in enumerate(ordered):
        running = max(running, min(1.0, (len(ordered) - position) * effective[key]))
        adjusted[key] = running
    return adjusted

