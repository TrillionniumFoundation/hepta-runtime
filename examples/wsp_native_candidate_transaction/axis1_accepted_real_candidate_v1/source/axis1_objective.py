# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Independent exact aggregation of retained roots. No Bellman/distribution DP."""
from fractions import Fraction as F
from axis1_io import need, rational

WORLDS = tuple(f"{kind}_{i:02d}" for kind in ("iid", "ood") for i in range(16))
LAWS = ("learned", "independent")
GROUPS = tuple(kind + "/" + law for kind in ("iid", "ood") for law in LAWS)
ROOTS = {w + "/" + law for w in WORLDS for law in LAWS}

def mixed(distributions, counts):
    need(type(distributions) is list and len(distributions) == 16, "sixteen complete roots before mixing")
    combined = {}
    terms = 0
    for dist in distributions:
        need(type(dist) is list and 0 < len(dist) <= 1458, "bounded full original root distribution")
        atom = {}
        for pair in dist:
            need(type(pair) is list and len(pair) == 2, "exact payoff/mass pair")
            x, mass = map(rational, pair)
            need(mass > 0 and x not in atom, "positive unique payoff atoms")
            atom[x] = mass
            terms += 1
        need(sum(atom.values(), F(0)) == 1, "each original root mass exactly one")
        for x, mass in atom.items():
            combined[x] = combined.get(x, F(0)) + mass / 16
    need(terms <= 23328 and sum(combined.values(), F(0)) == 1, "bounded equal mixture")
    mean = sum((x * mass for x, mass in combined.items()), F(0))
    second = sum((x*x*mass for x, mass in combined.items()), F(0))
    shortfall = sum((-x*mass for x, mass in combined.items() if x < 0), F(0))
    negative = sum((mass for x, mass in combined.items() if x < 0), F(0))
    remaining, tail = F(1, 20), F(0)
    for x, mass in sorted(combined.items()):
        take = min(mass, remaining)
        tail += x * take
        remaining -= take
        if remaining == 0:
            break
    need(remaining == 0, "full exact lower five-percent tail")
    counts["retained_root_mixtures"] += 1
    counts["retained_root_mixture_atom_terms"] += terms
    need(counts["retained_root_mixtures"] <= 8
         and counts["retained_root_mixture_atom_terms"] <= 186624, "fixed eight-mixture budget")
    return {"mean": str(mean), "variance": str(second - mean*mean),
            "negative_probability": str(negative), "expected_shortfall_at_zero": str(shortfall),
            "lower_CVaR_5_percent": str(20*tail),
            "mixture_input_terms": terms, "mixture_atoms": len(combined)}

def assess(results, root_distributions, counts, evidence_complete):
    need(type(evidence_complete) is bool and evidence_complete, "complete source-bound evidence audit required")
    need(set(root_distributions) == {"A", "1", "0"}, "all original scheduled distribution arms retained")
    need(set(results["baseline_roots_exact"]) == ROOTS, "all 64 baseline roots")
    candidate = results["candidate_evaluations"]["1"]
    need(set(candidate["root_values_exact"]) == ROOTS, "all 64 fixed candidate roots")
    roots = {"A": {k: rational(v) for k, v in results["baseline_roots_exact"].items()},
             "1": {k: rational(v) for k, v in candidate["root_values_exact"].items()}}
    means = {arm: {g: sum((values[w + "/" + g.split("/")[1]]
              for w in WORLDS if w.startswith(g.split("/")[0] + "_")), F(0)) / 16
              for g in GROUPS} for arm, values in roots.items()}
    delta = (sum(roots["1"].values(), F(0)) - sum(roots["A"].values(), F(0))) / 64
    group_delta = {g: means["1"][g] - means["A"][g] for g in GROUPS}
    metrics = {}
    for arm in ("A", "1"):
        need(set(root_distributions[arm]) == set(GROUPS), "complete four-group original distributions")
        metrics[arm] = {g: mixed(root_distributions[arm][g], counts) for g in GROUPS}
        need(metrics[arm] == results["root_mixture_risk_metrics"][arm],
             "independent exact eight-mixture arithmetic differs from retained result")
    cvar = {g: rational(metrics["1"][g]["lower_CVaR_5_percent"]) -
               rational(metrics["A"][g]["lower_CVaR_5_percent"]) for g in GROUPS}
    es = {g: rational(metrics["1"][g]["expected_shortfall_at_zero"]) -
             rational(metrics["A"][g]["expected_shortfall_at_zero"]) for g in GROUPS}
    gates = {"evidence_complete": evidence_complete, "strict_primary_mean_gain": delta > 0,
             "four_group_primary_mean_non_drop": all(x >= 0 for x in group_delta.values()),
             "four_group_legacy_CVaR_non_drop": all(x >= 0 for x in cvar.values()),
             "four_group_legacy_shortfall_non_increase": all(x <= 0 for x in es.values())}
    own = {"status": "LOCAL_RESEARCH_ACCEPT" if all(gates.values()) else "REJECT_RETAIN_A",
           "gates": gates, "delta_J_exact": str(delta),
           "group_primary_delta_exact": {g: str(v) for g, v in group_delta.items()},
           "group_legacy_CVaR_delta_exact": {g: str(v) for g, v in cvar.items()},
           "group_legacy_shortfall_delta_exact": {g: str(v) for g, v in es.items()}}
    for key, value in own.items():
        need(candidate[key] == value, "recomputed original frozen objective differs: " + key)
    counts["retained_root_scalar_aggregates"] = 128
    return {**own, "actual_root_mean_exact": str(sum(roots["1"].values(), F(0))/64),
            "baseline_root_mean_exact": str(sum(roots["A"].values(), F(0))/64),
            "failed_CVaR_groups": [g for g in GROUPS if cvar[g] < 0],
            "mixed_metrics": metrics, "new_value_DP": 0, "new_risk_DP": 0,
            "scope": "same exposed original 32-world normalized laws and original five gates",
            "fixed_reference_proposal_index": 1, "production_adoption": False,
            "individual_root_or_all_state_non_drop_claim": False}
