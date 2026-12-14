"""Exact three-terminal-action certificates for two fixed point laws.
Pure Fraction algebra; no model, optimizer, native code or state scanner.
Input rewards are exact rational values of saved binary64 words.
"""
from fractions import Fraction as F

ACTIONS = (0, 4, 5)
LAWS = ("learned", "independent")


def need(condition, message):
    if not condition:
        raise ValueError(message)


def certify_terminal_state(rewards):
    need(set(rewards) == set(LAWS), "two fixed point laws required")
    for law in LAWS:
        row = rewards[law]
        need(set(row) == set(ACTIONS), "exact three-terminal action set required")
        need(all(isinstance(row[a], F) for a in ACTIONS), "Fraction rewards required")
        need(row[0] == 0, "STOP reward is not exactly zero")
        need(row[4] + row[5] == 0, "submit rewards are not exactly antisymmetric")
    gaps = {law: rewards[law][5] - rewards[law][4] for law in LAWS}
    need(gaps[LAWS[0]] * gaps[LAWS[1]] < 0, "opposite strict gaps required")
    positive = next(law for law in LAWS if gaps[law] > 0)
    negative = next(law for law in LAWS if gaps[law] < 0)
    a, b = gaps[positive], -gaps[negative]
    best = {law: max(rewards[law].values()) for law in LAWS}
    need(best[positive] == a / 2 and best[negative] == b / 2, "best terminal reward differs")
    regrets = {action: {law: best[law] - rewards[law][action] for law in LAWS}
               for action in ACTIONS}
    # Each pure action has the same convex law-weighted regret L.
    # Linearity proves the lower bound for every three-action randomization.
    dual = {positive: b / (a + b), negative: a / (a + b)}
    lower = a * b / (a + b)
    need(sum(dual.values(), F(0)) == 1 and all(v > 0 for v in dual.values()), "dual normalization")
    weighted_regret = {action: sum((dual[law] * regrets[action][law] for law in LAWS), F(0))
                       for action in ACTIONS}
    need(all(value == lower for value in weighted_regret.values()), "randomized regret dual")
    q = a / (a + b)
    primal = {0: F(0), 4: 1 - q, 5: q}
    need(sum(primal.values(), F(0)) == 1 and all(v >= 0 for v in primal.values()), "primal simplex")
    random_regrets = {law: sum((primal[action] * regrets[action][law] for action in ACTIONS), F(0))
                      for law in LAWS}
    need(all(value == lower for value in random_regrets.values()) and lower > 0,
         "randomized regret primal must attain positive dual bound")
    worst_by_action = {action: max(regrets[action].values()) for action in ACTIONS}
    deterministic = min(worst_by_action.values())
    deterministic_formula = min(a, b, max(a, b) / 2)
    need(deterministic == deterministic_formula, "three-action deterministic minimax regret")
    need(min(worst_by_action[4], worst_by_action[5]) == min(a, b),
         "two-submit deterministic regret")
    need(lower <= deterministic, "randomization cannot increase optimum regret")
    # min_law payoff <= a convex law mixture, which is zero for each action.
    # Thus zero is an upper bound; pure STOP supplies a matching lower witness.
    payoff_dual = {action: sum((dual[law] * rewards[law][action] for law in LAWS), F(0))
                   for action in ACTIONS}
    need(all(value == 0 for value in payoff_dual.values()), "maximin expected-payoff dual")
    stop_payoffs = {law: rewards[law][0] for law in LAWS}
    half_submit_payoffs = {law: (rewards[law][4] + rewards[law][5]) / 2 for law in LAWS}
    need(all(value == 0 for value in stop_payoffs.values()), "STOP lower witness")
    need(half_submit_payoffs == stop_payoffs, "half-submit payoff equivalence")
    return {
        "schema": "wsp34-private-exact-terminal-certificate-v1",
        "positive_gap_law": positive, "negative_gap_law": negative,
        "a_exact": str(a), "b_exact": str(b),
        "randomized_minimax_regret": {
            "optimum_exact": str(lower), "positive": True, "q_submit1_exact": str(q),
            "primal_action_probabilities_exact": {str(k): str(v) for k, v in primal.items()},
            "regret_under_each_law_exact": {k: str(v) for k, v in random_regrets.items()},
            "dual_law_probabilities_exact": {k: str(v) for k, v in dual.items()},
            "dual_value_at_each_pure_action_exact": {str(k): str(v) for k, v in weighted_regret.items()},
            "primal_equals_dual": True
        },
        "deterministic_minimax_regret": {
            "three_action_optimum_exact": str(deterministic),
            "three_action_formula_exact": str(deterministic_formula),
            "two_submit_optimum_exact": str(min(a, b)),
            "worst_regret_by_action_exact": {str(k): str(v) for k, v in worst_by_action.items()},
            "optimal_actions": [k for k, v in worst_by_action.items() if v == deterministic],
            "formula_verified": True
        },
        "maximin_expected_terminal_payoff": {
            "optimum_exact": "0", "lower_witness_action": 0,
            "dual_law_probabilities_exact": {k: str(v) for k, v in dual.items()},
            "dual_payoff_by_action_exact": {str(k): str(v) for k, v in payoff_dual.items()},
            "half_submit_equals_stop": True, "primal_equals_dual": True
        },
        "all_three_legal_terminal_actions_covered": True,
        "global_ndu_claim": False, "unknown_law_claim": False
    }
