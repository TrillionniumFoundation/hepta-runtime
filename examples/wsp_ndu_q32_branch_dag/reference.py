"""Independent exact reference; no limb decomposition, modulo wrap or native code."""
from fractions import Fraction as F
import contract as c
from api import validate_graph


def nearest_even(value):
    if not isinstance(value, F):
        raise TypeError("explicit Fraction required")
    q = value.numerator // value.denominator
    remainder = value.numerator - q * value.denominator
    if 2*remainder > value.denominator or (2*remainder == value.denominator and q % 2):
        q += 1
    return q


def evaluate(graph, rounded):
    """The rounded oracle and ideal stored-input DP are separate evaluations."""
    n, action_count, edge_count = validate_graph(graph)
    starts = []
    at = 0
    for state in graph.states:
        starts.append(at)
        at += len(state.actions)
    values = [0 if rounded else F(0) for _ in graph.states]
    choices = [c.NO_ACTION for _ in graph.states]
    q_values = [None for _ in graph.states]
    for i in reversed(range(n)):
        state = graph.states[i]
        if state.terminal:
            values[i] = state.terminal_reward if rounded else F(state.terminal_reward)
            q_values[i] = []
            continue
        rows = []
        best = choice = None
        for j, action in enumerate(state.actions):
            if not action.legal:
                rows.append(None)
                continue
            products = [F(e.weight, c.SCALE)*values[e.successor] for e in action.edges]
            value = (action.reward + sum(nearest_even(v) for v in products)
                     if rounded else F(action.reward) + sum(products, F(0)))
            rows.append(value)
            if choice is None or value > best:
                best, choice = value, starts[i] + j
        values[i], choices[i], q_values[i] = best, choice, rows
    return {"states": n, "actions": action_count, "edges": edge_count,
            "values_raw": values, "chosen_action_rows": choices,
            "action_values_raw": q_values}


def check_error(graph, observed, ideal):
    """Per-state bounds and typed action disagreement; no policy-identity assertion."""
    n, _, _ = validate_graph(graph)
    errors = []
    disagreements = []
    for i, (native_value, exact_value) in enumerate(zip(
            observed["values_raw"], ideal["values_raw"], strict=True)):
        error = abs(F(native_value) - exact_value)
        bound = F(0) if graph.states[i].terminal else F(32*(n-i))
        if error > bound or error > c.ERROR_RAW_UNIFORM:
            raise AssertionError("same-stored-input DP error bound violated")
        errors.append(error)
        if observed["chosen_action_rows"][i] != ideal["chosen_action_rows"][i]:
            disagreements.append(i)
    return {
        "all_state_error_bounds_passed": True,
        "uniform_error_bound_raw": c.ERROR_RAW_UNIFORM,
        "uniform_error_bound_physical": str(F(c.ERROR_RAW_UNIFORM, c.SCALE)),
        "largest_error_raw_exact": str(max(errors)),
        "ideal_action_disagreement_states": disagreements,
        "integer_argmax_equals_ideal_is_not_an_acceptance_condition": True,
    }
