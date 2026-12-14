"""Exact finite-DAG reference guard under supplied interval transition laws.

It neither estimates the uncertainty set nor attests its real-world validity.
The guarantee is conditional on that set containing the actual environment.
"""
from dataclasses import dataclass
from fractions import Fraction
import math


def rational(value):
    if isinstance(value, bool) or isinstance(value, float) and not math.isfinite(value):
        raise ValueError('not a finite numeric coefficient')
    return Fraction(value)


@dataclass(frozen=True)
class Edge:
    child: int
    lower: Fraction
    upper: Fraction
    fee: Fraction = Fraction(0)


@dataclass(frozen=True)
class Action:
    reward_lower: Fraction
    reward_upper: Fraction
    edges: tuple[Edge, ...] = ()


def validate(graph, baseline, proposal):
    if not 1 <= len(graph) <= 4096 or len(baseline) != len(graph) or len(proposal) != len(graph):
        raise ValueError('invalid graph or policy length')
    for state, actions in enumerate(graph):
        if not 1 <= len(actions) <= 8:
            raise ValueError('invalid action count')
        if any(type(p[state]) is not int or not 0 <= p[state] < len(actions) for p in (baseline, proposal)):
            raise ValueError('invalid policy action')
        for action in actions:
            if not isinstance(action.reward_lower, Fraction) or not isinstance(action.reward_upper, Fraction):
                raise ValueError('use exact Fraction coefficients')
            if action.reward_lower > action.reward_upper or len(action.edges) > 16:
                raise ValueError('invalid reward interval or edge count')
            seen = set()
            for edge in action.edges:
                if type(edge.child) is not int or not state < edge.child < len(graph) or edge.child in seen:
                    raise ValueError('children must be unique and strictly later in the DAG')
                seen.add(edge.child)
                if not isinstance(edge.lower, Fraction) or not isinstance(edge.upper, Fraction) or not 0 <= edge.lower <= edge.upper <= 1:
                    raise ValueError('invalid probability interval')
                if not isinstance(edge.fee, Fraction) or edge.fee < 0:
                    raise ValueError('fee must be an exact nonnegative coefficient')
            if action.edges and not sum(e.lower for e in action.edges) <= 1 <= sum(e.upper for e in action.edges):
                raise ValueError('probability intervals cannot sum to one')


def extremum(edges, values, maximize):
    """Linear optimization over exact box bounds intersected with the simplex."""
    total = sum((e.lower * (values[e.child] - e.fee) for e in edges), Fraction(0))
    remaining = 1 - sum((e.lower for e in edges), Fraction(0))
    ordered = sorted(enumerate(edges), key=lambda item: (values[item[1].child] - item[1].fee, item[0]), reverse=maximize)
    for _, edge in ordered:
        amount = min(remaining, edge.upper - edge.lower)
        total += amount * (values[edge.child] - edge.fee)
        remaining -= amount
    if remaining != 0:
        raise ValueError('infeasible transition row')
    return total


def action_interval(action, lower_values, upper_values):
    if not action.edges:
        return action.reward_lower, action.reward_upper
    return (action.reward_lower + extremum(action.edges, lower_values, False),
            action.reward_upper + extremum(action.edges, upper_values, True))


def bounds(graph, policy):
    lower, upper = [Fraction(0)] * len(graph), [Fraction(0)] * len(graph)
    for state in reversed(range(len(graph))):
        lower[state], upper[state] = action_interval(graph[state][policy[state]], lower, upper)
    return lower, upper


def guard(graph, baseline, proposal, margin=Fraction(0)):
    validate(graph, baseline, proposal)
    if not isinstance(margin, Fraction) or margin < 0:
        raise ValueError('margin must be an exact nonnegative Fraction')
    lower, upper = bounds(graph, baseline)
    selected, checks = [], []
    for state, (old, new) in enumerate(zip(baseline, proposal)):
        q_lower, q_upper = action_interval(graph[state][new], lower, upper)
        advantage_lower = q_lower - upper[state]
        accept = new != old and advantage_lower >= margin
        selected.append(new if accept else old)
        checks.append(dict(state=state, changed=accept,
            candidate_q_lower=str(q_lower), candidate_q_upper=str(q_upper),
            baseline_value_lower=str(lower[state]), baseline_value_upper=str(upper[state]),
            sufficient_advantage_lower=str(advantage_lower)))
    selected_lower, selected_upper = bounds(graph, selected)
    return dict(policy=selected, checks=checks,
        baseline_root_interval=[str(lower[0]), str(upper[0])],
        guarded_root_interval=[str(selected_lower[0]), str(selected_upper[0])],
        nondecrease_for_every_supplied_model=True, actual_model_containment_verified=False,
        scope='finite DAG; exact supplied coefficients; no real-world law guarantee')
