"""Independent Fraction reference and small-row vertex enumeration.

The reference sorts coefficients and allocates sequentially. The HIA program
instead computes each branch's predecessor-capacity sum, without a host sort.
Vertex enumeration independently checks the linear-program extremum for small
rows. Neither reference function participates in native evaluation.
"""
from fractions import Fraction as F
from itertools import product

from api import ceil_fraction, floor_fraction
from contract import PROBABILITY_SCALE as P, VALUE_BIAS as B, VALUE_SCALE as D


def extremum(row, maximize):
    coefficients = [(branch.value_upper - branch.fee_lower) if maximize
                    else (branch.value_lower - branch.fee_upper) for branch in row.branches]
    masses = [branch.probability_lower for branch in row.branches]
    remaining = F(1) - sum(masses, F(0))
    order = sorted(range(len(masses)), key=lambda i: (coefficients[i], i), reverse=maximize)
    for i in order:
        addition = min(remaining, row.branches[i].probability_upper - masses[i])
        masses[i] += addition
        remaining -= addition
    if remaining != 0:
        raise ValueError("reference interval simplex is empty")
    return sum((mass * value for mass, value in zip(masses, coefficients, strict=True)), F(0))


def row_bounds(row):
    if not row.branches:
        return row.reward_lower, row.reward_upper
    return row.reward_lower + extremum(row, False), row.reward_upper + extremum(row, True)


def rounded_native_reference(quantized_row):
    lower, upper = row_bounds(quantized_row)
    lower = F(floor_fraction(lower * D), D)
    upper = F(ceil_fraction(upper * D), D)
    numerator_lower = numerator_upper = F(0)
    if quantized_row.branches:
        numerator_lower = (extremum(quantized_row, False) + F(2*B, D)) * P * D
        numerator_upper = (extremum(quantized_row, True) + F(2*B, D)) * P * D
    if numerator_lower.denominator != 1 or numerator_upper.denominator != 1:
        raise ArithmeticError("dyadic LP optimum did not land on its integral vertex grid")
    advantage = lower - quantized_row.baseline_upper
    return dict(lower=lower, upper=upper, advantage_lower=advantage,
        accepted=quantized_row.proposal_changed and advantage >= quantized_row.margin,
        shifted_numerator_lower=int(numerator_lower), shifted_numerator_upper=int(numerator_upper))


def vertex_extremum(row, maximize):
    n = len(row.branches)
    if not 1 <= n <= 5:
        raise ValueError("vertex enumeration is deliberately limited to one through five outcomes")
    coefficients = [(branch.value_upper - branch.fee_lower) if maximize
                    else (branch.value_lower - branch.fee_upper) for branch in row.branches]
    objectives = []
    for free in range(n):
        fixed = [i for i in range(n) if i != free]
        for bits in product((0, 1), repeat=len(fixed)):
            masses = [F(0)] * n
            for i, bit in zip(fixed, bits, strict=True):
                branch = row.branches[i]
                masses[i] = branch.probability_upper if bit else branch.probability_lower
            masses[free] = 1 - sum(masses, F(0))
            if not row.branches[free].probability_lower <= masses[free] <= row.branches[free].probability_upper:
                continue
            objectives.append(sum((mass * value for mass, value in zip(masses, coefficients, strict=True)), F(0)))
    if not objectives:
        raise ValueError("vertex enumeration found no feasible vertex")
    return max(objectives) if maximize else min(objectives)
