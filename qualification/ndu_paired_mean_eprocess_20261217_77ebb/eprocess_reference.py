"""Exact arithmetic for a future, frozen paired-mean e-process.

This module is an arithmetic reference, not a deployed quality gate or a
candidate/episode ledger. No historical checkpoint is evaluated or admitted.
The native ABI encodes q as shifted_q=B+q in [0,2B], avoiding signed coercions.
"""
from dataclasses import dataclass
from fractions import Fraction

U64_MAX = (1 << 64) - 1
INVALID = U64_MAX
MAX_BOUND = 4096
MAX_EXPONENT = 49


class DomainError(ValueError):
    pass


def _integer(value):
    return type(value) is int


def layout(bound, gain, precision_bits, alpha_bits):
    values = (bound, gain, precision_bits, alpha_bits)
    if not all(_integer(x) for x in values):
        raise DomainError("INTEGER_PARAMETERS_REQUIRED")
    if not 1 <= bound <= MAX_BOUND or not 0 <= gain <= bound:
        raise DomainError("BOUND_OR_GAIN_DOMAIN")
    if precision_bits < 0 or alpha_bits < 1:
        raise DomainError("PRECISION_OR_ALPHA_DOMAIN")
    if precision_bits + alpha_bits > MAX_EXPONENT:
        raise DomainError("EXPONENT_BUDGET")
    capital = 1 << precision_bits
    threshold = 1 << (precision_bits + alpha_bits)
    return capital, threshold, threshold + 1


def initial_code(bound, gain, precision_bits, alpha_bits):
    try:
        return layout(bound, gain, precision_bits, alpha_bits)[0]
    except DomainError:
        return INVALID


def step_encoded(capital, shifted_q, bound, gain, precision_bits, alpha_bits):
    """Return the new capital, or the disjoint u64 INVALID sentinel."""
    if not all(_integer(x) and 0 <= x <= U64_MAX for x in
               (capital, shifted_q, bound, gain, precision_bits, alpha_bits)):
        return INVALID
    try:
        _, _, cap = layout(bound, gain, precision_bits, alpha_bits)
    except DomainError:
        return INVALID
    if capital > cap or shifted_q > 2 * bound:
        return INVALID
    product = capital * shifted_q
    assert product <= ((1 << 49) + 1) * 8192 < (1 << 63)
    return min(cap, product // (bound + gain))


def step_q(capital, q, bound, gain, precision_bits, alpha_bits):
    """Strict Python signed-q boundary; never silently wrap ctypes integers."""
    layout(bound, gain, precision_bits, alpha_bits)
    if not _integer(q) or not -bound <= q <= bound:
        raise DomainError("OBSERVATION_OUT_OF_BOUND")
    answer = step_encoded(capital, bound + q, bound, gain, precision_bits, alpha_bits)
    if answer == INVALID:
        raise DomainError("CAPITAL_OR_ARGUMENT_DOMAIN")
    return answer


def step_fraction(capital, q, bound, gain, precision_bits, alpha_bits):
    """Independent rational spelling of the specified floor-and-cap update."""
    _, _, cap = layout(bound, gain, precision_bits, alpha_bits)
    if not _integer(capital) or not 0 <= capital <= cap:
        raise DomainError("CAPITAL_DOMAIN")
    if not _integer(q) or not -bound <= q <= bound:
        raise DomainError("OBSERVATION_OUT_OF_BOUND")
    rational = Fraction(capital) * Fraction(bound + q, bound + gain)
    return min(cap, rational.__floor__())


def status_code(capital, bound, gain, precision_bits, alpha_bits):
    """0 = threshold not crossed, 1 = ACCEPT, 2 = INVALID.

    Capital zero is permanently bankrupt, although it has the same not-accepted
    code as other sub-threshold values. The protocol should terminate that slot.
    """
    if not _integer(capital) or not 0 <= capital <= U64_MAX:
        return 2
    try:
        _, threshold, cap = layout(bound, gain, precision_bits, alpha_bits)
    except DomainError:
        return 2
    if capital > cap:
        return 2
    return int(capital >= threshold)


@dataclass(frozen=True)
class Config:
    bound: int
    gain: int
    precision_bits: int
    alpha_bits: int

    def __post_init__(self):
        layout(self.bound, self.gain, self.precision_bits, self.alpha_bits)

    @property
    def arguments(self):
        return self.bound, self.gain, self.precision_bits, self.alpha_bits


def run_path(qs, config):
    """Stop at first crossing or bankruptcy. Invalid data aborts, never skips.

    This helper assumes an already authenticated, nonduplicated observation
    stream. It does not provide that authentication or an alpha-slot ledger.
    """
    capital, threshold, cap = layout(*config.arguments)
    values = [capital]
    for index, q in enumerate(qs, 1):
        capital = step_q(capital, q, *config.arguments)
        values.append(capital)
        if capital >= threshold:
            return {"status": "ACCEPT", "steps": index, "capital": values}
        if capital == 0:
            return {"status": "BANKRUPT", "steps": index, "capital": values}
    return {"status": "NOT_CROSSED", "steps": len(values) - 1, "capital": values}


def slot_alpha_bits(global_alpha_bits, slot_index, precision_bits):
    """Predictable alpha spending; does not reserve or authenticate a slot."""
    if (not all(_integer(x) for x in
                (global_alpha_bits, slot_index, precision_bits))
            or global_alpha_bits < 1 or slot_index < 1 or precision_bits < 0):
        raise DomainError("SLOT_DOMAIN")
    count = slot_index * (slot_index + 1)
    alpha_bits = global_alpha_bits + (count - 1).bit_length()
    if precision_bits + alpha_bits > MAX_EXPONENT:
        raise DomainError("SLOT_EXCEEDS_NATIVE_EXPONENT_BUDGET")
    return alpha_bits
