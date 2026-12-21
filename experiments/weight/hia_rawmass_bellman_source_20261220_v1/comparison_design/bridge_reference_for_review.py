"""Independent exact mathematical reference, SOURCE ONLY, never invoked here.

This is not native implementation or a qualified oracle. It deliberately uses
Python Fraction for mode A residual evaluation independently of the proposed
native signed-limb accumulation; D witnesses are checked separately. Mode B
decodes raw F64 bits to the integer grid directly, without float conversion.
"""
from fractions import Fraction
from typing import Sequence, Tuple
from bridge_interfaces import (
    Capacity, Edge, FloorRelation, MISSING, Mode, RationalAtom, Row, RowResult,
    TERMINAL_ACTIONS, validate_row_envelope,
)

GRID_SHIFT = 1074

def _fraction(a: RationalAtom) -> Fraction:
    return Fraction(a.numerator, a.denominator)

def _sign_floor(cross: int, relation: FloorRelation) -> bool:
    if relation == FloorRelation.NONSTRICT:
        return cross >= 0
    if relation == FloorRelation.STRICT:
        return cross > 0
    raise ValueError("explicit protected floor relation")

def _atom(items: Sequence[RationalAtom], index: int, cap: Capacity) -> RationalAtom:
    if type(index) is not int or not 0 <= index < len(items):
        raise ValueError("complete atom index")
    a = items[index]
    a.validate_bits(cap)
    return a

def _positive_natural(items: Sequence[int], index: int, cap: Capacity) -> int:
    if type(index) is not int or not 0 <= index < len(items):
        raise ValueError("complete natural index")
    v = items[index]
    if type(v) is not int or v <= 0 or v.bit_length() > cap.natural_limbs*64:
        raise ValueError("strict positive bounded denominator witness")
    return v

def fraction_row(cap: Capacity, row: Row, edges: Tuple[Edge, ...],
                 primary: Sequence[RationalAtom], floors: Sequence[RationalAtom],
                 naturals: Sequence[int], global_n: int) -> RowResult:
    if cap.mode != Mode.ORIGINAL_FRACTION:
        raise ValueError("no implicit profile conversion")
    validate_row_envelope(row, edges, global_n, cap)
    w = _atom(primary, row.self_value, cap)
    D = _positive_natural(naturals, row.common_denominator, cap)
    ks = _positive_natural(naturals, row.self_cofactor, cap)
    if w.denominator*ks != D:
        raise ValueError("self denominator witness")
    if row.action in TERMINAL_ACTIONS:
        reward = _atom(primary, row.terminal_reward, cap)
        kr = _positive_natural(naturals, row.reward_cofactor, cap)
        if reward.denominator*kr != D:
            raise ValueError("reward denominator witness")
        value = _fraction(reward)
    else:
        if row.reward_cofactor != MISSING:
            raise ValueError("unused reward witness")
        total = Fraction(0)
        value = Fraction(0)
        for edge in edges:
            p = _atom(primary, edge.mass_or_probability, cap)
            child = _atom(primary, edge.child_value, cap)
            fee = _atom(primary, edge.fee, cap)
            if p.numerator < 0 or fee.numerator < 0:
                raise ValueError("original nonnegative normalized mass and fee")
            kv = _positive_natural(naturals, edge.value_cofactor, cap)
            kf = _positive_natural(naturals, edge.fee_cofactor, cap)
            if p.denominator*child.denominator*kv != D:
                raise ValueError("value product denominator witness")
            if p.denominator*fee.denominator*kf != D:
                raise ValueError("fee product denominator witness")
            total += _fraction(p)
            value += _fraction(p)*(_fraction(child)-_fraction(fee))
        if total != 1:
            raise ValueError("complete exact normalized probability sum")
    residual = value - _fraction(w)
    scaled = residual*D
    if scaled.denominator != 1:
        raise ValueError("witness did not clear complete residual denominator")
    z = scaled.numerator
    if abs(z).bit_length() > cap.work_limbs*64:
        raise OverflowError("explicit output magnitude capacity")
    floor_cross = None
    floor_ok = True
    if row.floor_relation != FloorRelation.NONE:
        floor = _atom(floors, row.floor, cap)
        floor_cross = w.numerator*floor.denominator-floor.numerator*w.denominator
        if abs(floor_cross).bit_length() > cap.work_limbs*64:
            raise OverflowError("exact protected comparison capacity")
        floor_ok = _sign_floor(floor_cross, row.floor_relation)
    return RowResult(row.state_id, z, D, 'T(W)-W', floor_cross, z >= 0, floor_ok)

def f64_grid_word(bits: int) -> int:
    if type(bits) is not int or not 0 <= bits < (1 << 64):
        raise ValueError("one raw u64 F64 word")
    exponent = (bits >> 52) & 0x7ff
    fraction = bits & ((1 << 52) - 1)
    if exponent == 0x7ff:
        raise ValueError("finite original F64 word only")
    magnitude = fraction if exponent == 0 else ((1 << 52) | fraction) << (exponent-1)
    return -magnitude if (bits >> 63) else magnitude

def _f64(items: Sequence[int], index: int) -> int:
    if type(index) is not int or not 0 <= index < len(items):
        raise ValueError("complete raw-word index")
    return f64_grid_word(items[index])

def raw_mass_f64_row(cap: Capacity, row: Row, edges: Tuple[Edge, ...],
                     primary_words: Sequence[int], floors: Sequence[RationalAtom],
                     global_n: int) -> RowResult:
    if cap.mode != Mode.RAW_MASS_F64_POTENTIAL:
        raise ValueError("no original-Fraction identity claim")
    validate_row_envelope(row, edges, global_n, cap)
    if (row.common_denominator, row.self_cofactor, row.reward_cofactor) != (MISSING,)*3:
        raise ValueError("raw-mass mode has no denominator-witness pool")
    w = _f64(primary_words, row.self_value)
    if row.action in TERMINAL_ACTIONS:
        reward = _f64(primary_words, row.terminal_reward)
        z = (reward-w) << GRID_SHIFT
    else:
        z = 0
        positive_mass = False
        for edge in edges:
            if (edge.value_cofactor, edge.fee_cofactor) != (MISSING, MISSING):
                raise ValueError("raw-mass mode has no edge cofactor")
            mass = _f64(primary_words, edge.mass_or_probability)
            child = _f64(primary_words, edge.child_value)
            fee = _f64(primary_words, edge.fee)
            if mass < 0 or fee < 0:
                raise ValueError("nonnegative original mass and fee")
            positive_mass |= mass > 0
            # Full signed expression: never replace probabilities by one-sided
            # bounds when a child value or its offset can be negative.
            z += mass*child - mass*fee - mass*w
        if not positive_mass:
            raise ValueError("positive complete original row mass")
    if abs(z).bit_length() > cap.work_limbs*64:
        raise OverflowError("explicit exact product-sum capacity")
    floor_cross = None
    floor_ok = True
    if row.floor_relation != FloorRelation.NONE:
        floor = _atom(floors, row.floor, cap)
        floor_cross = w*floor.denominator-(floor.numerator << GRID_SHIFT)
        if abs(floor_cross).bit_length() > cap.work_limbs*64:
            raise OverflowError("exact original-Fraction floor comparison capacity")
        floor_ok = _sign_floor(floor_cross, row.floor_relation)
    # Mode B's scaled residual is M*(T(W)-W), not T(W)-W itself.
    # Its sign is equivalent only because the full original mass is positive.
    meaning = 'reward-W' if row.action in TERMINAL_ACTIONS else 'M*(T(W)-W)'
    return RowResult(row.state_id, z, 1 << (2*GRID_SHIFT), meaning,
                     floor_cross, z >= 0, floor_ok)
