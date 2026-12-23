# SPDX-License-Identifier: Apache-2.0
"""Exact integer references for the v1 Q32 error step and advantage gate.

These scalar references distinguish input rejection from checked arithmetic
overflow. They contain no file I/O, floating arithmetic or automatic test run.
A returned arithmetic value does not establish the origin of supplied bounds.
"""

from __future__ import annotations

SCALE = 1 << 32
BIAS = 1 << 63
U64_MAX = (1 << 64) - 1
I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1


class InputRejected(ValueError):
    """The value is outside the declared scalar input contract."""


class ArithmeticTrap(ArithmeticError):
    """A checked operation in the declared arithmetic contract overflows."""


def _u64(value: int) -> int:
    if type(value) is not int:
        raise InputRejected("exact integer required; bool and float are rejected")
    if not 0 <= value <= U64_MAX:
        raise InputRejected("u64 argument out of range")
    return value


def _add_u64(left: int, right: int) -> int:
    total = left + right
    if total > U64_MAX:
        raise ArithmeticTrap("checked u64 addition overflow")
    return total


def _mul_u64(left: int, right: int) -> int:
    product = left * right
    if product > U64_MAX:
        raise ArithmeticTrap("checked u64 multiplication overflow")
    return product


def error_step(r_raw: int, eta_raw: int,
               gain_raw: int, e_next_raw: int) -> int:
    """Compute r + eta + ceil(gain * next_error / 2**32) in the v1 domain.

    The unscaled product must fit u64, even when its scaled result would fit.
    """
    for value in (r_raw, eta_raw, gain_raw, e_next_raw):
        _u64(value)
    product = _mul_u64(gain_raw, e_next_raw)
    quotient, remainder = divmod(product, SCALE)
    propagated = _add_u64(quotient, 1 if remainder else 0)
    with_residual = _add_u64(propagated, r_raw)
    return _add_u64(with_residual, eta_raw)


def encode_signed_q32(raw: int) -> int:
    """Encode a signed raw Q32 center without changing its units."""
    if type(raw) is not int or not I64_MIN <= raw <= I64_MAX:
        raise InputRejected("exact signed i64 raw center required")
    return raw + BIAS


def decode_signed_q32(code: int) -> int:
    """Recover the signed raw Q32 center from its ordered u64 code."""
    return _u64(code) - BIAS


def advantage_gate(q_new_code: int, b_new_raw: int, q_old_code: int,
                   b_old_raw: int, margin_raw: int) -> int:
    """Compare an ordered-center gap against checked nonnegative bounds.

    A lower new center returns 0 before evaluating the bound sum. Otherwise,
    an overflowing bound sum traps, even though that inequality is false.
    """
    for value in (q_new_code, b_new_raw, q_old_code, b_old_raw, margin_raw):
        _u64(value)
    if q_new_code < q_old_code:
        return 0
    gap = q_new_code - q_old_code
    bound_sum = _add_u64(b_new_raw, b_old_raw)
    required = _add_u64(bound_sum, margin_raw)
    return 1 if gap >= required else 0


def evaluate_control_case(case: dict) -> dict:
    """Evaluate one fixed workload case; invalid input does not become a trap."""
    if type(case) is not dict or set(case) not in (
            {"function", "arguments"}, {"function", "arguments", "expected"}):
        raise InputRejected("case shape")
    if type(case["function"]) is not str:
        raise InputRejected("function name")
    entries = {
        "error_step": (error_step, 4),
        "advantage_gate": (advantage_gate, 5),
    }
    entry = entries.get(case["function"])
    if entry is None:
        raise InputRejected("unsupported function")
    function, arity = entry
    arguments = case["arguments"]
    if type(arguments) is not list or len(arguments) != arity:
        raise InputRejected("argument count")
    try:
        value = function(*arguments)
        return {"status": "returned", "values": [value]}
    except ArithmeticTrap:
        return {"status": "trapped"}
