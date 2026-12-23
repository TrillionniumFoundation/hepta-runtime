# SPDX-License-Identifier: Apache-2.0
"""Independent exact integer reference for the wide Q32 error step.

The specification uses an arbitrary-precision full product rather than the
HIA limb decomposition. There is no file I/O, floating arithmetic, random
input generation or automatic test run.
"""

from __future__ import annotations

SCALE = 1 << 32
U64_MAX = (1 << 64) - 1


class InputRejected(ValueError):
    """The value is outside the declared scalar input contract."""


class ArithmeticTrap(ArithmeticError):
    """The exact final mathematical result does not fit u64."""


def _u64(value: int) -> int:
    if type(value) is not int:
        raise InputRejected("exact integer required; bool and float are rejected")
    if not 0 <= value <= U64_MAX:
        raise InputRejected("u64 argument out of range")
    return value


def mathematical_error_step(r_raw: int, eta_raw: int,
                            gain_raw: int, e_next_raw: int) -> int:
    """Return the exact unbounded total after validating all four inputs."""
    for value in (r_raw, eta_raw, gain_raw, e_next_raw):
        _u64(value)
    product = gain_raw * e_next_raw
    quotient, remainder = divmod(product, SCALE)
    return r_raw + eta_raw + quotient + (1 if remainder else 0)


def error_step_wide(r_raw: int, eta_raw: int,
                    gain_raw: int, e_next_raw: int) -> int:
    """Return the exact Q32 total iff it fits u64; otherwise raise overflow."""
    total = mathematical_error_step(r_raw, eta_raw, gain_raw, e_next_raw)
    if total > U64_MAX:
        raise ArithmeticTrap("exact Q32 result exceeds u64")
    return total


def evaluate_control_case(case: dict) -> dict:
    """Evaluate one fixed workload case; invalid input does not become a trap."""
    if type(case) is not dict or set(case) not in (
            {"function", "arguments"}, {"function", "arguments", "expected"}):
        raise InputRejected("case shape")
    if case["function"] != "error_step_wide":
        raise InputRejected("unsupported function")
    arguments = case["arguments"]
    if type(arguments) is not list or len(arguments) != 4:
        raise InputRejected("exactly four arguments required")
    try:
        value = error_step_wide(*arguments)
        return {"status": "returned", "values": [value]}
    except ArithmeticTrap:
        return {"status": "trapped"}
