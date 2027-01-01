# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent stored-word ACT arithmetic; no model, optimizer or publisher.

The integer/Fraction path specifies separate round-to-nearest-even binary32
operations. It is an independent reference, never an assertion about a BLAS
reduction tree. ``torch_replay`` separately executes the deployment's two
linear-operation graphs with the installed PyTorch backend.
"""
from __future__ import annotations

from fractions import Fraction
from functools import lru_cache
import hashlib
import math
import struct


class NumericError(ValueError):
    pass


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def words(raw: bytes, count: int | None = None) -> tuple[int, ...]:
    if len(raw) % 4 or (count is not None and len(raw) != 4 * count):
        raise NumericError("F32_BYTE_EXTENT")
    result = tuple(x[0] for x in struct.iter_unpack("<I", raw))
    if any(x & 0x7f800000 == 0x7f800000 for x in result):
        raise NumericError("NONFINITE_F32_WORD")
    return result


def torch_decision_reference(logits: bytes, labels, contract: dict) -> dict:
    """Actual Torch F64 softmax and fixed-cost operations; original API separate."""
    import torch
    raw_values = struct.unpack("<" + "f" * (len(logits) // 4), logits)
    words(logits)
    if len(raw_values) % 2 or contract.get("act_index") != 0 or contract.get("escalate_index") != 1:
        raise NumericError("DECISION_LOGIT_SHAPE_OR_INDEX")
    temperature = contract["temperature"]
    threshold = contract["probability_threshold"]
    multiplier = contract["ood_margin_temperature_multiplier"]
    for number in (temperature, threshold, multiplier):
        if type(number) not in (int, float) or not math.isfinite(number):
            raise NumericError("DECISION_FINITE_CONTRACT")
    if temperature <= 0 or not 0 < threshold < 1 or multiplier <= 0:
        raise NumericError("DECISION_RANGE")
    costs = contract["costs"]
    if set(costs) != {"correct_accept", "incorrect_accept", "escalate"} or any(
            type(x) not in (int, float) or not math.isfinite(x) or x < 0 for x in costs.values()):
        raise NumericError("DECISION_COST_CONTRACT")
    with torch.inference_mode():
        z = torch.tensor(raw_values, dtype=torch.float64).reshape(-1, 2)
        probability = torch.softmax(z / temperature, dim=-1)
        margin = z[:, 0] - z[:, 1]
        ood = margin.abs() > multiplier * temperature
        adopted = (probability[:, 0] >= threshold) & ~ood
        rows = []
        for index, label in labels:
            if type(index) is not int or type(label) is not int or not 0 <= index < z.shape[0] or label not in (0, 1):
                raise NumericError("DECISION_LABEL")
            accept = bool(adopted[index].item())
            cost = (costs["correct_accept"] if label == 0 else costs["incorrect_accept"]) if accept else costs["escalate"]
            rows.append({"index": index, "label": label, "ACT": accept, "OOD": bool(ood[index].item()),
                         "p_ACT": probability[index, 0].item(), "cost": float(cost)})
    return {"implementation": "actual_torch_float64_softmax_and_fixed_contract_reference",
            "original_inference_function_executed": False, "rows": rows,
            "ACT_count": sum(row["ACT"] for row in rows), "OOD_count": sum(row["OOD"] for row in rows),
            "mean_cost": sum(row["cost"] for row in rows) / len(rows),
            "quality_admission": False}


def word_bytes(values) -> bytes:
    return b"".join(struct.pack("<I", x) for x in values)


@lru_cache(maxsize=65536)
def value(word: int) -> Fraction:
    if type(word) is not int or not 0 <= word <= 0xffffffff:
        raise NumericError("F32_WORD_RANGE")
    exponent, mantissa = (word >> 23) & 255, word & 0x7fffff
    if exponent == 255:
        raise NumericError("NONFINITE_F32_WORD")
    power = -149 if exponent == 0 else exponent - 150
    significand = mantissa if exponent == 0 else mantissa | 0x800000
    result = Fraction(significand << power) if power >= 0 else Fraction(significand, 1 << -power)
    return -result if word & 0x80000000 else result


def _nearest_even(numerator: int, denominator: int) -> int:
    quotient, remainder = divmod(numerator, denominator)
    comparison = 2 * remainder - denominator
    return quotient + int(comparison > 0 or (comparison == 0 and quotient & 1))


def round32(number: Fraction, *, negative_zero: bool = False) -> int:
    """Correct rounding using integers, including ties and gradual underflow."""
    number = Fraction(number)
    sign = 0x80000000 if number < 0 or (number == 0 and negative_zero) else 0
    number = abs(number)
    if not number:
        return sign
    numerator, denominator = number.numerator, number.denominator
    exponent = numerator.bit_length() - denominator.bit_length()
    if ((numerator < denominator << exponent) if exponent >= 0
            else (numerator << -exponent) < denominator):
        exponent -= 1
    shift = 149 if exponent < -126 else 23 - exponent
    significand = _nearest_even(numerator << shift, denominator) if shift >= 0 else _nearest_even(
        numerator, denominator << -shift)
    if exponent < -126:
        return sign | significand  # Includes rounding to the minimum normal.
    if significand == 1 << 24:
        significand >>= 1
        exponent += 1
    if exponent > 127:
        raise NumericError("F32_ARITHMETIC_OVERFLOW")
    return sign | ((exponent + 127) << 23) | (significand - (1 << 23))


def add32(left: int, right: int) -> int:
    return round32(value(left) + value(right), negative_zero=(left == right == 0x80000000))


def mul32(left: int, right: int) -> int:
    return round32(value(left) * value(right), negative_zero=bool((left ^ right) & 0x80000000))


def dot32(left, right, bias: int | None = None) -> int:
    if len(left) != len(right):
        raise NumericError("DOT_SHAPE")
    accumulator = 0
    for a, b in zip(left, right):
        accumulator = add32(accumulator, mul32(a, b))
    return add32(accumulator, bias) if bias is not None else accumulator


def effective_head(base: bytes, a: bytes, b: bytes) -> bytes:
    """RN32(base + RN32(B*A)) on unique columns 0..63, with others fixed."""
    w, av, bv = list(words(base, 512)), words(a, 64), words(b, 2)
    for row in range(2):
        for column in range(64):
            index = row * 256 + column
            w[index] = add32(w[index], mul32(bv[row], av[column]))
    return word_bytes(w)


def replay_sequential(hidden: bytes, base: bytes, bias: bytes, a: bytes, b: bytes) -> dict:
    """Two explicitly different graphs, using an independent IEEE32 oracle."""
    h, w, bv = words(hidden), words(base, 512), words(bias, 2)
    if len(h) % 256 or not h:
        raise NumericError("ACT_HIDDEN_SHAPE")
    av, ab = words(a, 64), words(b, 2)
    merged = words(effective_head(base, a, b), 512)
    unmerged_out, merged_out, base_out, inner_out = [], [], [], []
    for start in range(0, len(h), 256):
        row = h[start:start + 256]
        inner = dot32(av, row[:64])
        inner_out.append(inner)
        for channel in range(2):
            fixed = dot32(w[channel * 256:(channel + 1) * 256], row, bv[channel])
            base_out.append(fixed)
            unmerged_out.append(add32(fixed, mul32(ab[channel], inner)))
            merged_out.append(dot32(merged[channel * 256:(channel + 1) * 256], row, bv[channel]))
    return {
        "implementation": "independent_integer_rne32_separate_mul_add_reference",
        "deployment_backend_equivalence_claimed": False,
        "rows": len(h) // 256,
        "unmerged": word_bytes(unmerged_out),
        "merged": word_bytes(merged_out),
        "base": word_bytes(base_out),
        "inner": word_bytes(inner_out),
        "effective": word_bytes(merged),
    }


def squared_norm(raw: bytes) -> Fraction:
    return sum((value(x) ** 2 for x in words(raw)), Fraction())


def squared_difference(left: bytes, right: bytes) -> Fraction:
    lv, rv = words(left), words(right)
    if len(lv) != len(rv):
        raise NumericError("NORM_SHAPE")
    return sum(((value(x) - value(y)) ** 2 for x, y in zip(lv, rv)), Fraction())


def fraction_record(number: Fraction) -> dict:
    return {"numerator": str(number.numerator), "denominator": str(number.denominator),
            "approximate": float(number)}


def exact_relative_guard(candidate: bytes, parent: bytes, limit: float) -> dict:
    """Additional exact real-value guard, distinct from deployed F64 norm_report."""
    if type(limit) is not float or not math.isfinite(limit) or limit < 0:
        raise NumericError("RELATIVE_LIMIT")
    delta2, parent2 = squared_difference(candidate, parent), squared_norm(parent)
    if not parent2:
        raise NumericError("ZERO_PARENT_NORM_REQUIRES_DEPLOYMENT_CONTRACT")
    bound2 = Fraction.from_float(limit) ** 2 * parent2
    return {"arithmetic": "exact_F32_values_against_exact_stored_binary64_limit",
            "is_original_norm_report": False, "limit_f64_hex": limit.hex(),
            "delta_squared": fraction_record(delta2), "parent_squared": fraction_record(parent2),
            "radius_squared": fraction_record(bound2), "passed": delta2 <= bound2,
            "relative_l2_approximate": math.sqrt(float(delta2 / parent2))}


def difference_report(left: bytes, right: bytes) -> dict:
    lv, rv = words(left), words(right)
    if len(lv) != len(rv):
        raise NumericError("COMPARISON_SHAPE")
    return {"left_sha256": sha(left), "right_sha256": sha(right),
            "word_mismatches": sum(a != b for a, b in zip(lv, rv)),
            "max_absolute": float(max((abs(value(a) - value(b)) for a, b in zip(lv, rv)), default=0)),
            "l2_squared": fraction_record(squared_difference(left, right))}


def torch_replay(hidden: bytes, base: bytes, bias: bytes, a: bytes, b: bytes) -> dict:
    """Execute both actual F.linear graphs on CPU; does not import a full model.

    This is a graph oracle. Use the separately pinned deployment loader to run
    original class/function bodies; a graph match is not called source execution.
    """
    import torch
    import torch.nn.functional as functional

    def tensor(raw, shape):
        words(raw, math.prod(shape))
        return torch.tensor(struct.unpack("<" + "f" * (len(raw) // 4), raw),
                            dtype=torch.float32, device="cpu").reshape(shape)

    def raw(tensor_value):
        contiguous = tensor_value.detach().cpu().contiguous()
        if not bool(torch.isfinite(contiguous).all().item()):
            raise NumericError("TORCH_NONFINITE_INTERMEDIATE")
        return contiguous.numpy().astype("<f4", copy=False).tobytes()

    count = len(words(hidden)) // 256
    h, w, offset = tensor(hidden, (count, 256)), tensor(base, (2, 256)), tensor(bias, (2,))
    av, bv = tensor(a, (1, 64)), tensor(b, (2, 1))
    with torch.inference_mode():
        fixed = functional.linear(h, w, offset)
        inner = functional.linear(h.index_select(-1, torch.arange(64)), av)
        update = functional.linear(inner, bv)
        unmerged = fixed + update
        effective = w.index_add(1, torch.arange(64), bv @ av)
        merged = functional.linear(h, effective, offset)
        result = {"base": raw(fixed), "inner": raw(inner), "update": raw(update),
                  "unmerged": raw(unmerged), "merged": raw(merged), "effective": raw(effective)}
    result.update({"implementation": "torch_F_linear_unmerged_and_index_add_merged_CPU",
                   "original_deployment_source_executed": False,
                   "torch_version": torch.__version__, "torch_git_version": torch.version.git_version,
                   "threads": torch.get_num_threads(), "rows": count,
                   "device": "cpu", "dtype": "torch.float32",
                   "build_configuration": torch.__config__.show()})
    return result
