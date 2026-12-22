# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded representation-collision diagnostic; never a model adoption gate.

The native wire carries complete representation words, action masks and
conservative fixed-weight regret terms. A caller must separately bind those
terms to its frozen teacher, state law and source. This module does not infer
causality, refresh a holdout, run a model, or authorize a parameter edit.
"""
from __future__ import annotations

from fractions import Fraction
import struct

MAGIC = int.from_bytes(b"HWSPAL01", "little")
OUT_MAGIC = int.from_bytes(b"HWSPAO01", "little")
MAX_ROWS = 512
MAX_WORDS = 128
MAX_TERM = (1 << 48) - 1
MAX_SCALE = 1 << 32
OUT_BYTES = 160
TARGET = "wsp_readout_preflight_v1"


def pack_group(rows, scale=1 << 32):
    """Pack selected equal-input rows without silently repairing invalid data."""
    if not rows:
        raise ValueError("at least one row is required")
    width = len(rows[0]["representation_words"])
    stride = 96 + 8 * width
    header = struct.pack("<8Q", MAGIC, 1, len(rows), width, stride, scale, 0, 0)
    body = []
    for row in rows:
        words = row["representation_words"]
        terms = row["regret_lower_terms"]
        if len(words) != width or len(terms) != 8:
            raise ValueError("inconsistent row width")
        body.append(struct.pack("<4Q", row["legal_mask"], row["optimal_mask"],
                                row.get("support_flags", 0), row["state_id"]))
        body.append(struct.pack("<" + "Q" * width, *words))
        body.append(struct.pack("<8Q", *terms))
    return header + b"".join(body)


def conservative_terms(regrets, weight, scale=1 << 32, legal_mask=255):
    """Floor exact nonnegative weighted regrets; reject, never clip overflow.

    For action a, term/scale <= weight * regret[a]. No statistical or policy
    occupancy claim follows merely from this arithmetic conversion.
    """
    if type(scale) is not int or not 1 <= scale <= MAX_SCALE:
        raise ValueError("unsupported scale")
    if not isinstance(weight, Fraction) or weight < 0:
        raise ValueError("weight must be an exact nonnegative Fraction")
    if len(regrets) > 8 or not 1 <= legal_mask <= 255:
        raise ValueError("unsupported action domain")
    terms = [0] * 8
    for action in range(8):
        if not (legal_mask >> action) & 1:
            continue
        if action >= len(regrets) or not isinstance(regrets[action], Fraction):
            raise ValueError("legal action requires an exact regret")
        if regrets[action] < 0:
            raise ValueError("negative regret")
        value = scale * weight * regrets[action]
        term = value.numerator // value.denominator
        if term > MAX_TERM:
            raise ValueError("weighted regret exceeds the admitted range")
        terms[action] = term
    return terms


def reference(wire, output_length=OUT_BYTES):
    """Independent Python reference; every normal refusal leaves output untouched."""
    untouched = b"\xa5" * output_length
    if len(wire) < 64 or output_length != OUT_BYTES:
        return 1, untouched
    magic, version, count, width, stride, scale, r0, r1 = struct.unpack_from("<8Q", wire)
    if (magic, version, r0, r1) != (MAGIC, 1, 0, 0):
        return 2, untouched
    if not (1 <= count <= MAX_ROWS and 1 <= width <= MAX_WORDS and
            stride == 96 + 8 * width and 1 <= scale <= MAX_SCALE):
        return 3, untouched
    if len(wire) != 64 + count * stride:
        return 1, untouched
    rows = []
    for index in range(count):
        offset = 64 + index * stride
        legal, optimal, support, state_id = struct.unpack_from("<4Q", wire, offset)
        representation = wire[offset + 32:offset + 32 + 8 * width]
        terms = struct.unpack_from("<8Q", wire, offset + 32 + 8 * width)
        rows.append((legal, optimal, support, state_id, representation, terms))
    legal = rows[0][0]
    common = legal
    totals = [0] * 8
    support_union = supported = 0
    for mask, optimal, support, _, representation, terms in rows:
        if not (1 <= mask <= 255 and mask == legal and optimal != 0 and
                optimal & mask == optimal and support <= 15):
            return 4, untouched
        if representation != rows[0][4]:
            return 5, untouched
        if any(t > MAX_TERM or (not ((mask >> a) & 1) or ((optimal >> a) & 1)) and t != 0
               for a, t in enumerate(terms)):
            return 6, untouched
        common &= optimal
        support_union |= support
        supported += support != 0
        totals = [x + y for x, y in zip(totals, terms)]
    minimum = min(total for a, total in enumerate(totals) if (legal >> a) & 1)
    minimizers = sum(1 << a for a, total in enumerate(totals)
                     if (legal >> a) & 1 and total == minimum)
    header = [OUT_MAGIC, 1, count, width, legal, common, support_union,
              supported, int(common == 0), minimum, scale, minimizers]
    return 0, struct.pack("<20Q", *(header + totals))


def decode_output(raw):
    if len(raw) != OUT_BYTES:
        raise ValueError("wrong output length")
    words = struct.unpack("<20Q", raw)
    if words[:2] != (OUT_MAGIC, 1):
        raise ValueError("wrong output identity")
    names = ["rows", "representation_words", "legal_mask", "common_optimal_mask",
             "support_union", "supported_rows", "exact_mask_conflict",
             "regret_lower_numerator", "regret_scale", "lower_bound_minimizer_mask"]
    answer = dict(zip(names, words[2:12]))
    answer["action_term_sums"] = list(words[12:])
    answer["regret_lower_bound_exact"] = str(Fraction(words[9], words[10]))
    answer["material_improvement_impossible_claimed"] = False
    return answer
