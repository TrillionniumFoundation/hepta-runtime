"""Exact host-side outward encoding and borrowed-buffer HIA invocation.

The host owns original Fraction coefficients, provenance, child-value bounds,
action identity and graph orchestration. Integer row optimization and the
acceptance comparison happen only inside the compiled HIA entry point.
"""
from __future__ import annotations

import ctypes
from dataclasses import dataclass
from fractions import Fraction as F
import hashlib
import json
from pathlib import Path
import struct

from contract import (ADVANTAGE_BIAS, HEADER_BYTES, MAGIC, MAX_INPUT_BYTES,
    MAX_OUTCOMES, OUTPUT_BIAS, OUTPUT_BYTES, PROBABILITY_SCALE as P,
    RECORD_BYTES, VALUE_BIAS as B, VALUE_SCALE as D)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def floor_fraction(value):
    return value.numerator // value.denominator


def ceil_fraction(value):
    return -((-value.numerator) // value.denominator)


def exact(value):
    if not isinstance(value, F):
        raise TypeError("source coefficients must be explicit exact Fractions")
    return value


@dataclass(frozen=True)
class Branch:
    probability_lower: F
    probability_upper: F
    value_lower: F
    value_upper: F
    fee_lower: F
    fee_upper: F


@dataclass(frozen=True)
class Row:
    reward_lower: F
    reward_upper: F
    branches: tuple[Branch, ...]
    baseline_upper: F
    margin: F = F(0)
    proposal_changed: bool = True


def validate_source(row):
    rlo, rhi = exact(row.reward_lower), exact(row.reward_upper)
    if not F(-16) <= rlo <= rhi <= F(16):
        raise ValueError("source reward outside [-16,16] or reversed")
    if not 0 <= len(row.branches) <= MAX_OUTCOMES:
        raise ValueError("source row exceeds the outcome bound")
    if type(row.proposal_changed) is not bool:
        raise TypeError("proposal identity flag must be an explicit bool")
    if not F(-48) <= exact(row.baseline_upper) <= F(32):
        raise ValueError("source baseline upper outside [-48,32]")
    if not F(0) <= exact(row.margin) <= F(16):
        raise ValueError("source margin outside [0,16]")
    for branch in row.branches:
        for value in vars(branch).values():
            exact(value)
        if not F(0) <= branch.probability_lower <= branch.probability_upper <= F(1):
            raise ValueError("invalid source probability interval")
        if not F(-16) <= branch.value_lower <= branch.value_upper <= F(16):
            raise ValueError("source child-value interval outside [-16,16]")
        if not F(0) <= branch.fee_lower <= branch.fee_upper <= F(16):
            raise ValueError("source fee interval outside [0,16]")
    if row.branches and not sum((b.probability_lower for b in row.branches), F(0)) <= 1 <= sum((b.probability_upper for b in row.branches), F(0)):
        raise ValueError("source interval simplex is empty")


def encode_row(row):
    """Outward enclosure, never probability rounding followed by renormalization."""
    validate_source(row)
    header = [MAGIC, len(row.branches), floor_fraction(row.reward_lower * D) + B,
        ceil_fraction(row.reward_upper * D) + B,
        ceil_fraction(row.baseline_upper * D) + OUTPUT_BIAS,
        ceil_fraction(row.margin * D), int(row.proposal_changed), 0]
    records = []
    for branch in row.branches:
        records.extend([floor_fraction(branch.probability_lower * P),
            ceil_fraction(branch.probability_upper * P),
            floor_fraction(branch.value_lower * D) + B,
            ceil_fraction(branch.value_upper * D) + B,
            floor_fraction(branch.fee_lower * D), ceil_fraction(branch.fee_upper * D)])
    data = struct.pack("<" + "Q" * (len(header) + len(records)), *header, *records)
    if len(data) != HEADER_BYTES + RECORD_BYTES * len(row.branches) or len(data) > MAX_INPUT_BYTES:
        raise AssertionError("host packet extent construction differs")
    return data


def decode_valid_packet(data):
    """Interpret a known-valid packet for independent reference comparison."""
    header = struct.unpack_from("<8Q", data)
    branches = []
    for index in range(header[1]):
        lo, hi, vlo, vhi, flo, fhi = struct.unpack_from("<6Q", data, HEADER_BYTES + index * RECORD_BYTES)
        branches.append(Branch(F(lo, P), F(hi, P), F(vlo-B, D), F(vhi-B, D), F(flo, D), F(fhi, D)))
    return Row(F(header[2]-B, D), F(header[3]-B, D), tuple(branches),
        F(header[4]-OUTPUT_BIAS, D), F(header[5], D), bool(header[6]))


def decode_output(data):
    lower, upper, numerator_lower, numerator_upper, advantage, accept = struct.unpack("<6Q", data)
    if accept not in (0, 1):
        raise ValueError("native gate returned a non-boolean decision")
    return dict(lower=F(lower-OUTPUT_BIAS, D), upper=F(upper-OUTPUT_BIAS, D),
        advantage_lower=F(advantage-ADVANTAGE_BIAS, D), accepted=bool(accept),
        shifted_numerator_lower=numerator_lower, shifted_numerator_upper=numerator_upper)


class NativeBellmanRow:
    def __init__(self, target: Path):
        target = target.resolve(strict=True)
        self.receipt = json.loads((target / "build.json").read_bytes())
        image = target / "bellman_row.so"
        if sha(image.read_bytes()) != self.receipt["build"]["artifact_sha256"]:
            raise ValueError("native Bellman image changed")
        self.lib = ctypes.CDLL(str(image))
        self.fn = getattr(self.lib, self.receipt["entry"])
        self.fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 2
        self.fn.restype = ctypes.c_uint64

    def raw(self, data, output_size=OUTPUT_BYTES):
        if output_size < 0:
            raise ValueError("negative host buffer extent")
        source = ctypes.create_string_buffer(data, max(1, len(data)))
        before = source.raw
        output = ctypes.create_string_buffer(b"\xa5" * output_size, max(1, output_size))
        status = int(self.fn(source, len(data), output, output_size))
        if source.raw != before:
            raise AssertionError("native Bellman kernel changed its input")
        return status, output.raw[:output_size]

    def apply(self, data):
        status, output = self.raw(data)
        if status != OUTPUT_BYTES:
            raise ValueError("native Bellman row refused with status " + hex(status))
        return decode_output(output)
