"""Exact sparse binary64 weight programs for the disclosed synthetic fit53 A.

This module neither optimizes parameters nor chooses actions. Programs require
the expected old bits, allowed Q-head coordinates and whole-result SHA256.
"""
from copy import deepcopy
from fractions import Fraction
import hashlib
import json
import math
import struct


def canonical(model):
    return json.dumps(model, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def word(value):
    value = float(value)
    if not math.isfinite(value):
        raise ValueError("nonfinite parameter")
    return struct.pack(">d", value)


def check_schema(model):
    network = model["network"]
    expected = {"w1": (48, 85), "w2": (4, 48)}
    for name, (rows, columns) in expected.items():
        value = network[name]
        if not isinstance(value, list) or len(value) != rows:
            raise ValueError("unexpected network rows: " + name)
        if any(not isinstance(row, list) or len(row) != columns for row in value):
            raise ValueError("unexpected network columns: " + name)
        for row in value:
            for entry in row:
                word(entry)
    for name, count in (("b1", 48), ("b2", 4)):
        if not isinstance(network[name], list) or len(network[name]) != count:
            raise ValueError("unexpected network bias: " + name)
        for entry in network[name]:
            word(entry)


def location(model, coordinate):
    if not isinstance(coordinate, list) or not coordinate or coordinate[0] != "network":
        raise ValueError("program can edit only network Q-head parameters")
    if len(coordinate) == 4 and coordinate[1] == "w2":
        row, column = coordinate[2:]
        if type(row) is not int or type(column) is not int or not (0 <= row < 3 and 0 <= column < 48):
            raise ValueError("Q weight coordinate outside the fixed support")
        return model["network"]["w2"][row], column
    if len(coordinate) == 3 and coordinate[1] == "b2":
        row = coordinate[2]
        if type(row) is not int or not 0 <= row < 3:
            raise ValueError("Q bias coordinate outside the fixed support")
        return model["network"]["b2"], row
    raise ValueError("invalid sparse Q-head coordinate")


def apply_program(baseline, program):
    check_schema(baseline)
    if sha(canonical(baseline).encode()) != program["baseline_canonical_sha256"]:
        raise ValueError("sparse program baseline canonical SHA256 mismatch")
    model = deepcopy(baseline)
    seen = set()
    exact_squared_norm = Fraction(0)
    for edit in program["edits"]:
        coordinate = edit["coordinate"]
        key = tuple(coordinate)
        if key in seen:
            raise ValueError("duplicate sparse coordinate")
        seen.add(key)
        container, index = location(model, coordinate)
        old = float.fromhex(edit["expected_old_hex"])
        new = float.fromhex(edit["new_hex"])
        if word(container[index]) != word(old):
            raise ValueError("expected-old parameter bits differ")
        if word(old) == word(new):
            raise ValueError("sparse program contains a non-edit")
        container[index] = new
        exact_squared_norm += (Fraction(new) - Fraction(old)) ** 2
    if len(seen) != program["changed_binary64_words"]:
        raise ValueError("program edit count differs")
    # Encode, decode, then verify both full checkpoint identity and edit bits.
    encoded = canonical(model).encode()
    if sha(encoded) != program["result_canonical_sha256"]:
        raise ValueError("program result canonical SHA256 differs")
    reloaded = json.loads(encoded)
    if canonical(reloaded).encode() != encoded:
        raise ValueError("checkpoint serialization is not stable")
    for edit in program["edits"]:
        container, index = location(reloaded, edit["coordinate"])
        if word(container[index]) != word(float.fromhex(edit["new_hex"])):
            raise ValueError("serialized parameter bits changed")
    cap = program.get("qualification_frobenius_cap")
    cap_passed = None if cap is None else exact_squared_norm <= Fraction(cap) ** 2
    receipt = dict(arm=program["arm"], changed_binary64_words=len(seen),
        baseline_canonical_sha256=program["baseline_canonical_sha256"],
        result_canonical_sha256=sha(encoded), serialization_roundtrip_exact=True,
        expected_old_bits_verified=True, frozen_belief_hidden_physical_preserved=True,
        delta_squared_norm_exact=str(exact_squared_norm),
        delta_frobenius=float(exact_squared_norm) ** .5,
        qualification_frobenius_cap=cap, exact_cap_squared_check=cap_passed)
    return reloaded, receipt
