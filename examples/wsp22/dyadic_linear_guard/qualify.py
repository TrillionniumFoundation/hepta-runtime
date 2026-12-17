"""Exercise direct HIA machine code against an independent exact oracle."""

from collections import Counter
import ctypes as ct
from fractions import Fraction
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import struct
import time

import numpy as np

from .native import Native
from .oracle import evaluate, frame


ROOT = Path(__file__).resolve().parent


def bits(value):
    return int(np.float32(value).view(np.uint32))


def main():
    # This qualification owns the just-built fixture. Agent use must obtain this
    # digest from an independently approved plan, not from an editable build path.
    native = Native(sha256((ROOT / "target/build.json").read_bytes()).hexdigest())
    try:
        Native("0" * 64)
    except ValueError:
        unapproved_build_rejected = True
    else:
        raise AssertionError("unapproved native build was loaded")
    fixture = json.loads((ROOT / "FIXTURE.json").read_text())
    images = []
    initial = np.array([int(s, 16) for s in fixture["initial_words"]], dtype=np.uint32).view(np.float32)
    choices = []
    for value in initial[1:]:
        around = [value]
        for direction in (-np.inf, np.inf):
            v = value
            for _ in range(2):
                v = np.nextafter(v, np.float32(direction), dtype=np.float32)
                around.append(v)
        choices.append(around)
    for label, budget in (("repair_neighborhood", fixture["budget_scaled"]), ("real_minimum_budget", fixture["real_minimum_budget_scaled"])):
        for number, (a, b) in enumerate(product(*choices)):
            image = frame([bits(initial[0]), bits(a), bits(b)], fixture["constraints"], fixture["targets_scaled"], budget)
            images.append((f"{label}_{number}", image))
    rng = np.random.default_rng(20261217)
    for index in range(512):
        n, m = int(rng.integers(1, 9)), int(rng.integers(0, 9))
        stored = np.array(rng.integers(-(2 ** 28), 2 ** 28 + 1, size=n) / 2 ** 26, dtype=np.float32)
        scaled = [int(Fraction.from_float(float(v)) * 2 ** 26) for v in stored]
        coefficient = rng.integers(-8, 9, size=(m, n)).tolist()
        target = [sum(c * v for c, v in zip(row, scaled)) for row in coefficient]
        squared = sum(v * v for v in scaled)
        budget = squared
        if index % 4 == 1 and m:
            target[0] += 1
        elif index % 4 == 2:
            budget = max(0, squared - 1)
        images.append((f"random_{index}", frame(stored.view(np.uint32).tolist(), coefficient, target, budget)))
    boundary_words = [0, 0x80000000, bits(2 ** -26), bits(-(2 ** -26)), bits(2 ** -27), bits(-(2 ** -27)),
                      1, 0x80000001, bits(4), bits(-4), bits(np.nextafter(np.float32(4), np.float32(np.inf))),
                      bits(np.nextafter(np.float32(-4), np.float32(-np.inf))), 0x7F7FFFFF, 0xFF7FFFFF,
                      0x7F800000, 0xFF800000, 0x7FC00001, 0xFFC00001]
    for word in boundary_words:
        images.append((f"f32_boundary_{word:08x}", frame([word], [], [], 2 ** 59)))
    safe = frame([bits(1)], [[1]], [2 ** 26], 2 ** 52)
    mutations = [("short", safe[:-1]), ("long", safe + b"\0")]
    for label, offset, replacement in (("n_zero", 0, b"\0"), ("n_nine", 0, b"\x09"), ("m_nine", 1, b"\x09"),
                                       ("budget_high", 15, b"\xff"), ("budget_above", 8, (2 ** 59 + 1).to_bytes(8, "little")),
                                       ("coefficient_above", 48, b"\x11"), ("target_high", 119, b"\xff"),
                                       ("target_above", 112, (2 ** 35 + 1).to_bytes(8, "little"))):
        image = bytearray(safe)
        image[offset:offset + len(replacement)] = replacement
        mutations.append((label, bytes(image)))
    images.extend(("domain_" + label, image) for label, image in mutations)
    records = []
    started = time.perf_counter()
    for label, image in images:
        expected = evaluate(image)
        observed = native.check(image)
        if observed != expected:
            raise AssertionError((label, expected, observed))
        records.append({"case": label, "input_sha256": sha256(image).hexdigest(), "status": observed[0], "exact_metrics": observed[1]})
    shared = ct.create_string_buffer(safe, len(safe))
    alias_status = int(native.function(ct.addressof(shared), len(safe), ct.addressof(shared), 16))
    if not alias_status or shared.raw != safe:
        raise AssertionError("overlapping borrowed buffers accepted or modified")
    oversized = ct.create_string_buffer(bytes(4097), 4097)
    output = (ct.c_ubyte * 16)(*([0xA5] * 16))
    extent_status = int(native.function(ct.addressof(oversized), 4097, ct.addressof(output), 16))
    if not extent_status or bytes(output) != bytes([0xA5] * 16):
        raise AssertionError("oversized borrowed extent accepted or modified")
    accepted_repair = sum(r["status"] == 0 for r in records if r["case"].startswith("repair_neighborhood"))
    accepted_minimum = sum(r["status"] == 0 for r in records if r["case"].startswith("real_minimum_budget"))
    assert accepted_repair == 2 and accepted_minimum == 0
    result = {"schema": "hepta.wsp22.dyadic.qualification_result.v1", "native": native.identity,
              "protocol_sha256": sha256((ROOT / "QUALIFICATION_PROTOCOL.json").read_bytes()).hexdigest(),
              "fixture_sha256": sha256((ROOT / "FIXTURE.json").read_bytes()).hexdigest(),
              "runner_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
              "oracle_sha256": sha256((ROOT / "oracle.py").read_bytes()).hexdigest(),
              "logical_cases": len(records), "logical_matches": len(records), "status_counts": dict(Counter(r["status"] for r in records)),
              "repair_neighborhood_accepted": accepted_repair, "real_minimum_budget_accepted": accepted_minimum,
              "abi_rejections": {"alias": alias_status, "oversized_extent": extent_status},
              "unapproved_build_rejected_before_load": unapproved_build_rejected,
              "execution_seconds": time.perf_counter() - started, "cases": records,
              "quality_evaluation": None, "production_activation": False,
              "scope": "Restricted serialized real-linear F32-domain guard; no arbitrary floating-point graph guarantee"}
    raw = (json.dumps(result, indent=2, allow_nan=False) + "\n").encode()
    (ROOT / "qualification.json").write_bytes(raw)
    print(json.dumps({k:v for k,v in result.items() if k != "cases"}, indent=2))
    print("qualification_sha256=" + sha256(raw).hexdigest())


if __name__ == "__main__":
    main()
