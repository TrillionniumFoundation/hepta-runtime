# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Real HIA qualification: source golden, integer oracle, atomic refusals."""
import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import random
import resource
import struct
import time

from native_kernel import NativeKernel, pin
from recursive_contract import (Q, I64_MIN, I64_MAX, CONTEXT, HEADER, ROW,
    OUT_HEADER, PROFILE, PROFILE_SHA, canonical, digest, pack, evaluate,
    reference, decode, output_extent)


def save(path, value):
    body = value if type(value) is bytes else canonical(value) + b"\n"
    with path.open("xb") as stream:
        stream.write(body)
    return pin(body)


def path_of(instants, terminal, discounts=None, lower=I64_MIN, upper=I64_MAX):
    frozen = sha256(b"frozen-context").hexdigest()
    path = {key:frozen for key in CONTEXT}
    path.update(terminal_q32=terminal, lower_q32=lower, upper_q32=upper,
                events=[dict(sequence=i + 1,
                    event_digest=sha256(f"event-{i+1}".encode()).hexdigest(),
                    preference_digest=frozen, instant_q32=value,
                    discount_q32=(discounts or [Q] * len(instants))[i])
                        for i, value in enumerate(instants)])
    return path


def cases():
    golden = path_of([Q // 2, Q // 4], Q, [3435973837] * 2, -8 * Q, 8 * Q)
    yield "NDU-GV-001", golden, [5755256177, 4509715661, Q], 0
    yield "golden-negative", path_of([-Q // 2, -Q // 4], -Q, [3435973837] * 2, -8 * Q, 8 * Q), [-5755256177, -4509715661, -Q], 0
    yield "golden-zero-discount", path_of([Q // 2, Q // 4], Q, [0, 0], -8 * Q, 8 * Q), [Q // 2, Q // 4, Q], 0
    yield "golden-unit-discount", path_of([Q // 2, Q // 4], Q, [Q, Q], -8 * Q, 8 * Q), [7 * Q // 4, 5 * Q // 4, Q], 0
    yield "golden-clipped", path_of([Q // 2, Q // 4], Q, [3435973837] * 2, -8 * Q, Q), [Q, Q, Q], 2
    yield "i64-positive-wide-clip", path_of([I64_MAX, I64_MAX], I64_MAX), [I64_MAX] * 3, 2
    yield "i64-negative-wide-clip", path_of([I64_MIN, I64_MIN], I64_MIN), [I64_MIN] * 3, 2
    yield "positive-only-bounds", path_of([3, 5], 9, [0, Q // 2], 1, 9), [3, 9, 9], 0
    yield "negative-only-bounds", path_of([-3, -5], -9, [0, Q // 2], -9, -1), [-3, -9, -9], 0
    for terminal in range(-64, 65):
        for discount in (0, 1, Q // 2 - 1, Q // 2, Q // 2 + 1, Q - 1, Q):
            yield f"round-{terminal}-{discount}", path_of([0], terminal, [discount]), None, None
    for terminal in (I64_MIN, I64_MIN + 1, I64_MIN + Q - 1, I64_MAX - Q + 1, I64_MAX - 1, I64_MAX):
        for discount in (0, 1, Q // 2 - 1, Q // 2, Q // 2 + 1, Q - 1, Q):
            yield f"endpoint-{terminal}-{discount}", path_of([0], terminal, [discount]), None, None
    rng = random.Random(202612250031)
    bounds = ((I64_MIN, I64_MAX), (-8 * Q, 8 * Q), (1, I64_MAX), (I64_MIN, -1), (-1, 1))
    for number in range(160):
        lo, hi = bounds[number % len(bounds)]
        count = (1, 2, 3, 7, 31, 64)[number % 6]
        yield f"random-{number}", path_of([rng.randint(lo, hi) for _ in range(count)], rng.randint(lo, hi),
                    [rng.randrange(Q + 1) for _ in range(count)], lo, hi), None, None
    yield "max-horizon", path_of([I64_MAX if i % 2 else I64_MIN for i in range(512)], I64_MIN,
                     [0, 1, Q // 2, Q - 1, Q] * 102 + [Q, Q // 2]), None, None


def malformed(base, long_base):
    extent = output_extent(2)
    yield "short-header", base[:HEADER - 1], extent, 10
    def changed(name, offset, value, code, signed=False):
        raw = bytearray(base)
        struct.pack_into("<q" if signed else "<Q", raw, offset, value)
        return name, bytes(raw), extent, code
    for offset, value in ((0, 0), (8, 2), (24, ROW + 1), (32, 24), (64, 1), (72, 1), (304, 1), (312, 1)):
        yield changed(f"header-{offset}", offset, value, 10)
    for n in (0, 513, (1 << 64) - 1):
        yield changed(f"horizon-{n}", 16, n, 11)
    raw = bytearray(base); raw[240] ^= 1
    yield "wrong-profile", bytes(raw), extent, 10
    yield "truncated-last-row", base[:-1], extent, 12
    yield "trailing-byte", base + b"\x00", extent, 12
    yield "short-output", base, extent - 1, 12
    yield "long-output", base, extent + 1, 12
    yield changed("invalid-bounds", 48, 8 * Q, 13, True)
    yield changed("terminal-outside", 40, I64_MAX, 13, True)
    for start in (80, 112, 144, 176, 208, 272):
        raw = bytearray(base); raw[start:start + 32] = bytes(32)
        yield f"missing-binding-{start}", bytes(raw), extent, 14
    for i in (0, 1):
        start = HEADER + ROW * i
        yield changed(f"sequence-{i}", start, i + 2, 1000 + i)
        yield changed(f"event-reserved-{i}", start + 24, 1, 1000 + i)
        for at in (32, 64):
            raw = bytearray(base); raw[start + at:start + at + 32] = bytes(32)
            yield f"missing-event-{i}-{at}", bytes(raw), extent, 2000 + i
        for discount in (-1, Q + 1):
            yield changed(f"discount-{i}-{discount}", start + 16, discount, 4000 + i, True)
        for instant in (-8 * Q - 1, 8 * Q + 1):
            yield changed(f"instant-{i}-{instant}", start + 8, instant, 5000 + i, True)
    raw = bytearray(base); raw[HEADER + ROW + 32:HEADER + ROW + 64] = raw[HEADER + 32:HEADER + 64]
    yield "duplicate-last", bytes(raw), extent, 3001
    raw = bytearray(long_base)
    raw[HEADER + ROW * 511 + 32:HEADER + ROW * 511 + 64] = raw[HEADER + 32:HEADER + 64]
    yield "duplicate-at-horizon", bytes(raw), output_extent(512), 3511


def main():
    parser = argparse.ArgumentParser()
    for key in ("compiler", "compiler-identity", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    own = Path(__file__).resolve().parent
    source = {str(p.relative_to(own)):pin(p.read_bytes()) for p in own.rglob("*.py") if "qualification" not in p.parts}
    prepared = list(cases())
    binding = digest({"scope":"synthetic-semantic-qualification", "sources":source,
                      "compiler_manifest":pin(args.compiler_identity.read_bytes())})
    save(args.output / "PROTOCOL.json", {"schema":"hepta.hia.recursive-qualification.v1",
        "profile":PROFILE, "profile_sha256":PROFILE_SHA, "source":source,
        "compiler_manifest":pin(args.compiler_identity.read_bytes()),
        "valid_cases":len(prepared), "seed":202612250031,
        "rust_binary_executed":False, "rust_golden_values_reused":True,
        "oracle":"independent Python unbounded product/divmod/add/clip; original Rust canonical evidence framing",
        "new_model_candidates":0, "new_worlds":0, "model_forwards":0, "gradient_steps":0})
    started, cpu = time.monotonic_ns(), time.process_time_ns()
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    kernel = None
    try:
        kernel = NativeKernel(args.compiler, args.compiler_identity, args.output / "native")
        rows, total_events, max_projections = [], 0, 0
        for name, path, golden, projected in prepared:
            raw, extent = pack(path, binding_sha256=binding), output_extent(len(path["events"]))
            before = canonical(path)
            expected = evaluate(path)
            if golden is not None:
                assert expected["values_q32"] == golden and expected["projection_count"] == projected, name
            code, actual = kernel.invoke(raw, extent)
            assert (code, actual) == reference(raw, extent), name
            got = decode(actual)
            assert got["values_q32"] == expected["values_q32"] and got["projection_count"] == expected["projection_count"], name
            assert before == canonical(path) and got["binding_sha256"] == binding, name
            rows.append({"name":name, "input":pin(raw), "output":pin(actual),
                         "evidence_digest":expected["evidence_digest"],
                         "events":len(path["events"]), "projection_count":expected["projection_count"]})
            if name == "NDU-GV-001":
                save(args.output / "GOLDEN.json", {"path":path, "receipt":expected, "native_decoded":got})
            total_events += len(path["events"])
            max_projections = max(max_projections, expected["projection_count"])
        base = pack(prepared[0][1], binding_sha256=binding)
        long_base = pack(prepared[-1][1], binding_sha256=binding)
        refused = []
        for name, raw, extent, expected_code in malformed(base, long_base):
            actual = kernel.invoke(raw, extent)
            expected = reference(raw, extent)
            assert actual == expected and actual[0] == expected_code and actual[1] == b"\xa5" * extent, name
            refused.append({"name":name, "code":actual[0], "output_untouched":True, "input":pin(raw)})
        # The original digest binds every input field and every returned value.
        baseline = evaluate(prepared[0][1])["evidence_digest"]
        mutations = []
        for key in CONTEXT:
            path = deepcopy(prepared[0][1]); path[key] = sha256(("different-" + key).encode()).hexdigest()
            assert evaluate(path)["evidence_digest"] != baseline
            mutations.append(key)
        for field in ("event_digest", "preference_digest", "instant_q32", "discount_q32"):
            path = deepcopy(prepared[0][1])
            path["events"][0][field] = (sha256(("different-" + field).encode()).hexdigest()
                                       if field.endswith("digest") else path["events"][0][field] + 1)
            assert evaluate(path)["evidence_digest"] != baseline
            mutations.append("events[0]." + field)
        kernel.verify_sources()
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        result = {"schema":"hepta.hia.recursive-qualification-result.v1", "completed":True,
            "profile":PROFILE, "build":kernel.build_identity,
            "valid_native_calls":len(rows), "valid_events":total_events,
            "atomic_refusals":len(refused), "native_calls":kernel.calls,
            "all_valid_native_bytes_equal_oracle":True, "all_invalid_output_untouched":True,
            "rust_binary_executed":False, "original_NDU_GV_001_exact":True,
            "digest_field_mutations_distinguished":mutations, "max_projection_count":max_projections,
            "valid_cases":rows, "refusals":refused,
            "cost":{"wall_ns":time.monotonic_ns() - started, "self_cpu_ns":time.process_time_ns() - cpu,
                    "child_cpu_ns":round(1e9 * ((after.ru_utime - children.ru_utime) + (after.ru_stime - children.ru_stime))),
                    "native_cpu_ns":kernel.native_cpu_ns, "native_wall_ns":kernel.native_wall_ns},
            "new_weights":0, "new_worlds":0, "model_forwards":0, "gradient_steps":0,
            "authority":"DENY_ALL", "production_applied":False, "quality_improvement_claim":False,
            "general_stochastic_FBSDE_claim":False}
        save(args.output / "RESULT.json", result)
        print(json.dumps({k:v for k,v in result.items() if k not in ("valid_cases", "refusals", "build")}, sort_keys=True))
    except BaseException as error:
        save(args.output / "FAILED.json", {"completed":False, "error":type(error).__name__ + ": " + str(error),
             "native_calls":kernel.calls if kernel is not None else 0})
        raise
    finally:
        if kernel is not None:
            kernel.close()


if __name__ == "__main__":
    main()
