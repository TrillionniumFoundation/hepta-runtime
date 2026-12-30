"""Frozen public qualification of the fixed-law read-only NDU order kernel."""
import argparse
from collections import Counter
import ctypes
from fractions import Fraction
import hashlib
import json
import math
import os
from pathlib import Path
import resource
import signal
import struct
import sys
import time

ROOT = Path(__file__).resolve().parent
SOURCE_SHA = "15244e18d4202c1351249ee26b4ae307964f65f72c7098d094f6dc279b6d11ef"
ELF_SHA = "a9cfb1a2a4c8813e92c91185347ee45b4464135409516141941f22162b9d5295"
CORE_SHA = "1e1d1af8cc92c94011d7dd4bcc20c15d75af85bbc0866786440023a66d707633"
COMPILER_SHA = "6af8724c9127b1357ec1d3906f5d5e0a732736fb8f5361b0237c82612dfc592c"
COMPILER_FILES = ("hepta/hia_program_native.py", "hepta/hia_agent_runner.py", "hepta/hia_native_byte_abi.py",
    "hepta/hia_agent_buffers.py", "hepta/hia_program_selfhost.py", "hepta/native_mapping_identity.py", "hepta/hia_byte_wrapper_selection.py")
LOCAL_FILES = ("ndu_y128_order.hepta", "build.py", "qualify.py", "qualify_v2.py", "build_v1/BUILD_RESULT.json", "build_v1/build_receipt.json",
    "build_v1/core.json", "build_v1/ndu_y128_order.hepta", "build_v1/ndu_y128_order.o", "build_v1/ndu_y128_order.so")
BETA = Fraction.from_float(.1)
LOWER, UPPER = Fraction(-9, 4), Fraction(-1, 4)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def save(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return {"file": path.name, "bytes": len(raw), "sha256": sha(raw)}


def words(values):
    return b"".join(v.to_bytes(8, "little") for v in values)


def word(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def exact_values(raw):
    result = []
    for value in struct.unpack("<128d", raw):
        if not math.isfinite(value): return None
        rational = Fraction.from_float(value)
        if not LOWER <= rational <= UPPER: return None
        result.append(rational)
    return result


def oracle(old, new):
    """Independent decoded rational order, not the native bit comparison."""
    if len(old) > 1024 or len(new) > 1024: return 1, 0
    if len(old) != 1024 or len(new) != 1024: return 0, 3
    a, b = exact_values(old), exact_values(new)
    if a is None or b is None: return 0, 4
    if any(y < x for x, y in zip(a, b)): return 0, 2
    return 0, int(any(y > x for x, y in zip(a, b)))


def F_interval(values):
    mean = sum(values, Fraction()) / 128
    variance = sum(((v - mean) ** 2 for v in values), Fraction()) / 128
    r = 1 + variance
    scale = 1 << 128
    lower_int = math.isqrt((r.numerator << 256) // r.denominator)
    lo = Fraction(lower_int, scale)
    hi = lo if lo * lo == r else Fraction(lower_int + 1, scale)
    assert lo * lo <= r <= hi * hi
    return mean - BETA * (hi - 1), mean - BETA * (lo - 1)


def cases():
    result = []
    base = [word(-1.)] * 128
    def add(name, old, new, category, layout="separate", offsets=(32, 32)):
        a = old if isinstance(old, bytes) else words(old)
        b = new if isinstance(new, bytes) else words(new)
        result.append({"name": name, "old": a, "new": b, "category": category,
                       "layout": layout, "offsets": offsets, "expected": oracle(a, b)})
    add("all_equal", base, base, "equal")
    add("all_equal_readonly_alias", base, base, "equal", "same_owner")
    add("all_equal_partial_alias", base, base, "equal", "partial_alias")
    add("all_lower_to_all_upper", [word(-2.25)] * 128, [word(-.25)] * 128, "dominance")
    add("all_upper_to_all_lower", [word(-.25)] * 128, [word(-2.25)] * 128, "unordered")
    endpoints = [word(-2.25), word(-.25)] * 64
    add("endpoints_equal_unaligned", endpoints, endpoints, "equal", offsets=(33, 35))
    add("readonly_adjacent", base, [word(-.5)] * 128, "dominance", "adjacent")
    for index in range(128):
        better, worse = list(base), list(base)
        better[index] -= 1; worse[index] += 1
        add("one_ulp_improvement_%03d" % index, base, better, "dominance")
        add("one_ulp_regression_%03d" % index, base, worse, "unordered")
    add("mixed_but_true_F_improves", base, [word(-.5)] * 127 + [word(-1.5)], "mixed_positive")
    add("mixed_and_true_F_degrades", base, [word(-1.5)] * 127 + [word(-.5)], "mixed_negative")
    before_swap = [word(-.5), word(-1.5)] + base[2:]
    after_swap = [word(-1.5), word(-.5)] + base[2:]
    add("mixed_and_true_F_equal", before_swap, after_swap, "mixed_equal")
    invalid = [word(-.25) - 1, word(-2.25) + 1, word(-0.), word(0.), word(1.),
        1, (1 << 63) | 1, 0x7ff0000000000000, 0xfff0000000000000,
        0x7ff8000000000000, 0xfff8000000000000, 0x7ff0000000000001]
    for bad in invalid:
        for position in (0, 63, 127):
            modified = list(base); modified[position] = bad
            add("old_domain_%016x_%d" % (bad, position), modified, base, "domain")
            add("new_domain_%016x_%d" % (bad, position), base, modified, "domain")
    late = list(base); late[0] += 1; late[127] = word(float("nan"))
    add("early_regression_late_invalid", base, late, "domain")
    for length in (0, 8, 1023):
        add("old_length_%d" % length, bytes(length), words(base), "layout")
        add("new_length_%d" % length, words(base), bytes(length), "layout")
    add("both_empty", b"", b"", "layout")
    add("old_ABI_over_extent", bytes(1025), words(base), "ABI")
    add("new_ABI_over_extent", words(base), bytes(1025), "ABI")
    assert len({x["name"] for x in result}) == len(result) == 348
    return result


def describe(item):
    return {"name": item["name"], "category": item["category"], "layout": item["layout"],
        "offsets": list(item["offsets"]), "old": {"bytes": len(item["old"]), "sha256": sha(item["old"])},
        "new": {"bytes": len(item["new"]), "sha256": sha(item["new"])},
        "expected_abi": item["expected"][0], "expected_core": item["expected"][1]}


def identities(compiler):
    result = {}
    for prefix, root, files in (("local/", ROOT, LOCAL_FILES), ("compiler/", compiler, COMPILER_FILES)):
        for file in files:
            raw = (root / file).read_bytes()
            result[prefix + file] = {"bytes": len(raw), "sha256": sha(raw)}
    assert result["local/ndu_y128_order.hepta"]["sha256"] == SOURCE_SHA
    assert result["local/build_v1/ndu_y128_order.so"]["sha256"] == ELF_SHA
    assert result["compiler/hepta/hia_program_native.py"]["sha256"] == COMPILER_SHA
    receipt = json.loads((ROOT / "build_v1/build_receipt.json").read_bytes())
    assert receipt["core_sha256"] == CORE_SHA and receipt["artifact_sha256"] == ELF_SHA
    assert receipt["exports"] == ["ndu_y128_order"]
    assert receipt["foreign_buffer_exports"] == [["ndu_y128_order", 1024]]
    return result


def freeze(compiler):
    matrix = cases()
    protocol = {"schema": "hepta.ndu-y128-order.qualification-protocol.v2", "native_calls": len(matrix),
        "source_identities": identities(compiler), "matrix": [describe(x) for x in matrix],
        "case_counts": dict(Counter(x["category"] for x in matrix)),
        "source_identity": SOURCE_SHA, "artifact_identity": ELF_SHA,
        "oracle": "decode binary64 to exact Fraction; fixed support and coordinate order; independent Q128 F intervals for legal words",
        "law": {"rows": 128, "uniform": True, "epsilon": "1", "beta_binary64_bits": "3fb999999999999a",
                "Y_min": "-9/4", "Y_max": "-1/4"},
        "limits": {"cpu_count": 1, "address_space_bytes": 512 << 20, "CPU_seconds": 60, "wall_seconds": 120},
        "model_calls": 0, "checkpoint_reads": 0, "remote_compute": False, "production_adoptions": 0,
        "scope": "public fixed-law native qualification; no model quality or owner authority claim"}
    print(json.dumps({"status": "FROZEN_NOT_EXECUTED", "protocol": save(ROOT / "PROTOCOL.v2.declared.public.json", protocol),
                      "native_calls": len(matrix), "counts": protocol["case_counts"]}))


def owners(item):
    a, b = item["old"], item["new"]
    ao, bo = item["offsets"]
    if item["layout"] == "same_owner":
        assert a == b and ao == bo
        raw = [b"\xa5" * ao + a + b"\x5a" * 32]
        views = [(0, ao, len(a)), (0, ao, len(b))]
    elif item["layout"] == "partial_alias":
        assert a == b == words([word(-1.)] * 128)
        raw = [b"\xa5" * ao + a + a[-8:] + b"\x5a" * 32]
        views = [(0, ao, len(a)), (0, ao + 8, len(b))]
    elif item["layout"] == "adjacent":
        raw = [b"\xa5" * ao + a + b + b"\x5a" * 32]
        views = [(0, ao, len(a)), (0, ao + len(a), len(b))]
    else:
        raw = [b"\xa5" * ao + a + b"\x5a" * 32, b"\xb6" * bo + b + b"\x6b" * 32]
        views = [(0, ao, len(a)), (1, bo, len(b))]
    assert [raw[o][p:p+n] for o,p,n in views] == [a,b]
    return raw, views


def run(compiler, output):
    output.mkdir(parents=True, exist_ok=False)
    started, cpu = time.monotonic(), time.process_time()
    report = {"schema": "hepta.ndu-y128-order.qualification-result.v2", "status": "FAILED_RETAINED", "native_dispatches": 0,
        "native_calls": 0, "full_owned_bytes_unchanged": 0, "native_seconds": 0., "native_CPU_seconds": 0.,
        "model_calls": 0, "checkpoint_reads": 0, "gradient_calls": 0, "production_adoptions": 0,
        "all_input_lowering_proof": False, "observations": []}
    try:
        protocol_raw = (ROOT / "PROTOCOL.v2.declared.public.json").read_bytes()
        protocol = json.loads(protocol_raw)
        report["protocol_sha256"] = sha(protocol_raw)
        before = identities(compiler)
        matrix = cases()
        assert before == protocol["source_identities"] and [describe(x) for x in matrix] == protocol["matrix"]
        sys.path.insert(0, str(compiler))
        from hepta.hia_agent_runner import _sealed_native_functions, BUFFER_PROFILE
        signatures = {"ndu_y128_order": {"abi": BUFFER_PROFILE, "params": ["readbuf", "readbuf"], "returns": ["u32"]}}
        with (output / "observations.ndjson").open("x", encoding="utf-8") as log:
            def event(item):
                log.write(json.dumps(item, sort_keys=True, allow_nan=False) + "\n"); log.flush()
            with _sealed_native_functions((ROOT / "build_v1/ndu_y128_order.so").read_bytes(), signatures) as functions:
                function = functions["ndu_y128_order"]
                for item in matrix:
                    original, views = owners(item)
                    buffers = [(ctypes.c_ubyte * len(b)).from_buffer_copy(b) for b in original]
                    addresses = [ctypes.addressof(b) for b in buffers]
                    args = [(addresses[owner] + offset, length) for owner, offset, length in views]
                    row = describe(item)
                    event({"event": "dispatch", **row}); report["native_dispatches"] += 1
                    t, c = time.monotonic(), time.process_time()
                    actual = int(function(args[0][0], args[0][1], args[1][0], args[1][1]))
                    elapsed, elapsed_cpu = time.monotonic() - t, time.process_time() - c
                    report["native_calls"] += 1
                    report["native_seconds"] += elapsed; report["native_CPU_seconds"] += elapsed_cpu
                    observed = [bytes(b) for b in buffers]
                    row.update(actual_abi=actual >> 32, actual_core=actual & 0xffffffff,
                        native_seconds=elapsed, full_owned_bytes_unchanged=observed == original)
                    event({"event": "native_return", **row})
                    report["observations"].append(row)
                    if item["expected"][0] == 0 and item["expected"][1] in (0, 1, 2):
                        a, b = exact_values(item["old"]), exact_values(item["new"])
                        old_F, new_F = F_interval(a), F_interval(b)
                        lo, hi = new_F[0] - old_F[1], new_F[1] - old_F[0]
                        row["F_difference_interval"] = [str(lo), str(hi)]
                        mean_delta = sum((y - x for x, y in zip(a, b)), Fraction()) / 128
                        if item["expected"][1] == 1:
                            bound = (1 - 2 * BETA) * mean_delta
                            assert bound > 0 and hi >= bound and lo > 0
                            row["analytic_positive_gain_lower_bound"] = str(bound)
                        if item["category"] == "mixed_positive": assert lo > 0
                        if item["category"] == "mixed_negative": assert hi < 0
                        if item["category"] == "mixed_equal": assert old_F == new_F
                    assert (actual >> 32, actual & 0xffffffff) == item["expected"], item["name"]
                    assert observed == original, item["name"]
                    report["full_owned_bytes_unchanged"] += 1
                    event({"event": "verified", **row})
        assert report["native_calls"] == report["native_dispatches"] == report["full_owned_bytes_unchanged"] == len(matrix)
        assert identities(compiler) == before and (ROOT / "PROTOCOL.v2.declared.public.json").read_bytes() == protocol_raw
        report.update(status="PASSED_FROZEN_PUBLIC_MATRIX", source_identities=before, artifact_sha256=ELF_SHA, core_sha256=CORE_SHA,
            source_unchanged=True, sealed_loader="original _sealed_native_functions", case_counts=protocol["case_counts"],
            observations_sha256=sha((output / "observations.ndjson").read_bytes()))
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        report.update(wall_seconds=time.monotonic() - started, CPU_seconds=time.process_time() - cpu,
                      peak_rss_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024)
        identity = save(output / "RESULT.json", report)
        print(json.dumps({"status": report["status"], "native_calls": report["native_calls"], "result": identity}))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--compiler", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--freeze", action="store_true")
    action.add_argument("--output", type=Path)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    os.nice(10); signal.alarm(120); sys.dont_write_bytecode = True
    compiler = args.compiler.resolve(strict=True)
    if args.freeze: freeze(compiler)
    else: run(compiler, args.output)


if __name__ == "__main__":
    main()
