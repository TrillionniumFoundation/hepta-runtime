"""Bounded public qualification; oracle expected bytes never populate actual output."""
import argparse
from collections import Counter
import ctypes
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))
from reference import SIGN, ONE, admitted, exact_product
from cases import all_cases

MAX_BYTES = 524288
EXPECTED_ELF = "e9cd0b073c57d8d5635479d394cc09d83c2836041d39ec7f32664aaf9643915b"
EXPECTED_CORE = "d4b2a46f0c248fabb4cf4bff2906d05a716e578dc5a3acb61c94f5463b413cb8"
EXPECTED_SCALAR = "82edaccd1905daa0d8c17b32405377af2b01a5315b327e5efae7730622a411e6"
EXPECTED_COMPILER = "6af8724c9127b1357ec1d3906f5d5e0a732736fb8f5361b0237c82612dfc592c"
SCALES = (("positive_zero", 0), ("negative_zero", SIGN), ("one", ONE),
          ("half", 0x3fe0000000000000), ("three_quarters", 0x3fe8000000000000),
          ("below_one", ONE - 1), ("minsub", 1), ("three_minsub", 3),
          ("two_to_minus_53", (1023 - 53) << 52))
COMPILER_FILES = ("hepta/hia_program_native.py", "hepta/hia_agent_runner.py",
                  "hepta/hia_native_byte_abi.py", "hepta/hia_agent_buffers.py",
                  "hepta/hia_program_selfhost.py", "hepta/native_mapping_identity.py")
LOCAL_FILES = ("bulk_function.hepta", "build.py", "qualify_bulk.py",
               "build_v2/BUILD_RESULT.json", "build_v2/build_receipt.json",
               "build_v2/core.json", "build_v2/weight_f64_scale_bulk.hepta",
               "build_v2/weight_f64_scale_bulk.o", "build_v2/weight_f64_scale_bulk.so",
               "../weight_f64_scale.hepta", "../reference.py", "../cases.py")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded_words(words):
    return b"".join(word.to_bytes(8, "little") for word in words)


def corpus():
    return tuple(dict.fromkeys(w for _, _, w, k in all_cases() if admitted(w, k)))


def make_case(name, category, source, scale, *, destination_length=None,
              abi=0, core=1, alignment=(0, 0), layout="disjoint"):
    n = len(source)
    destination_length = n if destination_length is None else destination_length
    target = b"\xd3" * destination_length
    if layout == "disjoint":
        si, di = 32 + alignment[0], 32 + alignment[1]
        owners = [b"\xa5" * si + source + b"\x5a" * 32,
                  b"\x96" * di + target + b"\x69" * 32]
        source_view, destination_view = (0, si, n), (1, di, destination_length)
    elif layout == "adjacent":
        assert alignment == (0, 0)
        owners = [b"\xa5" * 32 + source + target + b"\x5a" * 32]
        source_view, destination_view = (0, 32, n), (0, 32 + n, destination_length)
    elif layout in ("same", "forward_overlap", "reverse_overlap"):
        assert n == destination_length and n >= 16 and abi == 4 and core == 0
        si = 40 if layout == "reverse_overlap" else 32
        di = 40 if layout == "forward_overlap" else 32
        backing = bytearray(b"\xc3" * (max(si, di) + n + 32))
        backing[si:si + n] = source
        owners = [bytes(backing)]
        source_view, destination_view = (0, si, n), (0, di, n)
    else:
        raise ValueError(layout)
    expected = list(owners)
    output = None
    if abi == 0 and core == 1:
        assert n == destination_length and n % 8 == 0 and n <= MAX_BYTES
        words = [int.from_bytes(source[i:i + 8], "little") for i in range(0, n, 8)]
        assert all(admitted(word, scale) for word in words)
        output = encoded_words(exact_product(word, scale) for word in words)
        oi, offset, size = destination_view
        value = bytearray(expected[oi]); value[offset:offset + size] = output
        expected[oi] = bytes(value)
    return {"name": name, "category": category, "source_view": source_view,
            "destination_view": destination_view, "owners": owners, "expected": expected,
            "scale": scale, "abi": abi, "core": core, "output": output,
            "alignment": alignment, "layout": layout}


def make_cases():
    words = corpus()
    raw = encoded_words(words)
    maximum = encoded_words(words[i % len(words)] for i in range(65536))
    cases = []
    for label, scale in SCALES:
        cases.append(make_case("corpus_" + label, "finite_corpus", raw, scale))
    for label, scale in SCALES:
        cases.append(make_case("maximum_" + label, "maximum_65536_words", maximum, scale))
    for label, scale in SCALES:
        cases.append(make_case("unaligned_" + label, "unaligned", raw, scale, alignment=(1, 3)))
    cases.append(make_case("empty", "empty", b"", ONE))
    cases.append(make_case("adjacent_owned_ranges", "adjacent", raw[:24], ONE, layout="adjacent"))
    invalid_weights = [sign | value for sign in (0, SIGN) for value in
                       (0x7ff0000000000000, 0x7ff0000000000001,
                        0x7ff8000000000000, 0x7fffffffffffffff)]
    for invalid in invalid_weights:
        for position, label in ((0, "first"), (16, "middle"), (32, "last")):
            values = list(words[:33]); values[position] = invalid
            cases.append(make_case("nonfinite_%016x_%s" % (invalid, label),
                                   "invalid_weight", encoded_words(values), ONE, core=2))
    bad_scales = (("negative_nonzero", SIGN | 1), ("above_one", ONE + 1),
                  ("positive_infinity", 0x7ff0000000000000),
                  ("negative_infinity", 0xfff0000000000000),
                  ("nan", 0x7ff8000000000000))
    for label, scale in bad_scales:
        cases.append(make_case("invalid_scale_" + label, "invalid_scale", raw[:264], scale, core=2))
    cases.append(make_case("destination_longer", "length_mismatch", raw[:24], ONE,
                           destination_length=32, core=2))
    cases.append(make_case("destination_shorter", "length_mismatch", raw[:32], ONE,
                           destination_length=24, core=2))
    cases.append(make_case("seven_byte_tail", "partial_word", raw[:24] + b"\x01" * 7, ONE, core=2))
    oversized = bytes(MAX_BYTES + 8)
    cases.append(make_case("source_over_extent", "abi_extent", oversized, ONE,
                           destination_length=16, abi=1, core=0))
    cases.append(make_case("destination_over_extent", "abi_extent", raw[:16], ONE,
                           destination_length=MAX_BYTES + 8, abi=1, core=0))
    cases.append(make_case("both_over_extent", "abi_extent", oversized, ONE, abi=1, core=0))
    for layout in ("same", "forward_overlap", "reverse_overlap"):
        cases.append(make_case("owned_" + layout, "abi_mutable_alias", raw[:264], ONE,
                               abi=4, core=0, layout=layout))
    assert len(cases) == 67 and len({case["name"] for case in cases}) == 67
    return cases


def describe(case):
    return {"name": case["name"], "category": case["category"],
            "source_view": list(case["source_view"]), "destination_view": list(case["destination_view"]),
            "owners": [{"bytes": len(value), "sha256": sha(value)} for value in case["owners"]],
            "expected_owners": [sha(value) for value in case["expected"]],
            "scale_hex": "%016x" % case["scale"], "expected_abi_status": case["abi"],
            "expected_core_status": case["core"], "alignment": list(case["alignment"]),
            "layout": case["layout"],
            "expected_output_sha256": None if case["output"] is None else sha(case["output"])}


def identities(compiler):
    result = {}
    for name in LOCAL_FILES:
        data = (ROOT / name).read_bytes()
        result["local/" + name] = {"bytes": len(data), "sha256": sha(data)}
    for name in COMPILER_FILES:
        data = (compiler / name).read_bytes()
        result["compiler/" + name] = {"bytes": len(data), "sha256": sha(data)}
    assert result["local/../weight_f64_scale.hepta"]["sha256"] == EXPECTED_SCALAR
    assert result["local/build_v2/weight_f64_scale_bulk.so"]["sha256"] == EXPECTED_ELF
    assert result["compiler/hepta/hia_program_native.py"]["sha256"] == EXPECTED_COMPILER
    return result


def review_source_binding():
    scalar = (ROOT.parent / "weight_f64_scale.hepta").read_bytes()
    header, exports, body = scalar.split(b"\n", 2)
    assert header == b"hia-asm.v1 hepta.hia.program.v8 weight_f64_scale"
    assert exports == b"exports(weight_f64_scale_admit,weight_f64_scale_rne)"
    combined = b"hia-asm.v1 hepta.hia.program.v9 weight_f64_scale_bulk\n" + body + (ROOT / "bulk_function.hepta").read_bytes()
    assert combined == (ROOT / "build_v2/weight_f64_scale_bulk.hepta").read_bytes()
    receipt = json.loads((ROOT / "build_v2/build_receipt.json").read_text())
    assert receipt["core_sha256"] == EXPECTED_CORE and receipt["artifact_sha256"] == EXPECTED_ELF
    assert receipt["foreign_buffer_exports"] == [["weight_f64_scale_buffer", MAX_BYTES]]
    assert receipt["profile"] == "hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1"


def save_new(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def freeze(compiler):
    review_source_binding()
    cases = make_cases()
    raw = encoded_words(corpus())
    with (ROOT / "PUBLIC_CORPUS.f64le").open("xb") as stream:
        stream.write(raw)
    protocol = {"schema": "hepta.weight-f64-scale.bulk-qualification-protocol.v1",
                "scope": "public-only native buffer qualification; no model/checkpoint/remote work",
                "native_calls": 67, "source_identities": identities(compiler),
                "corpus_words": len(raw) // 8, "corpus_sha256": sha(raw),
                "case_counts": dict(Counter(case["category"] for case in cases)),
                "matrix": [describe(case) for case in cases],
                "expected_success_calls": 29, "expected_core_rejections": 32,
                "expected_abi_rejections": 6,
                "expected_output_words": sum(len(case["output"]) // 8 for case in cases if case["output"] is not None),
                "resource_budget": {"address_space_bytes": 512 << 20, "cpu_count": 1,
                                    "cpu_seconds": 60, "wall_seconds": 120},
                "all_input_machine_proof": False, "lowering_refinement_proven": False,
                "oracle": "independent full-integer exact_product, expected bytes only",
                "destination_initialization": "public poison bytes, never expected output",
                "termination_claim": "bounded source argument plus finite observed calls"}
    save_new(ROOT / "PROTOCOL.declared.public.json", protocol)
    print(json.dumps({"status": "frozen_not_executed", "protocol_sha256": sha((ROOT / "PROTOCOL.declared.public.json").read_bytes()),
                      "corpus_words": protocol["corpus_words"], "native_calls": 67,
                      "expected_output_words": protocol["expected_output_words"]}))


def limits():
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 << 20, 32 << 20))
    signal.alarm(120)
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    os.nice(10)


def run(compiler, output):
    limits()
    started, cpu_started = time.monotonic(), time.process_time()
    output.mkdir(parents=True, exist_ok=False)
    report = {"schema": "hepta.weight-f64-scale.bulk-qualification-result.v1", "status": "started",
              "native_calls": 0, "native_dispatches": 0, "compared_output_words": 0,
              "success_calls": 0, "core_rejections": 0, "abi_rejections": 0,
              "unchanged_rejections": 0, "source_unchanged_calls": 0, "canary_pass_calls": 0,
              "model_calls": 0, "gradient_calls": 0, "checkpoint_reads": 0,
              "remote_compute": False, "all_input_machine_proof": False,
              "lowering_refinement_proven": False, "native_call_seconds": 0.0,
              "native_call_cpu_seconds": 0.0, "observations": []}
    try:
        protocol_raw = (ROOT / "PROTOCOL.declared.public.json").read_bytes()
        protocol = json.loads(protocol_raw)
        report["protocol_sha256"] = sha(protocol_raw)
        review_source_binding()
        original = identities(compiler)
        assert original == protocol["source_identities"]
        cases = make_cases()
        assert [describe(case) for case in cases] == protocol["matrix"]
        assert sha((ROOT / "PUBLIC_CORPUS.f64le").read_bytes()) == protocol["corpus_sha256"]
        report["source_identities"] = original
        report["artifact_sha256"] = EXPECTED_ELF
        report["core_sha256"] = EXPECTED_CORE
        report["cpu_affinity"] = sorted(os.sched_getaffinity(0))
        report["resource_budget"] = protocol["resource_budget"]
        sys.path.insert(0, str(compiler))
        from hepta.hia_agent_runner import _sealed_native_functions, BUFFER_PROFILE
        signatures = {"weight_f64_scale_buffer": {"abi": BUFFER_PROFILE,
                      "params": ["readbuf", "mutbuf", "u64"], "returns": ["u32"]}}
        data = (ROOT / "build_v2/weight_f64_scale_bulk.so").read_bytes()
        with (output / "observations.ndjson").open("x", encoding="utf-8") as log:
            def event(value):
                log.write(json.dumps(value, sort_keys=True, allow_nan=False) + "\n")
                log.flush()
            with _sealed_native_functions(data, signatures) as functions:
                fn = functions["weight_f64_scale_buffer"]
                for index, case in enumerate(cases, 1):
                    buffers = [(ctypes.c_ubyte * len(value)).from_buffer_copy(value) for value in case["owners"]]
                    addresses = [ctypes.addressof(buf) for buf in buffers]
                    assert all(address % 8 == 0 for address in addresses)
                    so, si, sn = case["source_view"]
                    do, di, dn = case["destination_view"]
                    src, dst = addresses[so] + si, addresses[do] + di
                    if case["layout"] == "disjoint":
                        assert src + sn <= dst or dst + dn <= src or sn == 0 or dn == 0
                    source_before = bytes(buffers[so])[si:si + sn]
                    row = {"index": index, "name": case["name"], "category": case["category"],
                           "source_length": sn, "destination_length": dn,
                           "source_address_mod_8": src % 8, "destination_address_mod_8": dst % 8,
                           "scale_hex": "%016x" % case["scale"]}
                    assert case["category"] != "unaligned" or (src % 8, dst % 8) == (1, 3)
                    event({"event": "dispatch", **row, "expected_abi": case["abi"], "expected_core": case["core"]})
                    report["native_dispatches"] += 1
                    before, cpu_before = time.monotonic(), time.process_time()
                    actual = int(fn(src, sn, dst, dn, case["scale"]))
                    elapsed, cpu_elapsed = time.monotonic() - before, time.process_time() - cpu_before
                    report["native_calls"] += 1
                    report["native_call_seconds"] += elapsed
                    report["native_call_cpu_seconds"] += cpu_elapsed
                    observed = [bytes(buf) for buf in buffers]
                    source_unchanged = observed[so][si:si + sn] == source_before
                    canaries = all(after[:32] == initial[:32] and after[-32:] == initial[-32:]
                                   for initial, after in zip(case["owners"], observed))
                    exact_owners = observed == case["expected"]
                    abi, core = actual >> 32, actual & 0xffffffff
                    actual_output = observed[do][di:di + dn]
                    row.update(abi_status=abi, core_status=core, native_seconds=elapsed,
                               native_cpu_seconds=cpu_elapsed, source_unchanged=source_unchanged,
                               canaries_unchanged=canaries, full_owner_bytes_match=exact_owners,
                               actual_destination_sha256=sha(actual_output),
                               actual_owners_sha256=[sha(value) for value in observed])
                    event({"event": "return", **row})
                    report["observations"].append(row)
                    assert actual == ((case["abi"] << 32) | case["core"]), (case["name"], actual)
                    assert source_unchanged and canaries and exact_owners, case["name"]
                    report["source_unchanged_calls"] += 1
                    report["canary_pass_calls"] += 1
                    if abi:
                        report["abi_rejections"] += 1
                    elif core == 2:
                        report["core_rejections"] += 1
                    else:
                        assert core == 1 and actual_output == case["output"]
                        report["success_calls"] += 1
                        report["compared_output_words"] += len(actual_output) // 8
                        path = output / ("%02d_%s.f64le" % (index, case["name"]))
                        with path.open("xb") as stream:
                            stream.write(actual_output)
                        row["actual_output_file"] = path.name
                    if abi or core == 2:
                        assert observed == case["owners"]
                        report["unchanged_rejections"] += 1
        assert report["native_calls"] == report["native_dispatches"] == 67
        assert report["success_calls"] == protocol["expected_success_calls"]
        assert report["core_rejections"] == protocol["expected_core_rejections"]
        assert report["abi_rejections"] == protocol["expected_abi_rejections"]
        assert report["compared_output_words"] == protocol["expected_output_words"]
        assert report["unchanged_rejections"] == 38
        assert report["source_unchanged_calls"] == report["canary_pass_calls"] == 67
        assert identities(compiler) == original
        assert sha((ROOT / "PROTOCOL.declared.public.json").read_bytes()) == report["protocol_sha256"]
        report["sources_unchanged"] = True
        report["sealed_mapping_owner"] = "original _sealed_native_functions"
        report["observations_sha256"] = sha((output / "observations.ndjson").read_bytes())
        report["status"] = "PASSED_FROZEN_PUBLIC_MATRIX"
    except BaseException as error:
        report["status"] = "FAILED_RETAINED"
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        report["wall_seconds"] = time.monotonic() - started
        report["cpu_seconds"] = time.process_time() - cpu_started
        report["max_rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        save_new(output / "RESULT.json", report)
        print(json.dumps({key: report[key] for key in ("status", "native_calls", "compared_output_words",
                         "core_rejections", "abi_rejections", "wall_seconds", "cpu_seconds", "max_rss_kib")}))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--compiler", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--freeze", action="store_true")
    action.add_argument("--output", type=Path)
    args = parser.parse_args()
    compiler = args.compiler.resolve(strict=True)
    if args.freeze:
        limits()
        freeze(compiler)
    else:
        run(compiler, args.output)


if __name__ == "__main__":
    main()
