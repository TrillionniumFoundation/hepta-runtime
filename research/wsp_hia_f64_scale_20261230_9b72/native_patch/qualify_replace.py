"""Frozen public qualification of the existing sparse-replace ELF; no models or builds."""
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
MAX_BYTES, MAX_PATCH_BYTES = 524288, 24576
SOURCE_SHA = "e4cc1a97b4c320b870660bea401309ac0387ec8f65ddc0ee6d5dd0b904dfe16a"
CORE_SHA = "3c63f279bb4faee40ff08855eef2308b52d81cbf4256712b8ad568c4360ba131"
ELF_SHA = "dd7415d1f5df7c5ee75a006f93dc305188997c1f48aab23619c2fae91570ec83"
COMPILER_SHA = "6af8724c9127b1357ec1d3906f5d5e0a732736fb8f5361b0237c82612dfc592c"
CORPUS = tuple(int(x, 16) for x in (
    "0000000000000000", "8000000000000000", "0000000000000001", "8000000000000001",
    "000fffffffffffff", "800fffffffffffff", "0010000000000000", "8010000000000000",
    "3ff0000000000000", "bff0000000000000", "7fefffffffffffff", "ffefffffffffffff"))
BAD_WORDS = tuple(sign | x for sign in (0, 1 << 63) for x in (
    0x7ff0000000000000, 0x7ff0000000000001, 0x7ff8000000000000, 0x7fffffffffffffff))
COMPILER_FILES = (
    "hepta/hia_program_native.py", "hepta/hia_agent_runner.py", "hepta/hia_native_byte_abi.py",
    "hepta/hia_agent_buffers.py", "hepta/hia_program_selfhost.py",
    "hepta/native_mapping_identity.py", "hepta/hia_byte_wrapper_selection.py")
LOCAL_FILES = (
    "weight_f64_replace_buffer.hepta", "build.py", "qualify_replace.py",
    "build_v1/BUILD_RESULT.json", "build_v1/weight_f64_replace_buffer.hepta",
    "build_v2/BUILD_RESULT.json", "build_v2/build_receipt.json", "build_v2/core.json",
    "build_v2/weight_f64_replace_buffer.hepta", "build_v2/weight_f64_replace_buffer.o",
    "build_v2/weight_f64_replace_buffer.so")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def words(values):
    return b"".join(x.to_bytes(8, "little") for x in values)


def records(values):
    return b"".join(words(row) for row in values)


def expected_replacement(source, patch):
    """Independent byte specification, never used to initialize actual target."""
    result = bytearray(source)
    for position in range(0, len(patch), 24):
        index = int.from_bytes(patch[position:position + 8], "little")
        old, new = patch[position + 8:position + 16], patch[position + 16:position + 24]
        begin = index * 8
        assert begin + 8 <= len(source) and source[begin:begin + 8] == old
        result[begin:begin + 8] = new
    return bytes(result)


def make_case(name, category, source, patch, *, target_length=None,
              abi=0, core=1, layout="disjoint", alignment=(0, 0, 0)):
    sn, pn = len(source), len(patch)
    dn = sn if target_length is None else target_length
    poison = b"\xd3" * dn
    if layout == "disjoint":
        si, pi, di = (32 + x for x in alignment)
        owners = [b"\xa5" * si + source + b"\x5a" * 32,
                  b"\xb6" * pi + patch + b"\x6b" * 32,
                  b"\x96" * di + poison + b"\x69" * 32]
        sv, pv, dv = (0, si, sn), (1, pi, pn), (2, di, dn)
    elif layout == "adjacent":
        owners = [b"\xa5" * 32 + source + patch + poison + b"\x5a" * 32]
        sv, pv, dv = (0, 32, sn), (0, 32 + sn, pn), (0, 32 + sn + pn, dn)
    elif layout == "readonly_same":
        assert source == patch
        owners = [b"\xa5" * 32 + source + b"\x5a" * 32,
                  b"\x96" * 32 + poison + b"\x69" * 32]
        sv, pv, dv = (0, 32, sn), (0, 32, pn), (1, 32, dn)
    elif layout.startswith("alias_"):
        assert abi == 4 and core == 0
        _, partner, direction = layout.split("_")
        ro = 40 if direction == "reverse" else 32
        to = 40 if direction == "forward" else 32
        data = source if partner == "source" else patch
        backing = bytearray(b"\xd3" * (max(ro + len(data), to + dn) + 32))
        backing[:32], backing[-32:] = b"\xa5" * 32, b"\x5a" * 32
        backing[ro:ro + len(data)] = data
        if partner == "source":
            owners = [bytes(backing), b"\xb6" * 32 + patch + b"\x6b" * 32]
            sv, pv, dv = (0, ro, sn), (1, 32, pn), (0, to, dn)
        else:
            assert partner == "patch"
            owners = [b"\xa5" * 32 + source + b"\x5a" * 32, bytes(backing)]
            sv, pv, dv = (0, 32, sn), (1, ro, pn), (1, to, dn)
    else:
        raise ValueError(layout)
    for owner, offset, size in (sv, pv, dv):
        assert offset >= 32 and offset + size + 32 <= len(owners[owner])
    assert owners[sv[0]][sv[1]:sv[1] + sv[2]] == source
    assert owners[pv[0]][pv[1]:pv[1] + pv[2]] == patch
    expected, output = list(owners), None
    if abi == 0 and core == 1:
        assert sn == dn and sn % 8 == 0 and sn <= MAX_BYTES
        assert pn % 24 == 0 and pn <= MAX_PATCH_BYTES
        output = expected_replacement(source, patch)
        oi, offset, size = dv
        value = bytearray(expected[oi]); value[offset:offset + size] = output
        expected[oi] = bytes(value)
    return dict(name=name, category=category, source_view=sv, patch_view=pv, destination_view=dv,
                owners=owners, expected=expected, source=source, patch=patch, output=output,
                abi=abi, core=core, layout=layout, alignment=alignment)


def make_cases():
    c, cases = CORPUS, []
    source = words(c)
    def add(name, category, src, rows=(), **kwargs):
        cases.append(make_case(name, category, src, rows if isinstance(rows, bytes) else records(rows), **kwargs))
    add("empty_all", "success", b"")
    add("nonempty_no_patch", "success", source)
    add("first_positive_zero_to_negative", "success", source, [(0, c[0], c[1])])
    add("last_word_replace", "success", source, [(11, c[11], 0x3ff8000000000000)])
    add("three_sparse_holes", "success", source, [(0, c[0], c[10]), (5, c[5], c[6]), (11, c[11], c[0])])
    add("all_small_elements", "success", source, [(i, c[i], c[(i + 1) % 12]) for i in range(12)])
    add("bitwise_noop_record", "success", source, [(3, c[3], c[3])])
    add("negative_zero_to_positive", "success", words([c[1]]), [(0, c[1], c[0])])
    add("finite_extremes_sign_swap", "success", words([c[10], c[11]]), [(0, c[10], c[11]), (1, c[11], c[10])])
    maximum = words(c[i % 12] for i in range(65536))
    add("maximum_words_no_patch", "success", maximum)
    indices = [65535 * j // 1023 for j in range(1024)]
    assert indices[0] == 0 and indices[-1] == 65535 and len(set(indices)) == 1024
    add("maximum_words_1024_records", "success", maximum, [(i, c[i % 12], c[(i + 1) % 12]) for i in indices])
    add("all_three_unaligned", "success", source, [(0, c[0], c[1]), (11, c[11], c[8])], alignment=(1, 3, 5))
    add("three_adjacent_views", "success", source, [(0, c[0], c[1])], layout="adjacent")
    same = words([0, 0, c[8]])
    add("readonly_source_patch_same", "success", same, same, layout="readonly_same")
    add("target_shorter", "layout", words([c[0], c[8]]), target_length=8, core=2)
    add("target_longer", "layout", words([c[0]]), target_length=16, core=2)
    add("source_partial_seven_bytes", "layout", b"\0" * 7, core=2)
    for size in (1, 23, 25):
        add("patch_partial_%d_bytes" % size, "layout", words([0]), b"\0" * size, core=2)
    add("patch_1025_records", "layout", words(c[i % 12] for i in range(2048)),
        [(i, c[i % 12], c[(i + 1) % 12]) for i in range(1025)], core=2)
    for bad in BAD_WORDS:
        for pos in (0, 16, 32):
            value = [c[i % 12] for i in range(33)]; value[pos] = bad
            add("source_nonfinite_%016x_at_%d" % (bad, pos), "source_nonfinite", words(value), core=3)
    add("empty_source_with_record", "index_order", b"", [(0, 0, c[8])], core=4)
    add("index_equal_word_count", "index_order", source, [(12, 0, c[8])], core=4)
    add("index_u64_max", "index_order", source, [((1 << 64) - 1, 0, c[8])], core=4)
    add("index_high_bit", "index_order", source, [(1 << 63, 0, c[8])], core=4)
    add("duplicate_identical", "index_order", source, [(0, c[0], c[8]), (0, c[0], c[8])], core=4)
    add("duplicate_conflicting", "index_order", source, [(0, c[0], c[8]), (0, c[0], c[9])], core=4)
    add("descending_indices", "index_order", source, [(2, c[2], c[8]), (1, c[1], c[9])], core=4)
    add("last_index_out_of_range", "index_order", source, [(0, c[0], c[8]), (12, 0, c[9])], core=4)
    for pos in range(3):
        entries = [(i, c[i], c[8]) for i in (0, 5, 11)]
        i, old, new = entries[pos]; entries[pos] = (i, old ^ 1, new)
        add("old_mismatch_record_%d" % pos, "old_mismatch", source, entries, core=5)
    add("old_positive_zero_expected_negative", "old_mismatch", words([c[0]]), [(0, c[1], c[8])], core=5)
    add("old_negative_zero_expected_positive", "old_mismatch", words([c[1]]), [(0, c[0], c[8])], core=5)
    add("old_expected_nan_actual_finite", "old_mismatch", words([c[0]]), [(0, 0x7ff8000000000000, c[8])], core=5)
    positions = [(BAD_WORDS[0], i) for i in (0, 1, 2)] + [
        (BAD_WORDS[4], 2), (BAD_WORDS[1], 0), (BAD_WORDS[2], 1),
        (BAD_WORDS[3], 2), (BAD_WORDS[5], 2), (BAD_WORDS[6], 2), (BAD_WORDS[7], 2)]
    assert len(positions) == 10 and {b for b, _ in positions} == set(BAD_WORDS)
    for bad, pos in positions:
        entries = [(i, c[i], c[8]) for i in (0, 5, 11)]
        i, old, _ = entries[pos]; entries[pos] = (i, old, bad)
        add("new_nonfinite_%016x_record_%d" % (bad, pos), "new_nonfinite", source, entries, core=6)
    add("abi_source_over_extent", "abi_extent", b"\0" * (MAX_BYTES + 8), target_length=8, abi=1, core=0)
    add("abi_patch_over_extent", "abi_extent", words([0]), b"\0" * (MAX_BYTES + 8), abi=1, core=0)
    add("abi_target_over_extent", "abi_extent", words([0]), target_length=MAX_BYTES + 8, abi=1, core=0)
    for partner in ("source", "patch"):
        for direction in ("same", "forward", "reverse"):
            layout = "alias_%s_%s" % (partner, direction)
            add("abi_" + layout, "abi_mutable_alias", source, [(0, c[0], c[8])], layout=layout, abi=4, core=0)
    assert len(cases) == 78 and len({x["name"] for x in cases}) == 78
    assert Counter(x["category"] for x in cases) == Counter(success=14, layout=7, source_nonfinite=24,
        index_order=8, old_mismatch=6, new_nonfinite=10, abi_extent=3, abi_mutable_alias=6)
    return cases


def describe(case):
    return {"name": case["name"], "category": case["category"],
        "source_view": list(case["source_view"]), "patch_view": list(case["patch_view"]),
        "destination_view": list(case["destination_view"]),
        "owners": [{"bytes": len(x), "sha256": sha(x)} for x in case["owners"]],
        "expected_owners": [sha(x) for x in case["expected"]],
        "source_sha256": sha(case["source"]), "patch_sha256": sha(case["patch"]),
        "expected_abi_status": case["abi"], "expected_core_status": case["core"],
        "layout": case["layout"], "alignment": list(case["alignment"]),
        "expected_output_sha256": None if case["output"] is None else sha(case["output"])}


def identities(compiler):
    result = {}
    for prefix, base, names in (("local/", ROOT, LOCAL_FILES), ("compiler/", compiler, COMPILER_FILES)):
        for name in names:
            data = (base / name).read_bytes()
            result[prefix + name] = {"bytes": len(data), "sha256": sha(data)}
    assert result["local/weight_f64_replace_buffer.hepta"]["sha256"] == SOURCE_SHA
    assert result["local/build_v2/weight_f64_replace_buffer.so"]["sha256"] == ELF_SHA
    assert result["compiler/hepta/hia_program_native.py"]["sha256"] == COMPILER_SHA
    return result


def review_bindings():
    source = (ROOT / "weight_f64_replace_buffer.hepta").read_bytes()
    assert sha(source) == SOURCE_SHA
    assert source == (ROOT / "build_v2/weight_f64_replace_buffer.hepta").read_bytes()
    receipt = json.loads((ROOT / "build_v2/build_receipt.json").read_text())
    assert receipt["core_sha256"] == CORE_SHA and receipt["artifact_sha256"] == ELF_SHA
    assert receipt["foreign_buffer_exports"] == [["weight_f64_replace_buffer", MAX_BYTES]]
    assert receipt["profile"] == "hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1"
    assert receipt["exports"] == ["weight_f64_replace_buffer"]


def save_new(path, payload):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(payload, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def limits():
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 << 20, 32 << 20))
    signal.alarm(120)
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    os.nice(10)


def freeze(compiler):
    review_bindings()
    cases = make_cases()
    protocol = {"schema": "hepta.weight-f64-replace.qualification-protocol.v1",
        "scope": "public bytes only; no model, checkpoint, remote, or production mutation",
        "native_calls": 78, "source_identities": identities(compiler),
        "corpus_words_hex": ["%016x" % x for x in CORPUS],
        "record_encoding": "24 B little-endian u64: index, expected-oldword, new-word",
        "matrix": [describe(x) for x in cases], "case_counts": dict(Counter(x["category"] for x in cases)),
        "expected_success_calls": 14, "expected_core_rejections": 55, "expected_abi_rejections": 9,
        "expected_unchanged_rejections": 64,
        "expected_output_words": sum(len(x["output"]) // 8 for x in cases if x["output"] is not None),
        "owned_input_bytes_all_cases": sum(sum(map(len, x["owners"])) for x in cases),
        "resource_budget": {"address_space_bytes": 512 << 20, "cpu_count": 1, "cpu_seconds": 60, "wall_seconds": 120},
        "oracle": "independent byte copy and replacement slices; predefined negative statuses",
        "destination_initialization": "poison; overlap-negative fixtures retain actual pre-call owner bytes after inputs are installed; never expected output",
        "all_input_machine_proof": False, "lowering_refinement_proven": False,
        "failure_atomicity_scope": "ABI/normal validation rejection; not arbitrary trap or asynchronous termination",
        "termination_claim": "bounded source argument and separately limited finite execution"}
    path = ROOT / "PROTOCOL.declared.public.json"
    save_new(path, protocol)
    print(json.dumps({"status": "frozen_not_executed", "protocol_sha256": sha(path.read_bytes()),
        "native_calls": 78, "case_counts": protocol["case_counts"], "expected_output_words": protocol["expected_output_words"]}))


def run(compiler, output):
    started, cpu_started = time.monotonic(), time.process_time()
    output.mkdir(parents=True, exist_ok=False)
    report = {"schema": "hepta.weight-f64-replace.qualification-result.v1", "status": "started",
        "native_calls": 0, "native_dispatches": 0, "success_calls": 0, "core_rejections": 0,
        "abi_rejections": 0, "unchanged_rejections": 0, "source_unchanged_calls": 0,
        "patch_unchanged_calls": 0, "canary_pass_calls": 0, "full_owner_match_calls": 0,
        "compared_output_words": 0, "model_calls": 0, "gradient_calls": 0, "compiler_calls": 0,
        "checkpoint_reads": 0, "remote_compute": False, "all_input_machine_proof": False,
        "lowering_refinement_proven": False, "native_call_seconds": 0.0,
        "native_call_cpu_seconds": 0.0, "observations": []}
    try:
        raw = (ROOT / "PROTOCOL.declared.public.json").read_bytes()
        protocol = json.loads(raw); report["protocol_sha256"] = sha(raw)
        review_bindings()
        before_identities = identities(compiler)
        assert before_identities == protocol["source_identities"]
        cases = make_cases()
        assert [describe(x) for x in cases] == protocol["matrix"]
        report.update(source_identities=before_identities, artifact_sha256=ELF_SHA, core_sha256=CORE_SHA,
            cpu_affinity=sorted(os.sched_getaffinity(0)), resource_budget=protocol["resource_budget"])
        sys.path.insert(0, str(compiler))
        from hepta.hia_agent_runner import _sealed_native_functions, BUFFER_PROFILE
        signatures = {"weight_f64_replace_buffer": {"abi": BUFFER_PROFILE,
            "params": ["readbuf", "readbuf", "mutbuf"], "returns": ["u32"]}}
        data = (ROOT / "build_v2/weight_f64_replace_buffer.so").read_bytes()
        with (output / "observations.ndjson").open("x", encoding="utf-8") as log:
            def event(payload):
                log.write(json.dumps(payload, sort_keys=True, allow_nan=False) + "\n"); log.flush()
            with _sealed_native_functions(data, signatures) as functions:
                function = functions["weight_f64_replace_buffer"]
                for index, case in enumerate(cases, 1):
                    buffers = [(ctypes.c_ubyte * len(x)).from_buffer_copy(x) for x in case["owners"]]
                    addresses = [ctypes.addressof(x) for x in buffers]
                    assert all(x % 8 == 0 for x in addresses)
                    ranges = [case["source_view"], case["patch_view"], case["destination_view"]]
                    pointers = [addresses[o] + i for o, i, n in ranges]
                    lengths = [n for o, i, n in ranges]
                    snapshots = [bytes(buffers[o])[i:i + n] for o, i, n in ranges]
                    assert snapshots[:2] == [case["source"], case["patch"]]
                    if not case["layout"].startswith("alias_"):
                        assert snapshots[2] == b"\xd3" * lengths[2]
                    if case["alignment"] != (0, 0, 0):
                        assert tuple(x % 8 for x in pointers) == case["alignment"]
                    row = dict(index=index, name=case["name"], category=case["category"],
                        source_length=lengths[0], patch_length=lengths[1], destination_length=lengths[2],
                        addresses_mod_8=[x % 8 for x in pointers], layout=case["layout"])
                    event({"event": "dispatch", **row, "expected_abi": case["abi"], "expected_core": case["core"]})
                    report["native_dispatches"] += 1
                    wall, cpu = time.monotonic(), time.process_time()
                    actual = int(function(pointers[0], lengths[0], pointers[1], lengths[1], pointers[2], lengths[2]))
                    elapsed, cpu_elapsed = time.monotonic() - wall, time.process_time() - cpu
                    report["native_calls"] += 1
                    report["native_call_seconds"] += elapsed; report["native_call_cpu_seconds"] += cpu_elapsed
                    observed = [bytes(x) for x in buffers]
                    views = [observed[o][i:i + n] for o, i, n in ranges]
                    source_ok, patch_ok = views[0] == snapshots[0], views[1] == snapshots[1]
                    canaries = all(a[:32] == b[:32] and a[-32:] == b[-32:] for a, b in zip(case["owners"], observed))
                    owners_ok = observed == case["expected"]
                    abi, core = actual >> 32, actual & 0xffffffff
                    row.update(abi_status=abi, core_status=core, native_seconds=elapsed,
                        native_cpu_seconds=cpu_elapsed, source_unchanged=source_ok, patch_unchanged=patch_ok,
                        canaries_unchanged=canaries, full_owner_bytes_match=owners_ok,
                        actual_destination_sha256=sha(views[2]), actual_owners_sha256=[sha(x) for x in observed])
                    if abi == 0 and core == 1:
                        name = "%02d_%s.f64le" % (index, case["name"])
                        with (output / name).open("xb") as stream: stream.write(views[2])
                        row["actual_output_file"] = name
                    event({"event": "return", **row}); report["observations"].append(row)
                    assert actual == ((case["abi"] << 32) | case["core"]), (case["name"], actual)
                    assert source_ok and patch_ok and canaries and owners_ok, case["name"]
                    report["source_unchanged_calls"] += 1; report["patch_unchanged_calls"] += 1
                    report["canary_pass_calls"] += 1; report["full_owner_match_calls"] += 1
                    if abi: report["abi_rejections"] += 1
                    elif core != 1: report["core_rejections"] += 1
                    else:
                        assert views[2] == case["output"]
                        report["success_calls"] += 1; report["compared_output_words"] += len(views[2]) // 8
                    if abi or core != 1:
                        assert observed == case["owners"]
                        report["unchanged_rejections"] += 1
        assert report["native_calls"] == report["native_dispatches"] == 78
        for key in ("success_calls", "core_rejections", "abi_rejections", "unchanged_rejections"):
            assert report[key] == protocol["expected_" + key]
        assert report["compared_output_words"] == protocol["expected_output_words"]
        assert report["source_unchanged_calls"] == report["patch_unchanged_calls"] == 78
        assert report["canary_pass_calls"] == report["full_owner_match_calls"] == 78
        assert identities(compiler) == before_identities
        assert sha((ROOT / "PROTOCOL.declared.public.json").read_bytes()) == report["protocol_sha256"]
        report.update(sources_unchanged=True, sealed_mapping_owner="original _sealed_native_functions",
            observations_sha256=sha((output / "observations.ndjson").read_bytes()), status="PASSED_FROZEN_PUBLIC_MATRIX")
    except BaseException as error:
        report.update(status="FAILED_RETAINED", error={"type": type(error).__name__, "message": str(error)})
        raise
    finally:
        report.update(wall_seconds=time.monotonic() - started, cpu_seconds=time.process_time() - cpu_started,
            max_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        save_new(output / "RESULT.json", report)
        print(json.dumps({k: report[k] for k in ("status", "native_calls", "compared_output_words",
            "core_rejections", "abi_rejections", "wall_seconds", "cpu_seconds", "max_rss_kib")}))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--compiler", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--freeze", action="store_true")
    action.add_argument("--output", type=Path)
    args = parser.parse_args()
    compiler = args.compiler.resolve(strict=True)
    limits()
    if args.freeze: freeze(compiler)
    else: run(compiler, args.output)


if __name__ == "__main__":
    main()
