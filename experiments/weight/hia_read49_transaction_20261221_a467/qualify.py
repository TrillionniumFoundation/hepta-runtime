# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual READ49 stage/reject/inverse with immutable evidence and native buffers."""
import argparse
import ctypes
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
import zipfile
from generate import source_text
from word_patch import MAX_WORDS, MAX_EDITS, TARGET, pack, reference

ARM = "minimum_norm_qp49"
ARCHIVE_SHA = "0576c1d712ce8b852742250d255b7dd4a9e111121a8a59cddce72fdc6f1c4641"
CHILD_SHA = "647894239473781b73a1100ec199aed59f66bdeda977c343ccb487593c67c763"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def save(path, value):
    raw = value if isinstance(value, bytes) else encoded(value)
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    if path.read_bytes() != raw:
        raise RuntimeError("readback mismatch")
    return pin(raw)


def verified_manifest_file(root, manifest, name):
    matches = [p for p in manifest if p["name"] == name]
    if len(matches) != 1:
        raise ValueError("output manifest identity absent or ambiguous")
    raw = (root / name).read_bytes()
    if pin(raw) != {k: matches[0][k] for k in ("bytes", "sha256")}:
        raise ValueError("output evidence changed")
    return raw


def actual_inputs(args):
    manifest_raw = args.manifest.read_bytes()
    manifest = json.loads(manifest_raw)
    with args.archive.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != ARCHIVE_SHA:
            raise ValueError("completed source archive identity mismatch")
    source_key = "v3/fit/direct_joint196/THETA.f64le"
    parent_identity = manifest["files"][source_key]
    with zipfile.ZipFile(args.archive) as z:
        parent = z.read("assets/" + parent_identity["sha256"])
    if pin(parent) != parent_identity:
        raise ValueError("parent asset identity mismatch")
    candidate = args.candidate.read_bytes()
    if pin(candidate) != {"bytes": 1568, "sha256": CHILD_SHA} or len(parent) != 1568:
        raise ValueError("actual head identity mismatch")
    protocol_raw = (args.evaluation / "PROTOCOL.json").read_bytes()
    protocol = json.loads(protocol_raw)
    sealed = protocol["all_parameters_sealed"][ARM]["parameters"]
    if {k: sealed[k] for k in ("bytes", "sha256")} != pin(candidate):
        raise ValueError("candidate is not the evaluated frozen candidate")
    if protocol["input_manifest"] != pin(manifest_raw):
        raise ValueError("parent and evaluation use different original inputs")
    evroot = args.evaluation / "evaluation"
    output_manifest_raw = (evroot / "OUTPUT_MANIFEST.json").read_bytes()
    output_manifest = json.loads(output_manifest_raw)
    aggregate_raw = verified_manifest_file(evroot, output_manifest, "AGGREGATES.json")
    result_raw = verified_manifest_file(evroot, output_manifest, "RESULT.json")
    result = json.loads(result_raw)
    if result["completed"] is not True or result["counts"]["worlds"] != 305:
        raise ValueError("required completed whole-world evaluation absent")
    words0, words1 = struct.unpack("<196Q", parent), struct.unpack("<196Q", candidate)
    edits = [(i, old, new) for i, (old, new) in enumerate(zip(words0, words1)) if old != new]
    if [edit[0] for edit in edits] != list(range(49, 98)):
        raise ValueError("edit escaped the frozen READ row")
    identity = {"source_archive_sha256": ARCHIVE_SHA, "parent_logical_asset": source_key,
                "parent": pin(parent), "candidate": pin(candidate),
                "input_manifest": pin(manifest_raw), "evaluation_protocol": pin(protocol_raw),
                "evaluation_output_manifest": pin(output_manifest_raw),
                "evaluation_aggregate": pin(aggregate_raw), "evaluation_result": pin(result_raw)}
    return parent, candidate, edits, identity, json.loads(aggregate_raw)["all"]["arms"][ARM]


def cases_for(parent, candidate, edits):
    words0, words1 = struct.unpack("<196Q", parent), struct.unpack("<196Q", candidate)
    cases = []
    def add(name, wire, length):
        status, expected = reference(wire, length)
        cases.append({"name": name, "wire": wire, "status": status, "expected": expected})
    add("actual_read49_forward", pack(words0, words0, edits), len(parent))
    add("actual_read49_inverse", pack(words1, words1, [(i, new, old) for i, old, new in edits]), len(parent))
    add("zero_edit_snapshot_copy", pack(words0, words0, []), len(parent))
    changed = list(words0)
    changed[-1] ^= 1
    add("unmodified_coordinate_stale_snapshot", pack(changed, words0, edits), len(parent))
    for name, new_edits in (
        ("late_old_word_mismatch", edits[:-1] + [(edits[-1][0], edits[-1][1] ^ 1, edits[-1][2])]),
        ("late_nan_new_value", edits[:-1] + [(edits[-1][0], edits[-1][1], 0x7ff8000000000001)]),
        ("late_infinity_new_value", edits[:-1] + [(edits[-1][0], edits[-1][1], 0xfff0000000000000)]),
        ("duplicate_last_index", edits[:-1] + [edits[-2]]),
        ("decreasing_indices", list(reversed(edits))),
        ("out_of_range_index", [(196, 0, 0)])):
        add(name, pack(words0, words0, new_edits), len(parent))
    invalid = list(words0)
    invalid[-1] = 0x7ff0000000000000
    add("late_nonfinite_parent", pack(invalid, invalid, []), len(parent))
    valid = cases[0]["wire"]
    for name, at, value in (("magic", 0, 0), ("version", 8, 2), ("zero_count", 16, 0),
                            ("oversized_count", 16, MAX_WORDS+1), ("oversized_edits", 24, MAX_EDITS+1),
                            ("wrong_dtype", 32, 32), ("reserved_header", 56, 1)):
        wire = bytearray(valid)
        struct.pack_into("<Q", wire, at, value)
        add(name, bytes(wire), len(parent))
    for name, wire, length in (("short_header", valid[:63], len(parent)),
                                ("short_body", valid[:-1], len(parent)),
                                ("long_body", valid+b"\0", len(parent)),
                                ("wrong_output_length", valid, len(parent)-1)):
        add(name, wire, length)
    boundary = [0x7fefffffffffffff] * MAX_WORDS
    add("maximum_dimensions", pack(boundary, boundary, [(i, boundary[i], 0) for i in range(MAX_EDITS)]), 8*MAX_WORDS)
    add("signed_zero_and_subnormal_preserved", pack([0, 1], [0, 1], [(0, 0, 1 << 63), (1, 1, 0x8000000000000001)]), 16)
    return cases


class Native:
    def __init__(self, path):
        self.library = ctypes.CDLL(str(path))
        self.fn = getattr(self.library, TARGET)
        self.fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
        self.fn.restype = ctypes.c_uint64
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        self.libc.mprotect.restype = ctypes.c_int

    def call(self, wire, output_length):
        regions, pointers, before = [], [], []
        try:
            for body in (wire, b"\xa5" * output_length):
                n = ((len(body)+64+mmap.PAGESIZE-1)//mmap.PAGESIZE)*mmap.PAGESIZE
                region = mmap.mmap(-1, n, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                                   prot=mmap.PROT_READ | mmap.PROT_WRITE)
                region[:] = b"\xcc" * n
                region[32:32+len(body)] = body
                regions.append(region)
                pointers.append(ctypes.addressof(ctypes.c_ubyte.from_buffer(region)))
                before.append(region[:])
            if not (pointers[0]+len(regions[0]) <= pointers[1] or pointers[1]+len(regions[1]) <= pointers[0]):
                raise RuntimeError("overlapping foreign buffers")
            if self.libc.mprotect(pointers[0], len(regions[0]), mmap.PROT_READ) != 0:
                raise RuntimeError("read-only input protection failed")
            start = time.monotonic_ns()
            status = int(self.fn(pointers[0]+32, len(wire), pointers[1]+32, output_length))
            duration = time.monotonic_ns()-start
            actual = regions[1][32:32+output_length]
            checks = {"return_u64": status, "abi_high_word": status >> 32,
                      "input_unchanged": regions[0][:] == before[0],
                      "canaries_unchanged": regions[1][:32] == before[1][:32] and
                         regions[1][32+output_length:] == before[1][32+output_length:],
                      "call_wall_ns": duration, "output": pin(actual)}
            return checks, actual
        finally:
            for region in reversed(regions):
                region.close()


def run_transaction(output, native, parent, candidate, edits, quality):
    # This coordinator owns only this fresh research directory. No live slot is accessed.
    slot = output / "research-slot"
    slot.mkdir()
    lock = (slot / "writer.lock").open("xb")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        save(slot / "generation-0.f64le", parent)
        state = {"generation": 0, "artifact": "generation-0.f64le", **pin(parent)}
        save(slot / "HEAD.json", state)
        records = []
        def transition(expected, expected_generation, changes, label):
            prior = json.loads((slot / "HEAD.json").read_bytes())
            actual = (slot / prior["artifact"]).read_bytes()
            if prior["generation"] != expected_generation or pin(actual) != pin(expected):
                raise RuntimeError("single-writer research slot compare failed")
            current_words = struct.unpack("<196Q", actual)
            expected_words = struct.unpack("<196Q", expected)
            wire = pack(current_words, expected_words, changes)
            observed, produced = native.call(wire, len(expected))
            if observed["return_u64"] != 0 or not observed["input_unchanged"] or not observed["canaries_unchanged"]:
                raise RuntimeError("native staged transaction failed")
            number = expected_generation+1
            name = "generation-%d.f64le" % number
            save(slot / name, produced)
            updated = {"generation": number, "artifact": name, **pin(produced)}
            temp = slot / ("HEAD-%d.tmp" % number)
            save(temp, updated)
            if json.loads((slot / "HEAD.json").read_bytes()) != prior:
                raise RuntimeError("slot state changed before atomic replace")
            os.replace(temp, slot / "HEAD.json")
            fd = os.open(slot, os.O_RDONLY | os.O_DIRECTORY)
            os.fsync(fd)
            os.close(fd)
            records.append({"label": label, "before": prior, "after": updated, "native": observed})
            return produced
        staged = transition(parent, 0, edits, "actual READ49 staged")
        if staged != candidate:
            raise RuntimeError("native candidate differs from evaluated candidate")
        reasons = []
        for law in ("independent", "learned"):
            comparison = quality[law]["comparisons"]["e6"]
            if comparison["mean_root_gain_display"] <= 0:
                reasons.append(law + "_mean_utility_not_improved")
        if quality["production_NDU_qualified"] is not True:
            reasons.append("production_NDU_unqualified")
        if not reasons:
            raise RuntimeError("this fixed actual rejection replay unexpectedly admits")
        save(output / "QUALITY_REJECTION.json", {"candidate": pin(staged), "reasons": reasons,
             "quality": quality, "implementation": "Python typed-evidence coordinator; no new model evaluation"})
        restored = transition(staged, 1, [(i, new, old) for i, old, new in edits], "automatic inverse after rejection")
        if restored != parent:
            raise RuntimeError("inverse did not restore the complete head")
        save(output / "TRANSACTION.json", {"events": records, "final": json.loads((slot / "HEAD.json").read_bytes()),
             "complete_196_words_restored": True, "unchanged_coordinates": 147,
             "quality_admission": False, "production_adoption": False,
             "filesystem_CAS_scope": "fresh private directory with advisory single-writer lock; not a server transaction"})
        return records
    finally:
        lock.close()


def main():
    parser = argparse.ArgumentParser()
    for name in ("archive", "manifest", "candidate", "evaluation", "compiler", "output"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    start, cpu = time.monotonic_ns(), time.process_time_ns()
    parent, candidate, edits, identity, quality = actual_inputs(args)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    cases = cases_for(parent, candidate, edits)
    source = source_text().encode()
    own = Path(__file__).resolve().parent
    if source != (own / "word_patch.hepta").read_bytes():
        raise ValueError("generated and checked-in HIA source differ")
    sources = {name: pin((own/name).read_bytes()) for name in
               ("word_patch.py", "generate.py", "qualify.py", "word_patch.hepta")}
    protocol = {"schema": "hepta.actual-read49-native-transaction.v1", "input_identity": identity,
                "sources": sources, "actual_candidate_known_before_functional_qualification": True,
                "case_count": len(cases), "edit_count": len(edits), "quality_arm": ARM,
                "scope": "native F64 word staging and inverse, external evidence/slot coordinator",
                "production_write": False, "new_model_forward_calls": 0, "new_backpropagation_steps": 0}
    save(output / "PROTOCOL.json", protocol)
    save(output / "SOURCE.hepta", source)
    frozen = []
    for index, case in enumerate(cases):
        save(output / ("%02d.input.bin" % index), case["wire"])
        save(output / ("%02d.expected.bin" % index), case["expected"])
        frozen.append({"name": case["name"], "expected_status": case["status"],
                       "wire": pin(case["wire"]), "expected": pin(case["expected"])})
    save(output / "FROZEN_CASES.json", frozen)
    sys.path.insert(0, str(args.compiler.resolve()))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    program = assemble_program(source)
    machine = emit_program_machine(program, foreign_buffer_exports=((TARGET, 1 << 20),))
    save(output / "CORE.json", program.canonical_bytes)
    save(output / "MACHINE.o", machine.object_bytes)
    commands = []
    build = compile_program_machine(machine, program=program, output=output/"stage.so",
                                    linker="/usr/bin/ld", timeout_seconds=30, command_log=commands)
    save(output / "BUILD.json", build)
    save(output / "LINK_COMMANDS.json", commands)
    if set(build["binary_inventory"]["unresolved_imports"]) - {"abort"}:
        raise RuntimeError("unexpected native import")
    native = Native(output/"stage.so")
    calls = []
    for case in cases:
        observed, produced = native.call(case["wire"], len(case["expected"]))
        passed = (observed["return_u64"] == case["status"] and observed["abi_high_word"] == 0 and
                  observed["input_unchanged"] and observed["canaries_unchanged"] and produced == case["expected"])
        calls.append({"name": case["name"], "expected_status": case["status"], "passed": passed, **observed})
        if not passed:
            save(output / "FAILED_CALLS.json", calls)
            raise RuntimeError("native case failed: " + case["name"])
    save(output / "CALLS.json", calls)
    events = run_transaction(output, native, parent, candidate, edits, quality)
    compiler_root = args.compiler.resolve()
    loaded = {}
    for name, module in tuple(sys.modules.items()):
        file = getattr(module, "__file__", None)
        if file and (name == "hepta" or name.startswith("hepta.")):
            file = Path(file).resolve()
            loaded[str(file.relative_to(compiler_root))] = pin(file.read_bytes())
    compiler_commit = subprocess.run(["git", "-C", str(compiler_root), "rev-parse", "HEAD"],
                                     capture_output=True, text=True, check=True).stdout.strip()
    result = {"passed": True, "functional_cases": len(cases),
              "refusal_cases": sum(c["status"] != 0 for c in cases), "transaction_native_calls": len(events),
              "actual_changed_f64_words": len(edits), "full_head_words_restored": 196,
              "artifact": {"bytes": build["artifact_bytes"], "sha256": build["artifact_sha256"]},
              "compiler_commit_observed": compiler_commit, "compiler_loaded_source": loaded,
              "input_identity": identity, "quality_admission": False, "production_adoption": False,
              "live_MCP_deployment": False, "new_model_forwards": 0, "new_backprop_steps": 0,
              "native_call_wall_ns": sum(c["call_wall_ns"] for c in calls)+sum(e["native"]["call_wall_ns"] for e in events),
              "driver_cpu_ns": time.process_time_ns()-cpu, "whole_wall_ns": time.monotonic_ns()-start,
              "limits": "HIA word program; Python frontend, host quality/evidence/slot coordinator, GNU ld. Not a self-hosted full HIA runtime."}
    save(output / "RESULT.json", result)
    print(json.dumps({k: v for k, v in result.items() if k not in ("compiler_loaded_source", "input_identity")}, sort_keys=True))


if __name__ == "__main__":
    main()
