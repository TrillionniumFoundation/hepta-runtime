# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Finite qualification of conditional byte replacement in isolated live buffers.

All application predicates and writes execute in the directly emitted HIA
kernel. Python supplies exact byte fixtures, an independent oracle, guarded
allocations and evidence. No neural model, training or production owner.
"""
import argparse
from collections import Counter
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import resource
import struct
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
COMMIT = "f33d8da316de8fdf27b504371f1a5310997ff548"
ENTRY = "field96_replace"
EXPORTS = ((ENTRY, 385),)
MAX_MEMORY = 536870912


def write_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
    return {"path": str(path), "bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def read_pins():
    raw = (ROOT / "SOURCE_FREEZE.json").read_bytes()
    freeze = json.loads(raw)
    for item in freeze["files"]:
        source = ROOT / item["path"]
        actual = source.read_bytes()
        assert len(actual) == item["bytes"]
        assert sha256(actual).hexdigest() == item["sha256"], item["path"]
    return raw, freeze


def oracle(expected, desired, current):
    if any(len(x) != 384 for x in (expected, desired, current)):
        return 1
    words = lambda raw: struct.unpack("<96I", raw)
    flags = 2 if expected != current else 0
    if any((word & 0x7f800000) == 0x7f800000 for word in words(desired)):
        flags |= 4
    if any((word & 0x7f800000) == 0x7f800000 for word in words(current)):
        flags |= 8
    return flags


def set_word(raw, index, word):
    result = bytearray(raw)
    struct.pack_into("<I", result, 4 * index, word)
    return bytes(result)


class Guarded:
    def __init__(self, data, name, guard):
        self.name = name
        self.length = len(data)
        self.guard = bytes([guard]) * 16
        image = self.guard + data + self.guard
        self.buffer = ctypes.create_string_buffer(image, len(image))
        self.original_image = image

    @property
    def address(self):
        return ctypes.addressof(self.buffer) + 16

    def data(self):
        return bytes(self.buffer)[16:16 + self.length]

    def image(self):
        return bytes(self.buffer)

    def canaries_ok(self):
        raw = self.image()
        return raw[:16] == self.guard and raw[16 + self.length:] == self.guard


def disjoint(buffers):
    spans = [(ctypes.addressof(b.buffer), ctypes.addressof(b.buffer) + len(b.buffer)) for b in buffers]
    return all(a[1] <= b[0] or b[1] <= a[0] for i, a in enumerate(spans) for b in spans[i + 1:])


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--toolchain", type=Path, required=True)
    parser.add_argument("--source-freeze-sha256", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output-directory", type=Path, required=True)
    args = parser.parse_args()
    started = time.monotonic()
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_AS, (MAX_MEMORY, MAX_MEMORY))
    out = args.output_directory.resolve()
    out.mkdir(parents=True, exist_ok=False)
    (out / "cases").mkdir()
    pending, batch_files, rows, semantic_probes = [], [], [], []
    report = {
        "schema": "hepta.field96.conditional-byte-qualification.v1",
        "run_id": args.run_id, "status": "started",
        "scope": "Isolated synchronous caller-exclusive live mutbuf replacement; not atomic CAS, crash transaction, model quality or deployment.",
        "host": platform.node(), "toolchain_commit": COMMIT,
        "native_attempts": 0, "native_completed": 0, "core_vm_attempts": 0,
        "core_vm_completed": 0, "installed_native_calls": 0,
        "installed_v9_source_operation_status": "unknown",
        "new_model_candidates": 0, "model_forward_calls": 0, "training_steps": 0,
        "production_adoptions": 0, "profile_changes": 0, "permission_changes": 0,
        "resource_request": {"cpu_quota_percent": 25, "one_cpu_affinity": True,
                             "memory_max_bytes": MAX_MEMORY, "scientific_wall_seconds": 60,
                             "external_supervisor_seconds": 90, "nice": 19},
        "semantic_probes": semantic_probes, "case_batches": batch_files,
        "caller_requirements": ["live correctly sized allocations", "exclusive target for entire call",
                                "no concurrent mutations of read-only inputs", "nonoverlapping mutable/read-only ranges"],
        "not_claimed": ["hardware atomic compare-and-swap", "crash-safe restoration", "persistent journal",
                        "model owner adoption", "quality qualification", "universal backend refinement",
                        "pointer provenance authentication"],
    }
    write_json(out / "RUN_START.json", report)
    attempts = (out / "ATTEMPTS.jsonl").open("x")

    def deadline():
        if time.monotonic() - started > 60:
            raise TimeoutError("Frozen 60 second scientific budget exhausted")

    def append(row):
        rows.append(row)
        pending.append(row)

    def flush_completed():
        if len(pending) >= 20:
            info = write_json(out / "cases" / ("cases_%02d.json" % len(batch_files)),
                              {"schema": "hepta.field96.raw-cases.v1", "cases": list(pending)})
            info["path"] = str(Path(info["path"]).relative_to(out))
            batch_files.append(info)
            pending.clear()

    def log_attempt(case_id, kind):
        attempts.write(json.dumps({"case_id": case_id, "kind": kind,
                                   "native_attempt_number": report["native_attempts"],
                                   "core_vm_attempt_number": report["core_vm_attempts"]}) + "\n")
        attempts.flush()

    try:
        freeze_raw, freeze = read_pins()
        assert sha256(freeze_raw).hexdigest() == args.source_freeze_sha256
        report["source_freeze_sha256"] = args.source_freeze_sha256
        assert platform.machine() in ("x86_64", "AMD64") and sys.byteorder == "little"
        assert ctypes.sizeof(ctypes.c_void_p) == 8 and ctypes.sizeof(ctypes.c_size_t) == 8
        selectors = sorted(k for k in os.environ if k.startswith("HEPTA_HIA_"))
        report["hia_environment_selector_names"] = selectors
        if selectors:
            raise RuntimeError("Existing HIA selectors present; refusing without changing any selector")
        meminfo = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
        available = int(meminfo["MemAvailable"].split()[0]) * 1024
        vfs = os.statvfs(out)
        free = vfs.f_bavail * vfs.f_frsize
        report["resource_observation"] = {"mem_available_bytes": available,
                                          "output_fs_available_bytes": free,
                                          "cpu_affinity": sorted(os.sched_getaffinity(0)),
                                          "address_space_limit": list(resource.getrlimit(resource.RLIMIT_AS))}
        if available < 1073741824 or free < 67108864:
            raise RuntimeError("Insufficient bounded qualification resources")
        toolchain = args.toolchain.resolve()
        head = subprocess.check_output(["git", "-C", str(toolchain), "rev-parse", "HEAD"], text=True).strip()
        assert head == COMMIT
        assert not subprocess.check_output(["git", "-C", str(toolchain), "status",
                                             "--porcelain", "--untracked-files=no"], text=True)
        for path, digest in freeze["toolchain_source_sha256"].items():
            assert sha256((toolchain / path).read_bytes()).hexdigest() == digest, path
        fixtures = json.loads((ROOT / "INPUT_FIELDS.json").read_text())
        fields = {name: bytes.fromhex(row["bytes_hex"]) for name, row in fixtures["fields"].items()}
        for name, raw in fields.items():
            assert len(raw) == 384 and sha256(raw).hexdigest() == fixtures["fields"][name]["sha256"]
            assert oracle(raw, raw, raw) == 0
        report["input_field_sha256"] = {name: sha256(raw).hexdigest() for name, raw in fields.items()}
        report["original_npz_sha256"] = fixtures["source_npz_sha256"]
        sys.path.insert(0, str(toolchain))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program import HIAProgramRejected
        from hepta.hia_program_native import emit_program_machine, compile_program_machine
        from hepta.hia_agent_buffers import reference_observation
        deadline()
        positive = assemble_program((ROOT / "positive_mutbuf_read.hepta").read_bytes())
        semantic_probes.append({"case": "load_mutbuf_is_admitted", "accepted": True,
                                "core_sha256": positive.sha256, "native_executed": False})
        try:
            assemble_program((ROOT / "negative_readbuf_write.hepta").read_bytes())
        except HIAProgramRejected as exc:
            semantic_probes.append({"case": "store_readbuf_is_rejected", "accepted": False,
                                    "error_code": exc.code, "message": str(exc),
                                    "phase": getattr(exc, "phase", None), "native_executed": False})
        else:
            raise AssertionError("Read-only write negative Core probe was unexpectedly admitted")
        source = (ROOT / "field96_stage_restore_v8.hepta").read_bytes()
        program = assemble_program(source)
        document = program.as_dict()
        assert "exports" not in document
        stored = [(b["id"], op) for fn in document["functions"] for b in fn["blocks"]
                  for op in b["ops"] if op["op"] == "buffer.store"]
        assert len(stored) == 1 and stored[0][0] == "write_byte"
        report["sole_store_block"] = "write_byte"
        image = emit_program_machine(program, foreign_buffer_exports=EXPORTS)
        artifact = out / "field96_stage_restore_v8.so"
        commands = []
        build = compile_program_machine(image, program=program, output=artifact,
                                        kind="shared", command_log=commands, timeout_seconds=20)
        assert build["schema"] == "hepta.hia.program.direct-native.v1"
        (out / "field96_stage_restore_v8.o").write_bytes(image.object_bytes)
        (out / "field96_stage_restore_v8.core.json").write_bytes(program.canonical_bytes)
        write_json(out / "BUILD.json", {"toolchain_commit": head, "source_sha256": sha256(source).hexdigest(),
                                        "build": build, "commands": commands})
        report.update(source_sha256=sha256(source).hexdigest(), core_sha256=program.sha256,
                      object_sha256=image.sha256, artifact_sha256=sha256(artifact.read_bytes()).hexdigest(),
                      backend="HIA Core -> direct x86-64 machine emitter -> ELF object -> linker",
                      c_computation_fallback=False, llvm_computation_fallback=False,
                      c_driver_role="link_generated_object_only")
        lib = ctypes.CDLL(str(artifact))
        function = getattr(lib, ENTRY)
        function.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        function.restype = ctypes.c_uint64

        def check(case_id, expected, desired, target, *, vm=False, prescribed=None):
            deadline()
            target = target if isinstance(target, Guarded) else Guarded(target, case_id + "_target", 0x5a)
            exp = Guarded(expected, case_id + "_expected", 0xa5)
            des = Guarded(desired, case_id + "_desired", 0x3c)
            buffers = (exp, des, target)
            assert disjoint(buffers)
            before = target.data()
            expected_status = oracle(expected, desired, before)
            if prescribed is not None:
                assert expected_status == prescribed, (case_id, expected_status, prescribed)
            expected_after = desired if expected_status == 0 else before
            report["native_attempts"] += 1
            log_attempt(case_id, "native")
            begin = time.perf_counter_ns()
            returned = function(exp.address, exp.length, des.address, des.length, target.address, target.length)
            elapsed = time.perf_counter_ns() - begin
            report["native_completed"] += 1
            after = target.data()
            row = {"case_id": case_id, "kind": "core_predicate",
                   "target_buffer_name": target.name,
                   "argument_lengths": [len(expected), len(desired), len(before)],
                   "expected_sha256": sha256(expected).hexdigest(), "desired_sha256": sha256(desired).hexdigest(),
                   "target_before_sha256": sha256(before).hexdigest(),
                   "target_after_sha256": sha256(after).hexdigest(), "target_after_hex": after.hex(),
                   "expected_core_status": expected_status, "abi_status": returned >> 32,
                   "core_status": returned & 0xffffffff, "native_nanoseconds": elapsed,
                   "readonly_inputs_unchanged": exp.image() == exp.original_image and des.image() == des.original_image,
                   "all_canaries_unchanged": all(x.canaries_ok() for x in buffers),
                   "target_matches_oracle": after == expected_after,
                   "rejection_preserved_target": after == before if expected_status else None,
                   "actual_disjoint_allocations": True}
            append(row)
            assert row["abi_status"] == 0 and row["core_status"] == expected_status, row
            assert row["readonly_inputs_unchanged"] and row["all_canaries_unchanged"] and row["target_matches_oracle"], row
            if vm:
                report["core_vm_attempts"] += 1
                log_attempt(case_id, "core_vm")
                case = {"function": ENTRY, "arguments": [{"bytes_hex": data.hex()} for data in (expected, desired, before)]}
                observed = reference_observation(program, case, EXPORTS, steps=100000, heap=0)
                report["core_vm_completed"] += 1
                row["core_vm"] = {"status": observed["status"], "values": observed.get("values"),
                                  "buffers": observed["buffers"]}
                assert observed["status"] == "returned" and observed["values"] == [expected_status], observed
                assert observed["buffers"][0]["sha256"] == row["expected_sha256"]
                assert observed["buffers"][1]["sha256"] == row["desired_sha256"]
                assert observed["buffers"][2]["sha256"] == row["target_after_sha256"]
            row["passed"] = True
            flush_completed()
            return target

        for representation in ("hcsn", "ewma"):
            parent, rejected = fields[representation + "_prior"], fields[representation + "_posterior_probe"]
            target = Guarded(parent, representation + "_same_allocation_cycle", 0x5a)
            check(representation + "/stage_existing_rejected", parent, rejected, target, vm=True, prescribed=0)
            check(representation + "/stale_parent_stage_refused", parent, rejected, target, vm=True, prescribed=2)
            check(representation + "/restore_original_bytes", rejected, parent, target, vm=True, prescribed=0)
            check(representation + "/stale_candidate_restore_refused", rejected, parent, target, vm=True, prescribed=2)
            assert target.data() == parent
            check(representation + "/exact_noop", parent, parent, parent, vm=True, prescribed=0)
        parent, rejected = fields["hcsn_prior"], fields["hcsn_posterior_probe"]
        for index in range(96):
            old, = struct.unpack_from("<I", parent, 4 * index)
            current = set_word(parent, index, old ^ 1)
            check("mismatch/word_%02d" % index, parent, rejected, current,
                  vm=index in (0, 47, 95), prescribed=2)
        for index in range(96):
            desired = set_word(rejected, index, 0x7fc00001)
            check("desired_nonfinite/word_%02d" % index, parent, desired, parent,
                  vm=index in (0, 47, 95), prescribed=4)
        special = (0x7f800000, 0xff800000, 0x7f800001, 0xff800001, 0x7fc00000, 0xffc00000)
        for word in special:
            check("desired_ieee/%08x" % word, parent, set_word(rejected, 95, word), parent,
                  vm=True, prescribed=4)
            current = set_word(parent, 95, word)
            check("current_ieee/%08x" % word, current, rejected, current,
                  vm=True, prescribed=8)
        for role in range(3):
            for length in (0, 383, 385):
                data = [parent, rejected, parent]
                data[role] = data[role][:length] + b"\xa7" * max(0, length - len(data[role]))
                check("length/arg%d_%d" % (role, length), *data, vm=True, prescribed=1)
        zero_index = next(i for i, w in enumerate(struct.unpack("<96I", parent)) if (w & 0x7fffffff) == 0)
        original_zero, = struct.unpack_from("<I", parent, 4 * zero_index)
        check("signed_zero/raw_expected_mismatch", parent, rejected,
              set_word(parent, zero_index, original_zero ^ 0x80000000), vm=True, prescribed=2)
        finite_words = (0, 0x80000000, 1, 0x80000001, 0x007fffff, 0x807fffff,
                        0x00800000, 0x80800000, 0x7f7fffff, 0xff7fffff, 0x3f800000, 0xbf800000)
        finite_fixture = struct.pack("<96I", *(finite_words * 8))
        boundary_target = Guarded(parent, "finite_boundary_same_allocation_cycle", 0x5a)
        check("finite_boundaries/stage_byte_fixture", parent, finite_fixture, boundary_target, vm=True, prescribed=0)
        check("finite_boundaries/restore_real_parent", finite_fixture, parent, boundary_target, vm=True, prescribed=0)
        check("combined_flags/no_write", parent, set_word(rejected, 47, 0x7fc00001),
              set_word(parent, 95, 0x7f800000), vm=True, prescribed=14)

        def abi_check(case_id, mode, expected_abi):
            deadline()
            exp = Guarded(parent + (b"\x00\x00" if mode == "extent" else b""), case_id + "_e", 0xa5)
            des = Guarded(rejected, case_id + "_d", 0x3c)
            target = Guarded(parent, case_id + "_t", 0x5a)
            buffers = (exp, des, target)
            assert disjoint(buffers)
            pointers = [exp.address, exp.length, des.address, des.length, target.address, target.length]
            if mode == "expected_alias":
                pointers[:2] = [target.address, target.length]
            elif mode == "desired_alias":
                pointers[2:4] = [target.address, target.length]
            report["native_attempts"] += 1
            log_attempt(case_id, "native_abi_refusal")
            returned = function(*pointers)
            report["native_completed"] += 1
            row = {"case_id": case_id, "kind": "abi_refusal",
                   "expected_abi_status": expected_abi, "abi_status": returned >> 32,
                   "core_status": returned & 0xffffffff,
                   "all_allocations_unchanged": all(b.image() == b.original_image for b in buffers),
                   "all_canaries_unchanged": all(b.canaries_ok() for b in buffers),
                   "target_after_sha256": sha256(target.data()).hexdigest(), "core_vm": None}
            append(row)
            assert row["abi_status"] == expected_abi and row["core_status"] == 0
            assert row["all_allocations_unchanged"] and row["all_canaries_unchanged"]
            row["passed"] = True
            flush_completed()

        abi_check("abi/expected_target_alias_refused", "expected_alias", 4)
        abi_check("abi/desired_target_alias_refused", "desired_alias", 4)
        abi_check("abi/extent_386_refused", "extent", 1)
        assert report["native_attempts"] == report["native_completed"] == 230
        assert report["core_vm_attempts"] == report["core_vm_completed"] == 41
        assert len(rows) == 230 and all(row.get("passed") for row in rows)
        report["application_status_counts"] = dict(Counter(str(row["core_status"]) for row in rows if row["kind"] == "core_predicate"))
        assert report["application_status_counts"] == {"0": 8, "1": 9, "2": 101, "4": 102, "8": 6, "14": 1}
        report["abi_status_counts"] = dict(Counter(str(row["abi_status"]) for row in rows))
        report["real_field_stage_restore_cycles"] = 2
        report["synthetic_finite_byte_cycles"] = 1
        report["model_quality_conclusion"] = "none; staging intentionally includes historically rejected fields"
        report["original_byte_restore_all_cycles"] = True
        assert read_pins()[0] == freeze_raw
        assert sha256(artifact.read_bytes()).hexdigest() == report["artifact_sha256"]
        assert subprocess.check_output(["git", "-C", str(toolchain), "rev-parse", "HEAD"], text=True).strip() == head
        assert not subprocess.check_output(["git", "-C", str(toolchain), "status", "--porcelain", "--untracked-files=no"], text=True)
        report["imported_module_sha256"] = {
            str(Path(module.__file__).relative_to(toolchain)): sha256(Path(module.__file__).read_bytes()).hexdigest()
            for name, module in list(sys.modules.items()) if name.startswith("hepta.")
            and getattr(module, "__file__", None) and Path(module.__file__).is_file()}
        deadline()
        report["status"] = "passed"
    except Exception as exc:
        report.update(status="failed", error_type=type(exc).__name__, error=str(exc), traceback=traceback.format_exc())
    finally:
        attempts.close()
        if pending:
            info = write_json(out / "cases" / ("cases_%02d.json" % len(batch_files)),
                              {"schema": "hepta.field96.raw-cases.v1", "cases": list(pending)})
            info["path"] = str(Path(info["path"]).relative_to(out))
            batch_files.append(info)
            pending.clear()
        report["elapsed_seconds"] = time.monotonic() - started
        report["maximum_rss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
        report["maximum_child_rss_bytes"] = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024
        report["passed_rows"] = sum(row.get("passed", False) for row in rows)
        result = write_json(out / "RESULT.json", report)
        print(json.dumps({key: report.get(key) for key in
                          ("status", "run_id", "native_attempts", "native_completed", "core_vm_completed",
                           "passed_rows", "elapsed_seconds", "maximum_rss_bytes", "error_type", "error")}
                         | {"result_sha256": result["sha256"]}), flush=True)
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
