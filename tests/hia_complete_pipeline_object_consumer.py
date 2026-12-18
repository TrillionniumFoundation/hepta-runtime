#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit external use of a finite complete-pipeline MCP object.

The MCP producer still emits only an object. This separate opt-in qualification
builds the existing HIA static linker from the same admitted cold compiler,
binds its complete output to the delivered object, and observes three bounded
native invocations. Core admission and differential observations are not a
machine refinement proof or an authorization to execute arbitrary artifacts.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import sys
import time

PROFILE = "hepta.runtime.complete-pipeline-object-consumer.v1"
CASES = (("probe_zero", 0, 37), ("probe_five", 5, 47), ("probe_eight", 8, 65))
MAX_OBJECT_BYTES = 1 << 20
MAX_FINAL_BYTES = 1 << 20
LINKER_BUILD_SECONDS = 120
LINK_SECONDS = 20
EXECUTION_SECONDS = 5
BASE = 0x400000


def require(condition, message):
    if not condition:
        raise RuntimeError("E_HIA_OBJECT_CONSUMER: " + message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(raw):
    return sha256(raw).hexdigest()


def write_json(path, value):
    raw = json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False,
                     allow_nan=False).encode("utf-8") + b"\n"
    with Path(path).open("wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def fixture():
    """A reviewed pure scalar fixture, with real calls and a closed-block loop."""
    def param(name, typ="u32"):
        return {"name": name, "type": typ}
    def op(name, args, out, **attrs):
        return {"op": name, "args": args, "out": out, "attrs": attrs}
    def constant(name, value):
        return op("const", [], [param(name)], value=value)
    def block(name, params, ops, term):
        return {"id": name, "params": params, "ops": ops, "term": term}
    def jump(name, *args):
        return {"op": "jump", "target": name, "args": list(args)}
    def function(name, params, blocks):
        return {"name": name, "params": params, "returns": ["u32"],
                "effects": [], "entry": "entry", "blocks": blocks}
    def ret(name):
        return {"op": "ret", "values": [name]}
    functions = [function("sum_to", [param("limit")], [
        block("entry", [param("limit")], [constant("zero", 0)],
              jump("loop", "limit", "zero", "zero")),
        block("loop", [param("n"), param("index"), param("total")],
              [op("compare.lt", ["index", "n"], [param("more", "bool")])],
              {"op": "branch", "cond": "more",
               "then": {"target": "body", "args": ["n", "index", "total"]},
               "else": {"target": "done", "args": ["total"]}}),
        block("body", [param("n_body"), param("index_body"), param("total_body")],
              [constant("one", 1),
               op("int.add.wrap", ["total_body", "index_body"], [param("next_total")]),
               op("int.add.wrap", ["index_body", "one"], [param("next_index")])],
              jump("loop", "n_body", "next_index", "next_total")),
        block("done", [param("result")], [], ret("result")),
    ])]
    for name, limit, _expected in CASES:
        functions.append(function(name, [], [block("entry", [], [
            constant("limit", limit),
            op("call", ["limit"], [param("sum")], function="sum_to"),
            constant("offset", 37),
            op("int.add.wrap", ["sum", "offset"], [param("answer")]),
        ], ret("answer"))]))
    return {"schema": "hepta.hia.program.v8", "module": "mcp_native_object_use",
            "exports": [row[0] for row in CASES], "functions": functions}


def reference_observations(core):
    from hepta.hia_program import verify_program, execute_program
    require(encoded(core) == encoded(fixture()), "only the reviewed finite fixture is executable")
    checked = verify_program(core)
    rows = []
    for name, count, expected in CASES:
        require(expected == 37 + count * (count - 1) // 2 and 0 < expected < 256,
                "reviewed mathematical oracle exceeds the exit-status ABI")
        result = execute_program(checked, name, [], max_steps=4096,
                                 max_heap_bytes=0, max_call_depth=8)
        require(result.get("status") == "returned" and result.get("values") == [expected],
                "independent Core evaluator differs from the mathematical oracle")
        rows.append({"entry": name, "loop_count": count, "expected_exit": expected,
                     "Core_VM": result})
    return {"core_sha256": checked.sha256, "cases": rows,
            "machine_refinement_proved": False, "all_programs_qualified": False}


def bind_object(raw):
    """Independently restrict the object to one zero-import, relocation-free text."""
    from hepta.hia_safe_core_elf import _ELF
    require(type(raw) is bytes and 64 <= len(raw) <= MAX_OBJECT_BYTES,
            "bounded immutable original object bytes required")
    obj = _ELF(raw, 1)
    expected = {"": (0, 0), ".text": (1, 6), ".rela.text": (4, 0),
                ".symtab": (2, 0), ".strtab": (3, 0), ".shstrtab": (3, 0),
                ".note.GNU-stack": (1, 0)}
    require(set(obj.by_name) == set(expected) and all(
        (row["type"], row["flags"]) == expected[name] and row["addr"] == 0
        for name, row in obj.by_name.items()), "object section authority differs")
    text = obj.section(".text")
    require(0 < text["size"] <= MAX_FINAL_BYTES - 4096 and text["align"] == 16
            and text["link"] == text["info"] == 0
            and obj.section(".note.GNU-stack")["size"] == 0,
            "object text or nonexecuting-stack metadata differs")
    rela = obj.section(".rela.text")
    symbols = obj.section(".symtab")
    require(rela["size"] == 0 and rela["entsize"] == 24
            and rela["link"] == symbols["index"] and rela["info"] == text["index"]
            and symbols["link"] == obj.section(".strtab")["index"],
            "object requires a relocation or has inconsistent symbol metadata")
    rows = obj.symbols(".symtab")
    null = {"name": "", "info": 0, "other": 0, "shndx": 0, "value": 0, "size": 0}
    section = {"name": "", "info": 3, "other": 0,
               "shndx": text["index"], "value": 0, "size": 0}
    require(rows[:2] == [null, section], "object null/section symbols differ")
    exports = {}
    spans = []
    for row in rows[2:]:
        require(row["shndx"] == text["index"] and row["info"] in (2, 18)
                and row["other"] in (0, 2) and row["name"]
                and 0 <= row["value"] < text["size"] and 0 < row["size"]
                <= text["size"] - row["value"],
                "object has an import or an out-of-text function")
        spans.append((row["value"], row["value"] + row["size"]))
        if row["info"] == 18:
            require(row["other"] == 0 and row["name"] not in exports,
                    "duplicate or hidden public symbol")
            exports[row["name"]] = row["value"]
    spans.sort()
    require(all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
            and set(exports) == {row[0] for row in CASES},
            "function ranges overlap or the reviewed export inventory differs")
    return {"text": text["data"], "exports": exports, "object_sha256": digest(raw),
            "object_bytes": len(raw), "text_sha256": digest(text["data"])}


def bind_linked(raw, obj, entry):
    """Check every final byte; the linker output is never replaced by this model."""
    require(type(raw) is bytes and entry in obj["exports"], "unknown linked entry or bytes")
    text = obj["text"]
    end = 256 + len(text)
    aligned = (end + 4095) & -4096
    require(aligned <= MAX_FINAL_BYTES and len(raw) == aligned,
            "static ELF output length differs from the closed object layout")
    expected = bytearray(aligned)
    expected[:64] = struct.pack("<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + bytes(9), 2, 62, 1, BASE + 232,
        64, 0, 0, 64, 56, 3, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", expected, 64, 1, 5, 0, BASE, BASE, end, end, 4096)
    struct.pack_into("<IIQQQQQQ", expected, 120, 1, 6, aligned, BASE + aligned,
                     BASE + aligned, 0, 0, 4096)
    struct.pack_into("<IIQQQQQQ", expected, 176, 0x6474e551, 6, 0, 0, 0, 0, 0, 16)
    # The existing HIA linker has this reviewed SysV startup: align the stack,
    # call one exact zero-argument export, then syscall(SYS_exit, result).
    expected[232:239] = bytes.fromhex("31ed4883e4f0e8")
    struct.pack_into("<i", expected, 239, 256 + obj["exports"][entry] - 243)
    expected[243:255] = bytes.fromhex("4889c7b83c0000000f050f0b")
    expected[256:end] = text
    require(raw == bytes(expected),
            "final ELF differs from the whole original text, startup, permissions or zero padding")
    return {"entry": entry, "entry_text_offset": obj["exports"][entry],
            "object_sha256": obj["object_sha256"], "text_sha256": obj["text_sha256"],
            "final_sha256": digest(raw), "final_bytes": len(raw),
            "whole_final_file_checked": True, "exact_original_text_bound": True,
            "startup_instructions_checked": True, "writable_executable_mapping": False,
            "dynamic_loader": False, "runtime_imports": [], "writable_data_bytes": 0,
            "machine_instruction_safety_proved": False, "machine_refinement_proved": False}


def validate_link_capture(capture, wire, linked):
    expected = {"returncode": 0, "stdin_bytes": len(wire), "stdin_written_bytes": len(wire),
        "stdin_sha256": digest(wire), "stdout_bytes": len(linked), "stdout_sha256": digest(linked),
        "stderr_bytes": 0, "stderr_sha256": digest(b""), "stdout_complete": True,
        "stderr_complete": True, "leader_reaped": True, "execution": "sealed-memfd-exec",
        "runtime_executable_dependencies": []}
    require(type(capture) is dict and all(type(capture.get(key)) is type(value)
            and capture.get(key) == value for key, value in expected.items())
            and type(capture.get("wall_seconds")) in (int, float)
            and 0 <= capture["wall_seconds"] <= LINK_SECONDS,
            "HIA linker did not retain a complete original native capture")


def sealed_execute(raw, expected, *, directory, label):
    """Use the existing bounded process owner on a held, sealed parent descriptor."""
    import fcntl
    from hepta.clang_capture import run_bounded
    from hepta.hia_program_selfhost import _sealed_executable, F_GET_SEALS, REQUIRED_SEALS
    require(type(expected) is int and 0 < expected < 256, "exact nonzero expected exit required")
    event = {"schema": PROFILE + ".execution", "status": "STARTED",
             "expected_exit": expected, "final_sha256": digest(raw),
             "wall_limit_seconds": EXECUTION_SECONDS, "stream_limit_bytes": 0,
             "capture_scope": "owned_process_group_and_direct_leader",
             "arbitrary_code_sandbox": False, "stream_bodies_retained": False}
    write_json(directory / (label + ".json"), event)
    descriptor = None
    started = time.monotonic()
    try:
        descriptor, seals = _sealed_executable(raw)
        before = os.fstat(descriptor)
        path = "/proc/" + str(os.getpid()) + "/fd/" + str(descriptor)
        require(stat.S_ISREG(before.st_mode) and os.pread(descriptor, len(raw) + 1, 0) == raw
                and seals & REQUIRED_SEALS == REQUIRED_SEALS,
                "actual kernel-sealed executable differs")
        event.update(execution="held-parent-sealed-memfd-exec", descriptor_seals=seals,
                     descriptor_device=str(before.st_dev), descriptor_inode=str(before.st_ino),
                     parent_pid=os.getpid(), argv=[path])
        write_json(directory / (label + ".json"), event)
        result = run_bounded([path], cwd=directory, env={"PATH": ""},
            timeout=EXECUTION_SECONDS, stdout_limit=0, stderr_limit=0, stdin_limit=0)
        require(type(result.raw_stdout) is bytes and type(result.raw_stderr) is bytes,
                "native capture did not preserve original stream bytes")
        for name, body in (("stdout", result.raw_stdout), ("stderr", result.raw_stderr)):
            (directory / (label + "." + name)).write_bytes(body)
            event[name] = {"bytes": len(body), "sha256": digest(body),
                "observed_total_bytes": len(body), "prefix_complete": True,
                "evidence_scope": "completed_bounded_capture"}
        event.update(returncode=result.returncode, stream_bodies_retained=True,
                     executable_process_observed=True, leader_reaped=True,
                     owned_process_group_cleanup_returned=True)
        after = os.fstat(descriptor)
        require((after.st_dev, after.st_ino, after.st_size, after.st_mode) ==
                (before.st_dev, before.st_ino, before.st_size, before.st_mode)
                and fcntl.fcntl(descriptor, F_GET_SEALS) & REQUIRED_SEALS == REQUIRED_SEALS
                and os.pread(descriptor, len(raw) + 1, 0) == raw,
                "held executable identity or actual seals changed")
        require(type(result.returncode) is int and result.returncode == expected
                and result.raw_stdout == result.raw_stderr == b"",
                "actual native result differs from the independent expected exit")
        event.update(status="PASS", exact_sealed_bytes_before_and_after=True)
        return event
    except BaseException as error:
        event.update(status="HOLD", error={"type": type(error).__name__,
            "code": getattr(error, "code", None), "message": str(error)})
        capture = getattr(error, "capture", None)
        event["capture_error"] = getattr(error, "capture_error", None)
        if capture is not None and hasattr(capture, "stdout"):
            for name in ("stdout", "stderr"):
                body = getattr(capture, name)
                total = getattr(capture, name + "_total_bytes", None)
                (directory / (label + "." + name)).write_bytes(body)
                event[name] = {"bytes": len(body), "sha256": digest(body),
                    "observed_total_bytes": total,
                    "prefix_complete": type(total) is int and total == len(body),
                    "evidence_scope": "post_cleanup_file_snapshot"}
            event.update(stream_prefixes_retained=True,
                stream_bodies_retained=all(event[name]["prefix_complete"] for name in ("stdout", "stderr")),
                returncode=capture.returncode,
                executable_process_observed=type(capture.returncode) is int)
        raise
    finally:
        if descriptor is not None:
            os.close(descriptor)
        event["wall_seconds"] = time.monotonic() - started
        write_json(directory / (label + ".json"), event)


class PreparedConsumer:
    def __init__(self, *, hepta, runtime_source, compiler, cold_report, output,
                 private, environment, support, expected_runtime_source):
        self.output, self.support = output, support
        self.consumption_started = False
        self.output.mkdir(mode=0o700)
        self.source_pins = {path: path.read_bytes() for path in (compiler, cold_report)}
        self.hepta = hepta
        self.runtime_source = runtime_source
        self.source_inventory = [support.source_import_inventory(path)
                                 for path in (hepta, runtime_source)]
        self.reference = reference_observations(fixture())
        write_json(output / "reference.json", self.reference)
        command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
            "--build-linker", "--hepta", str(hepta), "--runtime-source", str(runtime_source),
            "--compiler", str(compiler), "--cold-report", str(cold_report),
            "--output", str(output / "linker"), "--import-cache", str(private / "linker-import-cache"),
            "--expected-runtime-source", expected_runtime_source]
        built = support.retained_selfhost_command(command, directory=output,
            label="build-linker", environment=environment, timeout=LINKER_BUILD_SECONDS)
        require(built.returncode == 0 and built.stderr == b"", "same-source HIA linker build failed")
        self.linker_path = output / "linker" / "hia-elf-link"
        self.linker = self.linker_path.read_bytes()
        self.build_raw = (output / "linker" / "build.json").read_bytes()
        record = json.loads(self.build_raw)
        from tools.qualify_hia_selfhost_cli import inspect_executable
        require(record.get("schema") == "hepta.hia.elf-static-linker-build.v1"
                and record.get("status") == "NATIVE_ELF_LINKER_BUILT"
                and record.get("compiler_sha256") == digest(self.source_pins[compiler])
                and record.get("cold_report_sha256") == digest(self.source_pins[cold_report])
                and record.get("executable") == inspect_executable(self.linker)
                and record.get("runtime_Python_or_external_linker_required") is False,
                "built HIA linker lost its exact cold compiler or executable binding")
        self.check()

    def check(self):
        require(all(path.read_bytes() == raw for path, raw in self.source_pins.items())
                and self.linker_path.read_bytes() == self.linker
                and (self.linker_path.parent / "build.json").read_bytes() == self.build_raw
                and [self.support.source_import_inventory(path)
                     for path in (self.hepta, self.runtime_source)] == self.source_inventory,
                "original source, cold inputs or freshly built linker changed")

    def fixture(self):
        return fixture()

    def consume(self, *, core, files, candidate, installation):
        from hepta.hia_program_selfhost import _sealed_executable, _run
        from tools.generate_hia_elf_linker import MAGIC
        require(self.consumption_started is False, "this original consumer has already been used")
        self.consumption_started = True
        self.check()
        reference = reference_observations(core)
        require(reference == self.reference and candidate.get("sha256") == reference["core_sha256"],
                "MCP candidate differs from the reviewed execution fixture")
        require(set(files) == {"core.o", "workspace.receipt.json"}, "complete producer originals required")
        original = files["core.o"]
        inner = json.loads(files["workspace.receipt.json"])
        require(inner.get("output_sha256") == digest(original)
                and inner.get("source_export", {}).get("object_only") is True
                and inner["source_export"].get("generated_object_executed") is False,
                "source producer original lost its object-only limitation")
        obj = bind_object(original)
        for name, raw in files.items():
            with (self.output / ("delivered-" + name)).open("xb") as stream:
                stream.write(raw)
        report = {"schema": PROFILE, "status": "STARTED", "candidate": candidate,
            "installation": installation, "object_sha256": digest(original),
            "producer_receipt_sha256": digest(files["workspace.receipt.json"]),
            "linker_sha256": digest(self.linker), "linker_build_sha256": digest(self.build_raw),
            "reference": reference, "cases": [], "MCP_emit_remains_object_only": True,
            "source_receipt_rewritten": False, "external_host_linker_used": False,
            "external_host_assembler_used": False, "generated_object_executed": False,
            "machine_refinement_proved": False, "arbitrary_program_execution_authorized": False,
            "production_deployed": False}
        write_json(self.output / "report.json", report)
        try:
            for entry, _count, expected in CASES:
                self.check()
                entry_raw = entry.encode("ascii")
                wire = struct.pack("<4Q", MAGIC, 1, len(entry_raw), 0) + entry_raw
                wire += struct.pack("<Q", len(original)) + original
                (self.output / (entry + ".link-input")).write_bytes(wire)
                descriptor = None
                try:
                    descriptor, seals = _sealed_executable(self.linker)
                    linked, capture = _run(descriptor, wire, LINK_SECONDS, self.output)
                except BaseException as error:
                    write_json(self.output / (entry + ".link-error.json"),
                        {"error": str(error), "capture": getattr(error, "capture", None),
                         "stream_bodies_retained": False})
                    raise
                finally:
                    if descriptor is not None:
                        os.close(descriptor)
                validate_link_capture(capture, wire, linked)
                (self.output / (entry + ".elf")).write_bytes(linked)
                (self.output / (entry + ".link.stderr")).write_bytes(b"")
                write_json(self.output / (entry + ".link.json"), {"capture": capture,
                    "seals": seals, "linker_sha256": digest(self.linker)})
                binding = bind_linked(linked, obj, entry)
                write_json(self.output / (entry + ".binding.json"), binding)
                row = {"entry": entry, "binding": binding, "execution_attempted": True}
                report["cases"].append(row)
                write_json(self.output / "report.json", report)
                try:
                    row["execution"] = sealed_execute(linked, expected, directory=self.output,
                                                      label=entry + ".execute")
                finally:
                    observed = self.output / (entry + ".execute.json")
                    if observed.is_file():
                        row["execution"] = json.loads(observed.read_bytes())
                    report["generated_object_executed"] = any(
                        item.get("execution", {}).get("executable_process_observed") is True
                        for item in report["cases"])
                write_json(self.output / "report.json", report)
            self.check()
            require(all((self.output / ("delivered-" + name)).read_bytes() == raw
                        for name, raw in files.items()), "delivered producer originals changed during consumption")
            report.update(status="PASS", cases_passed=len(CASES))
            return report
        except BaseException as error:
            report.update(status="HOLD", error={"type": type(error).__name__, "message": str(error)})
            raise
        finally:
            write_json(self.output / "report.json", report)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-linker", action="store_true", required=True)
    for name in ("hepta", "runtime-source", "compiler", "cold-report", "output", "import-cache"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True,
            "linker construction requires the isolated source child")
    helper = args.runtime_source / "tests" / "hia_native_helper_mcp_integration.py"
    spec = importlib.util.spec_from_file_location("hia_object_consumer_support", helper)
    require(spec is not None and spec.loader is not None, "source support module is unavailable")
    support = importlib.util.module_from_spec(spec)
    # Match the driver: -B alone still permits bytecode reads. Compile raw
    # source, then admit the complete selected Git source before HIA imports.
    exec(compile(helper.read_bytes(), str(helper), "exec"), support.__dict__)
    support.source_identity(args.runtime_source, args.expected_runtime_source)
    support.prepare_source_imports([args.hepta, args.runtime_source], args.import_cache)
    sys.path.insert(0, str(args.hepta))
    from tools.build_hia_elf_linker import build
    compiler, _cold_raw, _binding = support.admit_cold_compiler(args.hepta, args.cold_report)
    require(compiler == args.compiler, "linker compiler differs from the admitted cold original")
    print(build(args.output, compiler, args.cold_report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
