"""Measure the unchanged R8 original-input seal entry on exact restored data.

Copyright (c) 2026 Muvon Un Limited.
Local monitoring events observe existing code objects; they do not replace a
reader, change an argument, shorten input, or qualify the original cancelled job.
"""
from __future__ import annotations
import argparse
import gzip
import hashlib
import importlib.util
import json
import marshal
import os
from pathlib import Path
import runpy
import signal
import stat
import sys
import threading
import time
import types

HEAD = "6f91f697f1025281f428267b1a871d46bc71fdec"
TREE = "16636b86ff8632d18444d9ff1b61c54b88cd8726"
INVENTORY_SHA = "88062f48e2e26a08d2faf2d49457eaa20432cfed41e662027c8b101a7e7a37ef"
CI_PIN = {"bytes": 23956, "sha256": "e6496ef38a273674b9ebd6d0296630949de50a031927bafceb59baada18140d8"}
DISPATCHER_PIN = {"bytes": 30793, "sha256": "e78083090520f15976ddb90219f6bfc7919ea5b6d5e727cca407f8c5091afaea"}
DIAGNOSTIC_SECONDS = 600
MAX_EVENTS = 200000
MAX_EVENT_BYTES = 64 << 20
MONITOR_ID = 5
PROFILE = "r8-original-input-seal-local-code-phase.v1"
CURRENT_NAMES = frozenset({
    "main", "snapshot", "load_module", "reopen", "reopen_filesystem", "reopen_view_fixtures",
    "implementation_identity", "admit_transport", "activate", "admit", "require_output",
    "__enter__", "__exit__", "__init__", "verify", "check_private", "transport", "bind",
    "_make_private", "_namespace", "_identities", "description", "recorded_original", "native_evidence",
})
ORIGINAL_NAMES = frozenset({
    "main", "prepare", "pending_native", "binding", "groups", "inventory", "read_json",
    "save_report", "context", "verify_pipeline_receipts", "verify_collected_receipts",
    "admit_prepared", "verify_files", "check_input_pins", "sources", "check_original_sources",
    "check_compiled_modules", "native_evidence", "original_evidence", "retained_original",
    "dual_build_evidence", "evidence", "_bound", "producer_sources", "parse_trace",
    "qualification_evidence", "control_evidence", "validate_cold_evidence",
})
LOW_LEVEL = frozenset({"sha", "read", "digest", "pin", "require", "exact", "fail",
                       "completed_test_summary", "executable", "input_file", "file_identity"})

def require(value, message):
    if not value:
        raise ValueError(message)

def remaining(deadline):
    left = deadline - time.monotonic()
    require(left > 0, "same absolute phase-observer deadline exhausted")
    return left

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()

def durable(path, value):
    raw = encoded(value)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return pin(raw)

def load_exact(path, name, expected):
    raw = path.read_bytes()
    require(pin(raw) == expected and path.resolve(strict=True) == path, "full observer dependency identity differs")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True, optimize=0), module.__dict__)
    return module

def stamps(root, names):
    rows = {}
    for name in sorted(names):
        path = root / name
        before = path.lstat()
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and path.resolve(strict=True) == path, "source alias or special member")
        rows[name] = [before.st_dev, before.st_ino, before.st_mode, before.st_uid,
                      before.st_nlink, before.st_size, before.st_mtime_ns, before.st_ctime_ns]
    return rows

def all_names(root):
    files, directories = [], []
    for base, dirs, names in os.walk(root, followlinks=False):
        dirs.sort()
        for name in dirs:
            path = Path(base) / name
            require(stat.S_ISDIR(path.lstat().st_mode) and not path.is_symlink(), "output directory alias")
            directories.append(path.relative_to(root).as_posix())
        for name in sorted(names):
            files.append((Path(base) / name).relative_to(root).as_posix())
    return sorted(files), sorted(directories)

class Monitor:
    def __init__(self, stream, roots, deadline, *, tool_id=MONITOR_ID):
        self.stream, self.roots, self.deadline, self.tool = stream, tuple(str(p) + "/" for p in roots), deadline, tool_id
        self.active, self.events, self.bytes = False, 0, 0
        self.codes, self.stacks, self.totals, self.source_pins = {}, {}, {}, {}
        self.code_objects = []
        self.sequence = 0
    def selected(self, code):
        filename = code.co_filename
        if not any(filename.startswith(root) for root in self.roots):
            return False
        name = code.co_name
        if name in LOW_LEVEL or name.startswith("<") or code.co_flags & (0x20 | 0x80 | 0x200):
            return False
        base = Path(filename).name
        if "/.github/scripts/" in filename:
            return base.startswith(("hia_native_", "hia_shell_process_")) and name in CURRENT_NAMES
        if base == "compare_hia_runtime_rust.py":
            return "." not in code.co_qualname and "<locals>" not in code.co_qualname
        return name in ORIGINAL_NAMES and base.startswith(("hia_", "compare_", "strict_"))
    def emit(self, row):
        raw = encoded(row)
        require(self.events < MAX_EVENTS and self.bytes + len(raw) <= MAX_EVENT_BYTES, "bounded phase event domain exceeded")
        self.stream.write(raw)
        self.stream.flush()
        self.events += 1
        self.bytes += len(raw)
        remaining(self.deadline)
    def register(self, code):
        if not isinstance(code, types.CodeType):
            return
        if self.selected(code) and id(code) not in self.codes:
            filename = code.co_filename
            if filename not in self.source_pins:
                path = Path(filename)
                require(path.resolve(strict=True) == path and stat.S_ISREG(path.lstat().st_mode), "monitored source alias")
                self.source_pins[filename] = pin(path.read_bytes())
            identifier = str(len(self.codes))
            descriptor = {"id": identifier, "filename": filename, "function": code.co_qualname,
                          "line": code.co_firstlineno, "code_sha256": hashlib.sha256(marshal.dumps(code)).hexdigest(),
                          "source": self.source_pins[filename]}
            self.codes[id(code)] = descriptor
            self.code_objects.append(code)
            self.emit({"event": "code", **descriptor})
            sys.monitoring.set_local_events(self.tool, code,
                sys.monitoring.events.PY_START | sys.monitoring.events.PY_RETURN)
        for item in code.co_consts:
            if isinstance(item, types.CodeType):
                self.register(item)
    def audit(self, event, args):
        if self.active and event == "exec" and args and isinstance(args[0], types.CodeType):
            self.register(args[0])
    def start_event(self, code, offset):
        if not self.active or id(code) not in self.codes:
            return
        thread = threading.get_ident()
        stack = self.stacks.setdefault(thread, [])
        self.sequence += 1
        row = {"call": self.sequence, "code": self.codes[id(code)]["id"], "wall_ns": time.perf_counter_ns(),
               "cpu_ns": time.process_time_ns(), "thread": thread, "parent": stack[-1]["call"] if stack else None}
        stack.append(row)
        self.emit({"event": "start", **row})
    def return_event(self, code, offset, value):
        if not self.active or id(code) not in self.codes:
            return
        thread = threading.get_ident()
        stack = self.stacks.get(thread, [])
        index = next((i for i in range(len(stack)-1, -1, -1) if stack[i]["code"] == self.codes[id(code)]["id"]), None)
        require(index is not None, "phase return has no matching start")
        now, cpu = time.perf_counter_ns(), time.process_time_ns()
        # Unwound functions have no local PY_UNWIND event. Preserve those calls as
        # incomplete, never fold them into a successful return.
        for abandoned in stack[index+1:]:
            self.emit({"event": "unwound_without_local_return", **abandoned})
        row = stack[index]
        del stack[index:]
        elapsed, processor = now-row["wall_ns"], cpu-row["cpu_ns"]
        total = self.totals.setdefault(row["code"], {"calls": 0, "inclusive_wall_ns": 0, "inclusive_cpu_ns": 0, "maximum_wall_ns": 0})
        total["calls"] += 1
        total["inclusive_wall_ns"] += elapsed
        total["inclusive_cpu_ns"] += processor
        total["maximum_wall_ns"] = max(total["maximum_wall_ns"], elapsed)
        self.emit({"event": "return", "call": row["call"], "code": row["code"], "thread": thread,
                   "wall_ns": now, "elapsed_ns": elapsed, "cpu_elapsed_ns": processor})
    def start(self):
        require(sys.monitoring.get_tool(self.tool) is None, "monitor tool ID already owned")
        sys.monitoring.use_tool_id(self.tool, PROFILE)
        sys.monitoring.register_callback(self.tool, sys.monitoring.events.PY_START, self.start_event)
        sys.monitoring.register_callback(self.tool, sys.monitoring.events.PY_RETURN, self.return_event)
        self.active = True
        sys.addaudithook(self.audit)
    def close(self):
        self.active = False
        for code in self.code_objects:
            sys.monitoring.set_local_events(self.tool, code, 0)
        sys.monitoring.set_events(self.tool, 0)
        sys.monitoring.register_callback(self.tool, sys.monitoring.events.PY_START, None)
        sys.monitoring.register_callback(self.tool, sys.monitoring.events.PY_RETURN, None)
        sys.monitoring.free_tool_id(self.tool)
        self.stream.flush()
        os.fsync(self.stream.fileno())
    def report(self):
        return {"registered": list(self.codes.values()), "totals": self.totals,
                "open_calls": {str(key): value for key, value in self.stacks.items() if value},
                "events": self.events, "bytes": self.bytes,
                "inclusive_times_overlap": True, "function_code_replaced": False,
                "local_events_only": ["PY_START", "PY_RETURN"]}

def arguments(workspace, temporary, github_output):
    source = temporary / "hia-historical-public58"
    return [str(workspace / "runtime/.github/scripts/hia_native_observer_pipeline.py"),
            "--profile", "hepta.runtime.current-source-observers.v2",
            "--shell-real-os-profile", "hepta.runtime.shell-real-os-esrch.v1", "--source", str(source),
            "--entry", "original", "--", str(source / "scripts/hia_native_rust_pipeline.py"), "prepare",
            "--hepta", str(workspace / "compiler"), "--output", str(temporary / "hia-runtime-native"),
            "--invocation", "47239181793-1", "--github-output", str(github_output)]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    evidence = args.evidence.absolute()
    evidence.mkdir(mode=0o700)
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).absolute()
    temporary = Path(os.environ["RUNNER_TEMP"]).absolute()
    require(str(workspace) == "/home/runner/work/hepta-runtime/hepta-runtime"
            and str(temporary) == "/home/runner/work/_temp", "original absolute workspace/temporary roots required")
    require(sys.version_info[:2] == (3, 12) and sys.executable == str(temporary / "hia-native-python/bin/python3")
            and sys.flags.isolated == 1 and sys.dont_write_bytecode, "original Python path/flags/version required")
    original = arguments(workspace, temporary, Path(os.environ["GITHUB_OUTPUT"]))
    require(Path.cwd() == workspace, "original workflow cwd required")
    start, completed, monitor, phase = time.monotonic(), False, None, None
    deadline = start + DIAGNOSTIC_SECONDS
    report = {"schema": "hepta.runtime.r8-original-input-seal-phase.v1", "status": "HOLD", "profile": PROFILE,
              "original_run": 47250918343, "original_job": 144768560732, "original_head": "855cae987c8d8938091a353a11d08e9dd827341f",
              "executed_runtime_head": HEAD, "executed_runtime_tree": TREE, "original_invocation": "47239181793-1",
              "original_collector_whole_job_seconds": 900, "diagnostic_seconds": DIAGNOSTIC_SECONDS,
              "phase_budget_is_not_an_original_stage_budget": True, "original_collector_qualified": False,
              "freshly_restored_inputs": True, "cache_state_equal_to_original": False,
              "native_workloads_reexecuted": False, "validation_stage_reexecuted_for_diagnosis": True,
              "launcher_argv0_normalized_absolute": True,
              "dispatcher_sets_inner_argv_from_actual_original_entry": True,
              "arguments": original, "python": sys.executable, "python_version": sys.version, "cwd": str(Path.cwd())}
    def expired(signum, frame):
        raise TimeoutError("same absolute phase-observer deadline exhausted")
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, remaining(deadline))
    old_argv = sys.argv[:]
    try:
        ci = load_exact(workspace / "runtime/.github/scripts/hia_current_native_ci.py", "fixed_current_ci", CI_PIN)
        descriptor, rows = ci.complete_source(workspace / "runtime", HEAD)
        require(descriptor["tree"] == TREE and descriptor["files"] == 29901 and descriptor["bytes"] == 1186144215
                and descriptor["inventory_sha256"] == INVENTORY_SHA, "actual complete R8 input differs")
        before_current = stamps(workspace / "runtime", rows)
        source = temporary / "hia-historical-public58"
        output = temporary / "hia-runtime-native"
        source_names, source_dirs = all_names(source)
        source_before = stamps(source, source_names)
        output_names, output_dirs = all_names(output)
        output_before = stamps(output, output_names)
        require("original-native-report.json" not in output_names and "original-native.json" not in output_names
                and pin((output / "result.json").read_bytes()) == {"bytes": 41497696,
                    "sha256": "24d1699fdb108aeead7154fa4bf4e6a6156ea258dbb49a27e7b0cdec6340b0cc"},
                "exact cancelled output before seal required")
        require(pin(Path(original[0]).read_bytes()) == DISPATCHER_PIN, "exact dispatcher full bytes differ")
        durable(evidence / "inputs.json", {"runtime": descriptor, "source_files": len(source_names),
                "source_stamps_sha256": pin(encoded(source_before)), "output_files": len(output_names),
                "output_stamps_sha256": pin(encoded(output_before)), "original_seals_absent": True})
        report["preflight_seconds"] = time.monotonic()-start
        with (evidence / "phase.jsonl").open("xb") as phase:
            roots = (workspace / "runtime", source, output.with_name(output.name + ".filesystem-hex-v1"),
                     output.with_name(output.name + ".view-fixture-copy-v1"),
                     output.with_name(output.name + ".shell-observer-v2"),
                     output.with_name(output.name + ".shell-real-os-esrch-v1"))
            monitor = Monitor(phase, roots, deadline)
            monitor.start()
            stage_start = time.monotonic()
            try:
                sys.argv = original
                try:
                    runpy.run_path(original[0], run_name="__main__")
                except SystemExit as exit:
                    require(exit.code in (0, None), "original selected entry returned failure: " + str(exit.code))
                report["original_entry_returncode"] = 0
            finally:
                report["entry_seconds"] = time.monotonic()-stage_start
                monitor.close()
                report["phases"] = monitor.report()
                monitor = None
        require(all_names(source) == (source_names, source_dirs) and stamps(source, source_names) == source_before,
                "entire original prepared source changed")
        after_names, after_dirs = all_names(output)
        require(after_dirs == output_dirs and set(after_names) == set(output_names) | {"original-native-report.json", "original-native.json"}
                and stamps(output, output_names) == output_before, "original output mutated outside the two seal publications")
        require(stamps(workspace / "runtime", rows) == before_current, "current Runtime source identity changed")
        after, after_rows = ci.complete_source(workspace / "runtime", HEAD)
        require(after == descriptor and after_rows == rows, "complete Runtime source bytes changed")
        for file in ("original-native-report.json", "original-native.json"):
            identity, _ = ci.read_file(output / file, keep=False)
            report.setdefault("new_seals", {})[file] = identity
        require(pin((output / "original-native-report.json").read_bytes())
                == {"bytes": 41497696, "sha256": "24d1699fdb108aeead7154fa4bf4e6a6156ea258dbb49a27e7b0cdec6340b0cc"},
                "original immutable report differs after seal")
        report["complete_sources_after"] = after
        report["status"] = "UNCHANGED_ORIGINAL_SEAL_ENTRY_PROFILED"
        remaining(deadline)
    except BaseException as error:
        report["status"], report["error"] = "HOLD", {"type": type(error).__name__, "message": str(error)}
        if monitor is not None:
            report["partial_phases"] = monitor.report()
    finally:
        sys.argv = old_argv
        if monitor is not None and monitor.active:
            monitor.close()
        report["elapsed_before_final_save"] = time.monotonic()-start
        try:
            first = durable(evidence / "profile.json", report)
            remaining(deadline)
            print("R8_SEAL_PHASE_RESULT " + json.dumps({"status": report["status"], "receipt": first,
                    "original_collector_qualified": False, "entry_seconds": report.get("entry_seconds")}, sort_keys=True), flush=True)
            remaining(deadline)
            completed = report["status"] == "UNCHANGED_ORIGINAL_SEAL_ENTRY_PROFILED"
        except BaseException as error:
            completed = False
            signal.setitimer(signal.ITIMER_REAL, 0)
            durable(evidence / "terminal-hold.json", {"status": "HOLD", "error": type(error).__name__,
                    "first_report": pin((evidence / "profile.json").read_bytes()) if (evidence / "profile.json").exists() else None})
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    return 0 if completed else 1

if __name__ == "__main__":
    raise SystemExit(main())
