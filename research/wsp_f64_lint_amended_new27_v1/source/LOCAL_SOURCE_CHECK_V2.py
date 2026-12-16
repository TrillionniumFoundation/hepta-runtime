# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Source/byte checks and six pure Runner fault controls; no external process."""
import ast
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import types

ROOT = Path("/dev/shm/wsp_f64_lint_execution_5177_v4")
OLD = Path("/dev/shm/wsp_f64_lint_fix_5177_v1/old")
checks = []
def require(ok, label):
    if not ok:
        raise AssertionError(label)
    checks.append(label)
def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":")).encode() + b"\n"
def read(name):
    return (ROOT / name).read_bytes()
def parse(name):
    return json.loads(read(name))
cfg = parse("CONFIG.json")
carrier_raw = read("STAGE_CARRIER.json")
carrier = json.loads(carrier_raw)
payload = carrier["payload"]
request = parse("UNEXECUTED_STAGE_REQUEST.json")
require(request["stdin"].encode() == carrier_raw, "request_exact_carrier")
require(request["args"][:4] == ["-I", "-B", "-u", "-c"], "isolated_no_bytecode")
require(request["args"][4].encode() == read("OUTER_STAGE.py"), "request_exact_outer")
for name in ("control_common.py", "stage_source.py", "qualify_owner.py", "OUTER_STAGE.py"):
    ast.parse(read(name), name)
    require(True, "parse:" + name)
require(carrier["stage"]["content"].encode() == read("stage_source.py"), "stage_text")
require(pin(read("stage_source.py")) ==
        {k: carrier["stage"][k] for k in ("bytes", "sha256")}, "stage_pin")
require(str(len(carrier_raw)) in request["args"][4] and
        pin(carrier_raw)["sha256"] in request["args"][4], "outer_carrier_pin")
for group in ("controls", "overlay"):
    for name, row in payload[group].items():
        require(pin(row["content"].encode()) ==
                {k: row[k] for k in ("bytes", "sha256")}, "row:" + group + ":" + name)
        if group == "controls":
            require(row["content"].encode() == read(name), "standalone:" + name)
old_stage = json.loads((OLD / "originals/STAGE_RESULT.json").read_bytes())
require(old_stage["toolchain"] == cfg["tools"], "actual_six_toolchain_pins")
old = json.loads((OLD / "originals/SOURCE_SNAPSHOT.json").read_bytes())
require(pin((OLD / "originals/SOURCE_SNAPSHOT.json").read_bytes()) ==
        {k: cfg["old_snapshot"][k] for k in ("bytes", "sha256")}, "old_snapshot_whole")
table = {r["path"]: r for r in old["files"]}
changes = parse("CHANGES.json")
require(len(changes) == 10 and set(changes) == set(payload["overlay"]) ==
        set(cfg["format_scope"]), "exact_ten_source_deltas")
for name, row in changes.items():
    original = None if name not in table else {k: table[name][k] for k in ("bytes", "sha256")}
    require(original == row["before"], "delta_before:" + name)
    require(pin(payload["overlay"][name]["content"].encode()) == row["after"], "delta_after:" + name)
    table[name] = {"path": name, **row["after"]}
prefmt = canonical({"files": [table[n] for n in sorted(table)]})
require(pin(prefmt) == cfg["preformat_source"]["snapshot"], "entire_prefmt_snapshot")
require(len(table) == 11041 and sum(r["bytes"] for r in table.values()) == 250185565, "whole_counts")
require(all(row["path"] not in changes for row in old["files"]
            if row["path"].endswith("_tests.rs") or "/tests/" in row["path"]),
        "all_existing_external_test_files_unchanged")
require(len(cfg["test25"]) == 25 and len(set(cfg["test27"])) == 27 and
        cfg["test27"] == sorted(cfg["test27"]) and
        set(cfg["test25"]) < set(cfg["test27"]), "unchanged25_plus_exact2")
require(parse("EXPECTED_TESTS.json")["tests"] == cfg["test27"], "test_list_binding")
qual = read("qualify_owner.py").decode()
require('cfg["tools"]["cargo-clippy"]["path"], "clippy", *options' in qual and
        '"--all-targets", "--all-features"' in qual and '"--", "-D", "warnings"' in qual,
        "direct_matched_frontend_strict_warnings")
require('operator_executed": False' in qual and
        'runtime_entry_production_integration": "NOT_IMPLEMENTED"' in qual,
        "qualification_scope_not_runtime_adoption")
require("time.sleep" not in read("stage_source.py").decode(), "no_staged_wait_or_compile")
require(cfg["task_root"].endswith("_v4") and request["idempotency_key"].endswith("-v4") and
        cfg["old_workspace"] not in request["cwd"], "new_root_and_key")
require(parse("PROTOCOL.json")["workload"]["total_qualification_subprocesses_max"] == 36,
        "exact_max_command_count")
# Compile only the stdlib control module, not any Rust/model/solver source.
module = types.ModuleType("bounded_runner_fault_controls")
exec(compile(read("control_common.py"), "control_common.py", "exec"), module.__dict__)
launches = []
class Process:
    pid = 123456
    def poll(self): return 0
    def wait(self, **_): return 0
def popen(*args, **kwargs):
    launches.append(args)
    return Process()
def bad_popen(*args, **kwargs):
    launches.append(args)
    raise ValueError("fixture_launch_error")
class Handle:
    def __init__(self, raw, fault):
        self.raw, self.fault = raw, fault
        self.operations = []
    @property
    def closed(self): return self.raw.closed
    def fileno(self): return self.raw.fileno()
    def flush(self):
        self.operations.append("flush")
        if self.fault == "flush": raise OSError("fixture_flush_error")
        return self.raw.flush()
    def close(self):
        self.operations.append("close")
        if self.fault == "close": raise OSError("fixture_close_error")
        return self.raw.close()
class LogPath:
    def __init__(self, path, fault, handles):
        self.path, self.fault, self.handles = path, fault, handles
    def __str__(self): return str(self.path)
    def __fspath__(self): return str(self.path)
    def open(self, mode):
        handle = Handle(self.path.open(mode), self.fault)
        self.handles.append(handle)
        return handle
    def stat(self): return self.path.stat()
class Logs:
    def __init__(self, root, fault, handles):
        self.root, self.fault, self.handles = root, fault, handles
    def __truediv__(self, name):
        return LogPath(self.root / name, self.fault if name.endswith(".stdout") else None,
                       self.handles)

control_results = []
tmp = Path(tempfile.mkdtemp(prefix="runner_controls_", dir=ROOT))
for case in ("success", "stop_error", "reap_error", "flush_error", "close_error", "launch_error"):
    out = tmp / case; out.mkdir()
    handles = []
    module.subprocess = types.SimpleNamespace(Popen=bad_popen if case == "launch_error" else popen,
                                             DEVNULL=-3)
    def stop(_):
        if case == "stop_error": raise PermissionError("fixture_cleanup_error")
        return 0
    def reap():
        if case == "reap_error": raise PermissionError("fixture_reap_error")
        return [], True
    module.stop, module.reap = stop, reap
    runner = module.Runner(out, 0, time.monotonic() + 120, {})
    runner.logs = Logs(out / "logs", case.replace("_error", "") if case in
                       ("flush_error", "close_error") else None, handles)
    failed = False
    try:
        runner.run("FIXTURE", ["NEVER_EXECUTED_FIXTURE"], out, 1, 1, 1024, True)
    except RuntimeError:
        failed = True
    require(failed == (case != "success"), "runner_outcome:" + case)
    require(len(runner.rows) == 1 and (out / "FIXTURE.json").exists() and
            (out / "FIXTURE.STARTED.json").exists(), "runner_preserved_attempt:" + case)
    row = runner.rows[0]
    require(len(handles) == 2 and handles[1].closed and "close" in handles[1].operations,
            "later_fd_closed:" + case)
    if case == "close_error":
        require(not handles[0].closed and not row["log_files_closed"] and
                any(e["phase"] == "log_close" for e in row["errors"]), "close_failure_not_success")
    if case in ("stop_error", "reap_error", "launch_error"):
        require(not runner.reaped, "uncertain_cleanup_never_true:" + case)
    control_results.append({"case": case, "expected_failure": case != "success",
                            "failure_observed": failed, "attempt_row_preserved": True,
                            "second_handle_closed": handles[1].closed})
    for handle in handles:
        if not handle.closed:
            handle.raw.close()
require(len(launches) == 6, "exact_six_mock_launches_no_retry")
result = {"schema": "wsp-f64-new27-source-qualification.v1",
          "status": "PASS_SOURCE_BINDINGS_AND_SIX_PURE_RUNNER_CONTROLS",
          "assertions": len(checks), "checks": checks, "runner_controls": control_results,
          "Python_AST_parses": 4, "actual_subprocesses": 0,
          "Rust_builds": 0, "Rust_tests": 0, "fmt": "NOT_RUN", "clippy": "NOT_RUN",
          "H": 0, "native": 0, "models": 0, "source_scope": "author checks, not independent Rust review"}
raw = json.dumps(result, sort_keys=True, indent=2).encode() + b"\n"
(ROOT / "LOCAL_SOURCE_CHECK_V2_RESULT.json").write_bytes(raw)
print(json.dumps({"status": result["status"], "assertions": len(checks),
                  "controls": len(control_results), "result": pin(raw),
                  "actual_subprocesses": 0, "Rust": 0}, sort_keys=True))
