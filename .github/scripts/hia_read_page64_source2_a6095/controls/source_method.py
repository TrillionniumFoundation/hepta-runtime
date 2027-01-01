"""One fixed Source2; original edb13 supervisor and actual hosted tool freeze."""
from __future__ import annotations
import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import sys
import time
import traceback
from types import ModuleType

IDS = (
    "__main__.CompilerOwnedReadPageBoundSourceControls.test_exact_source_reader_keeps_unicode_binary_escaping_and_full_originals",
    "__main__.CompilerOwnedReadPageBoundSourceControls.test_identity_cursor_eof_and_original_capture_caps_refuse_without_success",
)
CANDIDATE = {
    "runtime_commit": "d2bd9c194798af000685a0f56e887109c29ff37d",
    "runtime_tree": "8aee41aa84fde1c5461464635498d4e71422449c",
    "runtime_file_count": 9758,
    "runtime_source_total_bytes": 408794143,
    "harness_git_blob": "4ff3c9fa8b21b86ee74b6d47db300f345329fe29",
    "source_control_git_blob": "441ab77079b82d9e08543e16c09b61ca90dd4e92",
}
BUDGETS = {"whole_seconds": 600, "phase_seconds": 30, "cleanup_seconds": 3,
           "post_seconds": 30, "stream_bytes": 4194304}
TOOL_REQUIREMENTS = {"python_version": "3.14.10", "jsonschema_version": "4.26.0",
                     "platform": "linux", "freeze_before_child": True}
SOURCE_MAP_PIN = {
    "bytes": 1629, "sha256": "0895b506d0ce214832722daef5ef74232f62f2abcab203e5cd2763591ecf99b1",
    "git_blob": "4998f3e156a64541d53d893f130c61818272d183",
}
SCOPE = "two fixed data/mock-edge Source controls; no Native/MCP/solver/network"

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    controls, source, evidence = root / "controls", root / "source", root / "evidence"
    supervisor_path = controls / "source_supervisor.py"
    fd = os.open(supervisor_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        supervisor_raw = stream.read(31250)
    if (len(supervisor_raw) != 31249
            or hashlib.sha256(supervisor_raw).hexdigest() != "3bbd2e95a742c0882e0b9cb3e40abb06b5a7e2df2b579fa4437522f01f8206f7"
            or hashlib.sha1(b"blob 31249\0" + supervisor_raw).hexdigest() != "edb13a84224a58f2d79bca5b95eba22dd8b19573"):
        raise ValueError("original supervisor changed before module initialization")
    supervisor = ModuleType("frozen_source_supervisor")
    supervisor.__file__ = str(supervisor_path)
    exec(compile(supervisor_raw, str(supervisor_path), "exec"), supervisor.__dict__)
    pin, wire, save = supervisor.pin, supervisor.wire, supervisor.save
    plan_raw, _ = supervisor.read_stable(controls / "plan.json", 1 << 20)
    if pin(plan_raw)["sha256"] != args.plan_sha256:
        raise ValueError("active plan digest differs")
    plan = json.loads(plan_raw)
    keys = {"schema", "enabled", "scope", "candidate", "budgets", "inputs", "expected_ids",
            "tool_requirements", "source_materialization", "authorization"}
    input_names = {"source_method.py", "source_child.py", "source_supervisor.py",
                   "source-map.json", "freeze_tools.py"}
    if (set(plan) != keys or plan["schema"] != "hia.audit.runtime-page64-source2-execution-plan.v1"
            or plan["enabled"] is not True or plan["budgets"] != BUDGETS
            or plan["scope"] != SCOPE or plan["candidate"] != CANDIDATE
            or plan["expected_ids"] != list(IDS) or set(plan["inputs"]) != input_names
            or plan["inputs"]["source-map.json"] != SOURCE_MAP_PIN
            or plan["tool_requirements"] != TOOL_REQUIREMENTS
            or plan["source_materialization"] != {
                "files": 6, "bytes": 1438494, "whole_runtime_materialized": False,
                "service_usage": "exact pinned _hia_read AST only; no AgentService import"}):
        raise ValueError("strict fixed Source2 plan differs")
    started = time.monotonic()
    deadline = started + 600.0
    tool_map = tool_map_pin = source_map = expected_source = None
    before_source = before_tools = controls_before = None
    result = {"schema": "hia.audit.runtime-page64-source2-parent-result.v1", "status": "HOLD",
              "source_tests_accepted": 0, "source_child_launch_requested": False,
              "source_child_started": False, "native": False, "MCP": False,
              "automatic_retry": False, "plan": pin(plan_raw), "phase": None,
              "budgets": BUDGETS, "candidate": CANDIDATE}
    completing = False
    def remaining():
        boundary = deadline if completing else deadline - 30.0
        if time.monotonic() >= boundary:
            raise TimeoutError("original whole Source budget exhausted")
    def control_snapshot():
        rows = []
        for name, expected in sorted(plan["inputs"].items()):
            remaining()
            raw = supervisor.read_pinned(controls / name, expected, 4 << 20)
            rows.append({"path": name, **pin(raw)})
        current_plan, _ = supervisor.read_stable(controls / "plan.json", 1 << 20)
        if current_plan != plan_raw:
            raise ValueError("fixed plan changed")
        rows.append({"path": "plan.json", **pin(current_plan)})
        if tool_map_pin is not None:
            raw = supervisor.read_pinned(controls / "tool-map.json", tool_map_pin, 2 << 20)
            rows.append({"path": "tool-map.json", **pin(raw)})
        return rows
    def source_snapshot():
        remaining()
        snapshot = supervisor.source_snapshot(source, source_map)
        if snapshot != expected_source:
            raise ValueError("six complete fixed Source bodies differ")
        return snapshot
    def tools_snapshot():
        remaining()
        if (sys.version_info[:3] != (3, 14, 10)
                or sys.version != tool_map["python"]["version"]
                or str(Path(sys.executable).resolve(strict=True)) != tool_map["python"]["resolved"]
                or importlib.metadata.version("jsonschema") != "4.26.0"):
            raise ValueError("actual fixed interpreter/jsonschema changed")
        if tool_map["schema"] != "hia.audit.runtime-page64-source2-tool-map.v3":
            raise ValueError("external tool observation schema differs")
        for row in tool_map["files"]:
            remaining()
            expected = {k: row[k] for k in ("bytes", "sha256", "git_blob")}
            result["tool_observation_current"] = {
                "path": row["path"], "expected_pin": expected,
                "expected_host_identity": row["host_identity"],
                "observed_host_identity": None,
            }
            raw, observed = freezer.read_tool_observed(
                Path(row["path"]), deadline if completing else deadline - 30.0)
            result["tool_observation_current"]["observed_host_identity"] = observed
            if pin(raw) != expected or observed != row["host_identity"]:
                raise ValueError("frozen external tool bytes or host identity changed: " + row["path"])
        # Preserve the complete exact frozen document, so identical before/after
        # observations deduplicate by bytes, not by dropping inventory fields.
        return tool_map
    try:
        supervisor.platform_precheck()
        if sys.flags.isolated != 1 or not sys.dont_write_bytecode:
            raise ValueError("isolated bytecode-free parent required")
        env = dict(os.environ)
        expected_env = {
            "PATH": str(Path(sys.executable).parent) + ":/usr/bin:/bin",
            "HOME": env.get("HOME"), "TMPDIR": str(root / "fixtures"),
            "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
        }
        if not expected_env["HOME"] or env != expected_env:
            raise ValueError("exact credential-free hosted process environment required")
        for path in (root, controls, source, evidence, root / "fixtures"):
            if path.resolve(strict=True) != path or not path.is_dir():
                raise ValueError("canonical fixed task directories required")
        static_controls = control_snapshot()
        source_raw = supervisor.read_pinned(controls / "source-map.json", SOURCE_MAP_PIN, 1 << 20)
        source_map = json.loads(source_raw)
        expected_source = {k: source_map[k] for k in ("schema", "files", "file_count", "total_bytes")}
        if source_map["file_count"] != 6 or source_map["total_bytes"] != 1438494:
            raise ValueError("fixed six-file materialization differs")
        before_source = source_snapshot()
        save(evidence / "source-before.json", wire(before_source))
        freezer_raw = supervisor.read_pinned(
            controls / "freeze_tools.py", plan["inputs"]["freeze_tools.py"], 1 << 20)
        freezer = ModuleType("fixed_source2_tool_freezer")
        freezer.__file__ = str(controls / "freeze_tools.py")
        exec(compile(freezer_raw, freezer.__file__, "exec"), freezer.__dict__)
        tool_map, tool_map_pin, preparation_pin = freezer.freeze(root, deadline - 30.0)
        result["tool_map"] = tool_map_pin
        result["tool_preparation"] = preparation_pin
        if pin(wire(tool_map)) != tool_map_pin:
            raise ValueError("runtime tool freeze did not retain complete canonical bytes")
        controls_before = control_snapshot()
        if [row for row in controls_before if row["path"] != "tool-map.json"] != static_controls:
            raise ValueError("fixed controls changed during tool preparation")
        before_tools = tools_snapshot()
        save(evidence / "tools-before.json", wire(before_tools))
        save(evidence / "controls-before.json", wire(controls_before))
        argv = [sys.executable, "-I", "-B", str(controls / "source_child.py"),
                "--root", str(root), "--plan-sha256", args.plan_sha256,
                "--tool-map-sha256", tool_map_pin["sha256"]]
        request = {"schema": "hia.audit.runtime-page64-source2-request.v1",
                   "argv": argv, "cwd": str(source), "env": env, "stdin": "DEVNULL",
                   "budgets": BUDGETS, "expected_ids": list(IDS),
                   "source_map": SOURCE_MAP_PIN, "tool_map": tool_map_pin}
        save(evidence / "request.json", wire(request))
        result["source_child_launch_requested"] = True
        result["source_child_started"] = None
        phase = supervisor.run_phase("page-source2", argv, 30.0, source=source,
                                     env=env, evidence=evidence, deadline=deadline)
        result["phase"] = phase
        result["source_child_started"] = True if phase.get("cleanup") is not None else None
        stderr, _ = supervisor.read_stable(evidence / "page-source2.stderr", 4 << 20)
        accepted = supervisor.require_source_stderr(stderr, IDS)
        child_raw, _ = supervisor.read_stable(evidence / "child-result.json", 4 << 20)
        child = json.loads(child_raw)
        if (child["status"] != "PASS" or child["gate_exit_code"] != 0
                or sorted(child["passed"]) != sorted(IDS) or sorted(child["entered"]) != sorted(IDS)
                or child["failures"] or child["skips"] or child["blocked_effects"]):
            raise ValueError("child did not retain both exact original successful IDs")
        result.update(source_tests_accepted=len(accepted), ids=accepted, child_result=pin(child_raw))
        result["status"] = "PASS"
    except BaseException as exc:
        result["failure"] = {"type": type(exc).__name__, "message": str(exc),
                             "traceback": traceback.format_exc()}
    finally:
        completing = True
        command_path = evidence / "page-source2.command.json"
        if result["phase"] is None and command_path.exists():
            try:
                result["phase"] = json.loads(command_path.read_bytes())
                result["source_child_started"] = True if result["phase"].get("cleanup") is not None else None
            except BaseException as exc:
                result["phase_readback_failure"] = {"type": type(exc).__name__, "message": str(exc)}
        try:
            if before_source is None or before_tools is None or controls_before is None:
                raise ValueError("complete Source2 preparation was not accepted")
            after_source = source_snapshot()
            after_tools = tools_snapshot()
            after_controls = control_snapshot()
            save(evidence / "source-after.json", wire(after_source))
            save(evidence / "tools-after.json", wire(after_tools))
            save(evidence / "controls-after.json", wire(after_controls))
            if (after_source != before_source or after_tools != before_tools
                    or after_controls != controls_before):
                raise ValueError("source/tools/controls changed during Source2")
            result["source_tools_controls_unchanged"] = True
        except BaseException as exc:
            result["status"] = "HOLD"
            result["post_failure"] = {"type": type(exc).__name__, "message": str(exc),
                                     "traceback": traceback.format_exc()}
        result["seconds"] = time.monotonic() - started
        if result["seconds"] >= 600.0:
            result["status"] = "HOLD"
        result_pin = save(evidence / "parent-result.json", wire(result))
        print(json.dumps({"status": result["status"], "source_tests_accepted": result["source_tests_accepted"],
                          "parent_result": result_pin}, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
