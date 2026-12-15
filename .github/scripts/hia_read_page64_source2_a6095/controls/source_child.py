"""Two fixed read-page data controls; original Source body and assertions."""
from __future__ import annotations
import argparse
import ast
import base64
import copy
import hashlib
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import pwd
import py_compile
import re
import runpy
import select
import shutil
import signal
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import unittest
from unittest import mock
import zipfile
import jsonschema

IDS = (
    "__main__.CompilerOwnedReadPageBoundSourceControls.test_exact_source_reader_keeps_unicode_binary_escaping_and_full_originals",
    "__main__.CompilerOwnedReadPageBoundSourceControls.test_identity_cursor_eof_and_original_capture_caps_refuse_without_success",
)
clock = time.monotonic
def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
def save(path, value):
    raw = json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False).encode() + b"\n"
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return pin(raw)
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--tool-map-sha256", required=True)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    source, controls, evidence = root / "source", root / "controls", root / "evidence"
    plan_raw = (controls / "plan.json").read_bytes()
    if pin(plan_raw)["sha256"] != args.plan_sha256:
        raise ValueError("active plan pin differs")
    plan = json.loads(plan_raw)
    if plan["enabled"] is not True or plan["expected_ids"] != list(IDS):
        raise ValueError("fixed enabled Source2 plan differs")
    source_map_raw = (controls / "source-map.json").read_bytes()
    if pin(source_map_raw) != plan["inputs"]["source-map.json"]:
        raise ValueError("fixed source map differs")
    tool_map_raw = (controls / "tool-map.json").read_bytes()
    if pin(tool_map_raw)["sha256"] != args.tool_map_sha256:
        raise ValueError("actual pre-child frozen tool map differs")
    toolmap = json.loads(tool_map_raw)
    sourcemap = json.loads((controls / "source-map.json").read_bytes())
    allowed = {row["path"]: {k: row[k] for k in ("bytes", "sha256", "git_blob")} for row in toolmap["files"]}
    allowed.update({str(source / row["path"]): {k: row[k] for k in ("bytes", "sha256", "git_blob")} for row in sourcemap["files"]})
    def loaded():
        rows = []
        for name, module in sorted(sys.modules.items()):
            origin = getattr(module, "__file__", None)
            if type(origin) is str and Path(origin).is_file():
                path = Path(origin).resolve(strict=True)
                if path in (Path(__file__).resolve(strict=True),):
                    expected = plan["inputs"]["source_child.py"]
                else:
                    expected = allowed.get(str(path))
                raw = path.read_bytes()
                if expected is None or pin(raw) != expected:
                    raise ValueError("loaded module outside fixed actual closure: " + name)
                row = {"module": name, "path": str(path), **pin(raw), "cached": None}
                cached = getattr(module, "__cached__", None)
                if type(cached) is str and Path(cached).exists():
                    cache_path = Path(cached).resolve(strict=True)
                    cache_raw = cache_path.read_bytes()
                    if (str(cache_path) not in allowed
                            or pin(cache_raw) != allowed[str(cache_path)]):
                        raise ValueError("loaded bytecode outside fixed actual closure: " + name)
                    row["cached"] = {"path": str(cache_path), **pin(cache_raw)}
                rows.append(row)
        return rows
    if (sys.flags.isolated != 1 or not sys.dont_write_bytecode
            or sys.version != toolmap["python"]["version"]
            or str(Path(sys.executable).resolve(strict=True)) != toolmap["python"]["resolved"]
            or importlib.metadata.version("jsonschema") != "4.26.0"):
        raise ValueError("actual tool identity differs")
    before = loaded()
    save(evidence / "child-loaded-before.json", before)
    fixture_root = root / "fixtures"
    tempfile.tempdir = str(fixture_root)
    blocked, entered, passed, failed, skipped = [], [], [], [], []
    harness_path = str(source / "inputs/harness.py")
    client_path = str(source / "inputs/client/hia_agent_native_qualification.py")
    transport_path = str(source / "inputs/client/hia_agent_native_transport.py")
    test_path = str(source / "source_controls.py")
    forbidden = {"main", "consumer_main", "selfhost_cli_main", "execute_selfhost_identity_object",
                 "retained_selfhost_command", "complete_pipeline_source_prepare",
                 "admit_cold_compiler", "resource_workspace_installation",
                 "typed_workspace_installation", "Consumer.__init__", "DisposableSSH.__init__"}
    def profile(frame, event, arg):
        if event != "call":
            return
        filename, name = frame.f_code.co_filename, frame.f_code.co_qualname
        denied = ((filename == harness_path and name in forbidden)
                  or (filename == transport_path and name.startswith("MCPStdio."))
                  or (filename == client_path and name in
                      {"Session.__init__", "main", "scripted_loop"}))
        if denied:
            blocked.append({"kind": "forbidden_source_call", "function": name})
            raise RuntimeError("Source2 cannot enter actual owner/transport/preparation")
    def audit(event, values):
        deny = (event in {"subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.posix_spawn",
                          "os.exec", "pty.spawn", "socket.connect", "socket.bind", "socket.getaddrinfo",
                          "ctypes.dlopen", "ctypes.dlsym"} or event.startswith("os.spawn"))
        if deny:
            blocked.append({"kind": "audit", "event": event})
            raise RuntimeError("Source2 forbids process/network/named-library effect: " + event)
    sys.addaudithook(audit)
    original_result = unittest.TextTestRunner.resultclass
    started = clock()
    class ObservedResult(original_result):
        def startTest(self, test):
            identifier = test.id()
            if identifier not in IDS or identifier in entered:
                raise ValueError("unexpected or duplicate Source2 ID")
            entered.append(identifier)
            super().startTest(test)
        def addSuccess(self, test):
            passed.append(test.id())
            super().addSuccess(test)
        def addError(self, test, err):
            failed.append({"id": test.id(), "kind": "error", "type": err[0].__name__})
            super().addError(test, err)
        def addFailure(self, test, err):
            failed.append({"id": test.id(), "kind": "failure", "type": err[0].__name__})
            super().addFailure(test, err)
        def addSkip(self, test, reason):
            skipped.append({"id": test.id(), "reason": reason})
            super().addSkip(test, reason)
        def addExpectedFailure(self, test, err):
            skipped.append({"id": test.id(), "reason": "expected failure"})
            super().addExpectedFailure(test, err)
        def addUnexpectedSuccess(self, test):
            failed.append({"id": test.id(), "kind": "unexpected success"})
            super().addUnexpectedSuccess(test)
    code, error, after = 1, None, None
    unittest.TextTestRunner.resultclass = ObservedResult
    sys.setprofile(profile)
    try:
        sys.argv = [test_path]
        try:
            runpy.run_path(test_path, run_name="__main__")
            code = 0
        except SystemExit as exc:
            code = exc.code if type(exc.code) is int else (0 if exc.code is None else 1)
    except BaseException as exc:
        error = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
        code = 1
    finally:
        sys.setprofile(None)
        unittest.TextTestRunner.resultclass = original_result
        try:
            after = loaded()
            save(evidence / "child-loaded-after.json", after)
        except BaseException as exc:
            error = error or {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
            code = 1
        accepted = (code == 0 and error is None and not blocked and not failed and not skipped
                    and sorted(entered) == sorted(IDS) and sorted(passed) == sorted(IDS))
        result = {"schema": "hia.audit.runtime-page64-source2-child-result.v1",
                  "status": "PASS" if accepted else "HOLD", "gate_exit_code": code,
                  "entered": entered, "passed": passed, "failures": failed, "skips": skipped,
                  "blocked_effects": blocked, "error": error, "seconds": clock() - started,
                  "expected_ids": list(IDS), "native": False, "MCP": False,
                  "tool_map": pin(tool_map_raw), "source_map": pin(source_map_raw),
                  "loaded_inventory_scope": "sys.modules file origins and existing cached bytecode; all six fixed physical source bodies are separately pinned, including spec-loaded modules and the exact service AST input",
                  "source_bytes_after": [{"path": row["path"], **pin((source / row["path"]).read_bytes())}
                                         for row in sourcemap["files"]],
                  "loaded_before_count": len(before), "loaded_after_count": None if after is None else len(after)}
        result_pin = save(evidence / "child-result.json", result)
        print(json.dumps({"child_result": result_pin, "status": result["status"]}, sort_keys=True))
    return 0 if accepted else 1
if __name__ == "__main__":
    raise SystemExit(main())
