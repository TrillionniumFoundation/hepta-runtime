"""Own the complete focused shell gate and retain cancellation diagnostics.

The existing workflow keeps its 20 minute job deadline. This outer Linux owner
adds no test time: it observes every descendant, including separate sessions,
and allows only the existing three seconds for cleanup when interrupted. The
component's assertions, individual deadlines and complete artifacts stay owned
by qualify_hia_shell_process.py.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_prepare as preparation


def file_pin(path):
    raw = path.read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def supervise(command, evidence, identity, identity_reader=None):
    evidence = Path(evidence).absolute()
    preparation.require(evidence.parent.resolve(strict=True) == evidence.parent
                        and not evidence.exists() and not evidence.is_symlink(),
                        "fresh ordinary shell ownership evidence required")
    evidence.mkdir(mode=0o700)
    started = time.monotonic_ns()
    report = {"schema": "hepta.runtime.shell-focused-process-owner.v1", "status": "RUNNING",
              "command": command, "identity": identity, "child_returncode": None,
              "interrupted_signal": None, "cleanup": None, "events": [],
              "production_activated": False, "whole_runtime_replaced": False,
              "job_timeout_minutes": 20, "additional_qualification_seconds": 0}
    preparation.write_json(evidence / "initial.json", report)
    owner, child, error = None, None, None
    cursor = 0
    def progress():
        nonlocal cursor
        path = evidence / "qualification.stderr"
        if path.is_file():
            with path.open("rb") as stream:
                stream.seek(cursor)
                raw = stream.read(65536)
            if raw:
                cursor += len(raw)
                print("HIA_SHELL_PROGRESS " + json.dumps(
                    {"offset": cursor - len(raw), "stderr": raw.decode("utf-8", "backslashreplace")},
                    ensure_ascii=True, sort_keys=True), flush=True)
    try:
        owner = preparation.Owner()
        child = owner.launch("qualification", command, evidence)
        while child.returncode is None and owner.interrupted is None:
            owner.tick()
            progress()
            time.sleep(0.02)
        owner.tick()
        report["child_returncode"] = child.returncode
        report["interrupted_signal"] = owner.interrupted
        report["quiescent_before_cleanup"] = owner.observed_echild
    except BaseException as exc:
        error = type(exc).__name__ + ": " + str(exc)
    finally:
        if owner is not None:
            try:
                report["cleanup"] = owner.cleanup()
                report["interrupted_signal"] = owner.interrupted
                if child is not None:
                    report["child_returncode"] = child.returncode
            except BaseException as exc:
                report["cleanup"] = {"complete": False,
                                     "error": type(exc).__name__ + ": " + str(exc)}
            finally:
                report["events"] = owner.events
                owner.close()
        progress()
    report["error"] = error
    if identity_reader is not None:
        try:
            report["terminal_identity"] = identity_reader()
            if report["terminal_identity"] != identity:
                report["error"] = "shell scheduler or process owner source changed during qualification"
        except BaseException as exc:
            report["error"] = type(exc).__name__ + ": " + str(exc)
    report["elapsed_ns"] = time.monotonic_ns() - started
    report["streams"] = {path.name: file_pin(path) for path in
                         (evidence / "qualification.stdout", evidence / "qualification.stderr")
                         if path.is_file()}
    if report["interrupted_signal"] is not None:
        report["status"] = "CANCELLED"
    elif (report["error"] is None and report["child_returncode"] == 0
          and report.get("quiescent_before_cleanup") is True
          and report["cleanup"] is not None and report["cleanup"].get("complete") is True):
        report["status"] = "OWNED_COMPONENT_GATE_COMPLETED"
    else:
        report["status"] = "FAIL"
    preparation.write_json(evidence / "process-owner.json", report)
    print("HIA_SHELL_OWNER " + json.dumps(
        {key: report[key] for key in ("status", "child_returncode", "interrupted_signal", "cleanup", "error")},
        sort_keys=True, ensure_ascii=True), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--rustc", type=Path, required=True)
    parser.add_argument("--cargo", type=Path, required=True)
    args = parser.parse_args()
    source = args.source.absolute()
    preparation.require(source.resolve(strict=True) == source and source.is_dir(),
                        "ordinary exact qualification source required")
    paths = [Path(__file__).resolve(), Path(preparation.__file__).resolve(),
             source / "scripts/qualify_hia_shell_process.py", source / "scripts/hia_shell_check_schedule.py"]
    identity = {str(path): file_pin(path) for path in paths}
    command = [sys.executable, "-I", "-B", str(paths[2]), "--hepta", str(args.hepta.absolute()),
               "--output", str(args.output.absolute()), "--rustc", str(args.rustc.absolute()),
               "--cargo", str(args.cargo.absolute())]
    report = supervise(command, args.evidence, identity,
                       identity_reader=lambda: {str(path): file_pin(path) for path in paths})
    return 0 if report["status"] == "OWNED_COMPONENT_GATE_COMPLETED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
