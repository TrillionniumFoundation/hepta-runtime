"""Run unchanged Batch input producers in the admitted original source view.

This process owns Python import state and the original capture cwd. The caller
keeps the current Runtime source domain and the explicit source-view relation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import traceback


FIELDS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
          "st_size", "st_mtime_ns", "st_ctime_ns")


def need(value, message):
    if not value:
        raise ValueError("Batch reference worker: " + message)


def identity(info):
    return {name: getattr(info, name) for name in FIELDS}


def read(path):
    path = Path(path).absolute()
    need(path.resolve(strict=True) == path, "redirected worker input")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
         "worker input must be an ordinary single-link file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        need(identity(os.fstat(fd)) == identity(before), "worker input replaced at open")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read()
        after = identity(os.fstat(fd))
    finally:
        os.close(fd)
    need(identity(before) == after == identity(path.lstat()) and len(raw) == before.st_size,
         "worker input changed during complete read")
    return raw, identity(before)


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--request-sha256", required=True)
    args = parser.parse_args()
    raw, request_identity = read(args.request)
    need(digest(raw) == args.request_sha256, "request bytes differ")
    request = json.loads(raw)
    need(set(request) == {
        "schema", "phase", "view", "output", "report", "environment", "rustc",
        "capture_inputs", "phase_directory"}, "request fields differ")
    need(request["schema"] == "hepta.runtime.batch-reference-worker-request.v1",
         "request schema differs")
    phase = request["phase"]
    need(phase in ("native", "original"), "unknown phase")
    view, output, folder = [Path(request[key]).absolute()
                            for key in ("view", "output", "phase_directory")]
    need(all(path.resolve(strict=True) == path and path.is_dir()
             for path in (view, output, folder)), "redirected worker directories")
    need(folder.is_relative_to(output) and args.request.absolute().parent == folder,
         "worker outputs escaped the admitted output")
    sources = {}
    for name, pin in request["capture_inputs"].items():
        need(name in ("scripts/qualify_hia_runtime_native.py",
                      "scripts/hia_native_batch_plan_input_pipeline.py"),
             "unexpected original capture input")
        value, info = read(view / name)
        need({"bytes": len(value), "sha256": digest(value)} == pin,
             "original capture source differs")
        sources[name] = (value, info)
    need(len(sources) == 2, "incomplete original capture domain")
    report = request["report"]
    need(type(report) is dict and type(report.get("checks")) is list,
         "missing original main capture")
    environment_raw = sys.stdin.buffer.read()
    environment = request["environment"]
    need(set(environment) == {"bytes", "sha256", "controlled"} and
         environment["bytes"] == len(environment_raw) and
         environment["sha256"] == digest(environment_raw),
         "original environment delivery differs")
    env = json.loads(environment_raw)
    need(type(env) is dict and all(type(key) is str and type(value) is str
                                  for key, value in env.items()),
         "invalid original controlled environment")
    need({name: env.get(name) for name in environment["controlled"]} ==
         environment["controlled"], "source-owned native environment differs")
    previous_umask = os.umask(0o022)
    terminal = {
        "schema": "hepta.runtime.batch-reference-worker-terminal.v1",
        "phase": phase, "status": "FAIL", "pid": os.getpid(), "parent_pid": os.getppid(),
        "view": str(view), "output": str(output),
        "previous_child_umask": format(previous_umask, "04o"),
        "applied_child_umask": "0022", "original_process_timeout_seconds": 180,
        "request_sha256": args.request_sha256,
    }
    result_path = folder / "report.json"
    try:
        sys.path.insert(0, str(view / "scripts"))
        import qualify_hia_runtime_native as q
        import hia_native_batch_plan_input_pipeline as original
        need(Path(q.__file__).resolve() == view / "scripts/qualify_hia_runtime_native.py"
             and Path(original.__file__).resolve() ==
             view / "scripts/hia_native_batch_plan_input_pipeline.py"
             and q.ROOT == view, "capture did not load from the admitted source view")

        def record(out, captured, **kwargs):
            need(Path(out) == output and "report_path" not in kwargs,
                 "original capture destination changed")
            return q.record_check(out, captured, report_path=result_path, **kwargs)

        if phase == "native":
            need(request["rustc"] is None, "native-first phase received a Rust invocation")
            record(output, report, name=original.NATIVE_TEST,
                   command=[sys.executable, "-I", "-B",
                            str(view / "tests/hia_native" / original.NATIVE_TEST)],
                   timeout=180, env=env, record_identity=True)
        else:
            rustc = Path(request["rustc"])
            need(rustc.is_absolute(), "Rust compiler must be the original resolved invocation")
            result = original.execute_original(
                view, output, report, rustc, record_check=record,
                completed=q.completed_test_summary, qualification_env=q.qualification_env)
            report.setdefault("original_rust_comparisons", {})[original.KEY] = result
        for name, (value, info) in sources.items():
            need(read(view / name) == (value, info), "original capture source changed")
        need(read(args.request) == (raw, request_identity), "worker request changed")
        q.save_report(result_path, report)
        terminal["status"] = "PASS"
    except BaseException as error:
        terminal.update(error_type=type(error).__name__, error=str(error))
        traceback.print_exc()
        raise
    finally:
        if result_path.exists():
            value, _ = read(result_path)
            terminal["actual_report"] = {"bytes": len(value), "sha256": digest(value)}
        with (folder / "terminal.json").open("xb") as stream:
            stream.write(canonical(terminal))
        print(json.dumps(terminal, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
