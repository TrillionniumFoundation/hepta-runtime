"""One-shot finite Rust/Python exact-algebra parity runner; research only.

This source is authored before execution. The fixed 32 inputs contain no model,
checkpoint, observation trace, trading data or labels. It does not run the old
ten unittest methods. It cannot qualify a real NDU objective or authorize edits.
Linux/CPython standard library only; no third-party imports, downloads or retries.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import subprocess
import sys
import time
import types

ORACLE_BYTES = 13083
ORACLE_SHA256 = "a5004b35fd2ca35935828a9d010dabf49d1bfefa9b73efe0524c2f604be307f5"
FIXTURE_BYTES = 30598
FIXTURE_SHA256 = "00ab2bacba512aa9ee286408afd6d81a20cd3cc479944734267741c7234e84a9"
RUN_KEY = "ndu-conditional-rust-python-parity-v2-20261129-cd3d"
MAX_INPUT = 65537
MAX_LOG = 1048577
CHILD_WALL = 5.0
CHILD_CPU = 5
CHILD_AS = 128 * 1024 * 1024
BATCH_WALL = 120.0
MAX_ATTEMPTS = 64
RESULT_SCHEMA = "hepta.ndu.conditional_compile_result.v1"
DENY_KEYS = {
    "schema", "status", "reason", "checkpoint_edit_authorized",
    "stochastic_fbsde_global_qualified", "model_forward_count",
    "training_steps", "checkpoint_mutation_count",
}
BASE_FIXED = {
    "schema": RESULT_SCHEMA,
    "checkpoint_edit_authorized": False,
    "stochastic_fbsde_global_qualified": False,
    "model_forward_count": 0,
    "training_steps": 0,
    "checkpoint_mutation_count": 0,
}
FORMAL_FIXED = {
    "source_law_and_observer_verified": False,
    "shared_parameter_head_solved": False,
    "actual_checkpoint_tensor_binding": "UNAVAILABLE",
    "external_efficacy_claimed": False,
}
CHILD_ENV = {
    "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
    "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1", "RUST_BACKTRACE": "0",
    "OMP_NUM_THREADS": "1", "OPENBLAS_NUM_THREADS": "1",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def path_identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size,
            s.st_mtime_ns, s.st_ctime_ns)


def read_regular(path, maximum, expected_sha=None, expected_bytes=None):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "canonical absolute input path required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                "regular single-link input required")
        require(0 <= before.st_size <= maximum, "input file size bound")
        chunks = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            require(bool(chunk), "short input read")
            chunks.append(chunk)
            remaining -= len(chunk)
        require(os.read(fd, 1) == b"", "input grew while reading")
        raw = b"".join(chunks)
        after = os.fstat(fd)
        visible = os.stat(path, follow_symlinks=False)
        require(path_identity(before) == path_identity(after)
                == path_identity(visible), "input changed while reading")
    finally:
        os.close(fd)
    if expected_bytes is not None:
        require(len(raw) == expected_bytes, "input byte identity")
    if expected_sha is not None:
        require(digest(raw) == expected_sha, "input SHA256 identity")
    return raw


def pin(raw):
    return {"bytes": len(raw), "sha256": digest(raw)}


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)
    sync_dir(Path(path).parent)
    return pin(raw)


def write_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)
           + "\n").encode("utf-8")
    return write_new(path, raw)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate output JSON key")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError("nonfinite JSON constant: " + value)


def json_object(raw):
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                       parse_constant=reject_constant)
    require(type(value) is dict, "result must be an object")
    return value


def differences(left, right):
    """Type-sensitive recursive comparison, with bounded diagnostic paths."""
    result = {"count": 0, "first_paths": []}

    def record(path):
        result["count"] += 1
        if len(result["first_paths"]) < 64:
            result["first_paths"].append(path)

    def walk(a, b, path):
        if type(a) is not type(b):
            record(path + ":type")
        elif type(a) is dict:
            for key in sorted(set(a) | set(b)):
                if key not in a or key not in b:
                    record(path + "/" + key + ":presence")
                else:
                    walk(a[key], b[key], path + "/" + key)
        elif type(a) is list:
            if len(a) != len(b):
                record(path + ":length")
            for i, (av, bv) in enumerate(zip(a, b)):
                walk(av, bv, path + "/" + str(i))
        elif a != b:
            record(path + ":value")

    walk(left, right, "")
    return result


def validate_result(value, case, language):
    errors = []
    for key, expected in BASE_FIXED.items():
        if key not in value or differences(value.get(key), expected)["count"]:
            errors.append("fixed field: " + key)
    if type(value.get("status")) is not str:
        errors.append("status is not a string")
    if value.get("status") != case["expected_status"]:
        errors.append("predeclared branch differs")
    if value.get("status") == "DENY":
        if set(value) != DENY_KEYS:
            errors.append("DENY field presence differs")
        if type(value.get("reason")) is not str:
            errors.append("DENY reason is not a string")
        if value.get("reason") not in case.get("allowed_reason_codes", {}).get(language, []):
            errors.append("predeclared DENY reason class differs")
    else:
        for key, expected in FORMAL_FIXED.items():
            if key not in value or differences(value.get(key), expected)["count"]:
                errors.append("formal authority field: " + key)
        if (type(value.get("input_bytes")) is not int
                or value["input_bytes"] != case["input_bytes"]):
            errors.append("input byte count differs")
        if value.get("input_sha256") != case["input_sha256"]:
            errors.append("raw input digest differs")
        if type(value.get("exact_arithmetic_operations")) is not int:
            errors.append("exact arithmetic counter type differs")
    for key, expected in case["assert_fields"].items():
        if key not in value or differences(value.get(key), expected)["count"]:
            errors.append("predeclared exact anchor: " + key)
    for key in case["absent_fields"]:
        if key in value:
            errors.append("predeclared absent field: " + key)
    return errors


def oracle_child(args):
    # Verify complete frozen bytes before executing/importing any oracle code.
    raw_source = read_regular(args.oracle_source, ORACLE_BYTES,
                              ORACLE_SHA256, ORACLE_BYTES)
    module = types.ModuleType("_frozen_ndu_conditional_oracle")
    module.__file__ = str(Path(args.oracle_source))
    sys.modules[module.__name__] = module
    exec(compile(raw_source, module.__file__, "exec"), module.__dict__)
    raw_input = sys.stdin.buffer.read(MAX_INPUT)
    try:
        result = module.run_bytes(raw_input)
    except (ValueError, TypeError, UnicodeError, OverflowError, RecursionError) as exc:
        result = dict(BASE_FIXED, status="DENY", reason=str(exc))
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":"),
                         allow_nan=False).encode("utf-8")
    require(len(encoded) <= 1048576, "oracle output byte budget")
    sys.stdout.buffer.write(encoded + b"\n")
    sys.stdout.buffer.flush()


def child_limits(expected_parent_pid):
    # Linux preserves this across ordinary exec; the parent verifies that neither
    # executable is set-ID or capability-bearing. Set first, then close the race
    # in which the original parent died before prctl was installed.
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                     ctypes.c_ulong, ctypes.c_ulong]
    prctl.restype = ctypes.c_int
    if prctl(1, int(signal.SIGKILL), 0, 0, 0) != 0:  # PR_SET_PDEATHSIG
        error_number = ctypes.get_errno()
        raise OSError(error_number, "PR_SET_PDEATHSIG failed before exec")
    if os.getppid() != expected_parent_pid:
        os.kill(os.getpid(), signal.SIGKILL)
        os._exit(125)
    resource.setrlimit(resource.RLIMIT_CPU, (CHILD_CPU, CHILD_CPU))
    resource.setrlimit(resource.RLIMIT_AS, (CHILD_AS, CHILD_AS))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_LOG, MAX_LOG))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def terminate_and_reap(process):
    if process is None or process.poll() is not None:
        return None
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        process.communicate(timeout=1.0)
        return None
    except BaseException as error:
        return {"type": type(error).__name__, "message": str(error),
                "process_terminal_state_unknown": process.poll() is None}


def run_child(label, case, raw, argv, executable_pin, folder, batch_start,
              attempt_number):
    require(1 <= attempt_number <= MAX_ATTEMPTS, "global process attempt cap")
    require(time.monotonic() - batch_start < BATCH_WALL,
            "batch deadline before launch")
    read_regular(executable_pin["path"], 32 * 1024 * 1024,
                 executable_pin["sha256"], executable_pin["bytes"])
    executable_mode = os.stat(executable_pin["path"], follow_symlinks=False).st_mode
    require(not executable_mode & (stat.S_ISUID | stat.S_ISGID),
            "set-ID executable would clear the parent-death signal")
    require("security.capability" not in os.listxattr(
        executable_pin["path"], follow_symlinks=False),
        "capability executable would clear the parent-death signal")
    stem = folder / label
    intent = {
        "schema": "hepta.ndu.parity-process-intent.v1",
        "run_key": RUN_KEY, "case_id": case["id"], "language": label,
        "attempt_number": attempt_number, "nonrefundable_attempt_charged": True,
        "argv": argv, "stdin": pin(raw), "executable": executable_pin,
        "limits": {"wall_seconds": CHILD_WALL, "cpu_seconds": CHILD_CPU,
                   "address_space_bytes": CHILD_AS, "each_output_bytes": MAX_LOG},
        "model_forward_count": 0, "training_steps": 0,
        "checkpoint_mutation_count": 0,
        "parent_death_signal": "Linux PR_SET_PDEATHSIG SIGKILL; parent PID race checked before exec",
        "executable_set_id_or_file_capability": False,
    }
    intent_pin = write_json(str(stem) + ".INTENT.json", intent)
    stdout_path, stderr_path = str(stem) + ".stdout.bin", str(stem) + ".stderr.bin"
    stdout_fd = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                        | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    stderr_fd = None
    process = None
    timeout = False
    launch_error = None
    reap_error = None
    began = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    expected_parent_pid = os.getpid()
    try:
        stderr_fd = os.open(stderr_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                            | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        process = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=stdout_fd, stderr=stderr_fd,
            cwd=folder, env=CHILD_ENV, close_fds=True, start_new_session=True,
            preexec_fn=lambda: child_limits(expected_parent_pid))
        remaining = min(CHILD_WALL - (time.monotonic() - began),
                        BATCH_WALL - (time.monotonic() - batch_start))
        require(remaining > 0, "deadline exhausted during process launch")
        try:
            process.communicate(input=raw, timeout=remaining)
        except subprocess.TimeoutExpired:
            timeout = True
            reap_error = terminate_and_reap(process)
    except BaseException as error:
        launch_error = {"type": type(error).__name__, "message": str(error)}
        reap_error = terminate_and_reap(process)
    finally:
        if process is not None and process.poll() is None:
            reap_error = terminate_and_reap(process)
        child_wall = time.monotonic() - began
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        os.fsync(stdout_fd)
        os.close(stdout_fd)
        if stderr_fd is not None:
            os.fsync(stderr_fd)
            os.close(stderr_fd)
        sync_dir(folder)
    stdout = read_regular(stdout_path, MAX_LOG)
    stderr = read_regular(stderr_path, MAX_LOG) if stderr_fd is not None else b""
    returncode = process.poll() if process is not None else None
    receipt = {
        "schema": "hepta.ndu.parity-process-receipt.v1",
        "run_key": RUN_KEY, "case_id": case["id"], "language": label,
        "attempt_number": attempt_number, "intent": intent_pin,
        "pid": process.pid if process is not None else None,
        "returncode": returncode,
        "launched": process is not None,
        "reaped": process is not None and returncode is not None,
        "timeout": timeout, "wall_seconds": child_wall,
        "direct_children_cpu_user_delta_seconds": after.ru_utime - before.ru_utime,
        "direct_children_cpu_system_delta_seconds": after.ru_stime - before.ru_stime,
        "children_maxrss_so_far_kib": after.ru_maxrss,
        "maxrss_semantics": "Cumulative maximum for waited children; not an additive or per-child RSS estimate.",
        "launch_or_supervision_error": launch_error,
        "reap_error": reap_error,
        "stdout": dict(pin(stdout), filename=Path(stdout_path).name),
        "stderr": dict(pin(stderr), filename=Path(stderr_path).name),
        "model_forward_count": 0, "training_steps": 0,
        "checkpoint_mutation_count": 0,
    }
    receipt["process_passed"] = bool(
        process is not None and returncode == 0 and not timeout
        and launch_error is None and reap_error is None and child_wall <= CHILD_WALL)
    receipt_pin = write_json(str(stem) + ".PROCESS.json", receipt)
    require(receipt["process_passed"], "process failed; no retry: " + case["id"] + "/" + label)
    require(stdout.endswith(b"\n") and stdout.count(b"\n") == 1,
            "exactly one JSON line required")
    return json_object(stdout[:-1]), receipt_pin


def decode_fixture(case):
    descriptor = case["input"]
    if descriptor["encoding"] == "utf8":
        raw = descriptor["text"].encode("utf-8")
    else:
        require(descriptor == {"encoding": "ascii_repeat", "character": " ",
                               "count": 65537}, "only the frozen oversize repeat is allowed")
        raw = b" " * 65537
    require(len(raw) == case["input_bytes"] and digest(raw) == case["input_sha256"],
            "fixed fixture identity differs")
    require(len(raw) <= MAX_INPUT, "fixture byte cap")
    return raw


def run(args):
    began = time.monotonic()
    harness_path = Path(__file__).resolve(strict=True)
    harness_raw = read_regular(harness_path, 65536, args.harness_sha256)
    oracle_raw = read_regular(args.oracle_source, ORACLE_BYTES,
                              ORACLE_SHA256, ORACLE_BYTES)
    fixture_raw = read_regular(args.fixtures, FIXTURE_BYTES,
                               FIXTURE_SHA256, FIXTURE_BYTES)
    fixture_set = json_object(fixture_raw)
    cases = fixture_set["cases"]
    require(len(cases) == 32 and len({c["id"] for c in cases}) == 32,
            "fixed 32 distinct cases required")
    for case in cases:
        require(re.fullmatch(r"f[0-9]{2}_[a-z0-9_]+", case["id"]) is not None,
                "safe fixed fixture identifier")
        decode_fixture(case)
    python_path = Path(args.python_path)
    require(python_path == Path(sys.executable).resolve(strict=True),
            "supervisor must use the pinned interpreter")
    python_raw = read_regular(python_path, 32 * 1024 * 1024, args.python_sha256)
    require(sys.version == args.python_version, "complete Python version differs")
    require(0 < args.rust_binary_bytes <= 16 * 1024 * 1024,
            "Rust executable size bound")
    rust_raw = read_regular(args.rust_binary, 16 * 1024 * 1024,
                            args.rust_binary_sha256, args.rust_binary_bytes)
    require(os.access(args.rust_binary, os.X_OK), "Rust executable is not executable")
    output = Path(args.output_dir)
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent,
            "new output parent must be canonical and present")
    output.mkdir(mode=0o700, exist_ok=False)
    sync_dir(output.parent)
    python_pin = dict(pin(python_raw), path=str(python_path), version=sys.version)
    rust_pin = dict(pin(rust_raw), path=str(Path(args.rust_binary)))
    claim = {
        "schema": "hepta.ndu.parity-control-claim.v1", "run_key": RUN_KEY,
        "pid": os.getpid(), "status": "CLAIMED_BEFORE_ANY_CONTROL_PROCESS",
        "harness": dict(pin(harness_raw), path=str(harness_path)),
        "oracle": dict(pin(oracle_raw), path=str(Path(args.oracle_source))),
        "fixture_manifest": pin(fixture_raw),
        "python": python_pin, "rust": rust_pin,
        "maximum_attempts": MAX_ATTEMPTS, "batch_wall_seconds": BATCH_WALL,
        "per_process_wall_seconds": CHILD_WALL,
        "per_process_cpu_seconds": CHILD_CPU,
        "per_process_address_space_bytes": CHILD_AS,
        "child_environment": CHILD_ENV,
        "unknown_launch_rule": "Reconcile this same run only; never relaunch or refill unused budget.",
        "model_forward_count": 0, "training_steps": 0,
        "checkpoint_mutation_count": 0,
    }
    write_json(output / "CONTROL_CLAIM.json", claim)
    write_new(output / "FIXTURES.json", fixture_raw)
    report = {
        "schema": "hepta.ndu.rust-python-parity-result.v1",
        "run_key": RUN_KEY, "status": "INCOMPLETE",
        "planned_cases": 32, "process_attempts_charged": 0,
        "completed_cases": 0, "cases": [],
        "model_forward_count": 0, "training_steps": 0,
        "checkpoint_mutation_count": 0,
        "checkpoint_edit_authorized": False,
        "stochastic_fbsde_global_qualified": False,
        "source_law_and_observer_verified": False,
        "shared_parameter_head_solved": False,
        "actual_checkpoint_tensor_binding": "UNAVAILABLE",
        "external_efficacy_claimed": False,
        "scope": "Finite exact-algebra/parser implementation parity only. Not universal correctness, checkpoint authority, stochastic FBSDE qualification or model efficacy.",
    }
    try:
        for case in cases:
            require(time.monotonic() - began < BATCH_WALL, "batch deadline")
            folder = output / case["id"]
            folder.mkdir(mode=0o700, exist_ok=False)
            sync_dir(output)
            raw = decode_fixture(case)
            write_new(folder / "INPUT.bin", raw)
            results = {}
            processes = {}
            commands = [
                ("python", [str(python_path), "-I", "-B", str(harness_path),
                            "oracle-child", "--oracle-source", args.oracle_source], python_pin),
                ("rust", [str(Path(args.rust_binary))], rust_pin),
            ]
            for label, argv, executable_pin in commands:
                report["process_attempts_charged"] += 1
                results[label], processes[label] = run_child(
                    label, case, raw, argv, executable_pin, folder, began,
                    report["process_attempts_charged"])
            anchors = {label: validate_result(result, case, label)
                       for label, result in results.items()}
            comparison_values = {key: dict(value) for key, value in results.items()}
            reason_ignored = (results["python"].get("status") == "DENY"
                              and results["rust"].get("status") == "DENY")
            if reason_ignored:
                comparison_values["python"].pop("reason", None)
                comparison_values["rust"].pop("reason", None)
            diff = differences(comparison_values["python"], comparison_values["rust"])
            row = {
                "id": case["id"], "input": pin(raw),
                "expected_status": case["expected_status"],
                "process_receipts": processes,
                "fixed_anchor_errors": anchors,
                "deny_reason_text_compared_by_predeclared_class": reason_ignored,
                "expected_reason_class": case.get("expected_reason_class"),
                "original_reason_strings": {label: value.get("reason")
                                            for label, value in results.items()},
                "all_field_difference": diff,
                "passed": diff["count"] == 0 and not any(anchors.values()),
            }
            row["comparison_file"] = write_json(folder / "COMPARISON.json", row)
            report["cases"].append(row)
            report["completed_cases"] += 1
        require(report["process_attempts_charged"] == 64, "exact complete attempt count")
        require(time.monotonic() - began <= BATCH_WALL, "batch wall budget exceeded")
        report["status"] = ("PASS_FINITE_CROSS_LANGUAGE_CONTROLS"
                            if all(row["passed"] for row in report["cases"])
                            else "FAIL_COMPARISON")
    except BaseException as error:
        report["status"] = "FAIL_OR_INCOMPLETE"
        report["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        report["wall_seconds_including_preflight_and_evidence"] = time.monotonic() - began
        report["unused_process_attempts_not_retried"] = MAX_ATTEMPTS - report["process_attempts_charged"]
        report["passed"] = report["status"] == "PASS_FINITE_CROSS_LANGUAGE_CONTROLS"
        result_pin = write_json(output / "RESULT.json", report)
        print(json.dumps({"status": report["status"], "passed": report["passed"],
                          "result": result_pin, "output_dir": str(output)},
                         sort_keys=True, separators=(",", ":")))
    return 0 if report["passed"] else 1


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    sub = parser.add_subparsers(dest="mode", required=True)
    oracle = sub.add_parser("oracle-child", allow_abbrev=False)
    oracle.add_argument("--oracle-source", required=True)
    runner = sub.add_parser("run", allow_abbrev=False)
    runner.add_argument("--oracle-source", required=True)
    runner.add_argument("--fixtures", required=True)
    runner.add_argument("--harness-sha256", required=True)
    runner.add_argument("--python-path", required=True)
    runner.add_argument("--python-sha256", required=True)
    runner.add_argument("--python-version", required=True)
    runner.add_argument("--rust-binary", required=True)
    runner.add_argument("--rust-binary-sha256", required=True)
    runner.add_argument("--rust-binary-bytes", required=True, type=int)
    runner.add_argument("--output-dir", required=True)
    args = parser.parse_args()
    if args.mode == "oracle-child":
        oracle_child(args)
        return 0
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
