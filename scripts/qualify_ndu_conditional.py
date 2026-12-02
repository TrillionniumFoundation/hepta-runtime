"""Source-bound build custody and one supervised finite parity batch.

No model/checkpoint/label input, installation, network request, or automatic retry.
The workflow owns compilation. This driver binds its result before the fixed
Python/Rust fixture batch; standard repository CI is a separate unchanged gate.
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

REPO = Path(__file__).resolve(strict=True).parent.parent
QUAL = REPO / "qualification/ndu_conditional_native_20261129"
PROFILE = QUAL / "NATIVE_SOURCE_PROFILE_V1.json"
HARNESS = QUAL / "parity/run_exact_conditional_parity.py"
FIXTURES = QUAL / "parity/FIXTURES_V1.json"
ORACLE = QUAL / "parity/conditional_compile_gate.py"
HARNESS_SHA = "816d873ff30badcf5a2b5401e78bdb628ea0c539e907fc5eb76f9bc66a1a75f3"
RUN_KEY = "ndu-conditional-rust-python-parity-v2-20261129-cd3d"
BUILD_ARGV = ["cargo", "+1.95.0", "build", "--locked", "--release",
              "--no-default-features", "--example", "conditional_compile"]
OUTER_WALL = 130.0
OUTER_AS = 256 * 1024 * 1024
MAX_ELF = 16 * 1024 * 1024
MAX_LOG = 16 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read_file(path, maximum, expected=None, single_link=True):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "canonical existing absolute path required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode), "regular file required")
        require(not single_link or before.st_nlink == 1, "single-link file required")
        require(0 <= before.st_size <= maximum, "file byte bound")
        data = bytearray()
        while len(data) < before.st_size:
            chunk = os.read(fd, min(65536, before.st_size - len(data)))
            require(bool(chunk), "short file read")
            data.extend(chunk)
        require(os.read(fd, 1) == b"", "file grew")
        after = os.fstat(fd)
        visible = os.stat(path, follow_symlinks=False)
        def key(value):
            return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
                    value.st_size, value.st_mtime_ns, value.st_ctime_ns)
        require(key(before) == key(after) == key(visible), "file changed during read")
    finally:
        os.close(fd)
    raw = bytes(data)
    if expected is not None:
        require(identity(raw) == {"bytes": expected["bytes"],
                                  "sha256": expected["sha256"]}, "file identity mismatch")
    return raw


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_new(path, raw, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)
    sync_dir(Path(path).parent)
    return identity(raw)


def write_json(path, value):
    return write_new(path, (json.dumps(value, sort_keys=True, indent=2,
                                      allow_nan=False) + "\n").encode())


def json_file(path, maximum=1048576):
    return json.loads(read_file(path, maximum).decode("utf-8"))


def command_text(argv):
    result = subprocess.run(argv, cwd=REPO, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            check=False, timeout=15)
    require(result.returncode == 0 and not result.stderr,
            "read-only source identity command failed")
    return result.stdout.decode("utf-8").strip()


def source_binding():
    expected = os.environ.get("EXPECTED_HEAD_SHA", "")
    require(re.fullmatch(r"[0-9a-f]{40}", expected) is not None, "expected head required")
    head = command_text(["git", "rev-parse", "HEAD"])
    require(head == expected, "checkout does not match expected head")
    require(command_text(["git", "status", "--porcelain", "--untracked-files=all"]) == "",
            "source checkout must remain clean")
    profile_raw = read_file(PROFILE, 65536)
    profile = json.loads(profile_raw)
    require(profile["schema"] == "hepta.ndu.native-source-profile.v1", "source profile schema")
    rows = []
    for item in profile["files"]:
        relative = Path(item["path"])
        require(not relative.is_absolute() and ".." not in relative.parts,
                "relative source path required")
        raw = read_file(REPO / relative, 1048576, item)
        rows.append(dict(identity(raw), path=str(relative)))
    for path in [Path(__file__).resolve(strict=True),
                 REPO / ".github/workflows/ndu-conditional-parity.yml", PROFILE]:
        raw = read_file(path, 65536)
        rows.append(dict(identity(raw), path=str(path.relative_to(REPO))))
    require(len({row["path"] for row in rows}) == len(rows), "duplicate source identity")
    return {"repository": "TrillionniumFoundation/hepta-runtime",
            "head": head, "tree": command_text(["git", "rev-parse", "HEAD^{tree}"]),
            "profile": identity(profile_raw), "files": rows,
            "canonical_map_coverage_added": False}


def output_root(value, new):
    path = Path(value)
    require(path.is_absolute() and path.parent.resolve(strict=True) == path.parent,
            "output parent must be existing and canonical")
    require(not path.is_relative_to(REPO), "output must be outside source checkout")
    if new:
        path.mkdir(mode=0o700, exist_ok=False)
        sync_dir(path.parent)
    else:
        require(path.resolve(strict=True) == path and path.is_dir(),
                "owned output root required")
    return path


def prepare(args):
    require(os.environ.get("GITHUB_RUN_ATTEMPT") == "1",
            "no workflow rerun may relaunch this fixed batch")
    binding = source_binding()
    root = output_root(args.output_root, True)
    build = root / "build"
    build.mkdir(mode=0o700)
    receipt = {
        "schema": "hepta.ndu.native-build-intent.v1", "status": "PREPARED_BEFORE_BUILD",
        "source": binding, "build_argv": BUILD_ARGV,
        "build_environment": {"CARGO_INCREMENTAL": "0", "CARGO_BUILD_JOBS": "1"},
        "github_run_id": os.environ.get("GITHUB_RUN_ID"),
        "github_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "github_job": os.environ.get("GITHUB_JOB"),
        "model_forwards": 0, "fixture_processes": 0, "training_steps": 0,
    }
    for name, argv in [
        ("rustc-version", ["rustc", "+1.95.0", "-Vv"]),
        ("cargo-version", ["cargo", "+1.95.0", "-V"]),
    ]:
        result = subprocess.run(argv, cwd=REPO, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=15, check=False)
        stdout = write_new(build / (name + ".stdout"), result.stdout)
        stderr = write_new(build / (name + ".stderr"), result.stderr)
        require(result.returncode == 0, "toolchain version command failed")
        require(b"1.95.0" in result.stdout, "unexpected toolchain version")
        receipt[name] = {"argv": argv, "returncode": result.returncode,
                         "stdout": stdout, "stderr": stderr}
    write_json(build / "BUILD_INTENT.json", receipt)
    print(json.dumps({"status": receipt["status"], "source_head": binding["head"]}))


def stage(args):
    root = output_root(args.output_root, False)
    build = root / "build"
    intent = json_file(build / "BUILD_INTENT.json")
    process = {
        "schema": "hepta.ndu.native-build-shell-result.v1",
        "argv": BUILD_ARGV, "returncode": args.build_returncode,
        "stdout": identity(read_file(build / "BUILD.stdout", MAX_LOG)),
        "stderr": identity(read_file(build / "BUILD.stderr", MAX_LOG)),
        "source_intent": identity(read_file(build / "BUILD_INTENT.json", 65536)),
        "receipt_scope": "The workflow shell captured the direct Cargo return code; this record does not claim descendant accounting or model execution.",
    }
    write_json(build / "BUILD_PROCESS.json", process)
    require(args.build_returncode == 0, "Cargo build failed; no control batch")
    binding = source_binding()
    require(binding == intent["source"], "source changed during compilation")
    artifact = (REPO / "target/release/examples/conditional_compile").resolve(strict=True)
    raw = read_file(artifact, MAX_ELF, single_link=False)
    require(raw.startswith(b"\x7fELF"), "expected compiled ELF")
    native_path = build / "conditional_compile"
    native = write_new(native_path, raw, mode=0o700)
    require(read_file(native_path, MAX_ELF, native) == raw, "staged ELF readback")
    manifest = {
        "schema": "hepta.ndu.native-build-manifest.v1",
        "status": "PASS_BUILD_ONLY", "source": binding,
        "build_argv": BUILD_ARGV, "cargo_returncode": 0,
        "build_process": identity(read_file(build / "BUILD_PROCESS.json", 65536)),
        "native": dict(native, path=str(native_path), artifact_member="conditional_compile"),
        "original_cargo_output": {"path": str(artifact),
                                  "hardlink_count": artifact.stat().st_nlink,
                                  "copied_to_owned_single_link_file": True},
        "compiler_qualification": False, "fixture_processes": 0,
        "model_forwards": 0, "training_steps": 0, "checkpoint_mutations": 0,
        "full_repository_ci": "SEPARATE_REQUIRED_GATE",
    }
    write_json(build / "BUILD_MANIFEST.json", manifest)
    print(json.dumps({"status": manifest["status"], "source_head": binding["head"],
                      "native": native}))


def batch_limits(expected_parent):
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                     ctypes.c_ulong, ctypes.c_ulong]
    prctl.restype = ctypes.c_int
    if prctl(1, int(signal.SIGKILL), 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "outer PR_SET_PDEATHSIG failed")
    if os.getppid() != expected_parent:
        os.kill(os.getpid(), signal.SIGKILL)
        os._exit(125)
    resource.setrlimit(resource.RLIMIT_AS, (OUTER_AS, OUTER_AS))
    resource.setrlimit(resource.RLIMIT_CPU, (130, 130))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2097152, 2097152))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def ordinary_executable(path):
    mode = os.stat(path, follow_symlinks=False).st_mode
    require(not mode & (stat.S_ISUID | stat.S_ISGID), "set-ID executable refused")
    require("security.capability" not in os.listxattr(path, follow_symlinks=False),
            "file-capability executable refused")


def run(args):
    began = time.monotonic()
    resource.setrlimit(resource.RLIMIT_AS, (OUTER_AS, OUTER_AS))
    root = output_root(args.output_root, False)
    build = root / "build"
    require(os.environ.get("GITHUB_RUN_ATTEMPT") == "1", "workflow rerun refused")
    manifest_raw = read_file(build / "BUILD_MANIFEST.json", 65536)
    manifest = json.loads(manifest_raw)
    require(manifest["status"] == "PASS_BUILD_ONLY", "successful bound build required")
    require(source_binding() == manifest["source"], "source changed before controls")
    require(re.fullmatch(r"[0-9]+", args.artifact_id) is not None
            and int(args.artifact_id) > 0, "uploaded artifact id required")
    artifact_digest = args.artifact_digest.removeprefix("sha256:")
    require(re.fullmatch(r"[0-9a-f]{64}", artifact_digest) is not None,
            "uploaded immutable archive SHA256 required")
    python_path = Path(sys.executable).resolve(strict=True)
    python = identity(read_file(python_path, 32 * 1024 * 1024))
    ordinary_executable(python_path)
    native_path = Path(manifest["native"]["path"])
    read_file(native_path, MAX_ELF, manifest["native"])
    ordinary_executable(native_path)
    require(identity(read_file(HARNESS, 65536))["sha256"] == HARNESS_SHA,
            "fixed V2 harness required")
    argv = [
        str(python_path), "-I", "-B", str(HARNESS), "run",
        "--oracle-source", str(ORACLE), "--fixtures", str(FIXTURES),
        "--harness-sha256", HARNESS_SHA,
        "--python-path", str(python_path), "--python-sha256", python["sha256"],
        "--python-version", sys.version,
        "--rust-binary", str(native_path),
        "--rust-binary-sha256", manifest["native"]["sha256"],
        "--rust-binary-bytes", str(manifest["native"]["bytes"]),
        "--output-dir", str(root / "batch"),
    ]
    claim = {
        "schema": "hepta.ndu.parity-outer-claim.v1", "run_key": RUN_KEY,
        "status": "CLAIMED_BEFORE_UNIQUE_BATCH", "pid": os.getpid(), "argv": argv,
        "build_manifest": identity(manifest_raw),
        "uploaded_build_artifact": {"id": int(args.artifact_id),
                                   "archive_sha256": artifact_digest},
        "python": dict(python, path=str(python_path), version=sys.version),
        "native": manifest["native"], "source": manifest["source"],
        "outer_total_wall_seconds": OUTER_WALL,
        "kill_reap_allowance_seconds_after_timeout": 1.0,
        "outer_and_harness_each_address_space_bytes": OUTER_AS,
        "parent_death_signal": "SIGKILL with original-parent PID race check",
        "unknown_rule": "No new launch. Reconcile this workflow/job and existing records.",
        "model_forwards": 0, "training_steps": 0, "checkpoint_mutations": 0,
    }
    write_json(root / "OUTER_CLAIM.json", claim)
    stdout_path, stderr_path = root / "OUTER.stdout", root / "OUTER.stderr"
    out_fd = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    err_fd = os.open(stderr_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    child = None
    timed_out = False
    exception = None
    cleanup_error = None
    expected_parent = os.getpid()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        require(OUTER_WALL - (time.monotonic() - began) > 0,
                "outer budget exhausted before batch launch")
        child = subprocess.Popen(
            argv, cwd=root, stdin=subprocess.DEVNULL, stdout=out_fd, stderr=err_fd,
            close_fds=True, start_new_session=True,
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                 "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"},
            preexec_fn=lambda: batch_limits(expected_parent))
        remaining = OUTER_WALL - (time.monotonic() - began)
        require(remaining > 0, "outer budget exhausted during preflight")
        child.communicate(timeout=remaining)
    except subprocess.TimeoutExpired:
        timed_out = True
    except BaseException as error:
        exception = {"type": type(error).__name__, "message": str(error)}
    finally:
        if child is not None and child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                child.communicate(timeout=1.0)
            except BaseException as error:
                cleanup_error = {"type": type(error).__name__, "message": str(error)}
        os.fsync(out_fd)
        os.fsync(err_fd)
        os.close(out_fd)
        os.close(err_fd)
        sync_dir(root)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    receipt = {
        "schema": "hepta.ndu.parity-outer-process.v1", "run_key": RUN_KEY,
        "pid": child.pid if child is not None else None,
        "returncode": child.poll() if child is not None else None,
        "reaped": child is not None and child.poll() is not None,
        "timeout": timed_out, "exception": exception, "cleanup_error": cleanup_error,
        "outer_wall_seconds": time.monotonic() - began,
        "direct_waited_child_user_seconds": after.ru_utime - before.ru_utime,
        "direct_waited_child_system_seconds": after.ru_stime - before.ru_stime,
        "children_maxrss_kib": after.ru_maxrss,
        "rss_scope": "Cumulative maximum of waited direct children; not summed process memory.",
        "stdout": identity(read_file(stdout_path, 2097152)),
        "stderr": identity(read_file(stderr_path, 2097152)),
        "descendant_reaping_certified_without_each_process_receipt": False,
        "model_forwards": 0, "training_steps": 0, "checkpoint_mutations": 0,
    }
    process_pass = (receipt["returncode"] == 0 and receipt["reaped"]
                    and not timed_out and exception is None and cleanup_error is None
                    and receipt["outer_wall_seconds"] <= OUTER_WALL)
    result = None
    validation_error = None
    if process_pass:
        try:
            result_raw = read_file(root / "batch/RESULT.json", 1048576)
            result = json.loads(result_raw)
            require(result["status"] == "PASS_FINITE_CROSS_LANGUAGE_CONTROLS"
                    and result["passed"] is True and result["completed_cases"] == 32
                    and result["process_attempts_charged"] == 64
                    and result["unused_process_attempts_not_retried"] == 0,
                    "full frozen fixture batch did not pass")
            fixtures = json_file(FIXTURES)["cases"]
            require([r["id"] for r in result["cases"]]
                    == [r["id"] for r in fixtures], "fixture order changed")
            for row in result["cases"]:
                require(row["passed"] is True, "failed fixture")
                for language in ["python", "rust"]:
                    path = root / "batch" / row["id"] / (language + ".PROCESS.json")
                    raw = read_file(path, 65536, row["process_receipts"][language])
                    record = json.loads(raw)
                    require(record["reaped"] is True and record["returncode"] == 0
                            and record["process_passed"] is True
                            and record["timeout"] is False
                            and record["wall_seconds"] <= 5.0,
                            "missing successful individual process receipt")
            receipt["batch_result"] = identity(result_raw)
            receipt["individual_process_receipts_verified"] = 64
        except BaseException as error:
            validation_error = {"type": type(error).__name__, "message": str(error)}
    receipt["validation_error"] = validation_error
    receipt["outer_wall_seconds"] = time.monotonic() - began
    receipt["passed"] = (process_pass and validation_error is None and result is not None
                         and receipt["outer_wall_seconds"] <= OUTER_WALL)
    receipt["status"] = ("PASS_FINITE_NATIVE_PARITY" if receipt["passed"]
                         else "FAIL_OR_UNKNOWN_NO_RETRY")
    receipt["full_repository_ci"] = "SEPARATE_REQUIRED_GATE"
    receipt["checkpoint_edit_authorized"] = False
    receipt["stochastic_fbsde_global_qualified"] = False
    receipt_pin = write_json(root / "OUTER_PROCESS.json", receipt)
    print(json.dumps({"status": receipt["status"], "receipt": receipt_pin,
                      "model_forwards": 0}, sort_keys=True))
    return 0 if receipt["passed"] else 1


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    sub = parser.add_subparsers(dest="mode", required=True)
    for mode in ["prepare", "stage", "run"]:
        child = sub.add_parser(mode, allow_abbrev=False)
        child.add_argument("--output-root", required=True)
        if mode == "stage":
            child.add_argument("--build-returncode", type=int, required=True)
        if mode == "run":
            child.add_argument("--artifact-id", required=True)
            child.add_argument("--artifact-digest", required=True)
    args = parser.parse_args()
    if args.mode == "prepare":
        prepare(args)
        return 0
    if args.mode == "stage":
        stage(args)
        return 0
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
