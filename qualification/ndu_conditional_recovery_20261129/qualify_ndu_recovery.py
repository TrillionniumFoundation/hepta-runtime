"""Reuse the original cdd build for the first actual frozen V2 parity batch.

The old wrapper failed before its harness launch. Its source and receipts remain
unchanged. This recovery binds the original compile head and 17-file manifest
separately from this wrapper, and preserves all Git preflight stdout/stderr/code.
Only the status command disables parallel index preload. No compiler, model,
checkpoint, label, installation, network request, or automatic retry is invoked.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import time
import zipfile

REPO = Path(os.environ["NDU_COMPILED_SOURCE_ROOT"]).resolve(strict=True)
WRAPPER = Path(__file__).resolve(strict=True)
COMPILED_HEAD = "cdd5f18c9f9e9f5d0d4f54aa7380bf0e2cd4f1c7"
COMPILED_TREE = "0c451fde255b8b0240388724e1331abd776a9ce8"
ORIGINAL_ARTIFACT_ID = 15302336341
ORIGINAL_ARCHIVE = {
    "bytes": 328815,
    "sha256": "8d8af26c5a97fe2399333c8915350566965ee16db1eebaa57b80ec21bdc9199c",
}
ORIGINAL_FAILED_ARCHIVE = {
    "bytes": 8841,
    "sha256": "15554118680369cb96355348d6b0219050f84b1c2cae29ad2e2ed4ba1cae40f4",
}
ORIGINAL_MANIFEST = {
    "bytes": 4682,
    "sha256": "fb6daa8da2a03a26e46af6f9acb2730881e2dc68dc41c983d6238a8ffa89ff8b",
}
ORIGINAL_NATIVE = {
    "bytes": 632056,
    "sha256": "5b99d933a7269975fdfd242b985b44bc3e554aafdecce6f804bc392d3bc77348",
}
IDENTITY_CONTEXT = None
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
BUILD_MEMBER_PINS = {
    "BUILD.stderr": {
        "bytes": 15203,
        "sha256": "4ee72c09d5d0b3b14aad8e6582b8d262bfe259b442b98cada544d27ebd84865c"
    },
    "BUILD.stdout": {
        "bytes": 0,
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    },
    "BUILD_MANIFEST.json": {
        "bytes": 4682,
        "sha256": "fb6daa8da2a03a26e46af6f9acb2730881e2dc68dc41c983d6238a8ffa89ff8b"
    },
    "BUILD_INTENT.json": {
        "bytes": 4874,
        "sha256": "c4ac0b08823cd063429b6cb184d2c4c2a8720abb66b7d323a78980066d81cebf"
    },
    "BUILD_PROCESS.json": {
        "bytes": 750,
        "sha256": "66ea663a3c18757a38a76e25234bbdaa0f64576c00da0ca9cc0d2c7d10ad66b3"
    },
    "cargo-version.stderr": {
        "bytes": 0,
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    },
    "cargo-version.stdout": {
        "bytes": 36,
        "sha256": "c10ec31b8c6e6e2693cf65fc1971b41edbc3da1ae7db6f9f3f36c4823f8dcab5"
    },
    "conditional_compile": {
        "bytes": 632056,
        "sha256": "5b99d933a7269975fdfd242b985b44bc3e554aafdecce6f804bc392d3bc77348"
    },
    "rustc-version.stderr": {
        "bytes": 0,
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    },
    "rustc-version.stdout": {
        "bytes": 196,
        "sha256": "4fdff2578428e9c5c08ddd7a0d3079c1a106b1cdaa46e73e46f7cd32b0fb9cad"
    }
}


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


def identity_child_limits(expected_parent):
    batch_limits(expected_parent)
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1048576, 1048576))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))


def command_text(argv):
    context = IDENTITY_CONTEXT
    require(context is not None, "source identity audit context required")
    ordered = [
        ["git", "rev-parse", "HEAD"],
        ["git", "status", "--porcelain", "--untracked-files=all"],
        ["git", "rev-parse", "HEAD^{tree}"],
    ]
    ordinal = context["attempts"]
    require(ordinal < 3 and argv == ordered[ordinal],
            "only three original identity commands in their original order")
    context["attempts"] += 1
    actual = [str(context["git"])] + (
        ["-c", "core.preloadIndex=false"] + argv[1:]
        if ordinal == 1 else argv[1:])
    name = "%02d" % (ordinal + 1)
    audit = context["root"]
    write_json(audit / (name + ".INTENT.json"), {
        "schema": "hepta.ndu.recovery-source-command-intent.v1",
        "ordinal": ordinal + 1, "original_argv": argv, "actual_argv": actual,
        "cwd": str(REPO), "address_space_bytes": OUTER_AS,
        "wall_cap_seconds": 15, "cpu_cap_seconds": 5,
        "stdout_stderr_each_max_bytes": 1048576,
        "config_scope": "Only status disables the optional parallel preload; the porcelain clean gate is unchanged.",
    })
    out_path, err_path = audit / (name + ".stdout"), audit / (name + ".stderr")
    out_fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    err_fd = os.open(err_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    child = None
    timed_out = False
    error = None
    cleanup_error = None
    parent = os.getpid()
    started = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        require(OUTER_WALL - (time.monotonic() - context["began"]) > 0,
                "source identity total budget before Popen")
        child = subprocess.Popen(
            actual, cwd=REPO, stdin=subprocess.DEVNULL, stdout=out_fd, stderr=err_fd,
            close_fds=True, start_new_session=True,
            preexec_fn=lambda: identity_child_limits(parent))
        remaining = min(15.0 - (time.monotonic() - started),
                        OUTER_WALL - (time.monotonic() - context["began"]))
        require(remaining > 0, "source identity budget after Popen")
        child.communicate(timeout=remaining)
    except subprocess.TimeoutExpired:
        timed_out = True
    except BaseException as exc:
        error = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        if child is not None and child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                child.communicate(timeout=1.0)
            except BaseException as exc:
                cleanup_error = {"type": type(exc).__name__, "message": str(exc)}
        os.fsync(out_fd)
        os.fsync(err_fd)
        os.close(out_fd)
        os.close(err_fd)
        sync_dir(audit)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    stdout, stderr = read_file(out_path, 1048576), read_file(err_path, 1048576)
    process = {
        "schema": "hepta.ndu.recovery-source-command-process.v1",
        "ordinal": ordinal + 1, "original_argv": argv, "actual_argv": actual,
        "cwd": str(REPO), "pid": child.pid if child is not None else None,
        "returncode": child.poll() if child is not None else None,
        "reaped": child is not None and child.poll() is not None,
        "timeout": timed_out, "exception": error, "cleanup_error": cleanup_error,
        "wall_seconds": time.monotonic() - started, "address_space_bytes": OUTER_AS,
        "user_cpu_delta_seconds": after.ru_utime - before.ru_utime,
        "system_cpu_delta_seconds": after.ru_stime - before.ru_stime,
        "cumulative_waited_children_maxrss_kib": after.ru_maxrss,
        "rss_scope": "Cumulative maximum of waited children, not a sum.",
        "stdout": identity(stdout), "stderr": identity(stderr),
    }
    process["passed"] = (process["returncode"] == 0 and process["reaped"]
                         and not timed_out and error is None and cleanup_error is None
                         and not stderr and process["wall_seconds"] <= 15.0)
    pin = write_json(audit / (name + ".PROCESS.json"), process)
    context["receipts"].append({"ordinal": ordinal + 1, **pin})
    require(process["passed"], "read-only source identity command failed; raw evidence retained")
    return stdout.decode("utf-8").strip()


def source_binding():
    expected = os.environ.get("EXPECTED_HEAD_SHA", "")
    require(expected == COMPILED_HEAD, "original compile head required")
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
    for path in [REPO / "scripts/qualify_ndu_conditional.py",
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


def wrapper_binding(args):
    require(re.fullmatch(r"[0-9a-f]{64}", args.wrapper_sha256) is not None,
            "frozen recovery wrapper SHA required")
    raw = read_file(WRAPPER, 65536)
    require(identity(raw)["sha256"] == args.wrapper_sha256,
            "recovery wrapper bytes changed")
    head = os.environ.get("NDU_WRAPPER_SOURCE_HEAD", "")
    require(re.fullmatch(r"[0-9a-f]{40}", head) is not None and head != COMPILED_HEAD,
            "separate recovery source head required")
    return {
        "source_head_from_frozen_workflow": head,
        "wrapper": dict(identity(raw), path=str(WRAPPER)),
        "compiled_source_head": COMPILED_HEAD,
        "scope": "This wrapper was not part of the old compilation. The original compile source manifest is verified independently.",
    }


def validate_members(raw, expected_names):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        require(len(infos) == len(expected_names)
                and {i.filename for i in infos} == set(expected_names),
                "exact original archive members required")
        records = {}
        for info in infos:
            name = info.filename
            require(not info.is_dir()
                    and stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG),
                    "ordinary archive member required")
            base = name.removeprefix("build/")
            expected = BUILD_MEMBER_PINS[base]
            require(info.file_size == expected["bytes"], "original member byte count")
            member = archive.read(info)
            require(identity(member) == expected, "original member SHA changed")
            records[base] = member
    return records


def stage_reuse(args):
    resource.setrlimit(resource.RLIMIT_AS, (OUTER_AS, OUTER_AS))
    require(os.environ.get("GITHUB_RUN_ATTEMPT") == "1",
            "only original recovery workflow attempt")
    require(os.environ.get("EXPECTED_HEAD_SHA") == COMPILED_HEAD,
            "original compile checkout expected")
    wrapper = wrapper_binding(args)
    root = output_root(args.output_root, True)
    write_json(root / "REUSE_CLAIM.json", {
        "schema": "hepta.ndu.original-elf-reuse-claim.v1",
        "status": "CLAIMED_BEFORE_BYTE_RESTORATION",
        "original_artifact_id": ORIGINAL_ARTIFACT_ID,
        "original_archive": ORIGINAL_ARCHIVE,
        "original_failed_evidence_archive": ORIGINAL_FAILED_ARCHIVE,
        "original_workflow_run": 46241102783, "original_workflow_job": 141277851347,
        "wrapper_binding": wrapper, "cargo_invocations": 0,
        "native_analyzer_invocations": 0, "fixture_launches": 0,
    })
    native_archive = read_file(Path(args.original_archive), ORIGINAL_ARCHIVE["bytes"],
                               ORIGINAL_ARCHIVE)
    original = validate_members(native_archive, list(BUILD_MEMBER_PINS))
    failed_archive = read_file(Path(args.failed_evidence_archive),
                               ORIGINAL_FAILED_ARCHIVE["bytes"], ORIGINAL_FAILED_ARCHIVE)
    failed_names = ["build/" + name for name in BUILD_MEMBER_PINS
                    if name != "conditional_compile"]
    failed = validate_members(failed_archive, failed_names)
    require(all(failed[name] == raw for name, raw in original.items()
                if name != "conditional_compile"),
            "old failed artifact must have the exact nine original build files")
    build = root / "build"
    build.mkdir(mode=0o700, exist_ok=False)
    for name, raw in original.items():
        write_new(build / name, raw, mode=0o700 if name == "conditional_compile" else 0o600)
    manifest_raw = read_file(build / "BUILD_MANIFEST.json", 65536, ORIGINAL_MANIFEST)
    manifest = json.loads(manifest_raw)
    require(manifest["status"] == "PASS_BUILD_ONLY"
            and manifest["cargo_returncode"] == 0
            and manifest["build_argv"] == BUILD_ARGV
            and manifest["source"]["head"] == COMPILED_HEAD
            and manifest["source"]["tree"] == COMPILED_TREE,
            "original successful compile binding required")
    require({k: manifest["native"][k] for k in ("bytes", "sha256")} == ORIGINAL_NATIVE,
            "original ELF manifest identity")
    require(original["conditional_compile"].startswith(b"\x7fELF"),
            "original ELF header required")
    native_path = build / "conditional_compile"
    read_file(native_path, MAX_ELF, ORIGINAL_NATIVE)
    ordinary_executable(native_path)
    receipt = {
        "schema": "hepta.ndu.original-elf-reuse-preparation.v1",
        "status": "PASS_ORIGINAL_BYTES_RELOCATED_NO_RECOMPILE",
        "original_archive": dict(ORIGINAL_ARCHIVE, artifact_id=ORIGINAL_ARTIFACT_ID,
                                 path=args.original_archive),
        "original_failed_evidence_archive": dict(ORIGINAL_FAILED_ARCHIVE,
                                                artifact_id=15301993887,
                                                path=args.failed_evidence_archive),
        "original_build_manifest": identity(manifest_raw),
        "compiled_source": manifest["source"], "wrapper_binding": wrapper,
        "original_native_descriptor": manifest["native"],
        "relocated_native": dict(ORIGINAL_NATIVE, path=str(native_path)),
        "original_failure_preserved": {
            "failed_outer_preflights": 1, "harness_launches": 0, "fixture_launches": 0,
            "old_discarded_git_stderr_not_reconstructed": True,
        },
        "native_build_invocations": 0, "fixture_launches": 0, "model_forwards": 0,
        "new_compilation_claimed": False,
    }
    pin = write_json(root / "REUSE_PREPARATION.json", receipt)
    print(json.dumps({"status": receipt["status"], "receipt": pin}, sort_keys=True))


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
    global IDENTITY_CONTEXT
    began = time.monotonic()
    resource.setrlimit(resource.RLIMIT_AS, (OUTER_AS, OUTER_AS))
    root = output_root(args.output_root, False)
    build = root / "build"
    require(os.environ.get("GITHUB_RUN_ATTEMPT") == "1", "workflow rerun refused")
    manifest_raw = read_file(build / "BUILD_MANIFEST.json", 65536, ORIGINAL_MANIFEST)
    manifest = json.loads(manifest_raw)
    require(manifest["status"] == "PASS_BUILD_ONLY", "successful bound build required")
    reuse_raw = read_file(root / "REUSE_PREPARATION.json", 65536)
    reuse = json.loads(reuse_raw)
    wrapper = wrapper_binding(args)
    require(reuse["status"] == "PASS_ORIGINAL_BYTES_RELOCATED_NO_RECOMPILE"
            and reuse["original_build_manifest"] == identity(manifest_raw)
            and reuse["compiled_source"] == manifest["source"]
            and reuse["wrapper_binding"] == wrapper,
            "original byte-reuse and separate wrapper binding required")
    audit = root / "source-identity"
    audit.mkdir(mode=0o700, exist_ok=False)
    git_name = shutil.which("git")
    require(git_name is not None, "Git required for original clean source gate")
    git_path = Path(git_name).resolve(strict=True)
    git_pin = identity(read_file(git_path, MAX_ELF))
    ordinary_executable(git_path)
    IDENTITY_CONTEXT = {"root": audit, "began": began, "git": git_path,
                        "attempts": 0, "receipts": []}
    write_json(root / "PREFLIGHT_CLAIM.json", {
        "schema": "hepta.ndu.recovery-preflight-claim.v1",
        "status": "CLAIMED_BEFORE_FIRST_SOURCE_IDENTITY_COMMAND",
        "compiled_head": COMPILED_HEAD, "compiled_tree": COMPILED_TREE,
        "wrapper_binding": wrapper, "original_build_manifest": identity(manifest_raw),
        "original_reuse_preparation": identity(reuse_raw),
        "git": dict(git_pin, path=str(git_path)), "expected_source_commands": 3,
        "status_only_config": "core.preloadIndex=false",
        "address_space_bytes": OUTER_AS, "outer_total_wall_seconds": OUTER_WALL,
        "fixture_launches_so_far": 0,
    })
    require(source_binding() == manifest["source"], "source changed before controls")
    require(IDENTITY_CONTEXT["attempts"] == 3, "three original identity commands")
    require(args.artifact_id == str(ORIGINAL_ARTIFACT_ID),
            "original uploaded immutable build artifact required")
    artifact_digest = args.artifact_digest.removeprefix("sha256:")
    require(artifact_digest == ORIGINAL_ARCHIVE["sha256"],
            "original uploaded immutable archive SHA256 required")
    python_path = Path(sys.executable).resolve(strict=True)
    python = identity(read_file(python_path, 32 * 1024 * 1024))
    ordinary_executable(python_path)
    native_path = build / "conditional_compile"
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
        "native": dict(manifest["native"], path=str(native_path),
                       original_build_path=manifest["native"]["path"]),
        "source": manifest["source"], "recovery_wrapper_binding": wrapper,
        "original_reuse_preparation": identity(reuse_raw),
        "source_identity_process_receipts": IDENTITY_CONTEXT["receipts"],
        "new_compilation_claimed": False,
        "old_failed_outer_preflights": 1, "old_harness_launches": 0,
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
    receipt["compiled_source_head"] = COMPILED_HEAD
    receipt["recovery_wrapper_binding"] = wrapper
    receipt["original_reuse_preparation"] = identity(reuse_raw)
    receipt["outer_claim"] = identity(read_file(root / "OUTER_CLAIM.json", 65536))
    receipt["new_compilation_claimed"] = False
    receipt["old_failed_outer_preflights"] = 1
    receipt["old_harness_launches"] = 0
    receipt["checkpoint_edit_authorized"] = False
    receipt["stochastic_fbsde_global_qualified"] = False
    receipt_pin = write_json(root / "OUTER_PROCESS.json", receipt)
    print(json.dumps({"status": receipt["status"], "receipt": receipt_pin,
                      "model_forwards": 0}, sort_keys=True))
    return 0 if receipt["passed"] else 1


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    sub = parser.add_subparsers(dest="mode", required=True)
    for mode in ["stage-reuse", "run"]:
        child = sub.add_parser(mode, allow_abbrev=False)
        child.add_argument("--output-root", required=True)
        child.add_argument("--wrapper-sha256", required=True)
        if mode == "stage-reuse":
            child.add_argument("--original-archive", required=True)
            child.add_argument("--failed-evidence-archive", required=True)
        else:
            child.add_argument("--artifact-id", required=True)
            child.add_argument("--artifact-digest", required=True)
    args = parser.parse_args()
    if args.mode == "stage-reuse":
        stage_reuse(args)
        return 0
    try:
        return run(args)
    except BaseException as error:
        root = output_root(args.output_root, False)
        claim_exists = (root / "OUTER_CLAIM.json").exists()
        write_json(root / "RECOVERY_FAILURE.json", {
            "schema": "hepta.ndu.recovery-failure.v1",
            "exception": {"type": type(error).__name__, "message": str(error)},
            "batch_claim_exists": claim_exists,
            "dispatch_classification": (
                "UNKNOWN_AFTER_CLAIM_RECONCILE_ORIGINAL_RECORDS"
                if claim_exists else "FAILED_BEFORE_BATCH_CLAIM_ZERO_HARNESS_STARTS"),
            "source_command_attempts": (
                IDENTITY_CONTEXT["attempts"] if IDENTITY_CONTEXT is not None else 0),
            "source_command_receipts": (
                IDENTITY_CONTEXT["receipts"] if IDENTITY_CONTEXT is not None else []),
            "automatic_retry": False, "old_failure_records_unchanged": True,
        })
        raise


if __name__ == "__main__":
    raise SystemExit(main())
