# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""New admitted request-status producer, delivered as source only.

This code has not executed a native build. An eventual reviewed invocation uses
the unchanged Core 1419 compile_stage and its original bounded disposable child,
inside a new, separately recorded process owner. No old output or ref is edited.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import types

CORE_HEAD = "1419c7764ec2dbcb469ed55aa0055104289b3b2a"
CORE_TREE = "85021805cc3e41da710240f8bab73e0318441852"
SOURCE_BYTES = 67361
SOURCE_SHA = "5c77c149163336bf1a7a4199a139245306320a59b0ecb5cfc63d6b2c75e7bb30"
AUTHOR_BYTES = 7951
AUTHOR_SHA = "ff2faa08cd0757a1ef6cfc097f8bdb60f70fd0f7052af972825fec0d7c243aab"
COMPILER_BYTES = 628108
COMPILER_SHA = "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"
COLD_BYTES = 338860
COLD_SHA = "eafc4ea7c53a986459d33885f75af368d8e6b2add7088a4d1c06f0a885608935"
CAPACITY = 1 << 20
LABEL = "request_status_projection_v1_x86_64"
CORE_FILES = {
    "tools/build_hia_json_preflight.py": (14625, "a26a79cdf11ce3bca938a952aedd0ee3406332bb5cd0d1251ebfb4381211bf23"),
    "tools/qualify_hia_selfhost.py": (68286, "4ecf8bc5029dc2ee6c64bb359deca1a8e3103c5a39e281427c7b04ea4879a80e"),
    "tools/hia_selfhost_child.py": (10530, "85c3987598b2f2c5574252438fe9294270263169adfdaeae0a142a6568f55143"),
    "tools/hia_selfhost_process_owner.py": (21476, "415fc329ce3feae64dc6d3dc10aa1863a992d7b6ac1e83bc0df6a4fbaf72ceea"),
}
ENV = {
    "PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
    "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
    "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1",
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_TERMINAL_PROMPT": "0",
}

def require(condition, message):
    if not condition:
        raise ValueError(message)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def native9(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns]

def canonical(path, *, exists=True):
    path = Path(path)
    require(path.is_absolute() and "\0" not in str(path), "absolute path required")
    require(path == path.resolve(strict=exists), "canonical non-symlink path required")
    return path

def capture(path, *, maximum, expected=None):
    path = canonical(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "one regular input required")
    require(before.st_mode & 0o022 == 0, "input must not be group/world writable")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(native9(before) == native9(os.fstat(fd)), "input identity changed at open")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(maximum + 1)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    require(len(raw) <= maximum and len(raw) == before.st_size, "input extent differs")
    require(native9(before) == native9(after) == native9(path.lstat()), "input changed during read")
    if expected is not None:
        require((len(raw), digest(raw)) == expected, "input bytes differ from fixed source")
    return raw, {"path": str(path), "bytes": len(raw), "sha256": digest(raw),
                 "native9": native9(before)}

def create(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        require(stream.write(raw) == len(raw), "incomplete output write")
        stream.flush()
        os.fsync(stream.fileno())

def record(path, value):
    create(path, (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode())

def git(root, *args):
    result = subprocess.run(
        ["git", "--no-replace-objects", "-c", "protocol.allow=never",
         "--no-optional-locks", "-C", str(root), *args],
        env=ENV, stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    require(result.returncode == 0, "ordinary local Git check failed")
    return result.stdout

def check_core(root):
    require(git(root, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
            == [CORE_HEAD, CORE_TREE], "fixed Core commit/tree required")
    require(git(root, "status", "--porcelain", "--untracked-files=all") == b"", "clean fixed Core required")
    require(git(root, "for-each-ref", "--format=%(refname)", "refs/replace") == b"", "replace refs refused")

def input_state(args):
    root = canonical(args.core_root)
    require(root.is_dir(), "Core root must be a directory")
    check_core(root)
    git_executable = shutil.which("git", path=os.defpath)
    require(git_executable is not None, "ordinary local Git required")
    specifications = {
        "source": (canonical(args.source), SOURCE_BYTES, (SOURCE_BYTES, SOURCE_SHA)),
        "author": (canonical(args.author), AUTHOR_BYTES, (AUTHOR_BYTES, AUTHOR_SHA)),
        "compiler": (canonical(args.compiler), COMPILER_BYTES, (COMPILER_BYTES, COMPILER_SHA)),
        "cold": (canonical(args.cold_report), COLD_BYTES, (COLD_BYTES, COLD_SHA)),
        "producer": (canonical(Path(__file__).resolve()), 128 << 10, None),
        "python": (canonical(Path(sys.executable).resolve()), 128 << 20, None),
        "git": (canonical(Path(git_executable).resolve()), 128 << 20, None),
    }
    for relative, expected in CORE_FILES.items():
        specifications[relative] = (root / relative, expected[0], expected)
    records, raws = {}, {}
    for name, (path, maximum, expected) in specifications.items():
        raws[name], records[name] = capture(path, maximum=maximum, expected=expected)
    require(records["producer"]["sha256"] == args.producer_sha256, "reviewed producer pin differs")
    cold = json.loads(raws["cold"])
    require(type(cold.get("source_manifest")) is dict and len(cold["source_manifest"]) == 2823,
            "complete original cold source map required")
    return records, raws

def equal_state(args, before, original_raw):
    after, raw = input_state(args)
    require(after == before and raw == original_raw, "full input bytes or native9 changed")
    return after

def load_original_owner(path, raw):
    name = "_fixed_request_status_process_owner"
    require(name not in sys.modules, "owner module already loaded")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = ""
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module

def child(args):
    out = canonical(args.output)
    require(stat.S_IMODE(out.stat().st_mode) == 0o700 and out.stat().st_uid == os.getuid(),
            "private output directory required")
    preparation_raw, _ = capture(out / "PREPARATION.json", maximum=1 << 20)
    require(digest(preparation_raw) == args.preparation_sha256, "new preparation identity differs")
    preparation = json.loads(preparation_raw)
    before, raw = input_state(args)
    require(preparation["inputs"] == before, "owned child inputs differ from preparation")
    require(not any(n == "hepta" or n.startswith(("hepta.", "tools.")) for n in sys.modules),
            "fresh isolated compiler coordinator required")
    root = canonical(args.core_root)
    sys.path.insert(0, str(root))
    preflight = importlib.import_module("tools.build_hia_json_preflight")
    qualified = importlib.import_module("tools.qualify_hia_selfhost")
    for module, relative in ((preflight, "tools/build_hia_json_preflight.py"),
                             (qualified, "tools/qualify_hia_selfhost.py")):
        require(Path(module.__file__).resolve() == root / relative, "unexpected compiler module origin")
    require(qualified.NATIVE_OBSERVER is None and qualified.CAPACITY == CAPACITY,
            "original default compile path required")
    source_map = preflight.admit_cold_build(raw["compiler"], raw["cold"])
    require(source_map == json.loads(raw["cold"])["source_manifest"], "complete cold source map differs")
    work = out / "compile"
    work.mkdir(mode=0o700)
    result = {"schema": "hia.request-status.projection-v1.compile-candidate.v1",
              "status": "FAILED", "source_map": source_map,
              "whole_runtime_qualified": False, "native_component_qualified": False}
    try:
        image, receipt = qualified.compile_stage(work, LABEL, Path(args.compiler), raw["source"], output_extension=".bin")
        image_raw, image_record = capture(image, maximum=CAPACITY)
        output_raw, output_record = capture(work / (LABEL + ".output.bin"), maximum=CAPACITY)
        input_raw, input_record = capture(work / (LABEL + ".input.bin"), maximum=SOURCE_BYTES)
        require(input_raw == raw["source"], "compile input differs from admitted source")
        require(type(receipt.get("core_u32")) is int and 0 < receipt["core_u32"] <= CAPACITY,
                "original result extent required")
        require(image_raw == output_raw[:receipt["core_u32"]], "candidate prefix differs")
        require(len(output_raw) == CAPACITY and digest(output_raw) == receipt["output_sha256"],
                "complete original compiler output differs")
        require((len(image_raw), digest(image_raw)) ==
                (receipt["produced_bytes"], receipt["produced_sha256"]), "candidate receipt differs")
        require(receipt["runner_sha256"] == CORE_FILES["tools/hia_selfhost_child.py"][1],
                "original disposable child differs")
        result.update(status="BUILT_UNQUALIFIED_NATIVE_CANDIDATE",
                      compile_receipt=receipt, image=image_record,
                      complete_output=output_record, input=input_record)
    finally:
        result["inputs_after"] = equal_state(args, before, raw)
        require(preflight.admit_cold_build(raw["compiler"], raw["cold"]) == source_map,
                "complete Core source map changed")
        record(out / "COMPILE_RESULT.json", result)

def launch(args):
    before, raw = input_state(args)
    output = canonical(args.output, exists=False)
    root = canonical(args.core_root)
    require(not output.exists() and not output.is_symlink(), "fresh independent output required")
    require(output != root and root not in output.parents, "output must be outside fixed Core")
    for item in before.values():
        path = Path(item["path"])
        require(output != path and output not in path.parents, "output must not contain an input")
    require(output.parent.is_dir(), "output parent must already exist")
    output.mkdir(mode=0o700)
    preparation = {"schema": "hia.request-status.projection-v1.preparation.v1",
                   "inputs": before, "core_head": CORE_HEAD, "core_tree": CORE_TREE,
                   "python": sys.version, "python_executable": sys.executable,
                   "machine": platform.machine(),
                   "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                   "new_owner_qualification_seconds": 20, "new_owner_cleanup_seconds": 3,
                   "original_inner_subprocess_seconds": 20, "original_inner_cpu_seconds": 10,
                   "original_inner_address_bytes": 256 << 20,
                   "original_inner_output_and_workspace_each": CAPACITY,
                   "new_native_controls_executed": False, "whole_runtime_qualified": False}
    record(output / "PREPARATION.json", preparation)
    prep_raw, _ = capture(output / "PREPARATION.json", maximum=1 << 20)
    owner_path = root / "tools/hia_selfhost_process_owner.py"
    owner = load_original_owner(owner_path, raw["tools/hia_selfhost_process_owner.py"])
    command = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
               "--owned-child", "--core-root", str(root), "--compiler", str(Path(args.compiler)),
               "--cold-report", str(Path(args.cold_report)), "--source", str(Path(args.source)),
               "--author", str(Path(args.author)), "--output", str(output),
               "--producer-sha256", args.producer_sha256, "--preparation-sha256", digest(prep_raw)]
    report = {"schema": "hia.request-status.projection-v1.producer-terminal.v1",
              "status": "FAILED", "production_activated": False, "whole_runtime_qualified": False,
              "native_component_qualified": False, "new_native_controls_executed": False}
    try:
        owned = owner.run_owned(command, cwd=output, env=dict(ENV),
            stdout_path=output/"compile.stdout", stderr_path=output/"compile.stderr",
            receipt_path=output/"compile.owner.json", qualification_seconds=20, cleanup_seconds=3)
        report["owner"] = owned
        require(owned.get("status") == "OWNED_PROCESS_COMPLETED"
                and owned.get("returncode") == 0 and owned.get("supervisor_returncode") == 0
                and owned.get("timed_out") is False and owned.get("exit_observed_before_deadline") is True
                and owned.get("event_overflow") is False
                and owned.get("cleanup", {}).get("complete") is True
                and owned["cleanup"].get("observed_echild") is True
                and owned["cleanup"].get("leader_reaped") is True
                and owned["cleanup"].get("deadline_exceeded") is False
                and owned["cleanup"].get("errors") == []
                and owned["cleanup"].get("remaining_direct_children") == [],
                "new owner did not establish successful completion and ECHILD")
        child_raw, child_record = capture(output/"COMPILE_RESULT.json", maximum=1 << 20)
        child_report = json.loads(child_raw)
        require(child_report["status"] == "BUILT_UNQUALIFIED_NATIVE_CANDIDATE",
                "no complete new compilation")
        require(child_report["inputs_after"] == before, "child input custody differs")
        image_path = output/"compile"/(LABEL+".bin")
        image_raw, image_record = capture(image_path, maximum=CAPACITY)
        require(image_record == child_report["image"], "candidate image changed after child")
        report.update(status="BUILT_UNQUALIFIED_NATIVE_CANDIDATE",
                      image=image_record, child_report=child_record)
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        try:
            report["inputs_after"] = equal_state(args, before, raw)
        except BaseException as error:
            report["status"] = "FAILED"
            report["input_recheck_error"] = {"type": type(error).__name__, "message": str(error)}
            raise
        finally:
            record(output/"TERMINAL.json", report)
    print(json.dumps(report, sort_keys=True))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--build-native-candidate", action="store_true")
    modes.add_argument("--owned-child", action="store_true")
    for name in ("core-root", "compiler", "cold-report", "source", "author", "output"):
        parser.add_argument("--"+name, required=True, type=Path)
    parser.add_argument("--producer-sha256", required=True)
    parser.add_argument("--preparation-sha256")
    args = parser.parse_args()
    require(sys.platform == "linux" and platform.machine() == "x86_64"
            and sys.maxsize == (1 << 63)-1, "original Linux x86_64 LP64 target required")
    require(sys.version_info[:3] == (3, 14, 10) and sys.flags.isolated
            and sys.flags.no_site and sys.dont_write_bytecode,
            "new isolated Python 3.14.10 -I -S -B required")
    require(len(args.producer_sha256) == 64
            and all(c in "0123456789abcdef" for c in args.producer_sha256), "producer pin required")
    os.umask(0o077)
    if args.owned_child:
        require(type(args.preparation_sha256) is str and len(args.preparation_sha256) == 64,
                "private new preparation pin required")
        child(args)
    else:
        require(args.preparation_sha256 is None, "external preparation override refused")
        launch(args)

if __name__ == "__main__":
    main()
