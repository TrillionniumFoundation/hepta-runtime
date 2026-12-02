#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build and retain one same-source root Runtime executable; never execute it."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import signal
import stat
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
PATCH = ROOT / "qualification/renewal_registered_exp235_optin_20261201/PATCH_PROTOCOL.json"
MATH = (
    "src/mcp/weight_semantic/lib.rs",
    "src/mcp/weight_semantic/complete_graph.rs",
    "src/mcp/weight_semantic/numeric_profile.rs",
    "qualification/renewal_exp235_terminal_20261130/src/lib.rs",
    "qualification/renewal_exp235_terminal_20261130/Cargo.toml",
    "qualification/renewal_numpy_exp_compat_20261130/src/lib.rs",
    "qualification/renewal_numpy_exp_compat_20261130/src/constants.rs",
    "qualification/renewal_numpy_exp_compat_20261130/Cargo.toml",
    "qualification/renewal_numpy_tanh_compat_20261129/src/lib.rs",
    "qualification/renewal_numpy_tanh_compat_20261129/src/coefficients.rs",
    "qualification/renewal_numpy_tanh_compat_20261129/Cargo.toml",
    "qualification/renewal_exact_envelope_20261129/Cargo.toml",
)


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def pin(path):
    with Path(path).open("rb") as stream:
        before = os.fstat(stream.fileno())
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(stream.fileno())
    identity = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
    if identity(before) != identity(after):
        raise ValueError("file changed during complete authentication")
    return {"bytes": before.st_size, "sha256": digest}


def group_alive(pid):
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def sources(plan):
    if pin(PATCH) != plan["patch_protocol"]:
        raise ValueError("frozen qualified patch protocol mismatch")
    entries = json.loads(PATCH.read_bytes())["source_files"]
    for entry in entries + plan["build_source_files"]:
        path = ROOT / entry["path"]
        if path.is_symlink() or not path.is_file():
            raise ValueError("regular frozen source required")
        if pin(path) != {k: entry[k] for k in ("bytes", "sha256")}:
            raise ValueError("frozen source mismatch: " + entry["path"])
    digest = hashlib.sha256(b"hepta.fused-tanh-exp235-complete-numeric-source.v2\0")
    math_pins = {}
    for name in MATH:
        raw = (ROOT / name).read_bytes()
        digest.update(len(name.encode()).to_bytes(8, "little"))
        digest.update(name.encode())
        digest.update(len(raw).to_bytes(8, "little"))
        digest.update(raw)
        math_pins[name] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    if digest.hexdigest() != plan["math_source_sha256"]:
        raise ValueError("numeric source commitment mismatch")
    return {"qualified_patch_source_files": entries, "math_files": math_pins,
            "math_source_sha256": digest.hexdigest(), "build_source_files": plan["build_source_files"]}


def main(output):
    started, cpu = time.monotonic(), time.process_time()
    children_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    output = Path(output)
    if not output.is_absolute() or ROOT == output or ROOT in output.parents:
        raise ValueError("output must be outside the checkout")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    record = {"schema": "hepta-combined-v2-root-build-v1", "complete": False,
              "source_commit": os.environ["EXPECTED_SOURCE"], "commands": [],
              "root_build_attempts": 0, "root_executable_invocations": 0,
              "test_invocations": 0, "original_inputs_opened": 0,
              "model_calls": 0, "graph_calls": 0, "DP_calls": 0,
              "production_adoption": False, "normal_release_gates_replaced": False}

    def save():
        (output / "BUILD_RESULT.json").write_bytes(encode(record))

    def command(name, argv, timeout, *, stdout_name=None, binary=False):
        at = time.monotonic()
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        out_name = stdout_name or name + ".stdout"
        err_name = name + ".stderr"
        item = {"name": name, "argv": argv, "timeout_seconds": timeout,
                "status": "STARTED", "stdout_path": out_name, "stderr_path": err_name}
        record["commands"].append(item)
        save()
        try:
            with (output / out_name).open("xb") as stdout, (output / err_name).open("xb") as stderr:
                process = subprocess.Popen(argv, cwd=ROOT, env=os.environ.copy(),
                                           stdout=stdout, stderr=stderr, start_new_session=True)
                item["pid"] = process.pid
                save()
                try:
                    process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    item["timed_out"] = True
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=3)
                item.update(returncode=process.returncode, direct_child_reaped=True,
                            process_group_alive_after_wait=group_alive(process.pid))
                if item["process_group_alive_after_wait"]:
                    os.killpg(process.pid, signal.SIGKILL)
                    raise RuntimeError("command group termination remains UNKNOWN; official cleanup required")
                item["status"] = "RETURNED"
        finally:
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            item.update(waited_child_cpu_seconds=after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
                        wall_seconds=time.monotonic() - at)
            for key, name in (("stdout", out_name), ("stderr", err_name)):
                path = output / name
                if path.exists():
                    item[key] = pin(path)
                    if not (binary and key == "stdout"):
                        print(path.read_text(errors="replace"), end="", flush=True)
            save()
        if item.get("timed_out") or item.get("returncode") != 0:
            raise RuntimeError("command failed: " + name)
        return output / out_name

    try:
        plan_path = HERE / "BUILD_PLAN.json"
        plan = json.loads(plan_path.read_bytes())
        record["build_plan"] = pin(plan_path)
        if plan["status"] != "FROZEN_FOR_ONE_OFFICIAL_ROOT_BUILD":
            raise ValueError("build plan is not frozen")
        if os.environ.get("CARGO_INCREMENTAL") != "0" or os.environ.get("CARGO_BUILD_JOBS") != "1":
            raise ValueError("fixed official compilation settings required")
        overrides = ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET",
                     "CARGO_TARGET_DIR", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER")
        record["compiler_environment"] = {name: os.environ.get(name) for name in overrides}
        if any(record["compiler_environment"].values()):
            raise ValueError("unfrozen compiler/target/cache override")
        source = command("git-source", ["git", "rev-parse", "HEAD"], 10).read_text().strip()
        tree = command("git-tree", ["git", "rev-parse", "HEAD^{tree}"], 10).read_text().strip()
        if source != record["source_commit"]:
            raise ValueError("official source identity mismatch")
        if command("git-clean-before", ["git", "status", "--porcelain", "--untracked-files=no"], 10).read_bytes():
            raise ValueError("tracked source modified before build")
        record["source_tree"] = tree
        record["sources_before"] = sources(plan)
        archive = command("git-source-archive", ["git", "archive", "--format=tar.gz", "--prefix=source/", "HEAD"],
                          180, stdout_name="source.tar.gz", binary=True)
        if archive.stat().st_size > plan["source_archive_maximum_bytes"]:
            raise ValueError("complete source archive cap exceeded before build")
        command("install-toolchain", ["rustup", "toolchain", "install", "1.95.0", "--profile", "minimal"], 240)
        rustc = command("rustc-version", ["rustc", "+1.95.0", "--version", "--verbose"], 15).read_text()
        cargo = command("cargo-version", ["cargo", "+1.95.0", "--version"], 15).read_text()
        if not rustc.startswith("rustc 1.95.0 ") or not cargo.startswith("cargo 1.95.0 "):
            raise ValueError("compiler identity mismatch")
        record["root_build_attempts"] = 1
        save()
        build = command("build-root-runtime", plan["build_argv"], plan["build_timeout_seconds"])
        messages = [json.loads(line) for line in build.read_text().splitlines() if line.strip()]
        finished = [m for m in messages if m.get("reason") == "build-finished"]
        binaries = [m for m in messages if m.get("reason") == "compiler-artifact"
                    and m.get("target", {}).get("name") == "hepta-runtime"
                    and m.get("target", {}).get("kind") == ["bin"]
                    and not m.get("profile", {}).get("test") and m.get("executable")]
        if len(finished) != 1 or finished[0].get("success") is not True or len(binaries) != 1:
            raise ValueError("one successful actual root binary artifact required")
        built = Path(binaries[0]["executable"])
        relative = built.relative_to(ROOT)
        if relative.as_posix() != "target/release/hepta-runtime" or built.is_symlink():
            raise ValueError("unexpected executable output")
        info = built.stat()
        if not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111 or not 0 < info.st_size <= plan["root_elf_maximum_bytes"]:
            raise ValueError("regular complete executable cap/mode")
        with built.open("rb") as f:
            if f.read(4) != b"\x7fELF":
                raise ValueError("not an ELF")
        packager_path = ROOT / "scripts/package_weight_research.py"
        spec = importlib.util.spec_from_file_location("original_research_packager", packager_path)
        packager = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(packager)
        binary = packager.stage_binary(ROOT, str(relative), output, "bin/hepta-runtime")
        record["sources_after"] = sources(plan)
        if record["sources_before"] != record["sources_after"]:
            raise ValueError("source changed during build")
        if command("git-clean-after", ["git", "status", "--porcelain", "--untracked-files=no"], 10).read_bytes():
            raise ValueError("tracked source modified during build")
        manifest = {"schema": "hepta.combined-v2.root-only-executable.v1",
                    "source_commit": source, "source_tree": tree, "cargo_lock": pin(ROOT / "Cargo.lock"),
                    "math_source_sha256": plan["math_source_sha256"], "source_archive": pin(archive),
                    "binary": binary, "compiler_artifact": binaries[0], "rustc": rustc, "cargo": cargo,
                    "build_argv": plan["build_argv"], "run_id": os.environ["GITHUB_RUN_ID"],
                    "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"], "root_executable_executed": False,
                    "full_four_binary_release_package": False, "normal_release_gates_replaced": False,
                    "production_eligible": False, "original_model_calls": 0}
        (output / "ROOT_BINARY.json").write_bytes(encode(manifest))
        record["root_binary"] = binary
        record["root_binary_manifest"] = pin(output / "ROOT_BINARY.json")
        total = sum(p.stat().st_size for p in output.rglob("*") if p.is_file())
        if total > plan["artifact_maximum_bytes"]:
            raise ValueError("complete artifact byte cap")
        record["complete"] = True
    except BaseException as error:
        record["error"] = {"type": type(error).__name__, "message": str(error)}
        (output / "failure.traceback").write_text(traceback.format_exc())
    finally:
        children = resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(all_waited_child_cpu_seconds=children.ru_utime + children.ru_stime - children_before.ru_utime - children_before.ru_stime,
                      driver_cpu_seconds=time.process_time() - cpu,
                      wall_seconds_before_final_receipt=time.monotonic() - started,
                      cost_scope="All command CPU is included; final receipt encoding/printing/upload and official cleanup tail are outside this interval.")
        record["artifacts"] = {str(p.relative_to(output)): pin(p) for p in sorted(output.rglob("*"))
                               if p.is_file() and p.name != "BUILD_RESULT.json"}
        save()
    print(json.dumps(record, sort_keys=True), flush=True)
    return 0 if record["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
