#!/usr/bin/env python3
"""Build the frozen Core/Runtime pair and retain the actual bounded build receipt.

This is an independent CI harness. The 1800-second build owner is a declared
one-constant projection of Core's 180-second cold owner. The Core source and
its original cold qualification budget are never edited.
"""
import argparse
import ast
import hashlib
import json
import os
import re
import struct
from pathlib import Path
import stat
import sys
import time
import traceback
import types

SCHEMA = "hepta.audit.native-read-ci-release-build.v1"
RUNTIME = ("0f10c8915f4519a469717b79971809c67853bc00",
           "a3ef8f95facdcad4d3b3698305783cd1146de9c1", 11702)
CORE = ("c55348220e0195db2ba6c14cf171e3a92dbe392d",
        "3ff1ad07a5a9665ce055f954b0fa3cc12295d8e1", 4781)
DRIVER_REL = "tools/native_read_installed_qualification/qualify_real_rust_installed_native_read.py"
DRIVER_BYTES = 32522
DRIVER_SHA256 = "b3e6c4031fecefd7c81fdee6c330b14789847e547f2e14d75e32b167015243e2"
OWNER_REL = "tools/hia_selfhost_process_owner.py"
OWNER_BYTES = 21476
OWNER_SHA256 = "415fc329ce3feae64dc6d3dc10aa1863a992d7b6ac1e83bc0df6a4fbaf72ceea"
BUILD_SECONDS = 1800
CLEANUP_SECONDS = 3
BUILD_ARGUMENTS = ["build", "--locked", "--release", "--bins", "--all-features"]

def require(value, message):
    if not value:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"), allow_nan=False) + "\n").encode()

def absolute(value):
    path = Path(value)
    require(path.is_absolute() and str(path) == os.path.normpath(str(path)),
            "canonical absolute pathname required")
    require(not any(char in str(path) for char in "\0\r\n"), "invalid pathname")
    for parent in (path, *path.parents):
        require(not parent.is_symlink(), "symlink pathname or ancestor")
    return path

def stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_uid, value.st_gid, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns)

def read_regular(path, cap, expected_links=None):
    path = absolute(path)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    primary = None
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink > 0
                and 0 <= before.st_size <= cap, "regular input extent/type")
        if expected_links is not None:
            require(before.st_nlink == expected_links, "original link count differs")
        chunks, count = [], 0
        while True:
            chunk = os.read(fd, min(65536, cap + 1 - count))
            if not chunk:
                break
            chunks.append(chunk)
            count += len(chunk)
            require(count <= cap, "input grew past bound")
        raw = b"".join(chunks)
        require(stamp(before) == stamp(os.fstat(fd)) == stamp(os.lstat(path))
                and len(raw) == before.st_size, "input changed during read")
        return raw, stamp(before)
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            os.close(fd)
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note("original input close: " + repr(error))

def bootstrap_read(path, expected_bytes, expected_sha):
    raw, physical = read_regular(path, expected_bytes, expected_links=1)
    require(len(raw) == expected_bytes and sha(raw) == expected_sha,
            "reviewed source bytes differ")
    return raw, physical

def observe_cargo_pair(target, name):
    require(name in ("hepta-runtime", "hepta-runtime-jobctl"),
            "undeclared Cargo binary")
    main = absolute(Path(target) / "release" / name)
    deps = absolute(Path(target) / "release" / "deps")
    directory_before = stamp(os.lstat(deps))
    require(stat.S_ISDIR(directory_before[2]), "Cargo deps is not a real directory")
    raw, physical = read_regular(main, 512 << 20, expected_links=2)
    aliases = []
    with os.scandir(deps) as entries:
        for index, entry in enumerate(entries):
            require(index < 16384, "Cargo deps enumeration exceeds bound")
            info = entry.stat(follow_symlinks=False)
            if (info.st_dev, info.st_ino) == physical[:2]:
                aliases.append(Path(entry.path))
    require(len(aliases) == 1, "exact original Cargo dependency alias absent")
    alias = aliases[0]
    pattern = re.escape(name.replace("-", "_")) + "-[0-9a-f]{16}"
    require(alias.parent == deps and re.fullmatch(pattern, alias.name),
            "Cargo dependency alias name/location differs")
    alias_raw, alias_physical = read_regular(alias, 512 << 20, expected_links=2)
    require(alias_raw == raw and alias_physical == physical,
            "Cargo main/deps aliases differ in bytes or physical identity")
    require(len(raw) >= 64 and raw[:6] == b"\x7fELF\x02\x01"
            and struct.unpack_from("<H", raw, 18)[0] == 62
            and struct.unpack_from("<H", raw, 16)[0] in (2, 3)
            and physical[2] & 0o111, "Cargo output is not an executable x86-64 ELF")
    require(stamp(os.lstat(deps)) == directory_before,
            "Cargo deps directory changed during original observation")
    rows = [{"path": str(path), "bytes": len(raw), "sha256": sha(raw),
             "physical": list(physical)} for path in (main, alias)]
    return raw, rows, {"path": str(deps), "physical": list(directory_before)}

def load_module(raw, path, name):
    require(name not in sys.modules, "private module name already present")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = ""
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module

def project_build_owner(original):
    require(len(original) == OWNER_BYTES and sha(original) == OWNER_SHA256,
            "original Core owner source differs")
    old = b"QUALIFICATION_SECONDS = 180\n"
    new = b"QUALIFICATION_SECONDS = 1800\n"
    require(original.count(old) == 1 and new not in original,
            "owner budget declaration is not unique")
    projected = original.replace(old, new, 1)
    require(projected.replace(new, old, 1) == original,
            "owner full reverse bytes differ")
    original_ast = ast.parse(original)
    projected_ast = ast.parse(projected)
    declarations = [node for node in original_ast.body
        if isinstance(node, ast.Assign) and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == "QUALIFICATION_SECONDS"]
    require(len(declarations) == 1 and isinstance(declarations[0].value, ast.Constant)
            and declarations[0].value.value == 180, "owner declaration AST differs")
    declarations[0].value.value = BUILD_SECONDS
    require(ast.dump(original_ast, include_attributes=False) ==
            ast.dump(projected_ast, include_attributes=False),
            "owner algorithm changed beyond declared budget")
    return projected

def source_row(path, expected):
    return {"path": str(absolute(path)), "commit": expected[0],
            "tree": expected[1], "file_count": expected[2]}

def require_separate(path, roots):
    for root in roots:
        require(path != root and root not in path.parents and path not in root.parents,
                "build/output/product paths overlap")

def owner_completed(value, seconds):
    return (
        value.get("schema") == "hepta.hia.selfhost-process-owner.v1"
        and all(type(value.get(field)) is int for field in
                ("qualification_seconds", "cleanup_seconds", "returncode", "supervisor_returncode"))
        and value.get("status") == "OWNED_PROCESS_COMPLETED"
        and value.get("qualification_seconds") == seconds
        and value.get("cleanup_seconds") == CLEANUP_SECONDS
        and value.get("returncode") == 0
        and value.get("supervisor_returncode") == 0
        and value.get("qualification_started") is True
        and value.get("subreaper_enabled") is True
        and value.get("exit_observed_before_deadline") is True
        and value.get("timed_out") is False
        and value.get("interrupted_signals") == []
        and value.get("event_overflow") is False
        and "owner_error" not in value
        and value.get("cleanup", {}).get("complete") is True
        and value.get("cleanup", {}).get("observed_echild") is True
        and value.get("cleanup", {}).get("leader_reaped") is True
        and value.get("cleanup", {}).get("deadline_exceeded") is False
        and value.get("cleanup", {}).get("errors") == []
        and value.get("cleanup", {}).get("remaining_direct_children") == []
    )

def run(args):
    require(sys.platform == "linux" and sys.flags.isolated
            and sys.flags.no_site and sys.flags.dont_write_bytecode,
            "Linux isolated -I -S -B interpreter required")
    require(os.geteuid() != 0, "build must run as the ordinary hosted runner")
    runtime, core = absolute(args.runtime), absolute(args.core)
    require_separate(runtime, [core])
    target, out = absolute(args.target_dir), absolute(args.output)
    require_separate(target, [runtime, core, out])
    require_separate(out, [runtime, core])
    require(out.parent.is_dir() and target.parent.is_dir(), "existing output parents required")
    require(not out.exists() and not target.exists(), "fresh output and cold target required")
    cargo, rustc = absolute(args.cargo), absolute(args.rustc)
    require(cargo.parent == rustc.parent and cargo.name == "cargo"
            and rustc.name == "rustc", "direct paired toolchain executables required")
    driver_path = runtime / DRIVER_REL
    raw, driver_physical = bootstrap_read(driver_path, DRIVER_BYTES, DRIVER_SHA256)
    original = load_module(raw, driver_path, "_hia_ci_build_original_driver")
    out.mkdir(mode=0o700)
    target.mkdir(mode=0o700)
    report = {
        "schema": SCHEMA, "passed": False, "full_product_qualified": False,
        "scope": "actual frozen-source Rust release build; no installed or native execution",
        "started_monotonic_ns": time.monotonic_ns(), "errors": [], "owners": [],
        "source_pair": {"runtime": source_row(runtime, RUNTIME), "core": source_row(core, CORE)},
        "build_seconds": BUILD_SECONDS, "cleanup_seconds": CLEANUP_SECONDS,
        "fresh_target": True, "target_cache_restored": False,
        "dependency_cache": "existing Cargo home; registry cache hits are not inferred",
        "source_unchanged": False,
        "original_inputs_unchanged": False,
    }
    captured, before, cargo_directories = [], None, []
    captured.append(({"path": str(driver_path), "bytes": len(raw), "sha256": sha(raw)},
                     driver_physical, 65536, 1))
    def record_input(path, cap, expected_links=1):
        content, physical = read_regular(path, cap, expected_links)
        row = {"path": str(path), "bytes": len(content), "sha256": sha(content)}
        captured.append((row, physical, cap, expected_links))
        return content, row
    def output_pin(path, cap=64 << 20):
        content, _ = original.read_file(str(path), cap)
        return {"path": str(path), "bytes": len(content), "sha256": sha(content)}
    def own(name, command, seconds, env):
        receipt_path = out / (name + "-owner.json")
        value = owner.run_owned(command, cwd=str(runtime), env=env,
            stdout_path=out / (name + ".stdout"), stderr_path=out / (name + ".stderr"),
            receipt_path=receipt_path, qualification_seconds=seconds,
            cleanup_seconds=CLEANUP_SECONDS)
        item = {"name": name, "argv": command, "cwd": str(runtime),
                "qualification_seconds": seconds, "cleanup_seconds": CLEANUP_SECONDS,
                "observed": value, "original_files": {}}
        report["owners"].append(item)
        for label, path in (
            ("receipt", receipt_path),
            ("request", Path(str(receipt_path) + ".request.json")),
            ("supervisor_stdout", Path(str(receipt_path) + ".stdout.log")),
            ("supervisor_stderr", Path(str(receipt_path) + ".stderr.log")),
            ("stdout", out / (name + ".stdout")),
            ("stderr", out / (name + ".stderr")),
        ):
            if path.exists():
                item["original_files"][label] = output_pin(path)
        require(owner_completed(value, seconds), "original owner did not complete: " + name)
        return original.read_file(str(out / (name + ".stdout")), 64 << 20)[0]
    try:
        report["wrapper"] = record_input(Path(__file__).absolute(), 65536)[1]
        report["driver"] = dict(captured[0][0])
        owner_path = core / OWNER_REL
        owner_raw, report["original_owner"] = record_input(owner_path, 65536)
        projected = project_build_owner(owner_raw)
        projected_path = out / "build_process_owner.py"
        report["build_owner"] = original.save(projected_path, projected)
        record_input(projected_path, 65536)
        report["owner_projection"] = {
            "original_qualification_seconds": 180,
            "declared_ci_build_seconds": BUILD_SECONDS,
            "cleanup_seconds_unchanged": CLEANUP_SECONDS,
            "only_top_level_budget_assignment_changed": True,
            "full_reverse_bytes_equal": True,
            "original_core_file_changed": False,
        }
        owner = load_module(projected, projected_path, "_hia_ci_release_build_owner")
        report["cargo"] = record_input(cargo, 128 << 20, expected_links=None)[1]
        report["cargo"]["physical"] = list(captured[-1][1])
        report["rustc"] = record_input(rustc, 128 << 20, expected_links=None)[1]
        report["rustc"]["physical"] = list(captured[-1][1])
        require(os.access(cargo, os.X_OK) and os.access(rustc, os.X_OK), "toolchain not executable")
        home = absolute(os.environ["HOME"])
        cargo_home = absolute(os.environ.get("CARGO_HOME", str(home / ".cargo")))
        require(home.is_dir() and cargo_home.is_dir(), "actual toolchain home missing")
        env = {"HOME": str(home), "CARGO_HOME": str(cargo_home),
               "PATH": str(cargo.parent) + ":/usr/bin:/bin",
               "RUSTC": str(rustc), "RUSTUP_TOOLCHAIN": "1.95.0",
               "CARGO_TARGET_DIR": str(target), "CARGO_BUILD_JOBS": "1",
               "CARGO_INCREMENTAL": "0", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
               "PYTHONDONTWRITEBYTECODE": "1"}
        report["build_environment"] = env
        before = {name: original.source_snapshot(report["source_pair"][name])
                  for name in ("core", "runtime")}
        report["source_before"] = {name: original.save(
            out / (name + "-source-before.json"), canonical(value))
            for name, value in before.items()}
        cargo_version = own("cargo-version", [str(cargo), "--version", "--verbose"], 30, env)
        rustc_version = own("rustc-version", [str(rustc), "--version", "--verbose"], 30, env)
        require(cargo_version.splitlines()[0].startswith(b"cargo 1.95.0 "),
                "actual Cargo version differs")
        require(rustc_version.splitlines()[0].startswith(b"rustc 1.95.0 ")
                and b"host: x86_64-unknown-linux-gnu" in rustc_version.splitlines(),
                "actual Rust compiler version/host differs")
        report["build_argv"] = [str(cargo), *BUILD_ARGUMENTS]
        own("cargo-release", report["build_argv"], BUILD_SECONDS, env)
        report["cargo_outputs"] = {}
        for name in ("hepta-runtime", "hepta-runtime-jobctl"):
            binary, aliases, directory = observe_cargo_pair(target, name)
            for row in aliases:
                captured.append((dict(row), tuple(row["physical"]), 512 << 20, 2))
            cargo_directories.append(directory)
            retained_path = out / name
            retained = original.save(retained_path, binary, 0o500)
            record_input(retained_path, 512 << 20)
            retained.update(source_commit=RUNTIME[0], source_tree=RUNTIME[1])
            report["cargo_outputs"][name] = {"original_aliases": aliases,
                "deps_directory": directory, "retained": retained}
            if name == "hepta-runtime":
                report["binary"] = retained
            else:
                report["jobctl_binary"] = retained
        report["actual_build_completed"] = True
    except BaseException as error:
        report["errors"].append(type(error).__name__ + ": " + str(error))
        original.save(out / "failure.txt", traceback.format_exc().encode())
    finally:
        if before is not None:
            try:
                after = {name: original.source_snapshot(report["source_pair"][name])
                         for name in ("core", "runtime")}
                report["source_after"] = {name: original.save(
                    out / (name + "-source-after.json"), canonical(value))
                    for name, value in after.items()}
                require(after == before, "complete source bytes/physical identities changed")
                report["source_unchanged"] = True
            except BaseException as error:
                report["errors"].append("source closure: " + type(error).__name__ + ": " + str(error))
        try:
            for row, physical, cap, expected_links in captured:
                content, current = read_regular(row["path"], cap, expected_links)
                require(current == physical and len(content) == row["bytes"]
                        and sha(content) == row["sha256"], "original input changed: " + row["path"])
            for directory in cargo_directories:
                require(list(stamp(os.lstat(directory["path"]))) == directory["physical"],
                        "original Cargo deps directory changed")
            report["original_inputs_unchanged"] = True
        except BaseException as error:
            report["errors"].append("input closure: " + type(error).__name__ + ": " + str(error))
        report["finished_monotonic_ns"] = time.monotonic_ns()
        report["passed"] = bool(report.get("actual_build_completed")
            and report["source_unchanged"] and report["original_inputs_unchanged"]
            and not report["errors"] and len(report["owners"]) == 3
            and all(owner_completed(item["observed"], item["qualification_seconds"])
                    for item in report["owners"]))
        saved = original.save(out / "BUILD_RECEIPT.json", canonical(report))
        print(json.dumps({"status": "PASS" if report["passed"] else "FAIL",
                          "report": saved["path"], "bytes": saved["bytes"],
                          "sha256": saved["sha256"]}, sort_keys=True))
    return 0 if report["passed"] else 1

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "core", "cargo", "rustc", "target-dir", "output"):
        parser.add_argument("--" + name, required=True)
    return run(parser.parse_args())

if __name__ == "__main__":
    raise SystemExit(main())
