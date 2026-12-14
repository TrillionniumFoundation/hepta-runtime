#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay this invocation's authority observations through the unchanged Rust baseline.

This is an independent qualification author.  The retained Rust target remains
d3d75c, even when its unchanged semantics are compared with current HIA images.
The current middleware has additional owners and is never qualified by this run.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time
import tomllib
import traceback
import types

HERE = "authoring/current_authority_reference"
REFERENCE = "tests/hia_native/public_authority_ci/owner-reference"
CASE = "tests/hia_native/caller_owner_export"
ORACLE = "tests/hia_native/owner_export_oracle"
TARGET = "d3d75c30719db966b004756f610007a7c723729e"
DOMAINS = (("native", "original-replay", 105), ("legacy", "original-legacy", 122),
           ("kernel", "original-kernel", 16))
TARGET_FILES = ("Cargo.toml", "Cargo.lock", "src/main.rs", "src/mcp/runtime/caller_scope.rs",
                "src/mcp/runtime/operation_crypto.rs", "src/mcp/runtime/search_jobs.rs")
SCOPE = {"historical_rust_reference_only": True, "current_rust_replay_qualified": False,
         "current_http_listener_qualified": False, "concurrent_session_binding_qualified": False,
         "public_route_qualified": False, "whole_public_graph_current": False,
         "production_activated": False, "old_stack_removal_qualified": False}


def require(ok, message):
    if not ok:
        raise ValueError("current authority original reference: " + message)


def read(path):
    path = Path(path).absolute()
    require(stat.S_ISREG(path.lstat().st_mode) and path.resolve() == path,
            "nonregular or aliased input: " + str(path))
    return path.read_bytes()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def put(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(value if isinstance(value, bytes) else encode(value))


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def document(path):
    return json.loads(read(path), object_pairs_hook=pairs)


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], timeout=30).decode().strip()


def identity(root, commit, tree=None):
    observed = {"commit": git(root, "rev-parse", "HEAD"), "tree": git(root, "rev-parse", "HEAD^{tree}")}
    require(observed["commit"] == commit and (tree is None or observed["tree"] == tree),
            "exact source tuple changed")
    require(git(root, "status", "--porcelain", "--untracked-files=all") == "", "source is not clean")
    return observed


def author_identity(commit):
    root = Path(__file__).resolve().parents[2]
    result = identity(root, commit)
    records = subprocess.check_output(["git", "-C", str(root), "ls-tree", "-rz", "HEAD", "--", HERE], timeout=30)
    files = {}
    for record in records.split(b"\0"):
        if not record:
            continue
        metadata, path = record.decode().split("\t")
        mode, kind, blob = metadata.split()
        require(kind == "blob" and mode in ("100644", "100755"), "author source kind")
        raw = read(root / path)
        require(git(root, "hash-object", "--", path) == blob, "author file bytes changed")
        files[path] = dict(pin(raw), git_blob=blob, mode=mode)
    require(set(files) >= {HERE + "/qualify_reference.py", HERE + "/INPUTS.json", HERE + "/README.md"},
            "qualification author is incomplete")
    return root, dict(result, files=files)


def capture_source(root, author, commit, tree):
    runtime = identity(root, commit, tree)
    source = document(author / HERE / "INPUTS.json")
    require(source["schema"] == "hepta.runtime.current-authority-reference-inputs.v1", "input inventory schema")
    captured = {}
    for name, expected in source["files"].items():
        raw = read(root / name)
        require(pin(raw) == {key: expected[key] for key in ("bytes", "sha256")}, "input changed: " + name)
        require(git(root, "rev-parse", "HEAD:" + name) == expected["git_blob"], "input Git owner changed: " + name)
        captured[name] = raw
    binding = read(root / "native/runtime_mcp_sources.json")
    entries = json.loads(binding, object_pairs_hook=pairs)["sources"]
    for name, expected in entries.items():
        require(pin(read(root / name)) == expected, "complete current Runtime binding changed: " + name)
    return {"runtime_source": runtime, "source_binding": pin(binding), "bound_sources": len(entries),
            "qualification_inputs": source}, captured


def segment(raw, start, stop):
    require(raw.count(start) == raw.count(stop) == 1, "complete segment boundary is missing or ambiguous")
    begin, end = raw.index(start), raw.index(stop)
    require(begin < end, "complete segment order changed")
    return raw[begin:end]


def compare_source(captured):
    reference = REFERENCE + "/" + CASE + "/reference/"
    rows = {}
    for name in TARGET_FILES:
        old, current = captured[reference + name], captured[name]
        rows[name] = {"historical_reference": pin(old), "current_runtime": pin(current),
                      "complete_file_equal": old == current,
                      "complete_diff": "".join(difflib.unified_diff(old.decode().splitlines(True),
                          current.decode().splitlines(True), fromfile="historical/" + name,
                          tofile="current/" + name))}
    fragments = {}
    for label, name, start, stop in (
        ("http_auth", "src/main.rs", b"#[derive(Clone)]\nstruct HttpAuth {",
         b"/// Run the MCP server over authenticated Streamable HTTP in every tool mode."),
        ("owner_generator", "src/mcp/runtime/search_jobs.rs", b"pub fn new_owner_id() -> Result<String> {", b"\nfn instance()"),
    ):
        old = segment(captured[reference + name], start, stop)
        current = segment(captured[name], start, stop)
        fragments[label] = {"historical_reference": pin(old), "current_runtime": pin(current),
                            "complete_segment_equal": old == current,
                            "complete_diff": "".join(difflib.unified_diff(old.decode().splitlines(True),
                                current.decode().splitlines(True), fromfile="historical/" + label,
                                tofile="current/" + label))}
    return {"historical_target_commit": TARGET, "files": rows, "segments": fragments,
            "all_six_current_target_files_equal": all(row["complete_file_equal"] for row in rows.values()),
            "current_middleware_equal": fragments["http_auth"]["complete_segment_equal"]
                and rows["src/mcp/runtime/caller_scope.rs"]["complete_file_equal"],
            "current_rust_replay_qualified": False}


def load_module(name, path, raw):
    require(name not in sys.modules, "original module name already occupied: " + name)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def line_rows(raw, count):
    lines = raw.splitlines(keepends=True)
    require(len(lines) == count and all(row.endswith(b"\n") for row in lines), "complete JSONL row domain changed")
    return [json.loads(row, object_pairs_hook=pairs) for row in lines]


def member_evidence(folder, report):
    rows = {}
    require(len(report["members"]) == 9, "upstream nine-member inventory")
    for location, record in report["members"].items():
        path = Path(location).absolute()
        require(path.is_relative_to(folder), "upstream manifest leaves its capture")
        raw = read(path)
        require(pin(raw) == {key: record["public_manifest"][key] for key in ("bytes", "sha256")},
                "complete upstream manifest changed")
        manifest = json.loads(raw, object_pairs_hook=pairs)
        for key in ("source", "image"):
            require(Path(manifest[key]).name == manifest[key], "upstream member path")
            require(pin(read(path.parent / manifest[key])) == record[key], "upstream compiled member changed")
        require(record["compiler_dependency"] == report["compiler"]
                and record["runtime_source"] == report["runtime_source"], "upstream compiler/source tuple changed")
        source = record["source"]["sha256"]
        require(source not in rows, "duplicate upstream member source")
        rows[source] = record["image"]
    return rows


def upstream(folder, digest, expected_status, source):
    folder = Path(folder).absolute()
    raw = read(folder / "QUALIFICATION.json")
    require(pin(raw)["sha256"] == digest, "upstream qualification receipt changed")
    report = json.loads(raw, object_pairs_hook=pairs)
    require(report["status"] == expected_status and report["runtime_source"] == source["runtime_source"]
            and report["source_binding"] == source["source_binding"], "upstream result or exact source tuple differs")
    images = member_evidence(folder, report)
    return report, {"path": str(folder / "QUALIFICATION.json"), **pin(raw),
                    "runtime_source": report["runtime_source"], "compiler": report["compiler"],
                    "compiler_image": report["compiler_image"], "images": images}


def capture_domains(serial, kernel, serial_report, kernel_report, capture):
    inputs, copies = {}, {}
    for name, _label, count in DOMAINS:
        folder = (kernel if name == "kernel" else serial) / name
        summary_raw = read(folder / "summary.json")
        summary = json.loads(summary_raw, object_pairs_hook=pairs)
        observed = kernel_report["kernel"] if name == "kernel" else serial_report["results"][name]
        require(summary == observed and summary["status"] == "PASS" and summary["original_rows"] == count,
                "upstream full native summary differs: " + name)
        processes = [kernel_report["kernel_process"]] if name == "kernel" else serial_report["processes"]
        process = next(row for row in processes if row["label"] == name)
        require(process["timeout_seconds"] == 60 and process["returncode"] == 0 and not process["timed_out"],
                "original upstream phase did not pass its deadline")
        require(process["stdout"] == pin(summary_raw)
                and (summary["pid"], summary["ppid"], summary["pgid"])
                == (process["pid"], process["parent_pid"], process["pgid"]), "upstream actual process attribution")
        record = {"summary": pin(summary_raw), "native_process": process, "rows": count}
        for filename in ("original-input.jsonl", "expected-original.jsonl"):
            raw = read(folder / filename)
            line_rows(raw, count)
            put(capture / name / filename, raw)
            copies[folder / filename] = raw
            record[filename] = pin(raw)
        put(capture / name / "summary.json", summary_raw)
        copies[folder / "summary.json"] = summary_raw
        inputs[name] = record
    require(serial_report["results"]["native"]["rows"] == 120
            and serial_report["results"]["native"]["native_abi_rows"] == 15
            and serial_report["results"]["native"]["native_calls"] == 493
            and serial_report["results"]["legacy"]["tests_run"] == 8
            and kernel_report["kernel"]["requests"] == 12, "full upstream native domain differs")
    return inputs, copies


def replay_result(capture, label, domain, count, receipt):
    output = read(capture / "processes" / (label + ".stdout"))
    expected = read(capture / domain / "expected-original.jsonl")
    require(output == expected, "complete unchanged Rust output differs from current native observations: " + domain)
    line_rows(output, count)
    result = document(capture / "processes" / (label + ".stderr"))
    require((result["pid"], result["ppid"], result["pgid"])
            == (receipt["pid"], receipt["parent_pid"], receipt["pgid"]), "actual original process attribution")
    require(result["status"] == "PASS" and result["rows"] == count and result["output_sha256"] == pin(output)["sha256"]
            and result["native_cases_added_by_replay"] == 0 and result["original_middleware_executed"] is True,
            "complete original replay result differs")
    require(all(result[key] is False for key in ("paired_rust_random_owner_generator", "optional_http_startup_qualified",
            "current_http_listener_qualified", "concurrent_session_binding_qualified", "whole_runtime_replaced")),
            "original replay overclaims its scope")
    require(type(result["original_resolve_calls"]) is int and result["original_resolve_calls"] > 0
            and type(result["actual_router_dispatch_calls"]) is int and result["actual_router_dispatch_calls"] > 0,
            "actual original resolver/router execution missing")
    return {"rows": count, "output": pin(output), "complete_output_bytes_equal": True,
            "process": receipt, "actual_original_result": result}


def seed_registry(cache, destination, lock_raw):
    """Copy only the locked archives and their sparse-index entries, never a target."""
    cache = Path(cache).resolve(strict=True)
    require(cache.is_dir() and cache.name == "registry", "explicit registry cache directory required")
    indexes = [path for path in (cache / "index").iterdir()
               if path.is_dir() and (path / "config.json").is_file() and (path / ".cache").is_dir()]
    require(len(indexes) == 1, "one unambiguous Cargo sparse registry cache required")
    index = indexes[0]
    config = read(index / "config.json")
    put(destination / "index" / index.name / "config.json", config)
    archives, index_rows = {}, {}
    for package in tomllib.loads(lock_raw.decode())["package"]:
        if "source" not in package:
            continue
        require(package["source"] == "registry+https://github.com/rust-lang/crates.io-index", "non-original registry source")
        name = package["name"].lower()
        key = ("1/" + name if len(name) == 1 else "2/" + name if len(name) == 2
               else "3/" + name[0] + "/" + name if len(name) == 3
               else name[:2] + "/" + name[2:4] + "/" + name)
        entry = index / ".cache" / key
        if entry.is_file() and key not in index_rows:
            raw = read(entry)
            put(destination / "index" / index.name / ".cache" / key, raw)
            index_rows[key] = pin(raw)
        filename = package["name"] + "-" + package["version"] + ".crate"
        path = cache / "cache" / index.name / filename
        if path.is_file():
            raw = read(path)
            require(pin(raw)["sha256"] == package["checksum"], "cached archive differs from original lock: " + filename)
            put(destination / "cache" / index.name / filename, raw)
            archives[filename] = pin(raw)
    return {"locked_archives": archives, "sparse_index_entries": index_rows, "index_configuration": pin(config),
            "prior_target_or_executable_reused": False, "cargo_configuration_reused": False}


def qualify(args):
    author, producer = author_identity(args.producer_commit)
    root = args.runtime.resolve(strict=True)
    source, captured = capture_source(root, author, args.expected_runtime_commit, args.expected_runtime_tree)
    output = args.output.absolute()
    require(not output.exists() and not output.is_relative_to(root) and not output.is_relative_to(author),
            "fresh external evidence directory required")
    output.mkdir(mode=0o700)
    capture, work = output / "capture", output / "fresh-original-work"
    capture.mkdir(); work.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-authority-original-reference.v1", "status": "INCOMPLETE",
              "scope": dict(SCOPE), "qualification_author": producer, "source": source}
    started = time.monotonic()
    try:
        comparison = compare_source(captured)
        put(output / "SOURCE_COMPARISON.json", comparison)
        report["source_comparison"] = comparison
        serial = args.serial_capture.resolve(strict=True)
        kernel = args.kernel_capture.resolve(strict=True)
        serial_report, serial_record = upstream(serial, args.serial_receipt_sha256,
            "ORIGINAL_SERIAL_BODIES_CURRENT_NATIVE_PASS", source)
        kernel_report, kernel_record = upstream(kernel, args.kernel_receipt_sha256,
            "CURRENT_NATIVE_PACKER_AND_SERIAL_KERNEL_PASS", source)
        require(serial_report["original_native_and_legacy_test_bodies_unchanged"] is True
                and serial_report["original_guard_nodes_unchanged"] is True
                and serial_report["original_replay_deadlines_unchanged"] is True
                and kernel_report["complete_original_kernel_body_executed"] is True,
                "upstream original case bodies or guards were changed")
        for upstream_report, names in ((serial_report, ("cases.py", "native.py", "legacy.py")),
                                       (kernel_report, ("cases.py", "kernel.py"))):
            for name in names:
                path = REFERENCE + "/" + CASE + "/" + name
                actual = upstream_report["original_inputs"]["files"][path]
                require({key: actual[key] for key in ("bytes", "sha256")} == pin(captured[path]),
                        "upstream original case generator source differs")
        require(serial_record["images"] == kernel_record["images"]
                and serial_record["compiler"] == kernel_record["compiler"]
                and serial_record["compiler_image"] == kernel_record["compiler_image"],
                "serial and kernel current image/compiler owners differ")
        domains, observed = capture_domains(serial, kernel, serial_report, kernel_report, capture)
        report["upstream"] = {"serial": serial_record, "kernel": kernel_record, "domains": domains}
        for name, raw in captured.items():
            put(capture / "source" / name, raw)
        reference_root = root / REFERENCE
        case = reference_root / CASE
        common = load_module("common", case / "common.py", captured[REFERENCE + "/" + CASE + "/common.py"])
        execution = load_module("execution", case / "execution.py", captured[REFERENCE + "/" + CASE + "/execution.py"])
        original = load_module("current_unchanged_owner_reference", reference_root / "scripts/hia_native_owner_export_reference.py",
                               captured[REFERENCE + "/scripts/hia_native_owner_export_reference.py"])
        require(execution.LIMITS["cargo-build"] == 300 and all(execution.LIMITS[label] == 60 for _, label, _ in DOMAINS),
                "original Rust deadlines changed")
        original_source = original.evidence(reference_root)
        require(original_source["target_commit"] == TARGET and original_source["dependencies"]["locked_package_count"] == 133,
                "original target or locked package closure differs")
        report["original_source"] = original_source
        workspace = ["tests/hia_native/oracle_caller_owner_export.rs",
                     *(ORACLE + "/" + name for name in ("Cargo.toml", "Cargo.lock", "build.rs", "original_access.rs", "crypto_access.rs"))]
        for name in workspace:
            put(work / "source" / name, captured[REFERENCE + "/" + name])
        prefix = REFERENCE + "/" + CASE + "/reference/"
        reference_files = {name[len(prefix):]: raw for name, raw in captured.items() if name.startswith(prefix)}
        require(len(reference_files) == 8, "complete unchanged reference source inventory")
        for name, raw in reference_files.items():
            put(work / "reference" / name, raw)
        env = execution.reference_environment(work)
        env["HIA_REFERENCE_RUNTIME"] = str(work / "reference")
        if args.registry_cache is not None:
            report["registry_cache_seed"] = seed_registry(args.registry_cache, Path(env["CARGO_HOME"]) / "registry",
                                                          read(work / "source" / ORACLE / "Cargo.lock"))
        report["build_environment"] = {key: env.get(key) for key in
            ("RUSTUP_TOOLCHAIN", "CARGO_HOME", "CARGO_TARGET_DIR", "CARGO_BUILD_JOBS", "CARGO_ENCODED_RUSTFLAGS")}
        cargo, rustc = shutil.which("cargo"), shutil.which("rustc")
        require(cargo is not None and rustc is not None, "original Rust 1.95 proxies must be installed")
        oracle = work / "source" / ORACLE
        receipts = []
        def execute(label, argv, stdin=None):
            receipt = execution.execute(capture, label, argv, cwd=oracle, env=env, stdin=stdin)
            receipts.append(receipt)
            print(json.dumps({"stage": label, "returncode": receipt["returncode"],
                              "seconds": receipt["elapsed_ns"] / 1e9, "original_limit": receipt["timeout_seconds"]}), flush=True)
            return receipt
        execute("rustc-version", [rustc, "+1.95.0", "--version", "--verbose"])
        execute("cargo-version", [cargo, "+1.95.0", "--version"])
        require(read(capture / "processes/rustc-version.stdout").startswith(b"rustc 1.95.0 ")
                and read(capture / "processes/cargo-version.stdout").startswith(b"cargo 1.95.0 "),
                "actual original Rust tool versions differ")
        execute("cargo-build", [cargo, "+1.95.0", "build", "--locked", "--bin", "hia-caller-owner-export-reference"])
        binary_path = work / "cargo-target/debug/hia-caller-owner-export-reference"
        binary = read(binary_path)
        require(binary.startswith(b"\x7fELF"), "actual fresh Rust executable is missing")
        put(capture / "original/oracle.bin", binary)
        generated = original.generated_source(reference_root)
        generated_dirs = [folder for folder in (work / "cargo-target/debug/build").glob("hia-caller-owner-export-reference-*/out")
                          if folder.is_dir() and set(common.tree_files(folder)) == set(generated)]
        require(len(generated_dirs) == 1, "actual unchanged generated source directory is missing or ambiguous")
        for name, expected in generated.items():
            raw = read(generated_dirs[0] / name)
            require(raw == expected, "complete original generated function source changed")
            put(capture / "original/generated" / name, raw)
        execute("cargo-metadata", [cargo, "+1.95.0", "metadata", "--locked", "--format-version", "1"])
        execution.registry_snapshot(capture, document(capture / "processes/cargo-metadata.stdout"),
                                    read(oracle / "Cargo.lock"), Path(env["CARGO_HOME"]))
        results = {}
        for domain, label, count in DOMAINS:
            receipt = execute(label, [binary_path], stdin=capture / domain / "original-input.jsonl")
            results[domain] = replay_result(capture, label, domain, count, receipt)
        require(read(binary_path) == binary, "actual original executable changed during replay")
        for name in workspace:
            raw = read(work / "source" / name)
            require(raw == captured[REFERENCE + "/" + name], "actual original workspace changed")
            put(capture / "original/workspace" / name, raw)
        for name, raw in reference_files.items():
            require(read(work / "reference" / name) == raw, "actual original target source changed")
        for path, raw in observed.items():
            require(read(path) == raw, "upstream current native input/observation changed during original replay")
        require(upstream(serial, args.serial_receipt_sha256, "ORIGINAL_SERIAL_BODIES_CURRENT_NATIVE_PASS", source)[1] == serial_record
                and upstream(kernel, args.kernel_receipt_sha256, "CURRENT_NATIVE_PACKER_AND_SERIAL_KERNEL_PASS", source)[1] == kernel_record,
                "upstream current images or owners changed during original replay")
        require(capture_source(root, author, args.expected_runtime_commit, args.expected_runtime_tree)[0] == source
                and author_identity(args.producer_commit)[1] == producer, "complete source tuple changed during replay")
        registry = document(capture / "registry.json")
        require(len(registry["packages"]) == 132, "complete locked registry package count differs")
        seal = {"schema": "hepta.runtime.current-authority-original-capture.v1", "files": common.tree_files(capture)}
        put(capture / "CAPTURE.json", seal)
        report.update(status="COMPLETE_ORIGINAL_RUST_DIFFERENTIAL_PASS", results=results, original_rows=243,
            original_processes=receipts, original_target_commit=TARGET, fresh_original_build=True,
            actual_original_executable=pin(binary), complete_generated_original_functions=original_source["generated_sources"],
            unchanged_original_execution_helper=True, unchanged_original_registry_source_verifier=True,
            unchanged_original_case_generators=True, original_deadlines_unchanged=True,
            complete_original_registry_packages=132, registry=pin(read(capture / "registry.json")),
            complete_capture=pin(read(capture / "CAPTURE.json")), original_function_substitution=False,
            prior_executable_or_fixed_outputs_reused=False, source_clean_after=True)
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        put(output / "QUALIFICATION.json", report)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "output", "serial-capture", "kernel-capture"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--registry-cache", type=Path)
    for name in ("producer-commit", "expected-runtime-commit", "expected-runtime-tree", "serial-receipt-sha256", "kernel-receipt-sha256"):
        parser.add_argument("--" + name, required=True)
    actual = qualify(parser.parse_args())
    print(json.dumps({"status": actual["status"], "original_rows": actual["original_rows"], "scope": actual["scope"]}), flush=True)
