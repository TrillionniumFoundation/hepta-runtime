#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify current native auth/session selection with complete current Rust owners."""
from __future__ import annotations

import argparse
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

HERE = "authoring/current_authority_middleware"
REFERENCE = "tests/hia_native/public_authority_ci/owner-reference"
CASE = REFERENCE + "/tests/hia_native/caller_owner_export"
DOMAINS = (("native", "original-replay", 105), ("legacy", "original-legacy", 122),
           ("kernel", "original-kernel", 16))
COMPILER = {"commit": "d5e29598a4834e65e283099c20b3cfb6cb69c0e2",
            "tree": "c676011df0d5e6edf312fffcc1f7d4927582d47e", "tracked_status": ""}
SCOPE = {"current_rust_replay_qualified": False, "current_native_http_auth_middleware_qualified": False,
         "concurrent_session_binding_qualified": False, "selected_owner_fail_closed_qualified": False,
         "complete_mcp_http_listener_qualified": False, "public_route_qualified": False,
         "whole_public_graph_current": False, "production_activated": False,
         "old_stack_removal_qualified": False, "historical_rust_reference_only": False}


def require(ok, message):
    if not ok:
        raise ValueError("current middleware qualification: " + message)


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
    value = {"commit": git(root, "rev-parse", "HEAD"), "tree": git(root, "rev-parse", "HEAD^{tree}")}
    require(value["commit"] == commit and (tree is None or value["tree"] == tree), "exact source tuple differs")
    require(git(root, "status", "--porcelain", "--untracked-files=all") == "", "source tree is not clean")
    return value


def module(name, path, raw):
    require(read(path) == raw, "loaded source changed")
    result = types.ModuleType(name)
    result.__file__ = str(path)
    sys.modules[name] = result
    exec(compile(raw, str(path), "exec"), result.__dict__)
    return result


def author(commit):
    root = Path(__file__).resolve().parents[2]
    value = identity(root, commit)
    rows = subprocess.check_output(["git", "-C", str(root), "ls-tree", "-rz", "HEAD", "--", HERE], timeout=30)
    files = {}
    for row in rows.split(b"\0"):
        if not row:
            continue
        metadata, path = row.decode().split("\t")
        mode, kind, blob = metadata.split()
        require(kind == "blob" and mode in ("100644", "100755"), "author input kind")
        raw = read(root / path)
        require(git(root, "hash-object", "--", path) == blob, "author source bytes changed")
        files[path] = dict(pin(raw), git_blob=blob, mode=mode)
    require(set(files) >= {HERE + "/" + name for name in
        ("qualify.py", "source.py", "probes.rs", "INPUTS.json", "Cargo.lock", "README.md")}, "incomplete qualification author")
    return root, dict(value, files=files)


def capture_source(runtime, author_root):
    inputs = document(author_root / HERE / "INPUTS.json")
    require(inputs["schema"] == "hepta.runtime.current-authority-middleware-inputs.v1", "input schema")
    value = identity(runtime, inputs["runtime_commit"], inputs["runtime_tree"])
    captured = {}
    for name, expected in inputs["files"].items():
        raw = read(runtime / name)
        require(pin(raw) == {key: expected[key] for key in ("bytes", "sha256")}, "current input changed: " + name)
        require(git(runtime, "rev-parse", "HEAD:" + name) == expected["git_blob"], "current input Git owner changed")
        captured[name] = raw
    raw = read(runtime / "native/runtime_mcp_sources.json")
    bound = json.loads(raw, object_pairs_hook=pairs)["sources"]
    for name, expected in bound.items():
        require(pin(read(runtime / name)) == expected, "complete Runtime binding changed: " + name)
    return {"runtime": value, "binding": pin(raw), "bound_sources": len(bound), "inputs": inputs}, captured


def corpus(root, receipt_sha, captured, output):
    qualification = read(root / "QUALIFICATION.json")
    require(pin(qualification)["sha256"] == receipt_sha, "original replay receipt pin differs")
    report = json.loads(qualification, object_pairs_hook=pairs)
    require(report["status"] == "COMPLETE_ORIGINAL_RUST_DIFFERENTIAL_PASS"
            and report["original_rows"] == 243 and report["source_clean_after"] is True,
            "original complete replay was not qualified")
    seal_raw = read(root / "capture/CAPTURE.json")
    require(pin(seal_raw) == report["complete_capture"], "original capture seal differs")
    seal = json.loads(seal_raw, object_pairs_hook=pairs)
    require(seal["schema"] == "hepta.runtime.current-authority-original-capture.v1", "original seal schema")
    previous = report["source"]["qualification_inputs"]["files"]
    for name in ("Cargo.toml", "Cargo.lock", "src/main.rs", "src/mcp/runtime/caller_scope.rs",
                 "src/mcp/runtime/operation_crypto.rs", "src/mcp/runtime/search_jobs.rs"):
        require(pin(captured[name]) == {key: previous[name][key] for key in ("bytes", "sha256")},
                "current Rust source differs from the original replay's recorded current comparison")
    result, physical = {}, {}
    for domain, label, count in DOMAINS:
        record = {}
        for name in ("original-input.jsonl", "expected-original.jsonl", "summary.json"):
            relative = domain + "/" + name
            raw = read(root / "capture" / relative)
            expected = seal["files"][relative]
            require(pin(raw) == {key: expected[key] for key in ("bytes", "sha256")}, "complete original corpus changed")
            physical["capture/" + relative] = raw
            put(output / domain / name, raw)
            record[name] = pin(raw)
        for name in ("original-input.jsonl", "expected-original.jsonl"):
            raw = physical["capture/" + domain + "/" + name]
            require(raw.endswith(b"\n") and raw.count(b"\n") == count, "complete original row count differs")
            for line in raw.splitlines():
                require(isinstance(json.loads(line, object_pairs_hook=pairs), dict), "invalid original corpus row")
        require(record["expected-original.jsonl"] == report["results"][domain]["output"],
                "current native expectation differs from the original Rust observation")
        result[domain] = {"rows": count, "files": record}
    physical.update({"QUALIFICATION.json": qualification, "capture/CAPTURE.json": seal_raw})
    put(output / "upstream/QUALIFICATION.json", qualification)
    put(output / "upstream/CAPTURE.json", seal_raw)
    return {"qualification": pin(qualification), "capture": pin(seal_raw), "domains": result,
            "source_runtime": report["source"]["runtime_source"],
            "complete_files_copied_without_row_or_field_filtering": True,
            "prior_rust_executable_reused": False}, physical


def seed_registry(source, destination, lock_raw):
    source = Path(source).resolve(strict=True)
    indexes = [path for path in (source / "index").iterdir()
               if path.is_dir() and (path / "config.json").is_file() and (path / ".cache").is_dir()]
    require(len(indexes) == 1, "one unambiguous registry index required")
    index = indexes[0]
    put(destination / "index" / index.name / "config.json", read(index / "config.json"))
    copied, metadata = {}, set()
    for row in tomllib.loads(lock_raw.decode())["package"]:
        if "source" not in row:
            continue
        require(row["source"] == "registry+https://github.com/rust-lang/crates.io-index", "nonregistry dependency")
        name = row["name"]
        filename = name + "-" + row["version"] + ".crate"
        raw = read(source / "cache" / index.name / filename)
        require(pin(raw)["sha256"] == row["checksum"], "locked crate checksum differs")
        put(destination / "cache" / index.name / filename, raw)
        copied[filename] = pin(raw)
        key = ("1/" + name if len(name) == 1 else "2/" + name if len(name) == 2
               else "3/" + name[0] + "/" + name if len(name) == 3
               else name[:2] + "/" + name[2:4] + "/" + name)
        if key not in metadata:
            put(destination / "index" / index.name / ".cache" / key, read(index / ".cache" / key))
            metadata.add(key)
    return {"locked_archives": copied, "prior_compiled_target_reused": False}


def worker(runtime, hepta, cold, output):
    sys.path.insert(0, str(runtime / "scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    destination = output / "compiler"
    destination.mkdir()
    compiler = CurrentServiceCompiler(runtime, hepta, cold, destination,
                                     compiler_profile="native/current_hia_compiler_d5e29598.json")
    require(compiler.source_identity == COMPILER, "current compiler tuple differs")
    from tools.build_hia_worker_prepare import build
    image = build(output / "worker", compiler.compiler, cold)
    raw = read(image)
    require(raw.startswith(b"\x7fELF") and len(raw) <= 1 << 20, "current worker image exceeds original admission bounds")
    compiler.inputs.unchanged()
    require(compiler.git_identity() == compiler.source_identity and compiler.read_source_tree() == compiler.sources,
            "current compiler source changed during construction")
    return compiler, image, {"compiler": compiler.identity, "compiler_image": pin(read(compiler.compiler)),
        "native_cold": pin(read(cold)), "image": pin(raw),
        "build_receipt": pin(read(output / "worker/build.json")), "loaded_compiler_sources": compiler.loaded_sources(),
        "fresh_current_native_construction": True}


def verify_replay(folder, label, expected, count, native):
    output = read(folder / "processes" / (label + ".stdout"))
    require(output == expected, "current middleware differs from complete original native observation bytes")
    result = document(folder / "processes" / (label + ".stderr"))
    require(result["status"] == "PASS" and result["rows"] == count
            and result["current_middleware_executed"] is True
            and result["selected_native_auth"] is native and result["selected_native_scope"] is native
            and result["original_native_owners_joined"] is True,
            "actual current middleware execution or selection differs")
    require((result["actual_native_helper_starts"] > 0) is native,
            "selected/default execution did not use the reported owners")
    require(result["output_sha256"] == pin(output)["sha256"], "actual output observation pin differs")
    return {"rows": count, "complete_output_bytes_equal": True, "output": pin(output), "observations": result}


def qualify(args):
    author_root, producer = author(args.producer_commit)
    source_code = read(author_root / HERE / "source.py")
    source_module = module("current_authority_middleware_source", author_root / HERE / "source.py", source_code)
    runtime, hepta, cold = args.runtime.resolve(strict=True), args.hepta.resolve(strict=True), args.cold.resolve(strict=True)
    before, captured = capture_source(runtime, author_root)
    output = args.output.absolute()
    require(not output.exists() and not output.is_relative_to(runtime) and not output.is_relative_to(author_root),
            "fresh independent qualification output required")
    output.mkdir(mode=0o700)
    capture, work = output / "capture", output / "fresh-current-work"
    capture.mkdir(); work.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-authority-middleware-qualification.v1", "status": "INCOMPLETE",
              "scope": dict(SCOPE), "qualification_author": producer, "source": before, "processes": []}
    started = time.monotonic()
    try:
        report["upstream"], observed = corpus(args.reference_capture.resolve(strict=True),
            args.reference_qualification_sha256, captured, capture)
        files, relation = source_module.compose(captured, read(author_root / HERE / "probes.rs"))
        execution_source, relation["execution"] = source_module.execution_source(captured[CASE + "/execution.py"])
        put(capture / "qualification_execution.py", execution_source)
        put(capture / "SOURCE_RELATION.json", relation)
        report["source_relation"] = pin(read(capture / "SOURCE_RELATION.json"))
        for name, raw in captured.items():
            put(capture / "source" / name, raw)
        crate = work / "crate"
        crate.mkdir()
        for name, raw in files.items():
            put(crate / name, raw)
            put(capture / "generated" / name, raw)
        lock = read(author_root / HERE / "Cargo.lock")
        manifest = source_module.manifest()
        report["dependencies"] = source_module.dependencies(captured["Cargo.lock"], lock)
        put(crate / "Cargo.toml", manifest); put(crate / "Cargo.lock", lock)
        put(capture / "generated/Cargo.toml", manifest); put(capture / "generated/Cargo.lock", lock)
        common = module("common", runtime / CASE / "common.py", captured[CASE + "/common.py"])
        execution = module("execution", capture / "qualification_execution.py", execution_source)
        require(execution.LIMITS["cargo-build"] == 300 and execution.LIMITS["cargo-metadata"] == 120
                and all(execution.LIMITS[label] == 60 for _, label, _ in DOMAINS), "original process deadlines changed")
        env = execution.reference_environment(work)
        env["CARGO_BUILD_JOBS"] = "1"
        for key in list(env):
            if key.startswith("HIA_LOCAL_MCP_"):
                del env[key]
        report["registry_seed"] = seed_registry(args.registry_cache, Path(env["CARGO_HOME"]) / "registry", lock)
        cargo, rustc = shutil.which("cargo"), shutil.which("rustc")
        require(cargo is not None and rustc is not None, "pinned Rust proxies unavailable")
        def run(domain, label, command, *, environment=None, stdin=None, cwd=None):
            folder = capture / domain
            folder.mkdir(exist_ok=True)
            selected_environment = env if environment is None else environment
            selection = {key: value for key, value in selected_environment.items()
                         if key.startswith("HIA_LOCAL_MCP_")}
            put(folder / (label + "-native-selection.json"), selection)
            receipt = execution.execute(folder, label, command, cwd=cwd or crate,
                                        env=selected_environment, stdin=stdin)
            report["processes"].append({"domain": domain, "actual_native_selection": selection, **receipt})
            print(json.dumps({"domain": domain, "stage": label, "returncode": receipt["returncode"],
                              "seconds": receipt["elapsed_ns"] / 1e9, "limit": receipt["timeout_seconds"]}), flush=True)
            return receipt
        run("build", "rustc-version", [rustc, "+1.95.0", "--version", "--verbose"])
        run("build", "cargo-version", [cargo, "+1.95.0", "--version"])
        require(read(capture / "build/processes/rustc-version.stdout").startswith(b"rustc 1.95.0 ")
                and read(capture / "build/processes/cargo-version.stdout").startswith(b"cargo 1.95.0 "),
                "actual pinned Rust/Cargo version differs")
        run("build", "cargo-build", [cargo, "+1.95.0", "build", "--locked", "--offline", "--bin", "hia-current-authority-middleware"])
        executable = work / "cargo-target/debug/hia-current-authority-middleware"
        binary = read(executable)
        require(binary.startswith(b"\x7fELF"), "fresh current Rust image missing")
        put(capture / "current-rust.bin", binary)
        report["current_rust_executable"] = pin(binary)
        run("build", "cargo-metadata", [cargo, "+1.95.0", "metadata", "--locked", "--offline", "--format-version", "1"])
        execution.registry_snapshot(capture, document(capture / "build/processes/cargo-metadata.stdout"),
                                    lock, Path(env["CARGO_HOME"]))
        require(len(document(capture / "registry.json")["packages"]) == report["dependencies"]["complete_registry_packages"],
                "complete actual registry source closure differs")
        compiler, image, report["current_worker"] = worker(runtime, hepta, cold, capture)
        native_env = dict(env)
        for role in ("HTTP_AUTH", "SESSION_SCOPE"):
            native_env["HIA_LOCAL_MCP_" + role + "_IMAGE"] = str(image)
            native_env["HIA_LOCAL_MCP_" + role + "_SHA256"] = pin(read(image))["sha256"]
        report["results"] = {}
        for selected, mode in ((False, "default"), (True, "native")):
            for domain, label, count in DOMAINS:
                folder = capture / (mode + "-" + domain)
                folder.mkdir()
                for name in ("original-input.jsonl", "expected-original.jsonl"):
                    put(folder / name, read(capture / domain / name))
                run(mode + "-" + domain, label, [executable], environment=native_env if selected else env,
                    stdin=folder / "original-input.jsonl")
                report["results"][mode + "-" + domain] = verify_replay(folder, label,
                    read(folder / "expected-original.jsonl"), count, selected)
        for domain, command, expected_calls in (
            ("current-http-network", "--current-http-network", 1),
            ("current-concurrent", "--current-concurrent", 98),
        ):
            run(domain, "original-replay", [executable, command], environment=native_env)
            result = document(capture / domain / "processes/original-replay.stdout")
            require(result["status"] == "PASS" and result["actual_native_helper_starts"] == expected_calls
                    and result["remaining_original_owners"] == 0 and result["uncertain_cleanup"] is False,
                    "actual current native HTTP/concurrency observations differ")
            report["results"][domain] = result
        refusals = {}
        for role, command in (("HTTP_AUTH", "--auth-unavailable"), ("SESSION_SCOPE", "--scope-unavailable")):
            for mutation in ("wrong-sha256", "missing-image", "missing-sha256", "missing-path"):
                changed = dict(native_env)
                path_key, sha_key = "HIA_LOCAL_MCP_" + role + "_IMAGE", "HIA_LOCAL_MCP_" + role + "_SHA256"
                if mutation == "wrong-sha256":
                    changed[sha_key] = "0" * 64
                elif mutation == "missing-image":
                    changed[path_key] = str(output / "never-created-current-worker")
                else:
                    del changed[sha_key if mutation == "missing-sha256" else path_key]
                name = role.lower() + "-" + mutation
                run(name, "original-replay", [executable, command], environment=changed)
                result = document(capture / name / "processes/original-replay.stdout")
                require(result["status"] == "PASS" and result["actual_native_helper_starts"] == 0,
                        "selected native admission silently executed fallback")
                refusals[name] = result
        report["selected_owner_refusals"] = refusals
        protocol_test = hepta / "tests/test_hia_worker_prepare.py"
        protocol_source = read(protocol_test)
        protocol_env = dict(env, HIA_TEST_WORKER_PREPARE_EXE=str(image), PYTHONDONTWRITEBYTECODE="1")
        protocol_runner = ("import pathlib,runpy,sys; root=pathlib.Path(sys.argv.pop(1)); "
                           "sys.path[:0]=[str(root),str(root/'src')]; "
                           "sys.argv[0]=str(root/'tests/test_hia_worker_prepare.py'); "
                           "runpy.run_path(sys.argv[0],run_name='__main__')")
        run("original-worker-protocol", "original-replay", [sys.executable, "-I", "-B", "-c", protocol_runner, hepta,
            "WorkerPrepareExecutableTests.test_session_scope_never_substitutes_stdio_or_switches_existing_credentials",
            "WorkerPrepareExecutableTests.test_http_auth_returns_only_a_verdict_and_checks_the_entire_digest", "-v"],
            environment=protocol_env, cwd=hepta)
        stderr = read(capture / "original-worker-protocol/processes/original-replay.stderr")
        require(b"Ran 2 tests" in stderr and b"\nOK\n" in stderr and b"skipped" not in stderr,
                "complete original native protocol tests did not execute")
        require(read(protocol_test) == protocol_source, "original protocol source changed")
        report["original_protocol_tests"] = {"source": pin(protocol_source), "tests": 2,
            "original_each_native_call_deadline_seconds": 5, "full_original_bodies_unchanged": True}
        require(read(executable) == binary and read(crate / "Cargo.lock") == lock
                and read(crate / "Cargo.toml") == manifest, "actual current build artifact changed")
        for name, raw in files.items():
            require(read(crate / name) == raw, "current composed source changed during execution")
        for name, raw in observed.items():
            require(read(args.reference_capture / name) == raw, "upstream complete corpus changed")
        compiler.inputs.unchanged()
        require(pin(read(image)) == report["current_worker"]["image"]
                and pin(read(capture / "worker/build.json")) == report["current_worker"]["build_receipt"]
                and pin(read(cold)) == report["current_worker"]["native_cold"],
                "current native artifact or cold evidence changed")
        require(compiler.git_identity() == compiler.source_identity and compiler.read_source_tree() == compiler.sources,
                "current native compiler source changed")
        require(capture_source(runtime, author_root)[0] == before and author(args.producer_commit)[1] == producer,
                "source tuple changed during qualification")
        report["source_clean_after"] = True
        report["scope"].update(current_rust_replay_qualified=True,
            current_native_http_auth_middleware_qualified=True, concurrent_session_binding_qualified=True,
            selected_owner_fail_closed_qualified=True)
        report["status"] = "CURRENT_MIDDLEWARE_NATIVE_AND_DEFAULT_COMPLETE_DIFFERENTIAL_PASS"
        report["complete_replay_rows"] = 486
        put(capture / "CAPTURE.json", {"schema": "hepta.runtime.current-middleware-capture.v1",
                                      "files": common.tree_files(capture)})
        report["complete_capture"] = pin(read(capture / "CAPTURE.json"))
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        put(output / "QUALIFICATION.json", report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "reference-capture", "registry-cache", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--producer-commit", required=True)
    parser.add_argument("--reference-qualification-sha256", required=True)
    args = parser.parse_args()
    result = qualify(args)
    print(json.dumps({"status": result["status"], "report": str(args.output / "QUALIFICATION.json"),
                      "report_pin": pin(read(args.output / "QUALIFICATION.json")),
                      "seconds": result["elapsed_seconds"]}), flush=True)


if __name__ == "__main__":
    main()
