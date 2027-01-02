#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run the unchanged linked usage tests with independent Rust policy flags."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from local_qualification import execute_bounded, safe_env

TESTS = (
    "independent_compiler_flags_are_effective",
    "usage_native::tests::actual_rust_overflow_policy_and_refusal_order_match_the_original_expression",
    "usage_native::tests::complete_json_matches_original_utf8_controls_order_and_u64_limits",
    "usage_native::tests::complete_wire_boundary_and_oversized_private_frame_preserve_original_refusal",
    "usage_native::tests::private_abi_refusal_never_returns_the_former_successful_projection",
    "usage_native::tests::repeated_independent_contexts_preserve_complete_tool_maps",
)
DEPENDENCIES = ("anyhow", "serde_json", "sha2")
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"


def dependency_specs(metadata: dict, repo: Path) -> dict:
    """Bind the three normal dependencies to the locked Runtime resolution."""
    packages = {row["id"]: row for row in metadata["packages"]}
    nodes = {row["id"]: row for row in metadata["resolve"]["nodes"]}
    if len(packages) != len(metadata["packages"]) or len(nodes) != len(metadata["resolve"]["nodes"]):
        raise RuntimeError("Cargo dependency identities are duplicated")
    root = metadata["resolve"]["root"]
    if packages[root]["name"] != "hepta-runtime" or Path(packages[root]["manifest_path"]) != repo / "Cargo.toml":
        raise RuntimeError("Cargo metadata belongs to another source repository")
    selected = {}
    for name in DEPENDENCIES:
        ids = [row["pkg"] for row in nodes[root]["deps"] if row["name"] == name
               and any(kind["kind"] is None for kind in row["dep_kinds"])]
        if len(ids) != 1 or packages[ids[0]]["name"] != name:
            raise RuntimeError("Cargo did not resolve one normal dependency: " + name)
        package = packages[ids[0]]
        targets = [row for row in package["targets"] if row["name"] == name and row["kind"] == ["lib"]]
        if len(targets) != 1:
            raise RuntimeError("Cargo library target is ambiguous: " + name)
        selected[name] = {"package_id": package["id"], "version": package["version"],
                          "features": sorted(nodes[package["id"]]["features"]),
                          "target": targets[0]}
    return selected


def select_dependency_artifacts(log: bytes, selected: dict, target: Path) -> dict:
    """Use exact Cargo identities and the explicit target, including root rlibs."""
    events = [json.loads(line) for line in log.splitlines() if line.startswith(b"{")]
    finished = [row for row in events if row.get("reason") == "build-finished"]
    if len(finished) != 1 or finished[0].get("success") is not True:
        raise RuntimeError("Cargo dependency build did not finish successfully")
    directory = target / TARGET_TRIPLE / "debug"
    artifacts = {}
    target_fields = ("name", "kind", "crate_types", "src_path", "edition")
    for name, wanted in selected.items():
        matches = []
        for event in events:
            if event.get("reason") != "compiler-artifact" or event.get("package_id") != wanted["package_id"]:
                continue
            if any(event.get("target", {}).get(key) != wanted["target"][key] for key in target_fields):
                continue
            libraries = [Path(value) for value in event["filenames"] if value.endswith(".rlib")]
            # Cargo reports a selected package's top-level rlib; dependencies
            # use debug/deps. Both must belong to this explicit target triple.
            libraries = [path for path in libraries if path.is_absolute()
                         and path.parent in (directory, directory / "deps")]
            if not libraries:
                continue
            if len(libraries) != 1 or sorted(event["features"]) != wanted["features"]:
                raise RuntimeError("Cargo artifact differs from the Runtime feature closure: " + name)
            if event["profile"]["test"] is not False or event.get("executable") is not None:
                raise RuntimeError("Cargo did not produce a normal dependency library: " + name)
            matches.append({"library": str(libraries[0]), "artifact": event})
        if len(matches) != 1:
            raise RuntimeError("Cargo target artifact is missing or ambiguous: " + name)
        artifacts[name] = matches[0]
    return artifacts


def fingerprint(path: Path) -> dict:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > 256 * 1024 * 1024:
        raise RuntimeError("policy matrix input is not a bounded regular file: " + str(path))
    identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid,
                          s.st_gid, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    digest = hashlib.sha256()
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        if identity(os.fstat(descriptor)) != identity(before):
            raise RuntimeError("policy matrix input changed while opening")
        while chunk := os.read(descriptor, 1024 * 1024):
            digest.update(chunk)
        if identity(os.fstat(descriptor)) != identity(before):
            raise RuntimeError("policy matrix input changed while reading")
    finally:
        os.close(descriptor)
    if identity(path.lstat()) != identity(before):
        raise RuntimeError("policy matrix input changed after reading")
    return {"bytes": before.st_size, "sha256": digest.hexdigest(), "native9": list(identity(before))}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--cargo-target", type=Path)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parent.parent
    output = args.output.resolve()
    if output == repo or repo in output.parents:
        parser.error("--output must be outside the source repository")
    output.mkdir(parents=True, exist_ok=False)
    # Admit only these two already-fixed job settings before applying the
    # original strict environment gate. Every other override remains checked.
    fixed_job_env = {"CARGO_INCREMENTAL": "0", "CARGO_BUILD_JOBS": "1"}
    for name, value in fixed_job_env.items():
        if name in os.environ and os.environ[name] != value:
            raise RuntimeError("unexpected fixed policy job setting: " + name)
    saved_job_env = {name: os.environ[name] for name in fixed_job_env if name in os.environ}
    try:
        for name in saved_job_env:
            del os.environ[name]
        env = safe_env(repo)
    finally:
        os.environ.update(saved_job_env)
    target = (args.cargo_target or repo / "target").resolve()
    env.update(CARGO_TARGET_DIR=str(target), CARGO_BUILD_JOBS="1", CARGO_INCREMENTAL="0")
    report = {"schema": "hia.runtime.usage.rust-policy-matrix.v1", "status": "RUNNING",
              "whole_runtime_qualified": False, "commands": [], "policies": []}

    def save() -> None:
        (output / "RESULT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    def run(name: str, argv: list[str], seconds: int, limit: int = 1024 * 1024) -> bytes:
        log = output / (name + ".log")
        result = execute_bounded(tuple(argv), repo, env, log, seconds, limit)
        report["commands"].append({"name": name, **result})
        save()
        if result["outcome"] != "pass" or result["exit_code"] != 0:
            raise RuntimeError("policy matrix command failed: " + name)
        return log.read_bytes()

    inputs = {}
    try:
        paths = [repo / path for path in (
            "Cargo.toml", "Cargo.lock", "src/mcp/runtime/request_usage_native.rs",
            "src/mcp/runtime/request_usage_native_tests.rs",
            "src/mcp/runtime/request_usage_native_pins.rs",
            "src/mcp/runtime/request_usage_projection_v1_x86_64.bin",
            "hia/native/request_usage_projection_v1.hepta",
            "src/mcp/runtime/fixtures/hia_request_usage_projection_v1/request_usage_projection_v1.hepta",
        )]
        inputs = {str(path): fingerprint(path) for path in paths}
        version = run("rust-version", ["rustc", "+1.95.0", "--version", "--verbose"], 15)
        if not version.startswith(b"rustc 1.95.0 ") or ("\nhost: " + TARGET_TRIPLE + "\n").encode() not in version:
            raise RuntimeError("policy matrix requires the pinned native Rust compiler")
        graph_log = run("locked-runtime-dependency-graph", [
            "cargo", "+1.95.0", "metadata", "--locked", "--offline", "--format-version=1",
            "--no-default-features", "--filter-platform", TARGET_TRIPLE,
        ], 60, 16 * 1024 * 1024)
        graphs = [json.loads(line) for line in graph_log.splitlines() if line.startswith(b"{")]
        if len(graphs) != 1:
            raise RuntimeError("Cargo did not emit one complete dependency graph")
        selected = dependency_specs(graphs[0], repo)
        # Selecting only these libraries avoids rebuilding the entire Runtime.
        # Cargo owns feature selection; every resulting feature set must equal
        # the original no-default-features Runtime resolution above.
        command = ["cargo", "+1.95.0", "build", "--lib", "--locked", "--offline",
                   "--target", TARGET_TRIPLE, "--message-format=json"]
        for name, wanted in sorted(selected.items()):
            command.extend(["--package", name + "@" + wanted["version"]])
        cargo_log = run("exact-dependency-artifacts", command, 60, 16 * 1024 * 1024)
        artifacts = select_dependency_artifacts(cargo_log, selected, target)
        libraries = {name: Path(row["library"]) for name, row in artifacts.items()}
        report.update(target_triple=TARGET_TRIPLE, resolved_dependencies=selected,
                      dependency_artifacts=artifacts)
        save()
        for path in libraries.values():
            if path.resolve(strict=True) != path:
                raise RuntimeError("dependency artifact is not a canonical Cargo output")
            inputs[str(path)] = fingerprint(path)
        env["CARGO_MANIFEST_DIR"] = str(repo)
        source = output / "usage_policy_matrix.rs"
        module = json.dumps(str(repo / "src/mcp/runtime/request_usage_native.rs"), ensure_ascii=False)
        source.write_text("#[path = " + module + "]\nmod usage_native;\n" + r'''
#[test]
fn independent_compiler_flags_are_effective() {
    assert_eq!(cfg!(debug_assertions), env!("HIA_USAGE_EXPECT_DEBUG") == "true");
    let values = std::hint::black_box([u64::MAX, 1]);
    let outcome = std::panic::catch_unwind(|| values.iter().sum::<u64>());
    assert_eq!(outcome.is_err(), env!("HIA_USAGE_EXPECT_OVERFLOW") == "true");
    if let Ok(sum) = outcome { assert_eq!(sum, 0); }
}
''')
        inputs[str(source)] = fingerprint(source)
        for overflow in (True, False):
            for debug in (True, False):
                name = "overflow-" + str(int(overflow)) + "-debug-" + str(int(debug))
                binary = output / name
                env["HIA_USAGE_EXPECT_DEBUG"] = str(debug).lower()
                env["HIA_USAGE_EXPECT_OVERFLOW"] = str(overflow).lower()
                argv = ["rustc", "+1.95.0", "--edition=2021", "--test", str(source),
                        "--crate-name", "hia_usage_policy_matrix", "-C", "opt-level=1",
                        "-C", "debuginfo=0", "-C", "overflow-checks=" + ("yes" if overflow else "no"),
                        "-C", "debug-assertions=" + ("yes" if debug else "no"),
                        "--target", TARGET_TRIPLE,
                        "-L", "dependency=" + str(target / TARGET_TRIPLE / "debug/deps"), "-o", str(binary)]
                for dependency, path in sorted(libraries.items()):
                    argv.extend(["--extern", dependency + "=" + str(path)])
                run(name + "-compile", argv, 60)
                binary_before = fingerprint(binary)
                listed = run(name + "-list", [str(binary), "--list", "--format=terse"], 15)
                actual_tests = [line.removesuffix(": test") for line in listed.decode().splitlines()
                                if line.endswith(": test")]
                if sorted(actual_tests) != sorted(TESTS):
                    raise RuntimeError("policy matrix executable test inventory changed")
                for index, test in enumerate(TESTS):
                    log = run(name + "-test-" + str(index),
                              [str(binary), "--exact", test, "--test-threads", "1", "--nocapture"], 20)
                    if not re.search(rb"test result: ok\. 1 passed; 0 failed; 0 ignored;", log):
                        raise RuntimeError("the selected policy test did not execute exactly once")
                if fingerprint(binary) != binary_before:
                    raise RuntimeError("policy matrix executable changed")
                report["policies"].append({"overflow_checks": overflow, "debug_assertions": debug,
                                           "tests": list(TESTS), "passed": len(TESTS), "binary": binary_before})
                save()
        report["status"] = "PASS_FOUR_INDEPENDENT_RUST_POLICIES"
    except BaseException as exc:
        report.update(status="FAIL", error=repr(exc))
        raise
    finally:
        try:
            if any(fingerprint(Path(path)) != before for path, before in inputs.items()):
                raise RuntimeError("policy matrix source or dependency changed")
            report["inputs_unchanged"] = inputs
        except BaseException as exc:
            report.update(status="FAIL", input_error=repr(exc))
            raise
        finally:
            save()
    print(json.dumps({"status": report["status"], "policies": 4, "tests": 24,
                      "whole_runtime_qualified": False}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
