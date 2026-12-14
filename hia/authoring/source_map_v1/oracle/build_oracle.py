#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Rebuild and test the unchanged Rust source-map oracle in a new output directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import tomllib


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def test_names(raw):
    return sorted(re.findall(r"^test (mcp::rea_source_map[^ ]+) \.\.\. ok$",
                             raw.decode("utf-8"), re.MULTILINE))


def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,
            "run with python3 -I -B, without optimization")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True,
                        help="hepta-runtime checkout containing the pinned original source files")
    parser.add_argument("--cargo", type=Path, required=True,
                        help="cargo executable or rustup cargo shim; do not resolve the shim symlink")
    parser.add_argument("--output", type=Path, required=True,
                        help="new directory for copied sources, target files, and receipts")
    parser.add_argument("--cargo-home", type=Path,
                        help="existing offline dependency cache (default: CARGO_HOME or ~/.cargo)")
    parser.add_argument("--toolchain", default="1.95.0")
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    runtime = args.runtime.resolve(strict=True)
    cargo = args.cargo.absolute()
    require(cargo.is_file() and os.access(cargo, os.X_OK), "cargo executable is unavailable")
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.toolchain) is not None,
            "toolchain must be an explicit Rust release")
    output = args.output.absolute()
    require(not output.exists(), "output must be a new directory")
    cache = (args.cargo_home or Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))).resolve(strict=True)
    require((cache / "registry").is_dir(), "offline cargo registry cache is unavailable")
    publication = json.loads((here / "publication-manifest.json").read_text())
    package_inputs = {}
    for relative, expected in publication["files"].items():
        path = here / relative
        require(path.resolve().is_relative_to(here), "publication path leaves its directory")
        raw = path.read_bytes()
        require(identity(raw) == expected, "publication input changed: " + relative)
        package_inputs[relative] = raw
    pins = json.loads(package_inputs["source-pins.json"])
    source_inputs = {}
    for relative, expected in pins["files"].items():
        path = runtime / relative
        require(path.resolve().is_relative_to(runtime), "runtime source path leaves checkout")
        raw = path.read_bytes()
        require(identity(raw) == expected, "original runtime source differs: " + relative)
        source_inputs[relative] = raw
    original_lock = tomllib.loads(source_inputs["Cargo.lock"].decode())
    subset_raw = package_inputs["oracle.Cargo.lock"]
    subset_lock = tomllib.loads(subset_raw.decode())
    def package_identity(package):
        return tuple(package.get(key) for key in ("name", "version", "source", "checksum"))
    baseline = {package_identity(package) for package in original_lock["package"]}
    dependencies = [package for package in subset_lock["package"]
                    if package["name"] != "hia-source-map-oracle"]
    require(len(dependencies) == 110, "oracle dependency count differs")
    require(all(package_identity(package) in baseline for package in dependencies),
            "oracle lockfile contains a dependency absent from the exact original lock")
    require(identity(subset_raw)["sha256"] == "2410fc6a0353288a81a914e8b54e0e13cdbaddd9cd505a4c8725b8c142a3b297",
            "oracle dependency closure differs from the tested closure")
    output.mkdir(parents=True, exist_ok=False)
    project = output / "project"
    original = output / "original"
    receipts = output / "receipts"
    for directory in (project, original, receipts, output / "temp", output / "cargo-home"):
        directory.mkdir(parents=True, exist_ok=False)
    for relative, raw in source_inputs.items():
        destination = original / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)
        if relative not in ("Cargo.toml", "Cargo.lock"):
            destination = project / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(raw)
    adapters = {
        "Cargo.toml": "adapter/Cargo.toml",
        "src/main.rs": "adapter/main.rs",
        "src/mcp/mod.rs": "adapter/mcp-mod.rs",
    }
    for destination, adapter in adapters.items():
        (project / destination).write_bytes(package_inputs[adapter])
    additions = {
        "src/mcp/rea_source_map_parser.rs": "adapter/parser-visibility.rs.append",
        "src/mcp/rea_source_map.rs": "adapter/parent-visibility.rs.append",
    }
    for destination, adapter in additions.items():
        (project / destination).write_bytes(source_inputs[destination] + package_inputs[adapter])
    (project / "Cargo.lock").write_bytes(subset_raw)
    (output / "cargo-home/registry").symlink_to(cache / "registry", target_is_directory=True)
    env = dict(os.environ, CARGO_HOME=str(output / "cargo-home"),
               CARGO_TARGET_DIR=str(output / "target"), CARGO_NET_OFFLINE="true",
               CARGO_BUILD_JOBS="2", TMPDIR=str(output / "temp"),
               PATH=str(cargo.parent) + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"))
    def execute(label, command, timeout=600):
        begin = time.monotonic()
        result = subprocess.run(command, cwd=project, env=env, capture_output=True,
                                timeout=timeout, check=False)
        (receipts / (label + ".stdout")).write_bytes(result.stdout)
        (receipts / (label + ".stderr")).write_bytes(result.stderr)
        receipt = {"command": command, "cwd": str(project), "returncode": result.returncode,
                   "wall_seconds": time.monotonic() - begin,
                   "stdout": identity(result.stdout), "stderr": identity(result.stderr)}
        write_json(receipts / (label + ".json"), receipt)
        require(result.returncode == 0, label + " failed; inspect its complete captured stderr")
        return result
    command = [str(cargo), "+" + args.toolchain]
    version = execute("cargo-version", command + ["--version"], 30)
    execute("metadata", command + ["metadata", "--offline", "--locked", "--format-version", "1"])
    require((project / "Cargo.lock").read_bytes() == subset_raw, "Cargo modified the pinned dependency lock")
    lock_receipt = {"original_lock": identity(source_inputs["Cargo.lock"]),
                    "resolved_lock": identity(subset_raw), "resolved_dependencies": len(dependencies),
                    "every_dependency_exact_original_name_version_source_checksum": True}
    write_json(receipts / "dependency-lock-subset.json", lock_receipt)
    execute("build-original", command + ["build", "--offline", "--locked", "--bin", "hia-source-map-oracle"])
    tests = execute("test-original-source-map", command + [
        "test", "--offline", "--locked", "mcp::rea_source_map", "--", "--nocapture"])
    expected_tests = test_names(package_inputs["reference/test-original-source-map.stdout"])
    actual_tests = test_names(tests.stdout)
    require(len(expected_tests) == 23 and actual_tests == expected_tests,
            "the complete original 23-test set did not pass")
    require(b"23 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out" in tests.stdout,
            "original test summary differs")
    for relative, raw in source_inputs.items():
        require((runtime / relative).read_bytes() == raw, "original checkout changed during build: " + relative)
        if relative.startswith("src/"):
            expected = raw + package_inputs[additions[relative]] if relative in additions else raw
            require((project / relative).read_bytes() == expected, "original Rust source or test was modified: " + relative)
    require((project / "Cargo.lock").read_bytes() == subset_raw, "dependency lock changed during tests")
    binary = output / "target/debug/hia-source-map-oracle"
    frozen = output / "frozen/hia-source-map-oracle"
    frozen.parent.mkdir()
    shutil.copyfile(binary, frozen)
    frozen.chmod(0o555)
    binary_pin = identity(binary.read_bytes())
    require(identity(frozen.read_bytes()) == binary_pin, "frozen oracle copy differs")
    for relative, raw in package_inputs.items():
        require((here / relative).read_bytes() == raw, "publication package changed during build")
    report = {
        "schema": "hepta.runtime.source-map-oracle.build.v1", "status": "PASS",
        "runtime_source_commit": pins["runtime_commit"], "runtime_checkout": str(runtime),
        "source_files": pins["files"], "original_parser_prefix": True,
        "original_parent_prefix": True, "original_tests_unchanged": True,
        "original_tests_passed": 23, "test_names": actual_tests,
        "dependency_lock": lock_receipt, "toolchain": args.toolchain,
        "cargo_version": version.stdout.decode().strip(), "binary": binary_pin,
        "binary_path": str(frozen), "package_inputs": {p: identity(v) for p, v in package_inputs.items()},
        "reference_binary": publication["reference_binary"],
        "binary_bit_identity_across_build_paths_claimed": False,
        "production_runtime_configuration_available": False,
        "source_map_urls_followed": False, "parsed_javascript_executed": False,
    }
    write_json(output / "BUILD.json", report)
    print(json.dumps({"status": "PASS", "tests_passed": 23, "dependencies": 110,
                      "binary": binary_pin, "binary_path": str(frozen)}, sort_keys=True))


if __name__ == "__main__":
    main()
