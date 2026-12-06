#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compile an observer of complete original Rust profile functions for tests."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

HERE = Path(__file__).resolve().parent
PROFILE = "src/mcp/runtime/ssh_observation_profile.rs"
CONFIG = "src/mcp/runtime/config.rs"
PROFILE_SHA = "5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82"
CONFIG_SHA = "229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc"
MAIN_BEFORE = "pub mod mcp {\n    pub mod runtime {\n        pub mod config {\n            use anyhow::{anyhow, Result};\n            use std::collections::BTreeMap;\n            pub struct Host { pub ssh_target: String }\n            pub struct RuntimeConfig { pub hosts: BTreeMap<String, Host> }\n            pub fn runtime_config() -> Result<&'static RuntimeConfig> {\n                Err(anyhow!(\"test-only original leaf observer has no installed configuration\"))\n            }\n            pub(super) fn runtime_policy_digest() -> Result<[u8; 32]> {\n                Err(anyhow!(\"test-only original leaf observer has no installed configuration\"))\n            }\n"
MAIN_AFTER = "\n        }\n        pub mod profile;\n    }\n}\nuse std::io::{BufRead, Write};\nfn main() {\n    let stdin = std::io::stdin();\n    let mut stdout = std::io::BufWriter::new(std::io::stdout().lock());\n    for line in stdin.lock().lines() {\n        let value: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();\n        let observed = mcp::runtime::profile::fixture_observe(&value);\n        serde_json::to_writer(&mut stdout, &observed).unwrap();\n        stdout.write_all(b\"\\n\").unwrap();\n    }\n    stdout.flush().unwrap();\n}\n"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def function_bytes(source):
    start = source.index(b"pub fn valid_name(value: &str) -> bool {")
    position = start
    depth, seen = 0, False
    while position < len(source):
        byte = source[position]
        if byte == 123:
            depth += 1
            seen = True
        elif byte == 125:
            depth -= 1
            if seen and depth == 0:
                return source[start:position + 1]
        position += 1
    raise ValueError("Complete original valid_name function unavailable")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "rust-toolchain", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--target-dir", type=Path)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    toolchain = args.rust_toolchain.resolve(strict=True)
    output = args.output.absolute()
    assert output.parent.resolve(strict=True) == output.parent and not output.exists()
    output.mkdir(mode=0o700)
    inputs = {name: (runtime / name).read_bytes() for name in (PROFILE, CONFIG)}
    assert pin(inputs[PROFILE])["sha256"] == PROFILE_SHA
    assert pin(inputs[CONFIG])["sha256"] == CONFIG_SHA
    for name in ("pool_profile_original_bridge.rs", "pool_profile_original_Cargo.toml",
                 "pool_profile_original_Cargo.lock"):
        inputs[HERE.relative_to(runtime).as_posix() + "/" + name] = (HERE / name).read_bytes()
    bridge = (HERE / "pool_profile_original_bridge.rs").read_bytes()
    source = output / "crate"
    directory = source / "src/mcp/runtime"
    directory.mkdir(mode=0o700, parents=True)
    original_with_bridge = inputs[PROFILE] + b"\n" + bridge
    (directory / "profile.rs").write_bytes(original_with_bridge)
    original_valid_name = function_bytes(inputs[CONFIG])
    main_source = MAIN_BEFORE.encode() + original_valid_name + MAIN_AFTER.encode()
    (source / "src/main.rs").write_bytes(main_source)
    (source / "Cargo.toml").write_bytes((HERE / "pool_profile_original_Cargo.toml").read_bytes())
    lock = (HERE / "pool_profile_original_Cargo.lock").read_bytes()
    (source / "Cargo.lock").write_bytes(lock)
    assert (directory / "profile.rs").read_bytes().startswith(inputs[PROFILE])
    rustc, cargo = toolchain / "bin/rustc", toolchain / "bin/cargo"
    version = subprocess.check_output([str(rustc), "-vV"], text=True)
    assert version.startswith("rustc 1.95.0 "), "The original observer toolchain differs"
    target = (args.target_dir.absolute() if args.target_dir else output / "target")
    environment = dict(os.environ, RUSTC=str(rustc), RUSTUP_TOOLCHAIN="1.95.0",
                       CARGO_TARGET_DIR=str(target))
    environment.pop("RUSTC_WRAPPER", None)
    environment.pop("RUSTC_WORKSPACE_WRAPPER", None)
    command = [str(cargo), "build", "--locked", "--offline",
               "--manifest-path", str(source / "Cargo.toml")]
    started = time.monotonic_ns()
    with (output / "build.stdout").open("xb") as out, (output / "build.stderr").open("xb") as err:
        process = subprocess.run(command, cwd=source, env=environment,
                                 stdin=subprocess.DEVNULL, stdout=out, stderr=err, check=False)
    report = {"schema": "hepta.runtime.pool-profile-original-observer.v1",
        "argv": command, "cwd": str(source), "exit_code": process.returncode,
        "elapsed_ns": time.monotonic_ns() - started,
        "complete_original_prefix_retained": True, "public_route_qualified": False,
        "original_source": pin(inputs[PROFILE]), "bridge": pin(bridge),
        "original_valid_name": pin(original_valid_name),
        "source_inputs": {name: pin(raw) for name, raw in inputs.items()},
        "crate_sources": {name: pin((source / name).read_bytes()) for name in (
            "src/main.rs", "src/mcp/runtime/profile.rs", "Cargo.toml", "Cargo.lock")},
        "rustc": {"path": str(rustc), "version": version, **pin(rustc.read_bytes())},
        "cargo": {"path": str(cargo), **pin(cargo.read_bytes())},
        "stdout": pin((output / "build.stdout").read_bytes()),
        "stderr": pin((output / "build.stderr").read_bytes()),
        "installed_configuration_stub_always_refuses": True,
        "scope": "original profile decision functions and PinnedFile functions only"}
    if process.returncode == 0:
        assert (source / "Cargo.lock").read_bytes() == lock
        assert (directory / "profile.rs").read_bytes() == original_with_bridge
        assert all((runtime / name).read_bytes() == raw for name, raw in inputs.items())
        executable = output / "original-oracle"
        executable.write_bytes((target / "debug/hia-pool-profile-original-oracle").read_bytes())
        executable.chmod(0o500)
        report["executable"] = {"path": str(executable), **pin(executable.read_bytes())}
    (output / "BUILD.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))
    if process.returncode != 0:
        raise SystemExit(process.returncode)


if __name__ == "__main__":
    main()
