#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build an observer around the complete unchanged original fixed resolver."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

from build_pool_profile_oracle import CONFIG, CONFIG_SHA, PROFILE, PROFILE_SHA, MAIN_BEFORE, MAIN_AFTER, function_bytes

HERE = Path(__file__).resolve().parent


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "rust-toolchain", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--target-dir", type=Path)
    args = parser.parse_args()
    runtime, toolchain = args.runtime.resolve(strict=True), args.rust_toolchain.resolve(strict=True)
    output = args.output.absolute()
    assert output.parent.resolve(strict=True) == output.parent and not output.exists()
    output.mkdir(mode=0o700)
    names = ("pool_system_resolution_original_bridge.rs", "pool_profile_original_Cargo.toml",
             "pool_profile_original_Cargo.lock", "build_pool_profile_oracle.py", Path(__file__).name)
    paths = (PROFILE, CONFIG, *(HERE.relative_to(runtime).as_posix() + "/" + n for n in names))
    inputs = {name: (runtime / name).read_bytes() for name in paths}
    assert pin(inputs[PROFILE])["sha256"] == PROFILE_SHA
    assert pin(inputs[CONFIG])["sha256"] == CONFIG_SHA
    bridge = (HERE / names[0]).read_bytes()
    source = output / "crate"
    directory = source / "src/mcp/runtime"
    directory.mkdir(mode=0o700, parents=True)
    original_with_bridge = inputs[PROFILE] + b"\n" + bridge
    (directory / "profile.rs").write_bytes(original_with_bridge)
    original_name = function_bytes(inputs[CONFIG])
    (source / "src/main.rs").write_bytes(MAIN_BEFORE.encode() + original_name + MAIN_AFTER.encode())
    (source / "Cargo.toml").write_bytes((HERE / names[1]).read_bytes())
    lock = (HERE / names[2]).read_bytes()
    (source / "Cargo.lock").write_bytes(lock)
    rustc, cargo = toolchain / "bin/rustc", toolchain / "bin/cargo"
    version = subprocess.check_output([str(rustc), "-vV"], text=True)
    assert version.startswith("rustc 1.95.0 ")
    target = args.target_dir.absolute() if args.target_dir else output / "target"
    environment = dict(os.environ, RUSTC=str(rustc), RUSTUP_TOOLCHAIN="1.95.0", CARGO_TARGET_DIR=str(target))
    environment.pop("RUSTC_WRAPPER", None)
    environment.pop("RUSTC_WORKSPACE_WRAPPER", None)
    command = [str(cargo), "build", "--locked", "--offline", "--manifest-path", str(source / "Cargo.toml")]
    started = time.monotonic_ns()
    with (output / "build.stdout").open("xb") as out, (output / "build.stderr").open("xb") as err:
        result = subprocess.run(command, cwd=source, env=environment, stdin=subprocess.DEVNULL,
            stdout=out, stderr=err, check=False)
    report = {"schema": "hepta.runtime.pool-system-resolution-original-observer.v1",
        "argv": command, "cwd": str(source), "exit_code": result.returncode,
        "elapsed_ns": time.monotonic_ns() - started, "complete_original_prefix_retained": True,
        "public_route_qualified": False, "original_source": pin(inputs[PROFILE]), "bridge": pin(bridge),
        "source_inputs": {name: pin(raw) for name, raw in inputs.items()},
        "crate_sources": {name: pin((source / name).read_bytes()) for name in
            ("src/main.rs", "src/mcp/runtime/profile.rs", "Cargo.toml", "Cargo.lock")},
        "original_valid_name": pin(original_name),
        "rustc": {"path": str(rustc), "version": version, **pin(rustc.read_bytes())},
        "cargo": {"path": str(cargo), **pin(cargo.read_bytes())},
        "stdout": pin((output / "build.stdout").read_bytes()),
        "stderr": pin((output / "build.stderr").read_bytes()),
        "installed_configuration_stub_always_refuses": True,
        "scripted_syscalls_are_test_only": ["libc::openat", "libc::readlinkat"],
        "scripted_metadata_uses_actual_descriptors": True,
        "scope": "original fixed_system_resolution and PinnedSystemProgram::verify_resolution only"}
    if result.returncode == 0:
        assert (source / "Cargo.lock").read_bytes() == lock
        assert (directory / "profile.rs").read_bytes() == original_with_bridge
        assert all((runtime / name).read_bytes() == raw for name, raw in inputs.items())
        executable = output / "original-oracle"
        executable.write_bytes((target / "debug/hia-pool-profile-original-oracle").read_bytes())
        executable.chmod(0o500)
        report["executable"] = {"path": str(executable), **pin(executable.read_bytes())}
    (output / "BUILD.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))
    if result.returncode:
        raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
