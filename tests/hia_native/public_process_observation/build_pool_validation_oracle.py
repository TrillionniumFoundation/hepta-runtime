#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run complete original worker and profile tests without modifying their bodies."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import time

HERE = Path(__file__).resolve().parent
AUTHORITY = {
    "ssh_observation_profile.rs": "5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82",
    "config.rs": "229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc",
    "ssh_observation_validation.rs": "a03afdff594755032acf748f8f0cff433086969865fcfc72ac8d1e06abc31c55",
    "ssh_observation_activity.rs": "1c3b835852bdff2917d60fdf91ed7273a56dbc20b854d5272586f1e7f45f3adf",
    "ssh_observation_validation_tests.rs": "e12224d8d51afbb6db2e51494c7f3dcb6c965723ad081977b143eb379adfd7f7",
    "ssh_observation_profile_tests.rs": "abd947e3d0613942fe5f486f2dcd4994f45b340261fbf446609a75fe1ef3f1f0",
}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def command(argv, cwd, env, stem):
    started = time.monotonic_ns()
    with stem.with_suffix(".stdout").open("xb") as out, stem.with_suffix(".stderr").open("xb") as err:
        result = subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=out, stderr=err, check=False)
    row = {"argv": list(map(str, argv)), "cwd": str(cwd), "exit_code": result.returncode,
           "elapsed_ns": time.monotonic_ns() - started,
           "stdout": pin(stem.with_suffix(".stdout").read_bytes()),
           "stderr": pin(stem.with_suffix(".stderr").read_bytes())}
    write_json(stem.with_suffix(".json"), row)
    assert result.returncode == 0, "Original command failed: " + str(stem)
    return row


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
    original = {name: (runtime / "src/mcp/runtime" / name).read_bytes() for name in AUTHORITY}
    assert all(pin(raw)["sha256"] == AUTHORITY[name] for name, raw in original.items())
    helper_path = HERE / "build_pool_profile_oracle.py"
    spec = importlib.util.spec_from_file_location("original_pool_profile_builder", helper_path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    source = output / "crate"
    directory = source / "src/mcp/runtime"
    directory.mkdir(mode=0o700, parents=True)
    mapping = {"ssh_observation_profile.rs": "profile.rs",
               "ssh_observation_validation.rs": "validation.rs",
               "ssh_observation_activity.rs": "activity.rs",
               "ssh_observation_validation_tests.rs": "ssh_observation_validation_tests.rs",
               "ssh_observation_profile_tests.rs": "ssh_observation_profile_tests.rs"}
    for name, target in mapping.items():
        (directory / target).write_bytes(original[name])
    valid_name = helper.function_bytes(original["config.rs"])
    lib = (helper.MAIN_BEFORE.encode() + valid_name
           + b"\n        }\n        pub mod activity;\n        pub mod validation;\n        pub mod profile;\n    }\n}\n")
    (source / "src/lib.rs").write_bytes(lib)
    fixtures = {name: (HERE / ("pool_validation_original_" + name)).read_bytes()
                for name in ("Cargo.toml", "Cargo.lock")}
    for name, raw in fixtures.items():
        (source / name).write_bytes(raw)
    rustc, cargo = toolchain / "bin/rustc", toolchain / "bin/cargo"
    version = subprocess.check_output([str(rustc), "-vV"], text=True)
    assert version.startswith("rustc 1.95.0 ")
    target = args.target_dir.absolute() if args.target_dir else output / "target"
    env = dict(os.environ, RUSTC=str(rustc), RUSTUP_TOOLCHAIN="1.95.0", CARGO_TARGET_DIR=str(target))
    env.pop("RUSTC_WRAPPER", None)
    env.pop("RUSTC_WORKSPACE_WRAPPER", None)
    compile_row = command([str(cargo), "test", "--locked", "--offline", "--no-run", "--message-format=json",
                           "--manifest-path", str(source / "Cargo.toml")], source, env, output / "compile")
    artifacts = [json.loads(line) for line in (output / "compile.stdout").read_text().splitlines()]
    executables = [row["executable"] for row in artifacts
                   if row.get("reason") == "compiler-artifact" and row.get("profile", {}).get("test") and row.get("executable")]
    assert len(executables) == 1
    executable = output / "original-tests"
    executable.write_bytes(Path(executables[0]).read_bytes())
    executable.chmod(0o500)
    listing = command([str(executable), "--list"], source, env, output / "list")
    actual_ids = [line.removesuffix(": test") for line in (output / "list.stdout").read_text().splitlines()
                  if line.endswith(": test")]
    expected_ids = []
    for module in ("profile", "validation"):
        raw = original["ssh_observation_" + module + "_tests.rs"].decode()
        names = re.findall(r"#\[(?:tokio::)?test[^\]]*\]\s*(?:async\s+)?fn\s+(\w+)\(", raw)
        expected_ids.extend("mcp::runtime::" + module + "::tests::" + name for name in names)
    assert sorted(actual_ids) == sorted(expected_ids) and len(set(actual_ids)) == len(actual_ids)
    tests = command([str(executable)], source, env, output / "tests")
    assert all((directory / mapping[name]).read_bytes() == raw for name, raw in original.items() if name in mapping)
    assert all((runtime / "src/mcp/runtime" / name).read_bytes() == raw for name, raw in original.items())
    assert all((source / name).read_bytes() == raw for name, raw in fixtures.items())
    report = {"schema": "hepta.runtime.pool-validation-original-tests.v1", "status": "PASS",
              "scope": "unchanged original worker/activity/profile tests; reference authority only",
              "public_route_qualified": False, "original_methods_unchanged": True,
              "test_ids": actual_ids, "test_count": len(actual_ids),
              "source_inputs": {name: pin(raw) for name, raw in original.items()},
              "fixture_inputs": {name: pin(raw) for name, raw in fixtures.items()},
              "harness": pin(lib), "complete_original_valid_name": pin(valid_name),
              "configuration_stub_always_refuses": True,
              "compile": compile_row, "listing": listing, "tests": tests,
              "executable": {"path": str(executable), **pin(executable.read_bytes())},
              "rustc": {"path": str(rustc), "version": version, **pin(rustc.read_bytes())}}
    write_json(output / "REPORT.json", report)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
