#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build a non-test MCP binary from a pinned, isolated source closure."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import resource
import signal
import subprocess
import time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def verify(root, manifest):
    for group, prefix in (("source_files", "source"), ("evidence_files", "evidence")):
        for item in manifest[group]:
            p = root / prefix / item["path"]
            if p.stat().st_size != item["bytes"] or sha(p) != item["sha256"]:
                raise ValueError("pinned input changed: " + item["path"])


def observed_disk_bytes(root):
    total = 0
    for p in root.rglob("*"):
        try:
            if p.is_file():
                total += p.stat().st_size
        except FileNotFoundError:
            # Compiler temporary files may disappear during observation.
            continue
    return total


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--cargo-home", type=Path, required=True)
    ap.add_argument("--toolchain", type=Path, required=True)
    a = ap.parse_args()
    os.umask(0o077)
    manifest = json.loads((a.root / "INPUT_MANIFEST.json").read_text())
    verify(a.root, manifest)
    assert not (a.root / "BUILD_RESULT.json").exists()
    target = a.root / "target"
    target.mkdir(mode=0o700, exist_ok=False)
    memory_limit = 10 * 1024**3
    cgroup_name = next(x[3:] for x in Path("/proc/self/cgroup").read_text().splitlines() if x.startswith("0::"))
    cgroup = Path("/sys/fs/cgroup") / cgroup_name.lstrip("/")
    limits = {name: (cgroup / name).read_text().strip() for name in ("memory.max", "cpu.max")}
    assert limits["memory.max"] == str(memory_limit)
    quota, period = limits["cpu.max"].split()
    assert quota != "max" and 0 < int(quota) <= 2 * int(period)
    env = os.environ.copy()
    env.update({
        "PATH": str(a.toolchain) + os.pathsep + env.get("PATH", ""),
        "CARGO_HOME": str(a.cargo_home), "CARGO_TARGET_DIR": str(target),
        "RUSTC": str(a.toolchain / "rustc"), "RUSTDOC": str(a.toolchain / "rustdoc"),
        "CARGO_BUILD_JOBS": "2", "CARGO_NET_OFFLINE": "true", "CARGO_INCREMENTAL": "0",
        "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_PROFILE_DEV_OPT_LEVEL": "0",
        "CARGO_PROFILE_DEV_CODEGEN_UNITS": "16", "RUSTC_WRAPPER": "",
        "RUSTC_WORKSPACE_WRAPPER": "", "HEPTA_HIA_BUILD_CONTRACT_PROFILE": "default",
    })
    cargo = str(a.toolchain / "cargo")
    commands = [
        [cargo, "fmt", "--all", "--", "--check"],
        [cargo, "build", "--offline", "--locked", "--all-features", "--bin", "hepta-runtime"],
    ]
    save(a.root / "BUILD_PROTOCOL.json", {
        "schema": "hepta.weight.complete-subject-build-protocol.v1",
        "source_commit": manifest["commit"], "source_tree": manifest["tree"],
        "input_manifest_sha256": sha(a.root / "INPUT_MANIFEST.json"),
        "driver_sha256": sha(Path(__file__)), "commands": commands,
        "memory_max_bytes": memory_limit, "cpu_quota_percent": 200,
        "wall_max_seconds": 1200, "disk_max_bytes": 8 * 1024**3,
        "observed_cgroup_limits": limits, "new_model_calls": 0,
        "non_test_binary": True, "release_build": False,
        "build_env": {k: env[k] for k in sorted(env) if k.startswith(("CARGO_", "RUSTC", "RUSTDOC", "HEPTA_HIA_"))},
    })
    started = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    steps = []
    for name, command in zip(("format", "build"), commands):
        log = a.root / (name + ".private.log")
        boundary = None
        with log.open("xb") as stream:
            proc = subprocess.Popen(command, cwd=a.root / "source", env=env,
                                    stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
            while proc.poll() is None:
                if time.monotonic() - started > 1200:
                    boundary = "wall_limit"
                used = observed_disk_bytes(target)
                if used > 8 * 1024**3:
                    boundary = "disk_limit"
                if boundary:
                    os.killpg(proc.pid, signal.SIGTERM)
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        os.killpg(proc.pid, signal.SIGKILL)
                    break
                time.sleep(1)
            code = proc.wait()
        steps.append({"step": name, "exit_code": code, "boundary": boundary,
                      "log_bytes": log.stat().st_size, "log_sha256": sha(log)})
        print(json.dumps(steps[-1]), flush=True)
        if boundary:
            break
    verify(a.root, manifest)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    binary = target / "debug/hepta-runtime"
    built = len(steps) == 2 and steps[1]["exit_code"] == 0 and binary.is_file()
    result = {
        "schema": "hepta.weight.complete-subject-build-result.v1",
        "source_commit": manifest["commit"], "steps": steps,
        "built": built, "format_passed": steps[0]["exit_code"] == 0,
        "binary_sha256": sha(binary) if built else None,
        "binary_bytes": binary.stat().st_size if built else None,
        "wall_seconds": time.monotonic() - started,
        "child_cpu_seconds": after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
        "child_peak_rss_kib": after.ru_maxrss,
        "source_and_private_inputs_unchanged": True,
        "non_test_binary": True, "release_build": False,
        "new_model_calls": 0, "new_training_calls": 0,
    }
    save(a.root / "BUILD_RESULT.json", result)
    print(json.dumps(result, sort_keys=True), flush=True)
    raise SystemExit(0 if built and result["format_passed"] else 1)


if __name__ == "__main__":
    main()
