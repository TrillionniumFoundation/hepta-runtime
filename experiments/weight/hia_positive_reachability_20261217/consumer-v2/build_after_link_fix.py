#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build and test only the frozen consumer compilation closure; no models."""
import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import stat
import subprocess
import time
import traceback

ROOT = Path("/home/qian-qi/.local/state/hepta-research/wsp6016-native-reachability-consumer-20261218-v1")
CACHE = Path("/home/qian-qi/.local/state/hepta-research/wsp2a7-hia-f32-owner-20261217-v1")
OLD = Path("/home/qian-qi/.local/state/hepta-research/wsp2a7-native-mcp-hia-route-20261217-v1/build-v2/installed-mcp")
OLD_SHA = "8d5c471ab81d0336337e0ade23628a1b90f4dc5721a6b3d45210ba27ce149ae2"
TC = Path("/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin")
SELECTED = (
    "test(weight_reachability::tests::) | "
    "test(runtime::config::tests::support_installation_identity_is_optional_and_changes_the_runtime_policy) | "
    "test(runtime::config::tests::configured_cohort_hia_identity_changes_runtime_policy_without_changing_disabled_json) | "
    "test(runtime::config::tests::disabled_analysis_extensions_preserve_the_existing_runtime_policy_identity)"
)
OPTIONS = [
    "--config", "profile.dev.package.hepta-runtime.codegen-units=16",
    "--config", "profile.test.package.hepta-runtime.codegen-units=16",
    "--config", "profile.dev.package.hepta-runtime.opt-level=0",
    "--config", "profile.test.package.hepta-runtime.opt-level=0",
]
sha = lambda b: hashlib.sha256(b).hexdigest()
canon = lambda v: (json.dumps(v, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()

def put(path, value):
    raw = value if isinstance(value, bytes) else canon(value)
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())

def read(path, digest=None, size=None, *, cargo_output=False):
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode)
    # Cargo publishes target/debug binaries as hard links to target/debug/deps.
    # Only this build-owned output may have multiple links. Sources, protocols,
    # immutable installed copies, and the prior binary retain the single-link rule.
    assert before.st_nlink >= 1 if cargo_output else before.st_nlink == 1
    b = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink")
    assert tuple(getattr(before, k) for k in fields) == tuple(getattr(after, k) for k in fields)
    assert digest is None or sha(b) == digest, str(path)
    assert size is None or len(b) == size, str(path)
    return b

def verify_sources(manifest):
    for row in manifest["all_source_files"]:
        read(ROOT / "runtime" / row["path"], row["sha256"], row["bytes"])
    read(OLD, OLD_SHA)

def main():
    args = argparse.ArgumentParser()
    args.add_argument("--protocol-file", type=Path, required=True)
    args.add_argument("--protocol-sha256", required=True)
    parsed = args.parse_args()
    protocol = json.loads(read(parsed.protocol_file, parsed.protocol_sha256))
    assert protocol["schema"] == "hepta.weight.reach-consumer.build-protocol.v1"
    assert protocol["status"] == "FROZEN_FOR_EXECUTION"
    assert len(protocol["source_commit"]) == 40 and all(c in "0123456789abcdef" for c in protocol["source_commit"])
    read(Path(__file__), protocol["build_source_sha256"])
    raw = read(ROOT / "FORMATTED_SOURCE_MANIFEST.json", protocol["formatted_source_manifest_sha256"])
    manifest = json.loads(raw)
    verify_sources(manifest)
    os.umask(0o077)
    out = ROOT / "build-v2"
    out.mkdir(mode=0o700, exist_ok=False)
    result = {"passed": False, "steps": [], "source_commit": protocol["source_commit"],
              "formatted_source_manifest_sha256": sha(raw), "new_model_calls": 0,
              "new_HIA_calls": 0, "full_release_gates": False,
              "research_profile_overrides": True}
    started = time.monotonic()
    owned_group = None
    try:
        # GNU timeout owns this one explicit build process group. All children
        # inherit it; no compiler/test process starts a detached session here.
        parent = os.getppid()
        assert Path("/proc/" + str(parent) + "/exe").resolve() == Path("/usr/bin/timeout")
        assert os.getpgrp() == parent
        owned_group = parent
        result["outer_process_group"] = parent
        result["outer_parent_cmdline_hex"] = Path("/proc/" + str(parent) + "/cmdline").read_bytes().hex()
        lock = (CACHE / "mcp-main-build.lock").open("a+b")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        memory = {line.split(":")[0]: int(line.split()[1])
                  for line in Path("/proc/meminfo").read_text().splitlines()
                  if len(line.split()) >= 2}
        cpus = sorted(os.sched_getaffinity(0))
        free = os.statvfs(CACHE).f_bavail * os.statvfs(CACHE).f_frsize
        pre = {"available_memory_kib": memory["MemAvailable"], "free_disk_bytes": free,
               "available_cpu_affinity": cpus,
               "observed_utc": datetime.datetime.now(datetime.timezone.utc).isoformat()}
        pre["admitted"] = pre["available_memory_kib"] >= 14 * 1024 * 1024 and free >= 4 << 30 and len(cpus) >= 2
        put(out / "PREFLIGHT.json", pre)
        assert pre["admitted"], pre
        os.sched_setaffinity(0, set(cpus[-2:]))
        resource.setrlimit(resource.RLIMIT_AS, (10 << 30, 10 << 30))
        resource.setrlimit(resource.RLIMIT_CPU, (2700, 2700))
        env = os.environ.copy()
        for key in tuple(env):
            if key.startswith("CARGO_") or key.startswith("RUST"):
                env.pop(key, None)
        env.update(CARGO_HOME=str(CACHE / "cargo-home"), CARGO_TARGET_DIR=str(CACHE / "target"),
                   CARGO_BUILD_JOBS="2", CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0",
                   CARGO_PROFILE_TEST_DEBUG="0", CARGO_PROFILE_DEV_CODEGEN_UNITS="1",
                   CARGO_PROFILE_TEST_CODEGEN_UNITS="1", CARGO_TERM_COLOR="never",
                   PATH=str(TC) + ":/home/qian-qi/.cargo/bin:/usr/bin:/bin",
                   RUSTC=str(TC / "rustc"), PYTHONDONTWRITEBYTECODE="1")
        for label, command, token in [
            ("rustc", [str(TC / "rustc"), "--version", "--verbose"], b"release: 1.95.0"),
            ("nextest", [str(TC / "cargo"), "nextest", "--version"], b"0.9.137"),
        ]:
            cp = subprocess.run(command, env=env, capture_output=True, timeout=10)
            put(out / (label + "-version.stdout"), cp.stdout)
            put(out / (label + "-version.stderr"), cp.stderr)
            assert cp.returncode == 0 and token in cp.stdout
        commands = [
            ("format-check", [str(TC / "cargo"), "fmt", "--all", "--", "--check"], 90),
            ("main-all-features", [str(TC / "cargo")] + OPTIONS + [
                "build", "--offline", "--locked", "--all-features", "--bin", "hepta-runtime"], 900),
        ]
        for feature in ["--all-features", "--no-default-features"]:
            commands.append(("focused-" + feature[2:], [str(TC / "cargo"), "nextest", "run"] +
                             OPTIONS + ["--verbose", "--offline", "--locked", "--lib", feature,
                                        "--test-threads", "1", "--retries", "0", "--no-fail-fast",
                                        "-E", SELECTED], 900))
        assert commands == [(r["name"], r["argv"], r["wall_seconds"]) for r in protocol["steps"]]
        main_digest = None
        for name, command, deadline in commands:
            begin = time.monotonic()
            row = {"name": name, "argv": command, "wall_limit_seconds": deadline,
                   "exit_code": None, "timed_out": False}
            result["steps"].append(row)
            put(out / (name + ".start.json"), {"command": command, "source_commit": protocol["source_commit"],
                "cpu_affinity": sorted(os.sched_getaffinity(0)),
                "observed_utc": datetime.datetime.now(datetime.timezone.utc).isoformat()})
            print(json.dumps({"phase": "starting", "step": name}), flush=True)
            previous_umask = os.umask(0o022)
            try:
                with (out / (name + ".stdout")).open("xb") as stdout, (out / (name + ".stderr")).open("xb") as stderr:
                    child = subprocess.Popen(command, cwd=ROOT / "runtime", env=env,
                                             stdout=stdout, stderr=stderr)
                    assert os.getpgid(child.pid) == owned_group
                    try:
                        row["exit_code"] = child.wait(timeout=deadline)
                    except subprocess.TimeoutExpired:
                        row["timed_out"] = True
                        raise RuntimeError("bounded build step exceeded its deadline: " + name)
            finally:
                os.umask(previous_umask)
                row["wall_seconds"] = time.monotonic() - begin
            put(out / (name + ".result.json"), row)
            assert row["exit_code"] == 0, row
            if name == "main-all-features":
                main = read(CACHE / "target/debug/hepta-runtime", cargo_output=True)
                main_digest = sha(main)
                put(out / "installed-mcp", main)
                (out / "installed-mcp").chmod(0o500)
                read(out / "installed-mcp", main_digest, len(main))
                result["binary"] = {"path": str(out / "installed-mcp"), "sha256": main_digest,
                                    "bytes": len(main), "mode": "0500",
                                    "cargo_output_link_count": (CACHE / "target/debug/hepta-runtime").lstat().st_nlink,
                                    "installed_copy_link_count": (out / "installed-mcp").lstat().st_nlink}
        verify_sources(manifest)
        assert main_digest == sha(read(out / "installed-mcp"))
        assert main_digest == sha(read(CACHE / "target/debug/hepta-runtime", cargo_output=True))
        result.update(passed=True, all_source_files_verified=len(manifest["all_source_files"]),
                      test_scope="7 consumer boundary tests plus 1 new and 2 retained config identity tests per feature mode",
                      no_extra_quality_or_policy_tests=True, old_installed_binary_unchanged=True)
    except BaseException as error:
        result.update(error=repr(error), traceback=traceback.format_exc())
    finally:
        result["wall_seconds"] = time.monotonic() - started
        put(out / "BUILD_RESULT.json", result)
        print(json.dumps(result, sort_keys=True), flush=True)
    if not result["passed"] and owned_group is not None:
        # Preserve the failed record first, then terminate only our timeout-owned
        # group, including any remaining compiler/test descendants. This is FAIL.
        os.killpg(owned_group, signal.SIGTERM)
        time.sleep(1)
    return 0 if result["passed"] else 3

if __name__ == "__main__":
    raise SystemExit(main())
