"""Bounded continuation of the same isolated v2 Rust source and private cache.

Preflight refuses active owned compiler descendants or held cache/target locks.
Only the hepta-runtime package changes codegen partitioning; no source, lock,
dependency version, checkpoint or evaluation protocol is modified.
"""
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import time


ROOT = Path("/tmp/hepta-wsp77-hia-f32-20261217-v1")
SOURCE_FREEZE_SHA = "34954f60e492c8ca3bbaeb1500a3f8280adc0f1f9017758b15a0ec3e3c784b44"
LOCK_SHA = "1509860cac0e7f26e6a845edfec1c87ae3bd92380ecaa357457e5263e861d631"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())


def owned_compilers():
    result = []
    for directory in Path("/proc").iterdir():
        if not directory.name.isdigit() or int(directory.name) == os.getpid():
            continue
        try:
            args = (directory / "cmdline").read_bytes().split(b"\0")
            if not args or not args[0] or Path(os.fsdecode(args[0])).name not in {"cargo", "rustc"}:
                continue
            if str(ROOT).encode() not in b" ".join(args):
                continue
            status = {}
            for line in (directory / "status").read_text().splitlines():
                key, _, value = line.partition(":")
                if key in {"Name", "State", "PPid", "VmRSS", "VmSwap", "Threads"}:
                    status[key] = value.strip()
            result.append({"pid": int(directory.name), "executable": os.fsdecode(args[0]),
                           "process_stat": (directory / "stat").read_text(), "status": status})
        except (OSError, ProcessLookupError):
            continue
    return result


def run_group(command, *, source, environment, label, output, timeout):
    started = time.monotonic()
    with (output / (label + ".stdout")).open("xb") as stdout, (output / (label + ".stderr")).open("xb") as stderr:
        process = subprocess.Popen(command, cwd=source, env=environment, stdout=stdout,
                                   stderr=stderr, start_new_session=True)
        timed_out = False
        signals = []
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            # This process created the isolated session/group; no other task's
            # process group is selected by a command-name or global PID search.
            for selected, grace in ((signal.SIGTERM, 3), (signal.SIGKILL, 5)):
                try:
                    os.killpg(process.pid, selected)
                    signals.append(int(selected))
                except ProcessLookupError:
                    break
                try:
                    process.wait(timeout=grace)
                except subprocess.TimeoutExpired:
                    continue
            process.wait(timeout=5)
    return {"command": command, "label": label, "exit_code": process.returncode,
            "timed_out": timed_out, "wall_seconds": time.monotonic() - started,
            "owned_process_group": process.pid, "cleanup_signals": signals}


def main():
    os.umask(0o077)
    stage = ROOT / "owner-build-v3"
    stage.mkdir(mode=0o700, exist_ok=False)
    source = ROOT / "owner-build-v2/runtime"
    old = ROOT / "owner-build-v1"
    before = owned_compilers()
    memory = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        name, _, rest = line.partition(":")
        if rest.strip():
            memory[name] = int(rest.split()[0])
    available_cpus = sorted(os.sched_getaffinity(0))
    locks = []
    for path in (old / "target/debug/.cargo-lock", old / "cargo-home/.package-cache"):
        row = {"path": str(path), "present": path.exists()}
        if path.exists():
            fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    row["available"] = True
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except BlockingIOError:
                    row["available"] = False
            finally:
                os.close(fd)
        else:
            row["available"] = True
        locks.append(row)
    preflight = {"schema": "hepta.hia.f32.owner-build-preflight.v3",
                 "observed_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                 "owned_compilers": before, "locks": locks, "memory_kib": memory,
                 "available_cpus": available_cpus, "load_average": list(os.getloadavg()),
                 "tmp_free_bytes": shutil.disk_usage(ROOT).free,
                 "script_sha256": sha(Path(__file__).read_bytes()),
                 "maximum_cpus": 2, "maximum_address_space_bytes": 10 << 30,
                 "expected_cgroup_memory_max_bytes": 12 << 30,
                 "shared_build_test_wall_budget_seconds": 900,
                 "outer_wall_budget_seconds": 1020,
                 "codegen_units_for_hepta_runtime_only": 16,
                 "dependency_codegen_units_unchanged": 1}
    preflight["admitted"] = (not before and all(row["available"] for row in locks)
                             and len(available_cpus) >= 2
                             and memory["MemAvailable"] >= 14 * 1024 * 1024
                             and preflight["tmp_free_bytes"] >= 2 << 30
                             and preflight["load_average"][0] < len(available_cpus))
    write(stage / "PREFLIGHT.json", preflight)
    if not preflight["admitted"]:
        print(json.dumps({"state": "preflight_refused_no_compiler_started", "preflight": preflight}, sort_keys=True))
        return 2
    freeze_bytes = (ROOT / "owner-build-v2/FORMATTED_SOURCE_FREEZE.json").read_bytes()
    assert sha(freeze_bytes) == SOURCE_FREEZE_SHA
    freeze = json.loads(freeze_bytes)
    for row in freeze["all_source_files"]:
        raw = (source / row["path"]).read_bytes()
        assert len(raw) == row["bytes"] and sha(raw) == row["sha256"], row["path"]
    assert sha((source / "Cargo.lock").read_bytes()) == LOCK_SHA
    os.sched_setaffinity(0, set(available_cpus[-2:]))
    resource.setrlimit(resource.RLIMIT_AS, (10 << 30, 10 << 30))
    tools = Path("/home/qian-qi/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin")
    environment = os.environ.copy()
    environment.pop("RUSTFLAGS", None)
    environment.update(CARGO_HOME=str(old / "cargo-home"), CARGO_TARGET_DIR=str(old / "target"),
                       CARGO_BUILD_JOBS="1", CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0",
                       CARGO_PROFILE_DEV_CODEGEN_UNITS="1", PATH=str(tools) + ":/usr/bin:/bin",
                       RUSTC=str(tools / "rustc"))
    cargo = [str(tools / "cargo"), "--config", "profile.dev.package.hepta-runtime.codegen-units=16",
             "--config", "profile.test.package.hepta-runtime.codegen-units=16"]
    commands = [
        ("cargo-build", cargo + ["build", "--offline", "--locked", "--no-default-features",
                                  "--example", "weight_cohort_hia_owner"]),
        ("cargo-seal-test", cargo + ["test", "--offline", "--locked", "--no-default-features", "--lib",
                                      "hia_seal_status_failure_and_incomplete_seals_are_rejected",
                                      "--", "--test-threads=1"])]
    write(stage / "BUILD_PROTOCOL_FROZEN.json", {
        "schema": "hepta.hia.f32.owner-build-protocol.v3", "preflight_sha256": sha((stage / "PREFLIGHT.json").read_bytes()),
        "same_formatted_v2_source_freeze_sha256": SOURCE_FREEZE_SHA,
        "commands": commands, "cpu_affinity": sorted(os.sched_getaffinity(0)),
        "address_space_bytes": 10 << 30, "shared_wall_seconds": 900,
        "source_or_lock_changed": False, "original_kernel_qualification_repeated": False,
        "scientific_or_owner_model_calls_planned": 0})
    began = time.monotonic()
    runs = []
    for label, command in commands:
        remaining = 900 - (time.monotonic() - began)
        if remaining <= 0:
            runs.append({"label": label, "not_started_budget_exhausted": True})
            break
        row = run_group(command, source=source, environment=environment, label=label,
                        output=stage, timeout=remaining)
        runs.append(row)
        if row["timed_out"] or row["exit_code"] != 0:
            break
    changed = [row["path"] for row in freeze["all_source_files"]
               if sha((source / row["path"]).read_bytes()) != row["sha256"]]
    result = {"schema": "hepta.hia.f32.owner-build-result.v3", "runs": runs,
              "source_freeze_sha256": SOURCE_FREEZE_SHA, "source_changed_paths": changed,
              "cargo_lock_sha256": sha((source / "Cargo.lock").read_bytes()),
              "remaining_owned_compilers": owned_compilers(), "wall_seconds": time.monotonic() - began,
              "protocol_sha256": sha((stage / "BUILD_PROTOCOL_FROZEN.json").read_bytes()),
              "full_dev_gates_run": False, "native_kernel_calls": 0, "production_changed": False}
    result["passed"] = (len(runs) == 2 and all(row.get("exit_code") == 0 and not row.get("timed_out") for row in runs)
                        and not changed and not result["remaining_owned_compilers"]
                        and result["cargo_lock_sha256"] == LOCK_SHA)
    binary = old / "target/debug/examples/weight_cohort_hia_owner"
    if binary.is_file() and runs and runs[0].get("exit_code") == 0:
        retained = stage / "weight_cohort_hia_owner-v3"
        shutil.copy2(binary, retained)
        result["binary"] = {"path": str(retained), "bytes": retained.stat().st_size,
                            "sha256": sha(retained.read_bytes())}
    write(stage / "OWNER_BUILD.json", result)
    durable = Path("/home/qian-qi/.local/state/hepta-research/wsp77-hia-f32-native-20261217-v1")
    write(durable / "OWNER_BUILD_V3.json", result)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
