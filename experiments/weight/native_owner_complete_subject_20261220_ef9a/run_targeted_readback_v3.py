"""Bound one real archived-owner test in an isolated fixed source checkout."""
import argparse, hashlib, json, os, resource, signal, subprocess, time
from pathlib import Path

BASE = "b87cddaffb3afe1d7c9d854a77f9d74af7e6a0d8"
TEST = "actual_archived_owner_complete_projection_readback_ef9a"
MAX_SECONDS = 480
MAX_DISK = 4 * 1024**3
CODE_PATHS = [
    "src/mcp/weight_artifact_cohort.rs",
    "src/mcp/weight_artifact_evaluation.rs",
    "src/mcp/weight_artifact_evaluation_tests.rs",
    "src/mcp/weight_artifact.rs",
    "src/mcp/weight_tensor.rs",
    "src/mcp/rea_model.rs",
    "src/mcp/rea_model_parser.rs",
    "src/mcp/rea_model_worker.rs",
    "src/mcp/rea_files.rs",
    "src/mcp/rea_evidence.rs",
    "src/mcp/weight_config.rs",
    "Cargo.toml", "Cargo.lock",
]
def sha(data):
    return hashlib.sha256(data).hexdigest()
def save(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    pending = path.with_suffix(path.suffix + ".pending")
    pending.write_bytes(raw)
    os.replace(pending, path)
def read_pins(evidence, pinfile):
    raw = pinfile.read_bytes()
    assert sha(raw) == "2b5329d2fd7a5b3f3e792e887c8518106fbc8139749a88d738a6b75a32d9be98"
    pins = json.loads(raw)
    assert len(pins) == 12
    for p in pins:
        data = (evidence / p["name"]).read_bytes()
        assert len(data) == p["bytes"] and sha(data) == p["sha256"]
    return pins
def disk_bytes(paths):
    result = subprocess.run(
        ["du", "-sb", "--"] + [str(p) for p in paths],
        capture_output=True, text=True, timeout=15,
    )
    if result.returncode:
        raise RuntimeError("isolated disk accounting failed")
    return sum(int(line.split()[0]) for line in result.stdout.splitlines())
def stop(proc):
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=5)
def main():
    ap = argparse.ArgumentParser()
    for name in ("checkout", "evidence", "input-pins", "target", "output", "private-logs"):
        ap.add_argument("--" + name, type=Path, required=True)
    ap.add_argument("--attempt", type=int, default=1)
    ap.add_argument("--memory-max-bytes", type=int, default=2147483648)
    a = ap.parse_args()
    assert a.attempt > 0
    assert a.memory_max_bytes in (2147483648, 4294967296, 8589934592)
    memory_lines = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    prelaunch_mem_available_bytes = int(memory_lines["MemAvailable"].split()[0]) * 1024
    assert prelaunch_mem_available_bytes >= 2 * a.memory_max_bytes, "insufficient host headroom for this bounded build"
    unified = [line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines() if line.startswith("0::")]
    assert len(unified) == 1, "an external cgroup-v2 resource scope is required"
    cgroup = Path("/sys/fs/cgroup") / unified[0].lstrip("/")
    observed_memory_max = (cgroup / "memory.max").read_text().strip()
    observed_cpu_max = (cgroup / "cpu.max").read_text().strip()
    quota, period = observed_cpu_max.split()
    assert observed_memory_max == str(a.memory_max_bytes), "outer memory limit differs from declared limit"
    assert quota != "max" and 0 < int(quota) <= int(period), "outer CPU limit exceeds one CPU"
    a.output.mkdir(parents=True, exist_ok=True, mode=0o700)
    a.private_logs.mkdir(parents=True, exist_ok=True, mode=0o700)
    a.target.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = a.target / "isolated_tmp"
    temporary.mkdir(mode=0o700, exist_ok=True)
    git_env = os.environ.copy()
    git_env["GIT_OPTIONAL_LOCKS"] = "0"
    def git(*args):
        return subprocess.check_output(
            ["git", *args], cwd=a.checkout, env=git_env, text=True, timeout=15,
        ).strip()
    assert git("rev-parse", "HEAD") == BASE
    pins = read_pins(a.evidence, a.input_pins)
    code = []
    for name in CODE_PATHS:
        raw = (a.checkout / name).read_bytes()
        old = subprocess.run(
            ["git", "rev-parse", "--verify", BASE + ":" + name],
            cwd=a.checkout, env=git_env, capture_output=True, text=True, timeout=15,
        )
        code.append({"path": name, "bytes": len(raw), "sha256": sha(raw),
                     "git_blob": git("hash-object", name),
                     "baseline_git_blob": old.stdout.strip() if old.returncode == 0 else None})
    assert sha((a.checkout / "Cargo.lock").read_bytes()) == "1509860cac0e7f26e6a845edfec1c87ae3bd92380ecaa357457e5263e861d631"
    save(a.output / ("SOURCE_CLOSURE_ATTEMPT_%d.json" % a.attempt), {
        "schema": "hepta.native-owner-source-closure.v1", "baseline_commit": BASE,
        "files": code, "original_owner_identity_rewritten": False,
        "source_identity_is_separate_from_historical_owner_identity": True,
        "historical_inflight_journal_replay_tested": False,
    })
    result_path = a.output / ("RESULT_ATTEMPT_%d.json" % a.attempt)
    assert not result_path.exists(), "do not replay a completed targeted test"
    log_path = a.private_logs / ("NATIVE_OWNER_ATTEMPT_%d.log" % a.attempt)
    assert not log_path.exists(), "reconcile the existing attempt instead of repeating"
    env = os.environ.copy()
    env.update({
        "CARGO_TARGET_DIR": str(a.target), "CARGO_BUILD_JOBS": "1",
        "CARGO_NET_OFFLINE": "true", "CARGO_INCREMENTAL": "0",
        "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_PROFILE_TEST_DEBUG": "0",
        "CARGO_PROFILE_DEV_OPT_LEVEL": "0", "CARGO_PROFILE_TEST_OPT_LEVEL": "0",
        "RUSTC_WRAPPER": "", "RUSTC_WORKSPACE_WRAPPER": "",
        "HEPTA_OWNER_EVIDENCE_ROOT": str(a.evidence),
        "HEPTA_OWNER_READBACK_RECEIPT": str(result_path),
        "TMPDIR": str(temporary),
    })
    command = [
        str(Path.home() / ".cargo/bin/cargo"), "+1.95.0",
        "test", "--offline", "--locked", "--lib", "--no-default-features",
        TEST, "--", "--ignored", "--test-threads=1", "--nocapture",
    ]
    before_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic()
    used = disk_bytes([a.checkout, a.target])
    assert used < MAX_DISK
    peak = used
    boundary = None
    with log_path.open("xb") as log:
        proc = subprocess.Popen(
            command, cwd=a.checkout, env=env, stdout=log, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        last = 0.0
        while proc.poll() is None:
            elapsed = time.monotonic() - started
            if elapsed > MAX_SECONDS:
                boundary = "wall_time_limit"
                stop(proc)
                break
            if elapsed - last >= 3.0:
                try:
                    used = disk_bytes([a.checkout, a.target])
                    peak = max(peak, used)
                except Exception:
                    boundary = "disk_accounting_failure"
                    stop(proc)
                    break
                if used > MAX_DISK:
                    boundary = "disk_limit"
                    stop(proc)
                    break
                save(a.output / "STATUS.json", {
                    "phase": "single_target_build_or_test", "attempt": a.attempt,
                    "elapsed_seconds": elapsed, "isolated_disk_bytes": used,
                    "peak_isolated_disk_bytes": peak, "test_name": TEST,
                })
                last = elapsed
            time.sleep(0.2)
        rc = proc.wait()
    elapsed = time.monotonic() - started
    after_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
    raw_log = log_path.read_bytes()
    text = raw_log.decode(errors="replace")
    input_unchanged = True
    try:
        read_pins(a.evidence, a.input_pins)
    except Exception:
        input_unchanged = False
    source_unchanged = all(sha((a.checkout / x["path"]).read_bytes()) == x["sha256"] for x in code)
    receipt = json.loads(result_path.read_text()) if result_path.exists() else None
    passed = (
        rc == 0 and boundary is None and input_unchanged and source_unchanged
        and "1 passed; 0 failed; 0 ignored" in text
        and receipt is not None and receipt.get("passed") is True
        and receipt.get("actual_archived_artifacts") == 2
    )
    record = {
        "schema": "hepta.native-owner-targeted-build-attempt.v1",
        "attempt": a.attempt, "qualified": passed, "exit_code": rc,
        "boundary": boundary, "wall_seconds": elapsed,
        "child_cpu_seconds": (after_cpu.ru_utime + after_cpu.ru_stime
                              - before_cpu.ru_utime - before_cpu.ru_stime),
        "child_peak_rss_kib": after_cpu.ru_maxrss,
        "peak_isolated_disk_bytes": peak,
        "limits": {"cpu_quota_percent": 100, "memory_max_bytes": a.memory_max_bytes,
                   "disk_max_bytes": MAX_DISK, "wall_max_seconds": MAX_SECONDS},
        "baseline_commit": BASE, "compiler": "rustc 1.95.0",
        "observed_cgroup_memory_max": observed_memory_max,
        "observed_cgroup_cpu_max": observed_cpu_max,
        "resource_limits_read_back_from_current_cgroup": True,
        "prelaunch_mem_available_bytes": prelaunch_mem_available_bytes,
        "test_filter": TEST, "explicit_private_fixture_test_selected": True,
        "features": "no_default_features", "build_jobs": 1,
        "profile_debug_info": 0, "profile_opt_level": 0,
        "locked_offline_build": True, "rustc_wrappers_disabled": True,
        "model_forward_or_training_calls": 0,
        "new_patch_restore_or_hia_execution_calls": 0,
        "production_or_service_actions": 0,
        "original_private_inputs_unchanged": input_unchanged,
        "qualified_source_files_unchanged": source_unchanged,
        "log_sha256": sha(raw_log), "log_bytes": len(raw_log),
        "target_test_receipt_sha256": sha(result_path.read_bytes()) if result_path.exists() else None,
    }
    save(a.output / ("BUILD_ATTEMPT_%d.json" % a.attempt), record)
    save(a.output / "STATUS.json", {"phase": "complete", **record})
    print(json.dumps(record, sort_keys=True))
    raise SystemExit(0 if passed else 1)
if __name__ == "__main__":
    main()
