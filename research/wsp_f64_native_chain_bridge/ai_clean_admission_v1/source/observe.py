# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One bounded read-only admission observation; writes only new task receipts."""
import datetime
import hashlib
import json
import os
import resource
import signal
import stat
import sys
import time
from pathlib import Path

CONFIG = json.loads("{\"schema\":\"wsp-f64-ai-clean-admission-config.v1\",\"task_root\":\"/home/qq/wsp_f64_native_chain_ai_clean_admission_20261215_5177_v1\",\"next_task_root\":\"/home/qq/wsp_f64_native_chain_bridge_20261215_5177_ai_clean_v6\",\"python\":{\"path\":\"/usr/bin/python3.14\",\"bytes\":7477160,\"sha256\":\"52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41\"},\"tools\":{\"cargo\":{\"path\":\"/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo\",\"bytes\":42185192,\"sha256\":\"841072d1d92f9e841d9ba5b0814182a0adf064acf4527cd120967b7bc49dcb66\"},\"cargo-clippy\":{\"path\":\"/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo-clippy\",\"bytes\":1263912,\"sha256\":\"b71b1263063707608daa1e9b231ad9d87507c11d6aa178ede2b01d8372d5effb\"},\"clippy-driver\":{\"path\":\"/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/clippy-driver\",\"bytes\":20339280,\"sha256\":\"81bd985ee50d78e9d8c5810f6ca836614d1bf95e0e8142f1ec5f42eb250ed729\"},\"rustc\":{\"path\":\"/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc\",\"bytes\":644784,\"sha256\":\"bff349e72704ff70bc08a234a3847338e797065bbedde5e556808bc87b7bf7c6\"},\"cargo-fmt\":{\"path\":\"/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo-fmt\",\"bytes\":3715584,\"sha256\":\"cd554fed0211e007995a6a540a7fd67bf22354986ae64960c752bb943d8e1184\"},\"rustfmt\":{\"path\":\"/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustfmt\",\"bytes\":5295560,\"sha256\":\"56b31ad3ec8fe0277a2884a189e243b8f04e9b48e5fd22e547c1516c5f8fd34c\"}},\"previous_matching_versions\":{\"runtime_commit\":\"ef3330f3f043c34fc78c4f4517ec9272ce4361a1\",\"result_sha256\":\"12a9de19055d3161a55f618ea32268a42f9a4f843a5adf75ec15f7da6ff53e2b\",\"rustc_release\":\"1.95.0\",\"rustc_commit\":\"59807616e1fa2540724bfbac14d7976d7e4a3860\"},\"roles\":{\"archive\":{\"path\":\"/home/qq/wsp_f64_native_chain_source_export_20261215_5177_v1/SOURCE.original.zip\",\"bytes\":130591844,\"sha256\":\"46e8e46e18953cab94a87e361b74945bf3fce709f13917425f24517be90c094d\"},\"export_result\":{\"path\":\"/home/qq/wsp_f64_native_chain_source_export_20261215_5177_v1/RESULTS.json\",\"bytes\":1361,\"sha256\":\"9b70225436e1e09c6eec3498c950d1e8be338addfae9fe68f580f370d612c4b6\"},\"export_complete\":{\"path\":\"/home/qq/wsp_f64_native_chain_source_export_20261215_5177_v1/COMPLETE.json\",\"bytes\":424,\"sha256\":\"fe11926c12bdc8feab346d84576e53c5c2ca345fc919e213eecdbafe496e8e19\"},\"snapshot\":{\"bytes\":2093063,\"path\":\"/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v4/SOURCE_SNAPSHOT.json\",\"sha256\":\"edb65b6dc4fd4adba66abb5d89ed5606fe7eaa0265913afd8dbb13bd5b5241c5\"}},\"old_workspace\":\"/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v4/workspace\",\"old_cache_deps\":\"/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v4/qualification_attempt_v1/target/debug/deps\",\"proposed_resources\":{\"free_memory_min\":8589934592,\"free_disk_min\":17179869184,\"cpu\":0,\"source_files\":11041,\"source_bytes\":250185556,\"source_snapshot\":{\"bytes\":2093063,\"sha256\":\"a4f56fe07c8cee3cbed2348eb7e5684648b7e330fbd6ce6e05198f98e6ff79d6\"},\"old_cache_required\":false,\"compiler_execution\":0},\"observed_history\":{\"Mac_stage\":\"ACTUAL_PASS\",\"Mac_qualification\":{\"job\":\"1a27f7baa50-10ced-218e3\",\"result\":{\"bytes\":14426,\"sha256\":\"a48734b4c55cb9f2438fc10d65e50b513a07efc11bb3162f7560f28773d03add\"},\"complete\":{\"bytes\":354,\"sha256\":\"ec000d6c38819cbcb8bd86d04c870e02413c71693735162655ff3cf03049c71d\"},\"status\":\"FAILED_MEMORY_ADMISSION_BEFORE_RUST\",\"failure\":\"MAC_MEMORY_ADMISSION_8GIB_RECLAIMABLE_ESTIMATE\",\"Rust_builds\":0,\"tests\":0,\"native\":0,\"model\":0},\"AI_v5r2\":\"ACTUAL_FAILED_OLD_TARGET_DEBUG_DEPS_ABSENT; not compiler/source failure\"},\"limits\":{\"work_wall\":45,\"receipt_wall\":10,\"H_wall\":65,\"CPU_soft\":15,\"CPU_hard\":25,\"AS\":268435456,\"FSIZE\":1048576,\"output_cap\":524288,\"read_chunk\":1048576}}")
ROOT = Path(CONFIG["task_root"])

def need(value, reason):
    if not value:
        raise ValueError(reason)

def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode()

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def signature(value):
    return tuple(str(x) for x in (value.st_dev, value.st_ino, value.st_mode,
        value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns,
        value.st_uid, value.st_gid))

def metadata(value):
    return {"device": str(value.st_dev), "inode": str(value.st_ino),
        "mode": stat.S_IMODE(value.st_mode), "link_count": value.st_nlink,
        "bytes": value.st_size, "mtime_ns": str(value.st_mtime_ns),
        "ctime_ns": str(value.st_ctime_ns), "uid": value.st_uid,
        "gid": value.st_gid}

def small_read(path, cap):
    with open(path, "rb") as stream:
        raw = stream.read(cap + 1)
    need(len(raw) <= cap, "SMALL_READ_CAP")
    return raw

def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)

def save(name, value):
    raw = canonical(value)
    need(len(raw) <= CONFIG["limits"]["output_cap"], "RECEIPT_CAP")
    path = ROOT / name
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(descriptor, view)
            need(count > 0, "RECEIPT_WRITE")
            view = view[count:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    sync_directory(ROOT)
    need(small_read(path, CONFIG["limits"]["output_cap"]) == raw, "RECEIPT_READBACK")
    return {"path": str(path), **pin(raw)}

def observe_directory(path):
    path = Path(path)
    try:
        value = os.lstat(path)
    except FileNotFoundError:
        return {"path": str(path), "state": "ABSENT_AT_OBSERVATION"}
    return {"path": str(path), "state": "PRESENT",
        "regular_directory": stat.S_ISDIR(value.st_mode),
        "symlink": stat.S_ISLNK(value.st_mode), **metadata(value)}

def observe_file(role):
    path = Path(role["path"])
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return {"path": str(path), "state": "ABSENT_AT_OBSERVATION",
                "expected": role, "matches": False}
    result = {"path": str(path), "state": "PRESENT", "expected": role, **metadata(before)}
    if not stat.S_ISREG(before.st_mode) or path.resolve(strict=True) != path:
        result.update(matches=False, reason="EXACT_REAL_REGULAR_PATH_REQUIRED")
        return result
    if before.st_size != role["bytes"]:
        result.update(matches=False, reason="SIZE_MISMATCH")
        return result
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    digest = hashlib.sha256()
    count = 0
    try:
        need(signature(os.fstat(descriptor)) == signature(before), "OPEN_IDENTITY_CHANGED")
        while True:
            block = os.read(descriptor, CONFIG["limits"]["read_chunk"])
            if not block:
                break
            count += len(block)
            need(count <= role["bytes"], "FILE_GROWTH")
            digest.update(block)
        need(signature(os.fstat(descriptor)) == signature(before), "READ_IDENTITY_CHANGED")
    finally:
        os.close(descriptor)
    need(signature(os.lstat(path)) == signature(before) and count == before.st_size,
         "FINAL_IDENTITY_CHANGED")
    result.update(sha256=digest.hexdigest(), matches=(digest.hexdigest() == role["sha256"]),
                  before_after_identity_equal=True,
                  historical_readonly_hardlinks_preserved=True)
    return result

def stopped(number, _frame):
    raise TimeoutError("ADMISSION_SIGNAL_" + str(number))

def apply_limit(kind, soft, hard):
    old = resource.getrlimit(kind)
    observed_hard = old[1]
    actual_hard = hard if observed_hard == resource.RLIM_INFINITY else min(hard, observed_hard)
    need(soft <= actual_hard, "INHERITED_RESOURCE_CAP_TOO_SMALL")
    resource.setrlimit(kind, (soft, actual_hard))
    return {"before": list(old), "after": list(resource.getrlimit(kind))}

def resources():
    memory_raw = small_read("/proc/meminfo", 65536).decode("ascii")
    memory = {}
    for line in memory_raw.splitlines():
        fields = line.split()
        if fields and fields[0] in ("MemTotal:", "MemAvailable:", "SwapTotal:", "SwapFree:"):
            need(len(fields) == 3 and fields[2] == "kB", "MEMINFO_SCHEMA")
            memory[fields[0][:-1] + "_bytes"] = int(fields[1]) * 1024
    disk = os.statvfs(ROOT.parent)
    return {"memory": memory,
        "memory_psi": small_read("/proc/pressure/memory", 4096).decode("ascii"),
        "disk": {"path": str(ROOT.parent), "free_bytes": disk.f_bavail * disk.f_frsize,
                 "free_inodes": disk.f_favail, "device": str(os.stat(ROOT.parent).st_dev)},
        "cpu_affinity": sorted(os.sched_getaffinity(0)),
        "inherited_limits": {name: list(resource.getrlimit(getattr(resource, name)))
            for name in ("RLIMIT_AS", "RLIMIT_CPU", "RLIMIT_FSIZE", "RLIMIT_NOFILE")},
        "quota_headroom": "NOT_ESTABLISHED; metadata and small receipt writes only"}

def main():
    need(ROOT.parent.resolve(strict=True) == ROOT.parent and os.geteuid() == 1000,
         "EXACT_TASK_PARENT_AND_UID")
    os.umask(0o077)
    os.mkdir(ROOT, 0o700)
    sync_directory(ROOT.parent)
    started = time.monotonic()
    for number in (signal.SIGALRM, signal.SIGXCPU, signal.SIGINT, signal.SIGTERM):
        signal.signal(number, stopped)
    signal.alarm(CONFIG["limits"]["work_wall"])
    result = {"schema": "wsp-f64-ai-clean-readonly-admission.v1",
        "status": "FAILED_OR_PARTIAL", "failure": None,
        "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "resources": None, "roles": {}, "tools": {}, "python": None,
        "source_target_writes": 0, "cache_writes": 0, "toolchain_writes": 0,
        "subprocesses": 0, "Rust_builds": 0, "tests": 0, "native_calls": 0,
        "models": 0, "DP": 0, "network": 0, "credentials_read": 0,
        "controller_config_read": 0, "old_cache_required": False,
        "future_execution_authorized_by_this_observation": False}
    try:
        need(sys.flags.isolated and sys.dont_write_bytecode and
             sys.version_info[:3] == (3, 14, 4), "ORIGINAL_METADATA_PYTHON")
        result["resources"] = resources()
        result["current_paths"] = {
            "old_workspace": observe_directory(CONFIG["old_workspace"]),
            "old_cache_deps": observe_directory(CONFIG["old_cache_deps"]),
            "next_task_root": observe_directory(CONFIG["next_task_root"])}
        result["python"] = observe_file(CONFIG["python"])
        need(result["python"]["matches"], "METADATA_PYTHON_PIN")
        limits = CONFIG["limits"]
        result["self_limits"] = {
            "CPU": apply_limit(resource.RLIMIT_CPU, limits["CPU_soft"], limits["CPU_hard"]),
            "AS": apply_limit(resource.RLIMIT_AS, limits["AS"], limits["AS"]),
            "FSIZE": apply_limit(resource.RLIMIT_FSIZE, limits["FSIZE"], limits["FSIZE"]),
            "CORE": apply_limit(resource.RLIMIT_CORE, 0, 0)}
        affinity = os.sched_getaffinity(0)
        need(0 in affinity, "HISTORICAL_CPU0_UNAVAILABLE")
        os.sched_setaffinity(0, {0})
        result["effective_affinity"] = sorted(os.sched_getaffinity(0))
        for name, role in CONFIG["tools"].items():
            result["tools"][name] = observe_file(role)
        for name, role in CONFIG["roles"].items():
            result["roles"][name] = observe_file(role)
        result["same_toolchain_bytes"] = all(row["matches"] for row in result["tools"].values())
        result["whole_archive_and_receipt_pins"] = all(row["matches"] for row in result["roles"].values())
        proposed = CONFIG["proposed_resources"]
        observed = result["resources"]
        result["preliminary_clean_build_admission"] = {
            "memory_at_observation": observed["memory"].get("MemAvailable_bytes", 0) >= proposed["free_memory_min"],
            "disk_at_observation": observed["disk"]["free_bytes"] >= proposed["free_disk_min"],
            "future_root_absent": result["current_paths"]["next_task_root"]["state"] == "ABSENT_AT_OBSERVATION",
            "fixed_toolchain_bytes": result["same_toolchain_bytes"],
            "exact_source_archive": result["whole_archive_and_receipt_pins"],
            "CPU0": result["effective_affinity"] == [0]}
        result["clean_build_possible_at_observation"] = all(result["preliminary_clean_build_admission"].values())
        result["status"] = "READONLY_OBSERVATION_COMPLETE"
    except BaseException as error:
        result["failure"] = {"type": type(error).__name__, "message": str(error)[:2000]}
    finally:
        signal.alarm(0)
        signal.alarm(CONFIG["limits"]["receipt_wall"])
        result.update(wall_seconds=time.monotonic() - started,
            observed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            history=CONFIG["observed_history"],
            matching_version_scope="Only historical version provenance plus current exact executable hashes; no new compiler invocation",
            source_scope="Whole archive SHA only; all 11042 member CRC/SHA and final two-edit tree will be reverified by a separately approved clean source stage",
            controller_scope="AI compilation does not establish a Runtime config, SSH credential route, ModelStore integration or four-call authorization",
            limits=CONFIG["limits"])
        rr = save("RESULTS.json", result)
        cc = save("COMPLETE.json", {"schema": "wsp-f64-ai-clean-readonly-complete.v1",
            "status": result["status"], "RESULTS": rr,
            "no_compiler_or_science": True})
        print(canonical({"status": result["status"], "RESULTS": rr, "COMPLETE": cc}).decode(), end="")
        signal.alarm(0)
    return 0 if result["status"] == "READONLY_OBSERVATION_COMPLETE" else 1

if __name__ == "__main__":
    raise SystemExit(main())
