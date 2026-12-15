"""One create-only staging of five already frozen text files. No scientific imports."""
import os
import resource
import signal
import time

START = time.monotonic()
FINALIZING = False


def alarm(signum, frame):
    if FINALIZING:
        os._exit(124)
    raise TimeoutError("Frozen staging wall deadline")


import hashlib
import json
from pathlib import Path
import stat
import sys

HOME = Path("/home/qian-qi")
TASK = HOME / "wsp_fit53_observable_history_20261215_5177_v1"
SOURCE = TASK / "source"
SCIENCE_OUT = TASK / "run_v1"
MIN_FREE = 268435456
STAGING_RESERVE = 524288
INPUT_CAP = 131072
EXPECTED = {
    "graph_core.py": (16487, "51b43b76ec4dc6f85783d213b58895a3052d8396184e0af0785d31fb6162b06a"),
    "observation_contract.py": (11300, "5d9a4cbd96c53b3f8754d404a27b79eae0ba78f32c1cc4fe88d8885d16e5cef4"),
    "qualify_edge_cases.py": (6734, "9352af987ba780536a7d3396dce6f2c36c6b50dfe50bb7eed4563b88cc2e69d1"),
    "run_audit.py": (14529, "77e72bfdd526f57038309dbd94f06c11239fdb1295b6d36cb116a6b5e4bfe79a"),
    "PROTOCOL_FROZEN.json": (6172, "b032e44b1fc56878328cb861d94226951cce7118df63cc379d5ae3095ae7c2af"),
}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "Duplicate JSON key")
        result[key] = value
    return result


def free_bytes(path):
    v = os.statvfs(path)
    return v.f_bavail * v.f_frsize


def check_ancestors(path):
    for parent in reversed((path, *path.parents)):
        st = os.lstat(parent)
        need(stat.S_ISDIR(st.st_mode), "Non-directory or symlink ancestor")
    need(os.lstat(HOME).st_uid == os.geteuid(), "Frozen home owner")


def fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


record = {
    "schema": "observable-graph-create-only-source-stage-v1",
    "status": "PREPARING",
    "source": str(SOURCE),
    "science_output": str(SCIENCE_OUT),
    "task_directory_created": False,
    "source_directory_created": False,
    "files_opened_exclusive": [],
    "files_written_and_fsynced": [],
    "files_readback_verified": [],
    "source_directory_fsynced": False,
    "scientific_source_imports": 0,
    "tiny_qualification_calls": 0,
    "GRAPH_gzip_decodes": 0,
    "NPZ_decodes": 0,
    "model_oracle_solver_value_DP_calls": 0,
    "science_attempt_created": False,
    "scientific_dispatches": 0,
    "original_archive_reads": 0,
    "original_files_overwritten": 0,
    "source_cleanup_or_retry": False,
    "minimum_free_disk_bytes": MIN_FREE,
    "output_file_allowlist": sorted(EXPECTED),
    "hardware_crash_durability_claim": False,
}
exit_code = 1
try:
    os.umask(0o077)
    available = os.sched_getaffinity(0)
    os.sched_setaffinity(0, {min(available)})
    resource.setrlimit(resource.RLIMIT_AS, (268435456, 268435456))
    resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (65536, 65536))
    signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, max(.001, 55-(time.monotonic()-START)))
    record["CPU_affinity"] = sorted(os.sched_getaffinity(0))
    record["AS_bytes"] = resource.getrlimit(resource.RLIMIT_AS)[0]
    record["CPU_seconds"] = resource.getrlimit(resource.RLIMIT_CPU)[0]
    record["file_size_cap_bytes"] = resource.getrlimit(resource.RLIMIT_FSIZE)[0]
    record["work_wall_seconds"] = 55
    record["process_wall_seconds"] = 60
    record["python"] = sys.version
    record["python_executable"] = sys.executable
    need(list(sys.version_info[:2]) == [3, 12], "Frozen Python major/minor")
    raw = sys.stdin.buffer.read(INPUT_CAP+1)
    need(len(raw) <= INPUT_CAP, "Bounded source payload")
    payload = json.loads(raw, object_pairs_hook=no_duplicates)
    need(type(payload) is dict and set(payload) == {"schema", "source", "files"},
         "Fixed staging payload fields")
    need(payload["schema"] == "observable-graph-source-payload-v1"
         and payload["source"] == str(SOURCE), "Fixed staging payload identity")
    files = payload["files"]
    need(type(files) is dict and set(files) == set(EXPECTED), "Exactly five frozen files")
    prepared = {}
    for name, (size, digest) in EXPECTED.items():
        need(type(files[name]) is str, "UTF-8 text source")
        data = files[name].encode("utf-8")
        need(len(data) == size and sha(data) == digest, "Frozen source bytes")
        prepared[name] = data
    record["source_payload"] = {"bytes": len(raw), "sha256": sha(raw)}
    record["source_bytes"] = sum(map(len, prepared.values()))
    need(record["source_bytes"] == 55222, "Fixed total staged bytes")
    check_ancestors(HOME)
    need(not os.path.lexists(SCIENCE_OUT), "Existing science output is not staged over")
    need(not os.path.lexists(SOURCE), "Create-only source directory already exists")
    task_existed = os.path.lexists(TASK)
    if task_existed:
        check_ancestors(TASK)
        need(os.lstat(TASK).st_uid == os.geteuid(), "Frozen task owner")
    parent = TASK if task_existed else HOME
    record["free_bytes_before"] = free_bytes(parent)
    need(record["free_bytes_before"] >= MIN_FREE+STAGING_RESERVE,
         "256MiB disk admission plus fixed 512KiB staging reserve")
    if not task_existed:
        os.mkdir(TASK, mode=0o700)
        record["task_directory_created"] = True
        fsync_directory(HOME)
    check_ancestors(TASK)
    os.mkdir(SOURCE, mode=0o700)
    record["source_directory_created"] = True
    fsync_directory(TASK)
    os.chdir(SOURCE)
    for name in sorted(prepared):
        data = prepared[name]
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        record["files_opened_exclusive"].append(name)
        with os.fdopen(fd, "wb") as f:
            need(f.write(data) == len(data), "Complete source write")
            f.flush()
            os.fsync(f.fileno())
        record["files_written_and_fsynced"].append(name)
    fsync_directory(SOURCE)
    record["source_directory_fsynced"] = True
    need(set(os.listdir(SOURCE)) == set(EXPECTED), "Exact staged directory allowlist")
    for name in sorted(EXPECTED):
        size, digest = EXPECTED[name]
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            before = os.fstat(f.fileno())
            need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                 and before.st_uid == os.geteuid() and before.st_size == size,
                 "Regular private staged source")
            data = f.read(size+1)
            after = os.fstat(f.fileno())
        identity_before = (before.st_dev, before.st_ino, before.st_size,
                           before.st_mtime_ns, before.st_ctime_ns)
        identity_after = (after.st_dev, after.st_ino, after.st_size,
                          after.st_mtime_ns, after.st_ctime_ns)
        need(identity_before == identity_after and len(data) == size and sha(data) == digest
             and data == prepared[name], "Stable byte-identical source readback")
        record["files_readback_verified"].append({"path": name, "bytes": size,
            "sha256": digest, "version": ":".join(map(str, identity_after))})
    record["free_bytes_after"] = free_bytes(SOURCE)
    need(record["free_bytes_after"] >= MIN_FREE, "256MiB disk admission retained")
    need(not os.path.lexists(SCIENCE_OUT), "No scientific attempt created")
    record["status"] = "STAGED_AND_VERIFIED"
    exit_code = 0
except BaseException as error:
    record["status"] = "STAGING_FAILED_PARTIAL_FILES_PRESERVED"
    record["failure"] = {"type": type(error).__name__, "message": str(error)[:1024]}
finally:
    FINALIZING = True
    signal.setitimer(signal.ITIMER_REAL, max(.001, 60-(time.monotonic()-START)))
    record["wall_seconds"] = time.monotonic()-START
    print(json.dumps(record, sort_keys=True, allow_nan=False), flush=True)

raise SystemExit(exit_code)
