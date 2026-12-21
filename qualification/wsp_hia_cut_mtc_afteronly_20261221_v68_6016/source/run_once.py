"""Normal one-child supervisor; no native loader, compiler or arithmetic oracle."""
import hashlib
import json
import os
from pathlib import Path
import resource
import stat
import struct
import sys
import time
import traceback
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from support import need, read_pin, digest, decode, encode, create_bytes

COUNTS = (2048, 2048, 2048, 2048, 901)
WORKER_CAPS = {f"REFERENCE{i:02d}.bin": 64 + n * 1648 for i, n in enumerate(COUNTS)}
WORKER_CAPS.update({"RESULT.json": 262144, "INPUT_BINDING.json": 131072,
                    "INPUT_AFTER.json": 131072, "IMPORTED_MODULES.json": 32768})


def metadata_free(directory):
    s = os.statvfs(directory)
    return s.f_bavail * s.f_frsize


def all_pins(p):
    for section in ("sources", "host_files", "inputs"):
        for name, pin in p[section].items():
            read_pin(pin)


def recorded_output(path, cap):
    s = path.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == os.geteuid()
         and stat.S_IMODE(s.st_mode) == 0o600 and s.st_size <= cap,
         "bounded complete private result file")
    raw = path.read_bytes()
    need(len(raw) == s.st_size, "complete saved result read")
    return raw


def main(protocol_path, expected_sha):
    start_cpu, start_wall = time.process_time_ns(), time.monotonic_ns()
    raw_protocol = Path(protocol_path).read_bytes()
    need(digest(raw_protocol) == expected_sha, "exact admitted protocol")
    p = decode(raw_protocol)
    need(sys.version == p["host_version"] and str(Path(sys.executable).resolve()) == p["python"],
         "same frozen primary interpreter")
    all_pins(p)
    claim, output = Path(p["claim_root"]), Path(p["execution_root"])
    need(not claim.exists() and not output.exists(), "fresh fixed claim and output; no retry")
    need(metadata_free(claim.parent) >= p["limits"]["claim_free_bytes"]
         and metadata_free(output.parent) >= p["limits"]["output_free_bytes"],
         "unchanged physical free-space limits")
    claim.mkdir(mode=0o700)
    create_bytes(claim / "CLAIM.json", encode({"key": p["key"], "protocol_sha256": expected_sha,
        "request": "one after-only integer reference over old completed frames", "automatic_retry": False}), 16384)
    output.mkdir(mode=0o700)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (p["limits"]["AS_bytes"],) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_FSIZE, (p["archive_cap"],) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (p["limits"]["parent_cpu_soft"], p["limits"]["parent_cpu_hard"]))
    pid = None
    status = usage = None
    exit_code = None
    error = None
    wait_wall_ns = None
    try:
        stdout_fd = os.open(output / "worker.stdout", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        stderr_fd = os.open(output / "worker.stderr", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        argv = [p["python"], "-I", "-S", "-B", p["sources"]["worker"]["path"],
                protocol_path, expected_sha, p["worker_root"]]
        create_bytes(output / "DISPATCH_INTENT.json", encode({"key": p["key"],
            "protocol_sha256": expected_sha, "argv": argv, "one_child_limit": 1,
            "new_native_calls": 0, "prior_execution_unchanged": True}), 32768)
        child_start = time.monotonic_ns()
        pid = os.fork()
        if pid == 0:
            try:
                os.dup2(stdout_fd, 1)
                os.dup2(stderr_fd, 2)
                os.close(stdout_fd)
                os.close(stderr_fd)
                resource.setrlimit(resource.RLIMIT_CPU, (p["limits"]["child_cpu_soft"],
                                                         p["limits"]["child_cpu_hard"]))
                resource.setrlimit(resource.RLIMIT_FSIZE, (4 << 20,) * 2)
                os.chdir(p["preparation_root"])
                os.execve(p["python"], argv, {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"})
            except BaseException:
                os.write(2, traceback.format_exc()[-12000:].encode())
                os._exit(125)
        os.close(stdout_fd)
        os.close(stderr_fd)
        waited, status, usage = os.wait4(pid, 0)
        need(waited == pid, "only the created checker child")
        wait_wall_ns = time.monotonic_ns() - child_start
        exit_code = os.waitstatus_to_exitcode(status)
    except BaseException:
        error = traceback.format_exc()[-12000:]

    # Collection is read-only with respect to all old/new arithmetic inputs.
    # Its wall duration is observed, not claimed to be a separate hard watchdog.
    collection_errors = []
    payload = {}
    worker_result = None
    source_after = False
    try:
        all_pins(p)
        source_after = True
        wr = Path(p["worker_root"])
        if wr.exists():
            for child in sorted(wr.iterdir()):
                need(child.name in WORKER_CAPS, "only declared worker output names")
                payload["worker/" + child.name] = recorded_output(child, WORKER_CAPS[child.name])
        for name, cap in (("worker.stdout", 8192), ("worker.stderr", 65536), ("DISPATCH_INTENT.json", 32768)):
            fp = output / name
            if fp.exists():
                payload[name] = recorded_output(fp, cap)
        if "worker/RESULT.json" in payload:
            worker_result = decode(payload["worker/RESULT.json"])
            need(worker_result["key"] == p["key"] and worker_result["protocol_sha256"] == expected_sha,
                 "exact independent checker result")
            for name, pin in worker_result["files_before_result"].items():
                b = payload["worker/" + name]
                need(pin == {"bytes": len(b), "sha256": digest(b)}, "complete retained expected-byte prefix")
            if worker_result["passed"] is True:
                need(worker_result["arithmetic_complete"] is True and worker_result["pending"] is None
                     and worker_result["progress"]["mismatch_ordinals"] == []
                     and worker_result["progress"]["reference_parts_saved"] == 5,
                     "all fixed expected results, not a partial success")
                for part, count in enumerate(COUNTS):
                    b = payload[f"worker/REFERENCE{part:02d}.bin"]
                    need(len(b) == WORKER_CAPS[f"REFERENCE{part:02d}.bin"] and b[:64] == struct.pack(
                        "<8sIIII32s8x", b"MTCREF01", 1, 1648, part * 2048, count, bytes.fromhex(expected_sha)),
                        "all complete independent reference pages")
                    for j in range(count):
                        h = struct.unpack_from("<8Q", b, 64 + j * 1648)
                        need(h[0] == part * 2048 + j and h[4] == 127,
                             "all seven saved comparison flags; no arithmetic re-evaluation")
        need(sum(map(len, payload.values())) < p["raw_cap"], "all raw output bytes within fixed cap")
    except BaseException:
        collection_errors.append(traceback.format_exc()[-12000:])

    process = {"key": p["key"], "protocol_sha256": expected_sha, "child_pid": pid,
        "raw_wait_status": status, "child_returncode": exit_code, "wait_wall_ns": wait_wall_ns,
        "wait4_user_seconds": None if usage is None else str(usage.ru_utime),
        "wait4_system_seconds": None if usage is None else str(usage.ru_stime),
        "wait4_maxrss_KiB": None if usage is None else usage.ru_maxrss,
        "parent_CPU_ns_before_archive": time.process_time_ns() - start_cpu,
        "parent_wall_ns_before_archive": time.monotonic_ns() - start_wall,
        "error": error, "automatic_retry": False, "cleanup_signals": 0,
        "old_native_calls_and_target_loads": 0}
    process_raw = encode(process)
    create_bytes(output / "PROCESS_RECEIPT.json", process_raw, 32768)
    payload["PROCESS_RECEIPT.json"] = process_raw
    archive_pin = None
    try:
        manifest = {"key": p["key"], "protocol_sha256": expected_sha,
            "files": [{"path": k, "bytes": len(v), "sha256": digest(v)} for k, v in sorted(payload.items())],
            "raw_bytes": sum(map(len, payload.values())), "numerical_replay_by_parent": 0,
            "collection_errors": collection_errors}
        manifest_raw = encode(manifest)
        create_bytes(output / "ACTUAL_FILE_MANIFEST.json", manifest_raw, 65536)
        payload["ACTUAL_FILE_MANIFEST.json"] = manifest_raw
        payload["preparation/PROTOCOL_FROZEN.json"] = raw_protocol
        for name, pin in p["sources"].items():
            payload["preparation/" + Path(pin["path"]).name] = read_pin(pin)
        need(sum(map(len, payload.values())) < p["raw_cap"] - 65536, "archive overhead reserved without compression")
        archive = output / "OUTPUTS.zip"
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_STORED, allowZip64=False) as z:
            for name, b in sorted(payload.items()):
                z.writestr(name, b)
        os.chmod(archive, 0o600)
        need(archive.stat().st_size <= p["archive_cap"], "complete uncompressed archive fits")
        with zipfile.ZipFile(archive) as z:
            need(len(z.infolist()) == len(payload), "no duplicate archive entries")
            for name, b in payload.items():
                need(z.read(name) == b, "full archived payload byte and CRC readback")
        archive_raw = archive.read_bytes()
        archive_pin = {"bytes": len(archive_raw), "sha256": digest(archive_raw), "members": len(payload)}
        actual_output_bytes = sum(x.stat().st_size for x in output.rglob('*') if x.is_file())
        need(actual_output_bytes + 32768 + 8192 <= p["whole_execution_cap"],
             "whole raw plus uncompressed archive budget, reserving final terminals")
    except BaseException:
        collection_errors.append(traceback.format_exc()[-12000:])

    # Seconds from wait4 are bookkeeping only; they never enter the integer oracle.
    from decimal import Decimal
    child_cpu_ns = None if usage is None else int((Decimal(str(usage.ru_utime)) + Decimal(str(usage.ru_stime))) * 1000000000)
    parent_cpu_ns = time.process_time_ns() - start_cpu
    elapsed_ns = time.monotonic_ns() - start_wall
    within_limits = (child_cpu_ns is not None and parent_cpu_ns + child_cpu_ns <= p["limits"]["aggregate_CPU_ns"]
                     and elapsed_ns <= p["limits"]["observed_total_wall_ns"])
    passed = bool(error is None and exit_code == 0 and source_after and not collection_errors and archive_pin
                  and worker_result and worker_result["passed"] is True and within_limits)
    launch = {"key": p["key"], "protocol_sha256": expected_sha, "passed": passed,
        "child_returncode": exit_code, "original_inputs_sources_host_unchanged": source_after,
        "worker_result_present": worker_result is not None, "full_collection": not collection_errors and archive_pin is not None,
        "error": error, "collection_errors": collection_errors,
        "unknown_arithmetic_prefix": worker_result is None or status is None,
        "automatic_retry": False, "cleanup_signals": 0, "new_native_calls": 0,
        "parent_CPU_ns": parent_cpu_ns, "wait4_child_CPU_ns": child_cpu_ns,
        "aggregate_CPU_ns": None if child_cpu_ns is None else parent_cpu_ns + child_cpu_ns,
        "launcher_wall_ns_before_terminal": elapsed_ns, "within_frozen_resource_gates": within_limits,
        "OUTPUTS_zip": archive_pin, "timing_scope": "this after-only validation and collection only"}
    launch_pin = create_bytes(output / "LAUNCH_RESULT.json", encode(launch), 32768)
    completion = {"passed": passed, "key": p["key"], "launch_result": launch_pin,
                  "OUTPUTS_zip": archive_pin, "new_native_calls": 0}
    create_bytes(output / "COMPLETION.json", encode(completion), 8192)
    create_bytes(claim / "TERMINAL.json", encode(completion), 8192)
    print(json.dumps(completion, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:]))
