"""Prepared-only, once-owned full replay with a dev-before-test I/O gate.

The official test body is neither opened nor hashed by this owner until the
entire frozen dev roster has passed. A separate source commitment is fixed in
the protocol before launch. No model operation is performed at Python import.
"""
from pathlib import Path
import hashlib
import json
import os
import resource
import selectors
import signal
import stat
import subprocess
import sys
import time
import traceback


BASE_ARMS = ["raw_raw", "raw_anchored", "anchored_anchored", "stitch_ols",
             "stitch_diagonal", "stitch_permuted", "stitch_gd_10", "stitch_gd_100",
             "stitch_gd_1000", "label_ridge", "label_ce_gd_10", "label_ce_gd_100",
             "label_ce_gd_1000"]
OPTIONAL_ARM = "stitch_ols_q23_hia"
GRANT = b"TEST_BYTES_PINNED\n"


def need(value, message):
    if not value:
        raise ValueError(message)


def put(path, value):
    data = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def identity(path, maximum=16 * 1024 * 1024, forbidden_inode=None):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_size <= maximum, "bounded regular pin")
    need((before.st_dev, before.st_ino) != forbidden_inode, "sealed-test inode cannot alias a source, gate, or pre-dev input")
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        opened = os.fstat(f.fileno())
        need((opened.st_dev, opened.st_ino) == (before.st_dev, before.st_ino), "pin open identity")
        need((opened.st_dev, opened.st_ino) != forbidden_inode, "sealed-test alias rejected before body read")
        while True:
            block = f.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
            size += len(block)
        after = os.fstat(f.fileno())
    current = path.lstat()
    signature = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    need(signature(before) == signature(after) == signature(current) and size == before.st_size,
         "pin stat changed")
    return {"bytes": size, "sha256": digest.hexdigest()}


def check_pin(row, forbidden_inode=None):
    found = identity(Path(row["path"]), row.get("maximum_read_bytes", max(row["bytes"], 16 * 1024 * 1024)), forbidden_inode)
    need(found == {"bytes": row["bytes"], "sha256": row["sha256"]}, "PIN:" + row["path"])
    return found


def decrease(resource_id, soft, hard):
    old_soft, old_hard = resource.getrlimit(resource_id)
    if old_soft != resource.RLIM_INFINITY:
        need(old_soft >= soft, "inherited soft limit is smaller than frozen contract")
    if old_hard != resource.RLIM_INFINITY:
        need(old_hard >= hard, "inherited hard limit is smaller than frozen contract")
    resource.setrlimit(resource_id, (soft, hard))


def check_dev_gate(root, arms, sealed_inode):
    gate_path = root / "run/DEV_GATE_PASSED.json"
    result_path = root / "run/DEV_RESULT.json"
    gate_pin = identity(gate_path, 65536, sealed_inode)
    result_pin = identity(result_path, 1024 * 1024, sealed_inode)
    gate = json.loads(gate_path.read_bytes())
    result = json.loads(result_path.read_bytes())
    need(gate.get("schema") == "hcsn.dev.before.test.gate.v1" and gate.get("passed") is True
         and gate.get("official_test_opened") is False and gate.get("awaiting_owner_hash_grant") is True,
         "persisted dev gate schema")
    need(gate.get("arms") == len(arms) and gate.get("development_rows") == 1495,
         "dev gate frozen roster")
    need(result.get("passed") is True and result.get("complete_rows") == 1495
         and result.get("arms") == len(arms), "all development rows passed")
    need([r["name"] for r in result["results"]] == arms, "dev result complete arm order")
    for row in result["results"]:
        need(row["rows"] == 1495 and row["reference_evaluated_rows"] == 1495
             and row["reference_argmax_disagreements"] == 0
             and row["maximum_reference_error_over_bound"] <= 1.0, "dev head compatibility")
    counts = gate["counts"]
    need(counts["dev_forward_started"] == counts["dev_forward_completed"] == 1495 * len(arms)
         and counts["test_forward_started"] == counts["test_forward_completed"] == 0
         and counts["test_file_open_attempted"] is False and counts["test_parse_complete"] is False
         and counts["raw_dynamics_comparisons"] == 1495 * (len(arms) - 2)
         and counts["raw_dynamics_words_compared"] == 1495 * (len(arms) - 2) * 36258
         and counts["decoded_models"] == counts["exact_encoded_models"] == len(arms),
         "dev counts gate")
    need(identity(gate_path, 65536, sealed_inode) == gate_pin and identity(result_path, 1024 * 1024, sealed_inode) == result_pin,
         "dev gate stable read")
    return {"gate": gate_pin, "result": result_pin, "passed": True}


def pin_and_copy_test(protocol, root):
    """First test-body access; called only after check_dev_gate succeeds."""
    pin = protocol["sealed_official_test"]
    source = Path(pin["path"])
    need(0 < pin["bytes"] <= 2 * 1024 * 1024 and len(pin["sha256"]) == 64, "test commitment bound")
    before = source.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_size == pin["bytes"], "sealed test regular length")
    with source.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(pin["bytes"] + 1)
        after = os.fstat(stream.fileno())
    signature = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    need(signature(before) == signature(opened) == signature(after) == signature(source.lstat()),
         "sealed test stable original bytes")
    actual = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    need(actual == {"bytes": pin["bytes"], "sha256": pin["sha256"]}, "sealed test commitment")
    destination_root = root / "verified_test_once"
    destination_root.mkdir()
    destination = destination_root / "pendigits.tes"
    with destination.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    need(identity(destination, 2 * 1024 * 1024) == actual, "complete opaque test copy")
    return {"source_path": str(source), "destination": str(destination), **actual,
            "test_rows_or_labels_parsed_by_owner": 0}


def run_with_grant(protocol, root, support, started, cpu_start, record, sealed_inode):
    """One scientific child; one conditional grant, never a second launch."""
    limits = protocol["limits"]
    directory = root / "execution/replay"
    directory.mkdir()
    proc = None
    selector = selectors.DefaultSelector()
    files = {}
    observed = {"stdout": 0, "stderr": 0}
    truncated = {"stdout": False, "stderr": False}
    retained = {"stdout": 0, "stderr": 0}
    error = None
    cleanup = []
    granted = False
    gate_observed = False
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    began = time.monotonic()
    last_disk = -1.0
    deadline = None
    try:
        need(not (root / "run").exists() and not (root / "verified_test_once").exists(),
             "fresh run and unreleased test destination")
        for name in observed:
            files[name] = (directory / (name + ".log")).open("xb")
        argv = [protocol["binary_path"], str(root), str(root / "verified_test_once/pendigits.tes"), str(root / "run")]
        record.update(attempted=True, argv=argv, conditional_grant_attempts=0,
                      official_test_body_read_attempts=0, test_granted=False)
        put(directory / "INTENT.json", record)
        proc = subprocess.Popen(argv, cwd=protocol["source_root"], env=dict(protocol["environment"]),
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True, close_fds=True)
        record.update(started=True, pid=proc.pid)
        put(directory / "STARTED.json", record)
        for name in observed:
            pipe = getattr(proc, name)
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, name)
        while selector.get_map() or proc.poll() is None:
            now = time.monotonic()
            if error is None:
                if now - began >= protocol["replay_wall_seconds"]:
                    error = "FULL_REPLAY_WALL_LIMIT"
                elif now - started >= protocol["driver_wall_seconds"]:
                    error = "DRIVER_WALL_LIMIT"
                elif support.cgroup_cpu_usecs() - cpu_start >= limits["monitored_inner_CPU_seconds"] * 1000000:
                    error = "WHOLE_CGROUP_CPU_LIMIT"
                if now - last_disk >= limits["disk_poll_seconds"]:
                    disk = support.disk_observation(root)
                    if disk["free_bytes"] < limits["minimum_free_bytes_during"]:
                        error = "SHARED_DISK_RESERVE"
                    if disk["owned_regular_and_symlink_logical_bytes"] > limits["monitored_owned_tree_bytes"]:
                        error = "OWNED_OUTPUT_BYTES"
                    record["last_disk_observation"] = disk
                    last_disk = now
                gate = root / "run/DEV_GATE_PASSED.json"
                if error is None and not gate_observed and gate.is_file():
                    gate_observed = True  # A failed or partially written gate is not retried.
                    record["development_gate"] = check_dev_gate(root, protocol["arms"], sealed_inode)
                    put(directory / "DEV_GATE_ACCEPTED.json", record["development_gate"])
                    record["official_test_body_read_attempts"] += 1
                    record["official_test_copy"] = pin_and_copy_test(protocol, root)
                    put(directory / "OPAQUE_TEST_COPY.json", record["official_test_copy"])
                    # Recheck immutable science sources/models after dev and before test.
                    for pin in protocol["pins"]:
                        check_pin(pin, sealed_inode)
                    need(time.monotonic() - started < protocol["driver_wall_seconds"]
                         and time.monotonic() - began < protocol["replay_wall_seconds"]
                         and support.cgroup_cpu_usecs() - cpu_start < limits["monitored_inner_CPU_seconds"] * 1000000,
                         "grant remains inside original whole-event resource budget")
                    record["conditional_grant_attempts"] += 1
                    proc.stdin.write(GRANT)
                    proc.stdin.flush()
                    proc.stdin.close()
                    granted = True
                    record["test_granted"] = True
                    put(directory / "TEST_GRANT_SENT.json", {"bytes": len(GRANT), "gate": record["development_gate"],
                                                               "test_copy": record["official_test_copy"]})
            if error is not None and deadline is None:
                deadline = now + limits["cleanup_seconds"]
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                    cleanup.append("SIGKILL_OWN_REPLAY_GROUP")
                except ProcessLookupError:
                    pass
            if deadline is not None and now >= deadline:
                break
            for key, _ in selector.select(timeout=limits["pipe_poll_seconds"]):
                try:
                    data = os.read(key.fileobj.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not data:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                name = key.data
                observed[name] += len(data)
                remaining = max(0, limits["retained_log_bytes_per_stream"] - retained[name])
                block = data[:remaining]
                files[name].write(block)
                retained[name] += len(block)
                if len(block) != len(data):
                    truncated[name] = True
                    error = error or "RETAINED_LOG_CAP"
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                cleanup.append("SIGKILL_OWN_REPLAY_GROUP_FINAL")
            except ProcessLookupError:
                pass
            proc.wait(timeout=limits["cleanup_seconds"])
        if selector.get_map():
            error = error or "INCOMPLETE_PIPE_TERMINAL"
    except BaseException as exception:
        error = error or repr(exception)
        record["traceback"] = traceback.format_exc()
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                cleanup.append("SIGKILL_OWN_REPLAY_GROUP_EXCEPTION")
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=limits["cleanup_seconds"])
            except subprocess.TimeoutExpired:
                record["unreaped_after_cleanup"] = True
        pipe_eof = not selector.get_map()
        for key in list(selector.get_map().values()):
            key.fileobj.close()
        selector.close()
        if proc is not None and proc.stdin is not None and not proc.stdin.closed:
            proc.stdin.close()
        for f in files.values():
            f.flush()
            os.fsync(f.fileno())
            f.close()
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(error=error, exit_code=None if proc is None else proc.returncode,
                      reaped_children_CPU_seconds=after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
                      wall_seconds=time.monotonic() - began, test_granted=granted,
                      complete_pipe_eof=pipe_eof, all_logs_retained=pipe_eof and not any(truncated.values()),
                      observed_pipe_bytes=observed, retained_bytes=retained, retained_prefix_truncated=truncated,
                      cleanup_signals=cleanup)
        for name in observed:
            p = directory / (name + ".log")
            if p.is_file():
                record[name] = identity(p, limits["retained_log_bytes_per_stream"])
        put(directory / "COMMAND_RESULT.json", record)


def main():
    started = time.monotonic()
    cpu_before = time.process_time()
    children_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    need(len(sys.argv) == 3, "exact frozen protocol path and SHA")
    protocol_path = Path(sys.argv[1])
    raw = protocol_path.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == sys.argv[2], "frozen protocol identity")
    protocol = json.loads(raw)
    need(protocol.get("scientific_execution_authorized") is True and protocol.get("root_release") is not None,
         "unreleased preparation is not executable")
    arms = protocol["arms"]
    need(arms == BASE_ARMS or arms == BASE_ARMS + [OPTIONAL_ARM], "fixed complete roster")
    need(protocol["primary"] == "stitch_ols", "primary fixed before test")
    if len(arms) == 14:
        need(protocol.get("optional_Q23_qualified_artifact") is not None, "fourteenth arm requires pre-test artifact qualification")
    root = Path(protocol["event_root"])
    sealed_path = Path(protocol["sealed_official_test"]["path"])
    need(root.is_absolute() and sealed_path.is_absolute()
         and not sealed_path.is_relative_to(root)
         and all(Path(p["path"]) != sealed_path for p in protocol["pins"]),
         "sealed test must be outside the event tree and all pre-dev pins")
    execution = root / "execution"
    execution.mkdir()
    result = {"schema": "hcsn.full-replay.owner.v1", "status": "RUNNING", "event_key": protocol["event_key"],
              "protocol_sha256": sys.argv[2], "builds_attempted": 0, "full_replay_processes_attempted": 0,
              "fitting": 0, "RNG": 0, "test_granted": False, "official_test_final_pin": None}
    support = None
    cpu_start = None
    sealed_inode = None
    outcome = 1
    try:
        need(not (root / "run").exists() and not (root / "build").exists() and not (root / "verified_test_once").exists(),
             "one create-only event")
        need(root.resolve(strict=True) == root and sealed_path.resolve(strict=True) == sealed_path,
             "canonical event and sealed-test paths; no symlinked path aliases")
        seal_stat = sealed_path.lstat()  # Metadata only; no test body read or parsing.
        need(stat.S_ISREG(seal_stat.st_mode) and seal_stat.st_size == protocol["sealed_official_test"]["bytes"],
             "opaque sealed-test metadata")
        sealed_inode = (seal_stat.st_dev, seal_stat.st_ino)
        result["sealed_test_metadata_before_dev"] = {"device": seal_stat.st_dev, "inode": seal_stat.st_ino,
                                                     "bytes": seal_stat.st_size, "body_read": False}
        support_pin = protocol["support_identity"]
        need(identity(root / "source/bounded_support.py", forbidden_inode=sealed_inode) == support_pin, "inherited bounded support")
        sys.path.insert(0, str(root / "source"))
        import bounded_support as support
        unified = [r[3:] for r in Path("/proc/self/cgroup").read_text().splitlines() if r.startswith("0::")]
        need(len(unified) == 1 and protocol["unit_name"] in unified[0], "independent frozen service cgroup")
        group = Path("/sys/fs/cgroup") / unified[0].lstrip("/")
        memory_max = (group / "memory.max").read_text().strip()
        cpu_max = (group / "cpu.max").read_text().split()
        need(memory_max != "max" and int(memory_max) <= protocol["outer_cgroup"]["MemoryMax"], "whole-unit memory cap")
        need(cpu_max[0] != "max" and int(cpu_max[0]) <= int(cpu_max[1]), "whole-unit one-core quota")
        cpu_start = support.cgroup_cpu_usecs()
        decrease(resource.RLIMIT_CORE, 0, 0)
        decrease(resource.RLIMIT_FSIZE, 16 * 1024 * 1024, 16 * 1024 * 1024)
        affinity = sorted(os.sched_getaffinity(0))
        need(affinity, "inherited affinity nonempty")
        need(support.disk_observation(root)["free_bytes"] >= protocol["limits"]["minimum_free_bytes_before"], "disk reserve")
        memory = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
        need(int(memory["MemAvailable"].split()[0]) * 1024 >= 1024 * 1024 * 1024, "host memory reserve")
        result["resource_identity"] = {"cgroup": unified[0], "memory_max": memory_max, "cpu_max": cpu_max,
                                       "affinity": affinity, "compiler_version_call": "not repeated; exact compiler pinned and old qualification retained"}
        check_pin(protocol["root_release"], sealed_inode)
        for pin in protocol["pins"]:
            need(pin["path"] != protocol["sealed_official_test"]["path"], "sealed test excluded from all pre-dev body reads")
            check_pin(pin, sealed_inode)
        need((root / "inputs/ARMS_FROZEN.tsv").read_text() == "".join(n + "\t" + n + ".hcsnq\n" for n in arms), "roster bytes")
        (root / "build").mkdir()
        put(execution / "STARTED.json", result)
        build = execution / "build"
        build.mkdir()
        result["builds_attempted"] += 1
        build_row = {"label": "one_new_full_replay_compile"}
        support.run_command(protocol, protocol["build_command"], build, build_row, started, cpu_start)
        result["build"] = build_row
        need(build_row.get("exit_code") == 0 and build_row.get("error") is None, "compile failed; no scientific child")
        result["compiled_binary"] = identity(Path(protocol["binary_path"]))
        result["full_replay_processes_attempted"] += 1
        record = {}
        result["replay"] = record
        run_with_grant(protocol, root, support, started, cpu_start, record, sealed_inode)
        result["test_granted"] = record.get("test_granted", False)
        need(record.get("exit_code") == 0 and record.get("error") is None and record.get("all_logs_retained") is True,
             "full replay terminal failure")
        scientific = json.loads((root / "run/RESULT.json").read_bytes())
        counts = scientific["counts"]
        need(scientific.get("status") == "COMPLETE" and scientific.get("passed") is True
             and counts["full_forward_started"] == counts["full_forward_completed"] == 4993 * len(arms)
             and counts["dev_rows_complete"] == 1495 and counts["test_rows_complete"] == 3498,
             "complete predeclared counts")
        result["scientific_result"] = identity(root / "run/RESULT.json")
        result["status"] = "COMPLETE"
        outcome = 0
    except BaseException as error:
        result["status"] = "FAILED"
        result["error"] = repr(error)
        result["traceback"] = traceback.format_exc()
    finally:
        result["test_granted"] = result.get("replay", {}).get("test_granted", False)
        checks = []
        for pin in protocol["pins"] + [protocol["root_release"]]:
            row = {"path": pin["path"], "passed": False}
            try:
                need(sealed_inode is not None, "seal metadata unavailable; final body hash not attempted")
                row["actual"] = check_pin(pin, sealed_inode)
                row["passed"] = True
            except BaseException as error:
                row["error"] = repr(error)
            checks.append(row)
        result["final_identity_checks"] = checks
        if not all(x["passed"] for x in checks):
            result["status"] = "FAILED"
            outcome = 1
        try:
            need(sealed_inode is not None, "seal metadata unavailable; final payload hash not attempted")
            copy = root / "verified_test_once/pendigits.tes"
            if copy.exists():
                expected = protocol["sealed_official_test"]
                actual = identity(copy, 2 * 1024 * 1024)
                need(actual == {"bytes": expected["bytes"], "sha256": expected["sha256"]}, "post-test copy pin")
                check_pin(expected)
                result["official_test_final_pin"] = actual
            payloads = []
            for path in sorted(root.rglob("*")):
                if path.is_file() and path.name not in ("OWNER_RESULT.json", "PAYLOAD_MANIFEST.json"):
                    payloads.append({"path": path.relative_to(root).as_posix(), **identity(path, forbidden_inode=sealed_inode)})
            put(execution / "PAYLOAD_MANIFEST.json", {"files": payloads, "owner_and_manifest_self_excluded": True})
            if support is not None:
                result["final_disk_observation"] = support.disk_observation(root)
                need(result["final_disk_observation"]["owned_regular_and_symlink_logical_bytes"] <= protocol["limits"]["monitored_owned_tree_bytes"], "final owned bytes")
            if support is not None and cpu_start is not None:
                result["whole_cgroup_CPU_seconds_through_manifest"] = (support.cgroup_cpu_usecs() - cpu_start) / 1e6
                need(result["whole_cgroup_CPU_seconds_through_manifest"] < protocol["limits"]["monitored_inner_CPU_seconds"], "final CPU cap")
            need(time.monotonic() - started < protocol["driver_wall_seconds"], "final driver wall cap")
        except BaseException as error:
            result["status"] = "FAILED"
            result["finalization_error"] = repr(error)
            outcome = 1
        children = resource.getrusage(resource.RUSAGE_CHILDREN)
        result["owner_CPU_seconds"] = time.process_time() - cpu_before
        result["reaped_children_CPU_seconds"] = children.ru_utime + children.ru_stime - children_before.ru_utime - children_before.ru_stime
        result["total_reaped_CPU_seconds"] = result["owner_CPU_seconds"] + result["reaped_children_CPU_seconds"]
        result["wall_seconds"] = time.monotonic() - started
        result["max_children_RSS_bytes_linux"] = children.ru_maxrss * 1024
        result["timing_boundary"] = "owner entry through final identity and payload manifest; excludes final owner JSON and outer service launcher"
        # Gate the same measured endpoints that are actually recorded, rather
        # than only an earlier reading before final timing assembly.
        endpoint_errors = []
        if result["wall_seconds"] >= protocol["driver_wall_seconds"]:
            endpoint_errors.append("FINAL_RECORDED_WALL_LIMIT")
        if result["total_reaped_CPU_seconds"] >= protocol["limits"]["monitored_inner_CPU_seconds"]:
            endpoint_errors.append("FINAL_RECORDED_REAPED_CPU_LIMIT")
        if result.get("whole_cgroup_CPU_seconds_through_manifest", 0) >= protocol["limits"]["monitored_inner_CPU_seconds"]:
            endpoint_errors.append("FINAL_RECORDED_CGROUP_CPU_LIMIT")
        result["recorded_endpoint_limit_errors"] = endpoint_errors
        if endpoint_errors:
            result["status"] = "FAILED"
            outcome = 1
        put(execution / "OWNER_RESULT.json", result)
        print(json.dumps({"status": result["status"], "test_granted": result["test_granted"],
                          "builds_attempted": result["builds_attempted"],
                          "full_replay_processes_attempted": result["full_replay_processes_attempted"],
                          "CPU_seconds": result["total_reaped_CPU_seconds"], "wall_seconds": result["wall_seconds"]}, allow_nan=False))
    return outcome


if __name__ == "__main__":
    raise SystemExit(main())
