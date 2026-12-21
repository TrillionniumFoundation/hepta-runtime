"""A single bounded worker owner. Missing/failed terminal never authorizes a retry."""
import time
STARTED = time.monotonic()
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import traceback
sys.dont_write_bytecode = True


def main():
    if len(sys.argv) != 3:
        raise ValueError("protocol path and SHA required")
    protocol_path = Path(sys.argv[1])
    if protocol_path.stat().st_size > 2097152:
        raise ValueError("protocol byte cap before import")
    with protocol_path.open("rb") as f:
        raw = f.read(2097153)
    if len(raw) > 2097152 or hashlib.sha256(raw).hexdigest() != sys.argv[2]:
        raise ValueError("protocol SHA before import")
    p = json.loads(raw)
    source_dir = Path(__file__).resolve().parent
    pin = next(x for x in p["source_pins"] if Path(x["path"]).name == "bounded_support.py")
    with (source_dir / "bounded_support.py").open("rb") as f:
        support_raw = f.read(131073)
    if len(support_raw) > 131072 or str(source_dir / "bounded_support.py") != pin["path"] or len(support_raw) != pin["bytes"] or hashlib.sha256(support_raw).hexdigest() != pin["sha256"]:
        raise ValueError("support source SHA before import")
    sys.path.insert(0, str(source_dir))
    import bounded_support as support
    stable_protocol = support.stable_bytes(protocol_path, 2097152)
    support.need(support.identity(stable_protocol)["sha256"] == sys.argv[2],
                 "stable protocol matches launch identity")
    p = support.strict_json(stable_protocol)
    support.validate_protocol(p)
    support.lower(resource.RLIMIT_CPU, 10, 11)
    support.lower(resource.RLIMIT_AS, 268435456, 268435456)
    support.lower(resource.RLIMIT_FSIZE, 2097152, 2097152)
    support.lower(resource.RLIMIT_CORE, 0, 0)
    out = Path(p["output_root"])
    support.need(out.is_absolute() and out.parent.resolve(strict=True) == out.parent, "canonical output parent")
    out.mkdir()
    support.put(out, "EXECUTION_CLAIM.json", {"event_key": support.EVENT, "protocol_sha256": sys.argv[2],
                                            "one_owner_only": True, "automatic_retry": False})
    children_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    record = {"schema": "hcsn.prediction_histograms.owner.v1", "event_key": support.EVENT,
              "protocol_sha256": sys.argv[2], "status": "RUNNING", "worker_start_attempts": 0,
              "worker_handles_returned": 0, "automatic_retry": False, "production_authority": False,
              "new_model_or_head_forwards": 0, "new_optimizer_calls": 0}
    child = None
    spawn_started = None
    exit_code = 1
    try:
        support.check_sources(p)
        record["runtime_before"] = support.check_runtime(p)
        support.check_inputs(p)
        record["argv"] = [str(Path(sys.executable).resolve()), "-I", "-B", str(source_dir / "worker_once.py"),
                           str(protocol_path), sys.argv[2]]
        support.put(out, "OWNER_STARTED.json", record)
        with (out / "worker.stdout").open("xb") as stdout, (out / "worker.stderr").open("xb") as stderr:
            record["worker_start_attempts"] = 1
            spawn_started = time.monotonic()
            child = subprocess.Popen(record["argv"], stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                     cwd=str(source_dir), start_new_session=True,
                                     env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"})
            record["worker_handles_returned"] = 1
            remaining = min(17 - (time.monotonic() - spawn_started), 19 - (time.monotonic() - STARTED))
            support.need(remaining > 0, "owner admission consumed worker wall budget")
            try:
                child.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()
                raise TimeoutError("worker fixed wall budget exceeded; no retry")
            finally:
                if child.poll() is not None:
                    record["worker_spawn_to_reap_wall_seconds"] = time.monotonic() - spawn_started
        record["worker_exit_code"] = child.returncode
        support.need(record["worker_spawn_to_reap_wall_seconds"] <= 17, "actual reaped worker wall gate")
        support.need(child.returncode == 0, "worker process failed")
        terminal_raw = support.stable_bytes(out / "WORKER_TERMINAL.json", 65536)
        terminal = support.strict_json(terminal_raw)
        result_raw = support.stable_bytes(out / "RESULT.json", 2097152)
        result = support.strict_json(result_raw)
        support.need(terminal.get("status") == "COMPLETE" and terminal.get("result") == support.identity(result_raw)
                     and result.get("qualified") is True and result.get("protocol_sha256") == sys.argv[2],
                     "complete fixed prediction histograms and terminal identity")
        record["scientific_result"] = support.identity(result_raw)
        record["worker_terminal"] = support.identity(terminal_raw)
        record["counters"] = terminal["counters"]
        record["status"] = "COMPLETE"
        exit_code = 0
    except BaseException as error:
        record.update(status="FAILED", error=repr(error), traceback=traceback.format_exc())
    finally:
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
            record["worker_spawn_to_reap_wall_seconds"] = time.monotonic() - spawn_started
        try:
            record["final_sources"] = support.check_sources(p)
            record["final_inputs"] = {k: support.identity(v) for k, v in support.check_inputs(p).items()}
            record["runtime_after"] = support.check_runtime(p)
            record["protocol_unchanged"] = support.identity(support.stable_bytes(protocol_path, 2097152))["sha256"] == sys.argv[2]
            support.need(record["protocol_unchanged"], "protocol unchanged at terminal")
            record["final_identity_passed"] = True
        except BaseException as error:
            record.update(final_identity_passed=False, final_identity_error=repr(error), status="FAILED")
            exit_code = 1
        try:
            output_bytes = support.tree_size(out)
            record["output_bytes_before_owner_terminal"] = output_bytes
        except BaseException as error:
            output_bytes = 8388608
            record.update(output_extent_error=repr(error), status="FAILED")
            exit_code = 1
        child_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        child_cpu = child_usage.ru_utime + child_usage.ru_stime - children_before.ru_utime - children_before.ru_stime
        owner_cpu = time.process_time()
        wall = time.monotonic() - STARTED
        record.update(reaped_child_CPU_seconds=child_cpu, owner_process_CPU_seconds=owner_cpu,
                      combined_CPU_seconds=owner_cpu + child_cpu, wall_seconds=wall,
                      child_max_RSS_bytes_linux=child_usage.ru_maxrss * 1024)
        record["final_resource_acceptance"] = {"combined_CPU": owner_cpu + child_cpu <= 10,
                                                "wall": wall <= 20,
                                                "output_with_terminal_reserve": output_bytes + 65536 <= 8388608}
        if not all(record["final_resource_acceptance"].values()):
            record["status"] = "FAILED"
            exit_code = 1
        record["cost_scope"] = "CPU includes owner process startup plus fully reaped child; wall starts at owner module entry. Final source/input/runtime hashes and output enumeration are included; final bounded owner JSON write and external launcher are excluded. No nested worker timing is added again."
        record["termination_scope"] = "One audited child with no subprocess API in worker or arithmetic modules; no general descendant/cgroup containment claim. OS hard kill may prevent final receipt; retain original prefix and UNKNOWN, never retry."
        support.put(out, "OWNER_RESULT.json", record, 65536)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
