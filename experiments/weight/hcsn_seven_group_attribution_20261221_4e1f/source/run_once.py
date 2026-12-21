"""Single frozen old-dev seven-group diagnostic; no fitting or test selection."""
from pathlib import Path
import hashlib
import json
import os
import resource
import sys
import time
import traceback


def digest(path):
    raw = path.read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def put(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def main():
    started = time.monotonic()
    self_cpu_start = time.process_time()
    child_cpu_start = resource.getrusage(resource.RUSAGE_CHILDREN)
    if len(sys.argv) != 3:
        raise ValueError("protocol path and exact SHA required")
    protocol_path = Path(sys.argv[1])
    raw = protocol_path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != sys.argv[2]:
        raise ValueError("protocol identity mismatch")
    protocol = json.loads(raw)
    if protocol.get("scientific_execution_authorized") is not True:
        raise ValueError("prepared protocol is not executable")
    root = Path(protocol["event_root"])
    if protocol["execution_key"] != "wsp4e1f-hcsn-seven-group-attribution-20261221-r1":
        raise ValueError("fixed event key")
    release_pin=protocol["root_release_pin"]
    release_path=root/release_pin["path"]
    if digest(release_path)!={k:release_pin[k] for k in ("bytes","sha256")}:
        raise ValueError("root release identity")
    release=json.loads(release_path.read_bytes())
    if release.get("authorized") is not True or release.get("event_key")!=protocol["execution_key"] or release.get("draft_sha256")!=protocol["draft_pin"]["sha256"]:
        raise ValueError("independent root release")
    output = root / "execution"
    output.mkdir()
    result = {"event_key": protocol["execution_key"], "status": "RUNNING",
              "protocol_sha256": sys.argv[2], "attempted_commands": [],
              "scientific_runs": 0, "builds_attempted": 0, "training_steps": 0}
    outcome = 1
    try:
        if digest(root / "source/bounded_support.py") != protocol["support_identity"]:
            raise ValueError("support identity mismatch")
        sys.path.insert(0, str(root / "source"))
        import bounded_support as support
        cgroup_lines = Path("/proc/self/cgroup").read_text().splitlines()
        unified = [line[3:] for line in cgroup_lines if line.startswith("0::")]
        if len(unified) != 1 or protocol["unit_name"] not in unified[0]:
            raise ValueError("independent bounded cgroup required")
        group = Path("/sys/fs/cgroup") / unified[0].lstrip("/")
        memory_max = (group / "memory.max").read_text().strip()
        cpu_max = (group / "cpu.max").read_text().strip()
        quota, period = cpu_max.split()
        if memory_max == "max" or int(memory_max) > 1073741824:
            raise ValueError("memory bound absent")
        if quota == "max" or int(quota) > int(period):
            raise ValueError("CPU quota exceeds one core")
        cpu_start = support.cgroup_cpu_usecs()
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if any(x != resource.RLIM_INFINITY and x < 16777216 for x in resource.getrlimit(resource.RLIMIT_FSIZE)):
            raise ValueError("inherited FSIZE insufficient; never raised")
        resource.setrlimit(resource.RLIMIT_FSIZE, (16777216, 16777216))
        available = sorted(os.sched_getaffinity(0))
        if not available:
            raise ValueError("no available CPU")
        # Retain the inherited allowed set; the cgroup still limits total CPU to one core.
        memory = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
        available_bytes = int(memory["MemAvailable"].split()[0]) * 1024
        if available_bytes < 1073741824:
            raise ValueError("host memory reserve")
        if support.disk_observation(root)["free_bytes"] < 1073741824:
            raise ValueError("disk reserve")
        result["resource_observation"] = {"cgroup": unified[0], "memory_max": memory_max,
                                         "cpu_max": cpu_max, "affinity": available,
                                         "load_average": Path("/proc/loadavg").read_text().strip(),
                                         "cgroup_cpu_stat_before": (group / "cpu.stat").read_text(),
                                         "host_available_memory_bytes": available_bytes}
        for pin in protocol["pins"]:
            support.check_pin(pin)
        prior=json.loads((root/"inherited/PRIOR_FOUR_ARM_RESULT.json").read_bytes())
        prior_owner=json.loads((root/"inherited/PRIOR_OWNER_RESULT.json").read_bytes())
        if (prior_owner.get("status")!="COMPLETE" or prior.get("qualified") is not True
                or prior.get("forward_calls")!=5980 or prior.get("arms")!=4
                or prior_owner.get("scientific_result")!=digest(root/"inherited/PRIOR_FOUR_ARM_RESULT.json")):
            raise ValueError("original four-arm provenance gate")
        put(output / "STARTED.json", result)
        for step in protocol["commands"]:
            command_out = output / step["label"]
            command_out.mkdir()
            row = {"label": step["label"], "argv": step["argv"], "attempted": False}
            if step["label"] == "build":
                result["builds_attempted"] += 1
            elif step["label"] == "attribution":
                binary = Path(protocol["binary_path"])
                result["compiled_binary"] = {"path": str(binary), **digest(binary)}
                result["scientific_runs"] += 1
            support.run_command(protocol, step, command_out, row, started, cpu_start)
            result["attempted_commands"].append(row)
            if (row.get("exit_code") != 0 or row.get("error") is not None
                    or row.get("complete_pipe_eof") is not True or row.get("all_logs_retained") is not True
                    or row.get("wall_seconds",float("inf"))>step["wall_seconds"]):
                raise RuntimeError("command failed: " + step["label"])
            if step["label"]=="compiler_version" and digest(command_out/"cargo.stdout")!=protocol["compiler_version_stdout_identity"]:
                raise ValueError("exact original rustc verbose version")
        scientific = json.loads((root / "run/RESULT.json").read_text())
        terminal=json.loads((root/"run/WORKER_TERMINAL.json").read_bytes())
        if (scientific.get("qualified") is not True or scientific.get("forward_calls")!=23920
                or scientific.get("law_steps")!=1913600 or scientific.get("arms")!=16
                or scientific.get("samples")!=1495 or scientific.get("quality_admission") is not False
                or scientific.get("prior_reference_words_checked")!=53820
                or scientific.get("prior_reference_word_mismatches")!=0
                or scientific.get("same_dynamics_rows")!=[1495]*4
                or terminal.get("status")!="COMPLETE" or terminal.get("forward_attempted")!=23920
                or terminal.get("forward_returned")!=23920 or terminal.get("decode_attempts")!=16
                or terminal.get("encode_calls")!=16 or terminal.get("fully_completed_rows")!=1495):
            raise ValueError("complete sixteen-arm scientific qualification failed")
        result["worker_terminal"] = digest(root/"run/WORKER_TERMINAL.json")
        result["scientific_result"] = digest(root / "run/RESULT.json")
        result["status"] = "COMPLETE"
        outcome = 0
    except BaseException as error:
        result["status"] = "FAILED"
        result["error"] = repr(error)
        result["traceback"] = traceback.format_exc()
    finally:
        checks = []
        for pin in protocol["pins"]:
            check = {"path": pin["path"], "expected": {"bytes": pin["bytes"], "sha256": pin["sha256"]}}
            try:
                check["actual"] = digest(Path(pin["path"]))
                check["passed"] = check["actual"] == check["expected"]
            except BaseException as error:
                check["passed"] = False
                check["error"] = repr(error)
            checks.append(check)
        result["final_identity_checks"] = checks
        if not all(check["passed"] for check in checks):
            result["status"] = "FAILED"
            outcome = 1
        payloads = []
        for path in sorted(root.rglob("*")):
            if path.is_file() and path.name != "OWNER_RESULT.json":
                payloads.append({"path": path.relative_to(root).as_posix(), **digest(path)})
        put(output / "PAYLOAD_MANIFEST.json", payloads)
        final_disk=support.disk_observation(root) if "support" in locals() else None
        if (root/"run/WORKER_TERMINAL.json").is_file():
            result["worker_terminal_present_on_exit"]=digest(root/"run/WORKER_TERMINAL.json")
        children = resource.getrusage(resource.RUSAGE_CHILDREN)
        result["reaped_children_CPU_seconds"] = (children.ru_utime + children.ru_stime
                                                - child_cpu_start.ru_utime - child_cpu_start.ru_stime)
        result["owner_CPU_seconds"] = time.process_time() - self_cpu_start
        result["total_CPU_seconds"] = result["owner_CPU_seconds"] + result["reaped_children_CPU_seconds"]
        result["wall_seconds"] = time.monotonic() - started
        result["max_children_RSS_bytes_linux"] = children.ru_maxrss * 1024
        result["timing_scope"] = "owner entry through source/input/output hashes; excludes final owner JSON serialization and outer launcher"
        result["final_resource_acceptance"]={
            "owner_wall":result["wall_seconds"]<=protocol["driver_wall_seconds"],
            "additive_CPU":result["total_CPU_seconds"]<=protocol["limits"]["monitored_inner_CPU_seconds"],
            "final_tree_bound":final_disk is not None and final_disk["owned_regular_and_symlink_logical_bytes"]<=protocol["limits"]["monitored_owned_tree_bytes"],
            "final_free_reserve":final_disk is not None and final_disk["free_bytes"]>=protocol["limits"]["minimum_free_bytes_during"],
        }
        if not all(result["final_resource_acceptance"].values()):
            result["status"]="FAILED";outcome=1
        result["missing_worker_counts_policy"]="If OS termination prevents WORKER_TERMINAL, actual science counts are unknown, never zero. Retain prefix; no retry."
        put(output / "OWNER_RESULT.json", result)
        print(json.dumps({"status": result["status"], "CPU": result["total_CPU_seconds"],
                          "wall": result["wall_seconds"], "scientific_runs": result["scientific_runs"]}, allow_nan=False))
    return outcome


if __name__ == "__main__":
    raise SystemExit(main())
