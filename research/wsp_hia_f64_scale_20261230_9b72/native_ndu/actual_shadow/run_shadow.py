"""One reviewed 120-call native shadow replay of retained actual terminal words."""
import argparse
from collections import Counter
import ctypes
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time

from shadow_bindings import ELF_SHA, CORE_SHA, bind_matrix, need, pin, read_inventory, read_stable, sha, wire

ROOT = Path(__file__).resolve().parent


def save_new(path, value):
    raw = wire(value)
    with path.open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return pin(raw)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--protocol-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    need(not args.output.exists(), "UNIQUE_NEVER_REUSED_EXECUTION_DIRECTORY")
    args.output.mkdir(parents=True, exist_ok=False)
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    os.nice(10)
    sys.dont_write_bytecode = True
    def expired(_signum, _frame):
        raise TimeoutError("SHADOW_WALL_BUDGET")
    signal.signal(signal.SIGALRM, expired); signal.alarm(120)
    started, cpu = time.monotonic(), time.process_time()
    report = {"schema": "hepta.ndu-shadow.result.v1", "status": "FAILED_OR_PARTIAL_RETAINED",
        "native_dispatches": 0, "native_returns": 0, "verified_calls": 0, "native_seconds": 0., "native_CPU_seconds": 0.,
        "new_forward_calls": 0, "new_gradient_calls": 0, "checkpoint_reads": 0, "parameter_writes": 0,
        "remote_compute": False, "production_adoptions": 0, "all_input_native_lowering_proof": False,
        "observations": [], "phase": "preflight"}
    status = 1
    try:
        protocol_raw = read_stable(ROOT / "PROTOCOL.declared.public.json")
        need(sha(protocol_raw) == args.protocol_sha256, "REQUEST_BINDS_EXACT_FROZEN_PROTOCOL")
        protocol = json.loads(protocol_raw)
        need(protocol["schema"] == "hepta.ndu-shadow.protocol.v1" and protocol["planned_native_calls"] == 120
             and protocol["native_execution_started"] is False, "FROZEN_SHADOW_PROTOCOL")
        rules_raw = read_stable(ROOT / "RULES.declared.public.json")
        location_raw = read_stable(ROOT / "LOCATIONS.private.json")
        need(pin(rules_raw) == protocol["rules"] and pin(location_raw) == protocol["private_locations_identity"],
             "RULES_AND_PRIVATE_LOCATION_BINDING")
        locations = json.loads(location_raw)
        raw, identities = read_inventory(locations)
        need(identities == protocol["source_identities"], "EVERY_INPUT_AND_SOURCE_IS_FROZEN")
        groups, calls = bind_matrix(raw)
        need(groups == protocol["groups"] and [x["public"] for x in calls] == protocol["matrix"],
             "EXACT_120_PREVALIDATED_CASES")
        report.update(protocol_sha256=sha(protocol_raw), source_identities=identities, groups=groups,
                      artifact_sha256=ELF_SHA, core_sha256=CORE_SHA)
        save_new(args.output / "INVOCATION_STARTED.public.json", {"schema": "hepta.ndu-shadow.start.v1",
            "protocol_sha256": sha(protocol_raw), "planned_native_calls": 120,
            "native_calls_at_record": 0, "unknown_outcome_must_not_be_relaunched": True})
        sys.path.insert(0, locations["compiler_directory"])
        from hepta.hia_agent_runner import _sealed_native_functions, BUFFER_PROFILE
        signatures = {"ndu_y128_order": {"abi": BUFFER_PROFILE, "params": ["readbuf", "readbuf"], "returns": ["u32"]}}
        report["phase"] = "native_shadow"
        with (args.output / "observations.public.ndjson").open("x", encoding="utf-8") as log:
            def event(value):
                log.write(wire(value).decode()); log.flush(); os.fsync(log.fileno())
            with _sealed_native_functions(raw["NDU_ELF"], signatures) as functions:
                function = functions["ndu_y128_order"]
                for index, case in enumerate(calls):
                    summary = case["public"]
                    originals = [b"\xa5" * 32 + case["previous_bytes"] + b"\x5a" * 32,
                                 b"\xb6" * 32 + case["candidate_bytes"] + b"\x6b" * 32]
                    buffers = [(ctypes.c_ubyte * len(value)).from_buffer_copy(value) for value in originals]
                    pointers = [ctypes.addressof(value) + 32 for value in buffers]
                    row = {"index": index, **summary,
                           "owner_before_sha256": [sha(value) for value in originals], "owner_bytes_each": 1088}
                    need(index < 120, "NATIVE_CALL_CAP")
                    event({"event": "dispatch", **row})
                    report["native_dispatches"] += 1
                    t, c = time.monotonic(), time.process_time()
                    actual = int(function(pointers[0], 1024, pointers[1], 1024))
                    elapsed, elapsed_cpu = time.monotonic() - t, time.process_time() - c
                    observed = [bytes(value) for value in buffers]
                    report["native_returns"] += 1
                    report["native_seconds"] += elapsed; report["native_CPU_seconds"] += elapsed_cpu
                    row.update(actual_raw_u64=str(actual), actual_abi=actual >> 32, actual_core=actual & 0xffffffff,
                        native_seconds=elapsed, native_CPU_seconds=elapsed_cpu,
                        owner_after_sha256=[sha(value) for value in observed], full_owner_bytes_unchanged=observed == originals)
                    event({"event": "native_return", **row})
                    report["observations"].append(row)
                    need((actual >> 32, actual & 0xffffffff) == (summary["expected_abi"], summary["expected_core"]),
                         "ACTUAL_NATIVE_RETURN_MATCHES_EXACT_ORACLE")
                    need(observed == originals, "FULL_OWNED_BYTES_AND_CANARIES_UNCHANGED")
                    event({"event": "verified", **row})
                    report["verified_calls"] += 1
        report["phase"] = "postcheck"
        _, after = read_inventory(locations)
        need(after == identities and read_stable(ROOT / "PROTOCOL.declared.public.json") == protocol_raw
             and read_stable(ROOT / "RULES.declared.public.json") == rules_raw
             and read_stable(ROOT / "LOCATIONS.private.json") == location_raw, "ALL_SOURCES_UNCHANGED_AFTER_SHADOW")
        need(report["native_dispatches"] == report["native_returns"] == report["verified_calls"] == 120,
             "COMPLETE_EXACT_SHADOW_CALL_COUNT")
        report.update(status="COMPLETED_ALL_120_ACTUAL_TERMINAL_SHADOW_CALLS", phase="completed",
            all_before_after_identities_pass=True, all_full_owner_comparisons_pass=True,
            event_log=pin((args.output / "observations.public.ndjson").read_bytes()),
            native_core_counts=dict(Counter(str(x["actual_core"]) for x in report["observations"])),
            fixed_quality_counts=dict(Counter(x["quality_vs_unchanged"]["decision"] for x in report["observations"])),
            candidate_selection_changed=False, shadow_only=True, runtime_adoption_authority=False)
        status = 0
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "phase": report["phase"], "detail_retained_privately": True}
        save_new(args.output / "FAILURE.private.json", {"type": type(error).__name__, "message": str(error),
            "native_dispatches": report["native_dispatches"], "native_returns": report["native_returns"],
            "do_not_relaunch_unknown_operation": True})
    finally:
        signal.alarm(0)
        report.update(wall_seconds=time.monotonic() - started, CPU_seconds=time.process_time() - cpu,
                      peak_rss_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024)
        result = save_new(args.output / "RESULT.public.json", report)
        print(json.dumps({"status": report["status"], "native_returns": report["native_returns"],
                          "new_forward_calls": 0, "result": result}))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
