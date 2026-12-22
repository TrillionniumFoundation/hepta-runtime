"""One reviewed fixed-input functional qualification; no reference/model/value calls."""
import time
START = time.monotonic()
import hashlib
import json
import mmap
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import traceback

ROOT = Path("/home/qian-qi/wsp0b80-hia-b49-scalar-interval-v1")
KEY = "wsp0b80-hia-b49-scalar-interval-native-reviewed-once-v1"
TARGET = "hia_b49_scalar_interval_v1"
RESOURCES = {"CPU_soft_seconds_per_process": 50, "CPU_hard_seconds_per_process": 55,
    "completed_aggregate_CPU_seconds": 50, "wall_alarm_seconds": 60, "H_timeout_seconds": 75,
    "MemoryMax_bytes": 512 << 20, "address_space_bytes_per_process": 512 << 20,
    "CPUQuota_percent": 100, "cpu_affinity": [0], "nice": 15, "NOFILE": 128,
    "file_bytes": 4 << 20, "output_prewrite_bytes": 16 << 20,
    "linkage_logical_write_reservation_bytes": 12 << 20, "terminal_reserve_bytes": 256 << 10,
    "pinned_read_bytes": 64 << 20, "linker_wall_seconds": 20,
    "native_calls": 37, "native_loads": 1, "compiler_entry_limits":
        {"assemble": 1, "verify": 3, "emit": 2, "compile": 1}}
COUNTS = {key: 0 for key in ("compiler_import_intents", "compiler_import_returns",
    "assemble_intents", "assemble_returns", "emit_intents", "emit_returns", "compile_intents",
    "compile_returns", "load_intents", "load_returns", "native_intents", "native_returns",
    "mmap_created", "mmap_closed", "input_readonly", "reference_calls", "generator_calls",
    "model_calls", "optimizer_calls", "value_DP_calls", "PMF_calls")}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def boot_read(path, cap, expected=None):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        a = os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and 0 <= a.st_size <= cap,
             "bounded bootstrap regular file")
        parts, left = [], a.st_size+1
        while left:
            b = os.read(fd, min(left, 65536))
            if not b:
                break
            parts.append(b)
            left -= len(b)
        raw = b"".join(parts)
        key = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid,
                         s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        need(len(raw) == a.st_size and key(a) == key(os.fstat(fd)) == key(Path(path).lstat()),
             "stable bootstrap file")
        if expected is not None:
            need(len(raw) == expected["bytes"] and hashlib.sha256(raw).hexdigest() == expected["sha256"],
                 "bootstrap file identity")
        return raw
    finally:
        os.close(fd)


def timed_out(signum, frame):
    raise TimeoutError("fixed resource signal %d" % signum)


def setup_limits():
    # These are per-process limits, not an aggregate CPU cap across a live child.
    resource.setrlimit(resource.RLIMIT_CPU, (50, 55))
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 << 20, 4 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    os.sched_setaffinity(0, {0})
    os.setpriority(os.PRIO_PROCESS, 0, 15)
    signal.signal(signal.SIGALRM, timed_out)
    signal.signal(signal.SIGXCPU, timed_out)
    remaining = 60-(time.monotonic()-START)
    need(remaining > 0, "setup inside fixed wall budget")
    signal.setitimer(signal.ITIMER_REAL, remaining)


def main(protocol_sha):
    setup_limits()
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
         "-I -S -B interpreter")
    need(Path(__file__) == ROOT/"run_qualification.py", "fixed runner pathname")
    raw = boot_read(ROOT/"NATIVE_PROTOCOL_FROZEN.json", 131072)
    need(hashlib.sha256(raw).hexdigest() == protocol_sha, "explicit protocol SHA")
    p = json.loads(raw)
    need(p["schema"] == "hepta.b49-scalar-interval.native-protocol.v1" and p["key"] == KEY and
         p["target"] == TARGET and p["root"] == str(ROOT), "fixed event identity")
    need(p["status"] == "FROZEN_FOR_ONE_REVIEWED_NATIVE_EVENT" and
         p["execution_authorized"] is True and p["resources"] == RESOURCES,
         "frozen one-event permission and literal resource contract")
    need(p["native_authority"] == {"native_load_authorized": True,
         "basis": "explicit_reviewed_operator_event", "max_calls": 37}, "explicit native authority")
    need(len(p["runner_sources"]) == 4 and len(p["compiler_sources"]) == 52,
         "fixed four runner and fifty-two compiler files")
    need(not (ROOT/"__pycache__").exists(), "no stale runner bytecode")
    boot_bytes = len(raw)
    for pin in p["runner_sources"]:
        need(Path(pin["path"]).parent == ROOT, "owned runner source")
        boot_bytes += len(boot_read(pin["path"], 65536, pin))
    need(boot_bytes <= 256 << 10, "bootstrap read cap")
    claim = {"key": KEY, "protocol_sha256": protocol_sha, "pid": os.getpid(),
             "automatic_retry": False, "native_calls_before_claim": 0}
    claim_raw = (json.dumps(claim, sort_keys=True)+"\n").encode()
    need(len(claim_raw) <= 1024, "bounded outer once claim, separate from native_once meter")
    fd = os.open(ROOT/"NATIVE_CLAIM.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(claim_raw)
        stream.flush()
        os.fsync(stream.fileno())
    sys.path.insert(0, str(ROOT))
    from qualification_io import IO, encode, usage
    io = IO(ROOT, START)
    io.read_bytes = boot_bytes
    entries = {k: 0 for k in RESOURCES["compiler_entry_limits"]}
    result = {"schema": "hepta.b49-scalar-interval.native-result.v1", "key": KEY,
              "protocol_sha256": protocol_sha, "functional_pass": False, "calls": [],
              "automatic_retry": False, "native_backend_refinement_proved": False,
              "saved_expected_intervals_recomputed_by_host": False, "model_quality_improved": False,
              "live_v8_export": False, "production_adoption": False}
    native = None
    try:
        host = p["host"]
        need(str(Path(sys.executable).resolve()) == host["python"]["path"] and
             ".".join(map(str, sys.version_info[:3])) == host["python"]["version"] and
             os.uname().machine == host["machine"] == "x86_64" and
             sys.byteorder == host["byteorder"] == "little" and mmap.PAGESIZE == host["page_bytes"] == 4096,
             "frozen interpreter and host ABI")
        need(list(os.sched_getaffinity(0)) == host["affinity"] == [0] and
             not any(k.startswith("HEPTA_HIA_") for k in os.environ), "fixed CPU/backend environment")
        need(os.statvfs(ROOT).f_bavail*os.statvfs(ROOT).f_frsize >= 32 << 20,
             "bounded evidence space")
        all_pins = p["runner_sources"] + p["compiler_sources"] + p["prepared_pins"] + [host["linker"]]
        need(len({x["path"] for x in all_pins}) == len(all_pins), "unique input paths")
        need(all(Path(x["path"]).is_relative_to(ROOT/"compiler") for x in p["compiler_sources"]) and
             all(Path(x["path"]).parent == ROOT/"prepared_inputs" for x in p["prepared_pins"]),
             "fixed compiler and prepared input roots")
        for pin in all_pins:
            io.read(pin)
        prep = json.loads(io.read(p["preparation_result"]))
        need(prep["passed"] is True and prep["cases"] == 37 and prep["actual_axes"] == 1 and prep["actual_worlds"] == 177 and
             prep["protocol_sha256"] == p["preparation_protocol_sha256"] and
             prep["counters"]["actual_wire_records"] == p["prepared_support_records"] and
             177 <= p["prepared_support_records"] <= 21417 and prep["native_calls"] == 0 and
             prep["new_model_DP_PMF_calls"] == 0, "frozen successful input preparation")
        cases = json.loads(io.read(p["cases"]))
        need(len(cases) == 37 and [c["ordinal"] for c in cases] == list(range(37)) and
             sum(c["status"] == 0 for c in cases) == 19 and
             sum(c["kind"] == "actual" for c in cases) == 1, "exact fixed case census")
        pin_by_path = {x["path"]: x for x in p["prepared_pins"]}
        for case in cases:
            for role in ("input", "expected"):
                q = case[role]
                need(q["name"] not in ("", ".", "..") and "/" not in q["name"], "flat case source")
                full = {"path": str(ROOT/"prepared_inputs"/q["name"]),
                        "bytes": q["bytes"], "sha256": q["sha256"]}
                need(pin_by_path.get(full["path"]) == full, "case entry is in fixed input manifest")
        io.event("all_inputs_verified", unique_files=len(all_pins), cases=37)
        from qualification_build import build_once
        build, artifact = build_once(p, io, COUNTS, entries)
        from native_interval import NativeIntervals
        native = NativeIntervals(artifact, p["native_authority"], io, COUNTS)
        for case in cases:
            def case_pin(role):
                q = case[role]
                return {"path": str(ROOT/"prepared_inputs"/q["name"]),
                        "bytes": q["bytes"], "sha256": q["sha256"]}
            result["calls"].append(native.call(case, case_pin("input"), case_pin("expected")))
        native.close()
        for pin in all_pins:
            io.read(pin)
        need(COUNTS["native_returns"] == COUNTS["native_intents"] == 37 and
             COUNTS["mmap_created"] == COUNTS["mmap_closed"] == 74 and
             COUNTS["input_readonly"] == 37 and COUNTS["load_returns"] == COUNTS["load_intents"] == 1,
             "complete once-only native and mapping counts")
        need(entries == RESOURCES["compiler_entry_limits"], "exact compiler entries")
        io.check()
        result.update(functional_pass=True, artifact=artifact,
                      compiler_implementation_sha256=build["implementation_sha256"])
    except BaseException as exc:
        result.update(error_type=type(exc).__name__, error=str(exc)[:2048],
                      traceback=traceback.format_exc()[-8192:])
    finally:
        if native is not None:
            native.close()
            result["pending_native_call"] = native.pending
        result.update(counters=dict(COUNTS), compiler_entries=entries, usage_before_evidence=usage(START),
                      input_read_bytes_before_final_evidence=io.read_bytes,
                      output_written_bytes_before_final_evidence=io.written,
                      residual_linkage_reservation=io.reserved,
                      preparation_cost_excluded=True,
                      outer_claim_bytes=len(claim_raw),
                      write_meter_scope="native_once artifacts and linker reservation; outer claim and H logs separate",
                      read_meter_scope="harness pin/readback calls; compiler internal rehash and system loader I/O excluded",
                      failure_recording_not_guaranteed_after_SIGKILL_native_abort_or_host_loss=True)
        io.put("RESULT.json", encode(result), terminal=True)
        io.put("READ_LOG.json", encode({"records": list(io.reads),
                                       "scope": "reads completed before writing this log"}), terminal=True)
        manifest = io.put("OUTPUT_MANIFEST.json", encode({"files": list(io.files),
            "scope": "completed regular outputs before this manifest; terminal separately bound"}), terminal=True)
        io.fsync()
        before_terminal = usage(START)
        resource_pass = (before_terminal["aggregate_CPU_seconds"] <= 50 and
                         before_terminal["wall_seconds"] <= 60 and
                         before_terminal["own_peak_RSS_KiB"] <= 512*1024 and io.reserved == 0)
        terminal = {"schema": "hepta.b49-scalar-interval.native-terminal.v1", "key": KEY,
                    "functional_pass": result["functional_pass"], "resource_pass": resource_pass,
                    "manifest": manifest, "usage_after_evidence_fsync": before_terminal,
                    "pinned_read_bytes_before_terminal": io.read_bytes,
                    "output_bytes_including_terminal": 0,
                    "outer_claim_bytes_separate": len(claim_raw),
                    "completion_requires_H_durable_exit_zero": True,
                    "final_post_stdout_flush_budget_check_required": True}
        # Include the terminal receipt's own bytes, not only its predecessors.
        for _ in range(8):
            terminal_raw = encode(terminal)
            total = io.written + len(terminal_raw)
            if total == terminal["output_bytes_including_terminal"]:
                break
            terminal["output_bytes_including_terminal"] = total
        else:
            raise ValueError("terminal size fixed point")
        terminal_pin = io.put("TERMINAL_RESOURCE_CHECK.json", terminal_raw, terminal=True)
        io.fsync()
        post_fsync = usage(START)
        line = {"key": KEY, "functional_pass": result["functional_pass"],
                "resource_pass": resource_pass, "native_returns": COUNTS["native_returns"],
                "terminal": terminal_pin, "manifest": manifest,
                "usage_after_all_artifact_fsync": post_fsync, "output_bytes": io.written,
                "input_read_bytes": io.read_bytes}
        print(json.dumps(line, sort_keys=True, allow_nan=False), flush=True)
        final = usage(START)
        final_pass = (result["functional_pass"] and resource_pass and final["aggregate_CPU_seconds"] <= 50
                      and final["wall_seconds"] <= 60 and io.written <= 16 << 20 and io.read_bytes <= 64 << 20)
        signal.setitimer(signal.ITIMER_REAL, 0)
    return 0 if final_pass else 1


if __name__ == "__main__":
    try:
        need(len(sys.argv) == 2 and len(sys.argv[1]) == 64, "one explicit protocol digest")
        raise SystemExit(main(sys.argv[1]))
    except SystemExit:
        raise
    except BaseException as exc:
        print(json.dumps({"key": KEY, "completed": False, "error_type": type(exc).__name__,
                          "error": str(exc)[:2048], "native_intents": COUNTS["native_intents"],
                          "native_returns": COUNTS["native_returns"]}, sort_keys=True), flush=True)
        raise SystemExit(1)
