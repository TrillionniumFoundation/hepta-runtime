"""Retain read-only CPU and cold-phase observations alongside the original campaign.

Sampled first/last observations are diagnostic intervals, not native execution
times or qualification. When present, the unchanged native master's receipt
separately supplies exact monotonic phase-exit observations.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import struct
import threading
import time


def ordinary_stat(path):
    try:
        value = path.stat(follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(value.st_mode):
        return {"ordinary_file": False}
    return {"bytes": value.st_size, "mode": stat.S_IMODE(value.st_mode),
            "mtime_ns": value.st_mtime_ns, "ordinary_file": True}


def native_times(path, output):
    info = ordinary_stat(path)
    if not info or info.get("ordinary_file") is not True or not 128 <= info["bytes"] <= 1 << 20:
        return None
    raw = path.read_bytes()
    if len(raw) != info["bytes"] or raw[:8] != b"HIAQMR01":
        return None
    header = struct.unpack_from("<16Q", raw)
    count = header[1]
    if len(raw) != 128 + count * 192 or header[3] < header[2]:
        return None
    rows = []
    for index in range(count):
        offset = 128 + index * 192
        fields = struct.unpack_from("<12Q", raw, offset)
        if not fields[6] <= fields[7] <= fields[8]:
            return None
        rows.append({"index": fields[0], "kind": fields[1], "family": fields[2], "label": fields[3],
            "node_count": fields[4], "plan_bytes": fields[5], "phase_start_ns": fields[6],
            "driver_exit_observed_ns": fields[7], "archive_exit_observed_ns": fields[8],
            "driver_exit_observed_elapsed_ns": fields[7] - fields[6],
            "archive_exit_observed_elapsed_ns": fields[8] - fields[7],
            "phase_exit_observed_elapsed_ns": fields[8] - fields[6],
            "archive_bytes": fields[9], "file_count": fields[10],
            "plan_sha256": raw[offset + 96:offset + 128].hex(),
            "journal_sha256": raw[offset + 128:offset + 160].hex(),
            "archive_sha256": raw[offset + 160:offset + 192].hex()})
    result = {"schema": "hepta.runtime.current-native-phase-exit-observations.v1",
        "diagnostic_only": True, "qualification_inferred": False,
        "receipt": {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
        "native_monotonic_start_ns": header[2], "native_monotonic_end_ns": header[3],
        "native_exit_observed_elapsed_ns": header[3] - header[2], "phases": rows}
    (output / "native-master-receipt.bin").write_bytes(raw)
    (output / "native-phase-exit-observations.json").write_text(
        json.dumps(result, sort_keys=True, indent=2) + "\n")
    return result["receipt"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign-output", type=Path, required=True)
    parser.add_argument("--diagnostics", type=Path, required=True)
    args = parser.parse_args()
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda _signum, _frame: stop.set())
    cold = args.campaign_output / "acceptance/default-distribution/omitted/work-0/cold.native-cold/cold"
    qualification = cold / "qualification"
    observed, first_seen, captured = {}, {}, None
    with (args.diagnostics / "native-progress.jsonl").open("x") as output:
        def record(value):
            output.write(json.dumps(value, sort_keys=True) + "\n")
            output.flush()
        record({"schema": "hepta.runtime.current-native-progress.v1",
                "diagnostic_only": True, "qualification_inferred": False,
                "sampling_interval_seconds": 1, "observed_intervals_are_not_native_exact_durations": True,
                "source_modified": False, "original_budget_changed": False})
        while True:
            now = time.monotonic_ns()
            try:
                cpu = Path("/proc/stat").read_text().splitlines()[0].split()
                record({"kind": "cpu_sample", "monotonic_ns": now, "wall_time_ns": time.time_ns(),
                        "clock_ticks_per_second": os.sysconf("SC_CLK_TCK"),
                        "aggregate_cpu_counters": [int(value) for value in cpu[1:]]})
                if qualification.is_dir() and not qualification.is_symlink():
                    for phase in sorted(qualification.iterdir()):
                        value = phase.stat(follow_symlinks=False)
                        if not stat.S_ISDIR(value.st_mode):
                            continue
                        state = {"journal": ordinary_stat(phase / "evidence.hiaqj"),
                                 "archive": ordinary_stat(qualification / (phase.name + ".hiaqar"))}
                        if not any(state.values()):
                            continue
                        first_seen.setdefault(phase.name, now)
                        if state != observed.get(phase.name):
                            record({"kind": "phase_observation", "phase": phase.name,
                                    "monotonic_ns": now, "first_observed_ns": first_seen[phase.name],
                                    "elapsed_since_first_observation_ns": now - first_seen[phase.name],
                                    **state})
                            observed[phase.name] = state
                if captured is None:
                    captured = native_times(cold / "master.receipt", args.diagnostics)
                    if captured is not None:
                        record({"kind": "native_master_retained", "receipt": captured})
            except (OSError, ValueError, struct.error) as error:
                record({"kind": "observation_error", "monotonic_ns": now,
                        "type": type(error).__name__, "message": str(error)})
            if stop.is_set() or (args.diagnostics / "native-progress.stop").exists():
                break
            stop.wait(1)
        record({"kind": "observer_stopped", "monotonic_ns": time.monotonic_ns(),
                "observed_phase_count": len(observed), "native_master": captured})


if __name__ == "__main__":
    main()
