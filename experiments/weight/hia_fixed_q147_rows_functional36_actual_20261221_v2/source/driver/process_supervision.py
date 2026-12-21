"""Unchanged proc/identity watchdog helpers from the qualified F64 launcher.
Ordinary resource cleanup only; no fault injection or recovery experiment.
"""
from pathlib import Path
import os
import signal
from io_support import need

def proc_snapshot():
    records = {}
    entries = [x for x in Path("/proc").iterdir() if x.name.isdigit()]
    need(len(entries) <= 4096, "bounded proc inventory")
    page = os.sysconf("SC_PAGE_SIZE")
    for directory in entries:
        try:
            raw = (directory / "stat").read_text()
        except (FileNotFoundError, ProcessLookupError):
            continue
        end = raw.rfind(")")
        need(end > 0, "proc stat comm boundary")
        values = raw[end + 2:].split()
        need(len(values) >= 22, "proc stat fields")
        pid = int(directory.name)
        records[pid] = {
            "pid": pid, "ppid": int(values[1]),
            "pgrp": int(values[2]), "session": int(values[3]),
            "start_ticks": int(values[19]),
            "own_ticks": int(values[11]) + int(values[12]),
            "reaped_child_ticks": int(values[13]) + int(values[14]),
            "rss_bytes": max(0, int(values[21])) * page,
            "state": values[0],
        }
    return records, len(entries)


def sample_tree(worker_pid, hz, identities, worker_unreaped=True):
    # clang_capture starts link guards in new sessions. Follow PPID ancestry
    # across sessions; retained PID/start pairs keep known orphans observable.
    snapshot, count = proc_snapshot()
    owned = {
        pid for pid, row in snapshot.items()
        if (pid, row["start_ticks"]) in identities
    }
    if worker_unreaped and worker_pid in snapshot:
        owned.add(worker_pid)
    changed = True
    while changed:
        changed = False
        for pid, row in snapshot.items():
            if pid not in owned and row["ppid"] in owned:
                owned.add(pid)
                changed = True
    members = [snapshot[pid] for pid in sorted(owned)]
    for row in members:
        identities.add((row["pid"], row["start_ticks"]))
    ticks = sum(row["own_ticks"] + row["reaped_child_ticks"] for row in members)
    rss = sum(row["rss_bytes"] for row in members)
    return {
        "sampled_CPU_seconds": ticks / hz, "sampled_RSS_sum_bytes": rss,
        "members": members, "proc_inventory_count": count,
        "observed_identity_count": len(identities),
        "membership": "PPID transitive closure plus observed PID/start-time identities; sessions may differ",
        "unobserved_short_lived_children": "covered only after reaping in cumulative ticks/final rusage; not independently observed",
    }


def kill_tree(worker_pid, identities, worker_unreaped=True):
    actions = []
    if worker_unreaped:
        try:
            os.killpg(worker_pid, signal.SIGKILL)
            actions.append({"target": worker_pid, "scope": "worker_process_group", "action": "SIGKILL"})
        except ProcessLookupError:
            try:
                os.kill(worker_pid, signal.SIGKILL)
                actions.append({"target": worker_pid, "scope": "own_unreaped_child", "action": "SIGKILL"})
            except ProcessLookupError:
                actions.append({"target": worker_pid, "action": "already_absent"})
    for pid, start in sorted(identities):
        try:
            raw = (Path("/proc") / str(pid) / "stat").read_text()
            end = raw.rfind(")")
            values = raw[end + 2:].split()
            if end <= 0 or len(values) < 20 or int(values[19]) != start:
                actions.append({"target": pid, "action": "identity_mismatch_skip"})
                continue
        except (FileNotFoundError, ProcessLookupError):
            continue
        except (OSError, ValueError) as error:
            actions.append({"target": pid, "action": "identity_unavailable_skip", "error": repr(error)})
            continue
        try:
            os.kill(pid, signal.SIGKILL)
            actions.append({"target": pid, "start_ticks": start,
                            "scope": "observed_descendant_identity", "action": "SIGKILL"})
        except ProcessLookupError:
            actions.append({"target": pid, "start_ticks": start, "action": "already_absent"})
    return actions


def rusage_dict(value):
    return {
        "user_CPU_seconds": value.ru_utime,
        "system_CPU_seconds": value.ru_stime,
        "CPU_seconds": value.ru_utime + value.ru_stime,
        "maxrss_KiB": value.ru_maxrss,
        "minor_faults": value.ru_minflt,
        "major_faults": value.ru_majflt,
    }



