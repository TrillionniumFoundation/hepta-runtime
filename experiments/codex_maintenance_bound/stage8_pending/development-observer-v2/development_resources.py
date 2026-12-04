#!/usr/bin/env python3
"""Actual cgroup accounting for the independent upstream-development profile.

This module never changes a resource limit or cgroup. The caller must launch its
own transient unit with MemoryMax=16 GiB and set MemorySwapMax=0 when the kernel
has that controller. This replaces the *development test* RLIMIT_AS profile;
it does not alter the frozen maintenance experiment or its execution adapter.
"""
from __future__ import annotations
import os
from pathlib import Path, PurePosixPath
import re
import resource
import time

MEMORY_MAX = 16 << 30
SCHEMA = "hepta.runtime.codex-development-cgroup-profile.v1"

def require(value, reason):
    if not value:
        raise ValueError(reason)

def _text(path, maximum=32768):
    with open(path, "rb") as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, "bounded kernel observation exceeded")
    return raw.decode("ascii")

def _number(text):
    value = text.strip()
    require(re.fullmatch(r"0|[1-9][0-9]*", value) is not None,
            "exact nonnegative kernel counter required")
    return int(value)

def _identity(pid):
    raw = _text(Path("/proc") / str(pid) / "stat")
    fields = raw[raw.rfind(")") + 2:].split()
    require(len(fields) >= 20, "incomplete process identity")
    return {"pid": pid, "ppid": int(fields[1]), "start_ticks": int(fields[19]),
            "state": fields[0]}

def _cgroup(pid="self"):
    raw = _text(Path("/proc") / str(pid) / "cgroup")
    rows = raw.splitlines()
    require(len(rows) == 1 and rows[0].startswith("0::/"),
            "one actual unified cgroup hierarchy required")
    relative = rows[0][3:]
    p = PurePosixPath(relative)
    require(p.is_absolute() and str(p) == relative and ".." not in p.parts,
            "noncanonical cgroup path")
    path = Path("/sys/fs/cgroup").joinpath(*p.parts[1:])
    require(path.resolve(strict=True) == path, "cgroup path contains a link")
    return raw, relative, path

def _events(path):
    result = {}
    for line in _text(path).splitlines():
        fields = line.split()
        require(len(fields) == 2 and fields[0] not in result,
                "incomplete or duplicate memory event")
        result[fields[0]] = _number(fields[1])
    require({"low", "high", "max", "oom", "oom_kill"} <= set(result),
            "mandatory actual memory events missing")
    return result

def parse_address_space_line(line):
    require(type(line) is str, "one original kernel limits line required")
    match = re.fullmatch(
        r"Max address space[ \t]+(unlimited|0|[1-9][0-9]*)"
        r"[ \t]+(unlimited|0|[1-9][0-9]*)[ \t]+bytes[ \t]*", line)
    require(match is not None, "unrecognized kernel address-space limits")
    values = tuple(resource.RLIM_INFINITY if x == "unlimited" else _number(x)
                   for x in match.groups())
    require(all(value == resource.RLIM_INFINITY or 0 <= value <= (1 << 64) - 1
                for value in values), "address-space limit exceeds the kernel unsigned range")
    require(values[1] == resource.RLIM_INFINITY
            or 0 <= values[0] <= values[1], "address-space soft/hard ordering differs")
    return {"soft": values[0], "hard": values[1], "raw_line": line}

def _address_space(pid="self"):
    raw = _text(Path("/proc") / str(pid) / "limits")
    lines = [line for line in raw.splitlines() if line.startswith("Max address space")]
    require(len(lines) == 1, "actual address-space limits missing")
    return parse_address_space_line(lines[0])

def systemd_properties(raw):
    require(type(raw) is bytes and len(raw) <= 32768, "bounded original systemd stdout required")
    result = {}
    for line in raw.decode("utf-8").splitlines():
        require("=" in line, "invalid systemd property")
        key, value = line.split("=", 1)
        require(key and key not in result, "duplicate systemd property")
        result[key] = value
    return result

def owned_unit_name():
    _raw, relative, _path = _cgroup()
    name = PurePosixPath(relative).name
    require(re.fullmatch(r"hepta-runtime-job-[a-z0-9-]+\.service", name) is not None,
            "development profile requires its own H transient unit")
    return name

class CgroupBudget:
    def __init__(self, properties):
        require(type(properties) is dict, "actual systemd property observation required")
        raw, relative, path = _cgroup()
        unit = owned_unit_name()
        require(properties.get("Id") == unit
                and properties.get("ControlGroup") == relative
                and properties.get("ActiveState") == "active",
                "systemd unit does not name this actual process cgroup")
        require(properties.get("MemoryMax") == str(MEMORY_MAX),
                "actual unit MemoryMax is not the frozen development physical-memory cap")
        main_pid = _number(properties.get("MainPID", ""))
        require(main_pid > 1, "active systemd MainPID missing")
        chain, seen, pid = [], set(), os.getpid()
        while pid > 1 and pid not in seen:
            seen.add(pid)
            row = _identity(pid)
            require(_cgroup(pid)[1] == relative, "controller ancestry escaped its unit")
            chain.append(row)
            if pid == main_pid:
                break
            pid = row["ppid"]
        require(chain and chain[-1]["pid"] == main_pid,
                "this observer is not descended from the observed unit MainPID")
        before = path.stat()
        self.path = path
        self.relative = relative
        self.unit = unit
        self.directory_identity = [before.st_dev, before.st_ino]
        self.address_space = resource.getrlimit(resource.RLIMIT_AS)
        actual_as = _address_space()
        require((actual_as["soft"], actual_as["hard"]) == self.address_space,
                "kernel address-space observation disagrees with getrlimit")
        swap_exists = (path / "memory.swap.max").exists()
        if swap_exists:
            require(properties.get("MemorySwapMax") == "0",
                    "supported unit swap cap must be zero before binding")
        self.binding = {
            "schema": SCHEMA, "unit": unit, "control_group": relative,
            "directory_identity": self.directory_identity,
            "systemd_properties": dict(properties), "controller_ancestry": chain,
            "memory_max": MEMORY_MAX, "swap_controller_present": swap_exists,
            "inherited_address_space": actual_as,
            "address_space_policy": "inherited unchanged; former 16-GiB RLIMIT_AS gate remains failed",
            "frozen_maintenance_adapter_changed": False,
            "untrusted_candidate_confinement_claim": False,
        }
        self.first = self.snapshot()
        self.binding["first_kernel_snapshot"] = self.first

    def snapshot(self):
        _raw, relative, path = _cgroup()
        identity = path.stat()
        require(relative == self.relative and path == self.path
                and [identity.st_dev, identity.st_ino] == self.directory_identity,
                "actual cgroup identity changed")
        require(resource.getrlimit(resource.RLIMIT_AS) == self.address_space,
                "development observer address-space limits changed")
        maximum = _number(_text(path / "memory.max"))
        require(maximum == MEMORY_MAX, "actual cgroup memory.max changed or is unbounded")
        result = {
            "observed_monotonic_ns": time.monotonic_ns(), "memory_max": maximum,
            "memory_current": _number(_text(path / "memory.current")),
            "memory_peak": _number(_text(path / "memory.peak")),
            "memory_events": _events(path / "memory.events"),
            "address_space": _address_space(),
        }
        if self.binding["swap_controller_present"]:
            result["memory_swap_max"] = _number(_text(path / "memory.swap.max"))
            result["memory_swap_current"] = _number(_text(path / "memory.swap.current"))
            require(result["memory_swap_max"] == 0, "actual supported swap cap changed")
        return result

    def child(self, pid):
        before = _identity(pid)
        raw, relative, _path = _cgroup(pid)
        limits = _address_space(pid)
        after = _identity(pid)
        require(before["pid"] == after["pid"] and before["start_ticks"] == after["start_ticks"]
                and before["ppid"] == after["ppid"] and relative == self.relative,
                "actual owned child identity or cgroup changed")
        require((limits["soft"], limits["hard"]) == self.address_space,
                "child did not inherit the recorded address-space limits")
        return {"identity": before, "control_group": relative,
                "raw_cgroup": raw, "address_space": limits}

    @staticmethod
    def verify_interval(before, after):
        require(before["memory_max"] == after["memory_max"] == MEMORY_MAX,
                "physical-memory cap differs across the call")
        require(after["memory_peak"] >= before["memory_peak"],
                "actual memory peak reset or went backwards")
        require(before["address_space"] == after["address_space"],
                "address-space limits changed during the call")
        require(set(before["memory_events"]) == set(after["memory_events"]),
                "actual memory-event fields changed")
        for key, value in before["memory_events"].items():
            require(after["memory_events"][key] >= value, "memory-event counter went backwards")
        require(after["memory_events"]["oom"] == before["memory_events"]["oom"]
                and after["memory_events"]["oom_kill"] == before["memory_events"]["oom_kill"],
                "actual cgroup OOM occurred; original failed cost must be retained")
