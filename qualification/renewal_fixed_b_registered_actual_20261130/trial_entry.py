# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Two-argument original source-native driver under one lower child envelope."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import sys


def raw(path, expected, cap=131072):
    with Path(path).open("rb") as stream:
        value = stream.read(cap + 1)
    if len(value) > cap or hashlib.sha256(value).hexdigest() != expected:
        raise ValueError("complete entry source identity")
    return value


def main():
    resource.setrlimit(resource.RLIMIT_CPU, (90, 95))
    if len(sys.argv) != 4:
        raise ValueError("fixed three launcher arguments")
    request_path, request_sha, protocol_sha = sys.argv[1:]
    here = Path(__file__).resolve().parent
    protocol_raw = raw(here / "OWNER_PROTOCOL.json", protocol_sha, 65536)
    protocol = json.loads(protocol_raw)
    if protocol["status"] != "SEALED_FOR_ONE_REGISTERED_FIXED_B_TRIAL":
        raise ValueError("unsealed entry")
    for name, pin in protocol["local_sources"].items():
        raw(here / name, pin)
    spec = importlib.util.spec_from_file_location("_q147_owner_api", here / "owned_trial.py")
    api = importlib.util.module_from_spec(spec); spec.loader.exec_module(api)
    request_raw = api.read(request_path, request_sha, 65536)
    request = json.loads(request_raw)
    root = Path(request["owned_root"])
    archive = api.load(here / "trial_artifacts.py", "_q147_entry_archive",
                       protocol["local_sources"]["trial_artifacts.py"])
    for name in ("program", "protocol", "mcp_helper", "runtime", "profile", "base_io", "base_source_bytes"):
        item = request[name]
        if item["sha256"] != protocol["pins"][name]:
            raise ValueError("entry request pin " + name)
        api.read(item["path"], item["sha256"])
    scientific_raw = api.read(request["protocol"]["path"], request["protocol"]["sha256"], 65536)
    scientific = json.loads(scientific_raw)
    if scientific["status"] != "SEALED_BEFORE_SINGLE_EXECUTION":
        raise ValueError("unsealed original-data program")
    program_path = Path(request["program"]["path"])
    for name, expected in scientific["source_sha256"].items():
        api.read(program_path.parent / name, expected, 131072)

    def observe_cost():
        own = resource.getrusage(resource.RUSAGE_SELF)
        child = resource.getrusage(resource.RUSAGE_CHILDREN)
        value = own.ru_utime + own.ru_stime + child.ru_utime + child.ru_stime
        wall = api.process_wall_upper()
        return dict(cpu_seconds=value, wall_seconds_upper=wall)

    def budget():
        cost = observe_cost()
        if cost["cpu_seconds"] > 90 or cost["wall_seconds_upper"] > 215:
            raise TimeoutError("complete registered-fixed-b-child budget including archive")
        return cost

    config = dict(protocol=request["protocol"]["path"], mcp_helper=request["mcp_helper"]["path"],
        runtime=request["runtime"]["path"], original_root=request["original_root"],
        base_io=request["base_io"]["path"], base_source_bytes=request["base_source_bytes"]["path"],
        owned_root=str(root / "attempt"))
    for name, value in (
        ("REQUEST.json", request_raw), ("OWNER_PROTOCOL.json", protocol_raw),
        ("TRIAL_PROTOCOL.json", scientific_raw), ("CONFIG.json", archive.encoded(config))):
        archive.put(root / name, value)
    program = api.load(program_path, "_q147_original_byte_program", request["program"]["sha256"])
    returned = error = None
    try:
        budget()
        if api.process_wall_upper() >= 5:
            raise TimeoutError("no fresh original driver reserve")
        returned = program.execute(config, request["protocol"]["sha256"])
    except BaseException as exc:
        error = dict(type=type(exc).__name__, message_sha256=api.sha(str(exc).encode()))
    receipt = dict(schema="hepta.renewal.registered-fixed-b-owned-entry.v1", protocol_sha256=request["protocol"]["sha256"],
        program_sha256=request["program"]["sha256"], returned=returned, error=error,
        measured_after_driver=observe_cost(), actual_api="execute(config, protocol_sha256)",
        archive_not_yet_complete=True, scope=protocol["scope"])
    archive.put(root / "ENTRY.json", archive.encoded(receipt))
    # Packaging follows only this already-authenticated module and completed writer state.
    # A missing/incomplete result remains a failed private attempt; never import fallback code.
    archive.package(root, request["runtime"]["sha256"], request["protocol"]["sha256"], budget)
    budget()
    if error is not None or not isinstance(returned, dict) or returned.get("all_pass") is not True:
        raise SystemExit(1)


if __name__ == "__main__":
    main()

