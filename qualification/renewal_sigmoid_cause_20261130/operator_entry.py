# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact two-argument science API with complete bounded package before exit."""
import hashlib
import importlib.util
import json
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
    resource.setrlimit(resource.RLIMIT_CPU, (20, 25))
    if len(sys.argv) != 4:
        raise ValueError("three fixed entry arguments")
    request_path, request_sha, protocol_sha = sys.argv[1:]
    here = Path(__file__).resolve().parent
    owner_raw = raw(here / "OPERATOR_OWNER_PROTOCOL.json", protocol_sha, 65536)
    owner = json.loads(owner_raw)
    if owner["status"] != "SEALED_FOR_ONE_OPERATOR_DIAGNOSTIC":
        raise ValueError("unsealed original operator entry")
    for name, expected in owner["local_sources"].items():
        raw(here / name, expected)
    spec = importlib.util.spec_from_file_location("_operator_entry_api", here / "operator_owner.py")
    api = importlib.util.module_from_spec(spec); spec.loader.exec_module(api)
    request_raw = api.read(request_path, request_sha, 65536)
    request = json.loads(request_raw)
    root = Path(request["owned_root"])
    archive = api.load(here / "operator_artifacts.py", "_operator_entry_archive",
                       owner["local_sources"]["operator_artifacts.py"])
    for name in api.PINNED_REQUEST:
        item = request[name]
        if item["sha256"] != owner["pins"][name]:
            raise ValueError("entry request pin " + name)
        api.read(item["path"], item["sha256"])
    study_raw = api.read(request["protocol"]["path"], request["protocol"]["sha256"], 65536)
    study = json.loads(study_raw)
    if study["status"] != "SEALED_FOR_ONE_ORIGINAL_OPERATOR" or study["scope"] != owner["scope"]:
        raise ValueError("sealed study scope")
    program_path = Path(request["program"]["path"])
    for name, expected in study["source_sha256"].items():
        api.read(program_path.parent / name, expected, 131072)

    def observe_cost():
        own = resource.getrusage(resource.RUSAGE_SELF)
        child = resource.getrusage(resource.RUSAGE_CHILDREN)
        return dict(cpu_seconds=own.ru_utime + own.ru_stime + child.ru_utime + child.ru_stime,
                    wall_seconds_upper=api.process_wall_upper())

    def budget():
        cost = observe_cost()
        if cost["cpu_seconds"] > 20 or cost["wall_seconds_upper"] > 40:
            raise TimeoutError("whole operator child including package")
        return cost

    config = dict(output=str(root / "attempt"), original_root=request["original_root"],
        fma_archive=request["fma_archive"], **{name:request[name]["path"] for name in
            ("profile", "numeric_reader", "native", "native_dynsym", "native_dynamic")})
    for name, body in (("REQUEST.json", request_raw), ("CONFIG.json", archive.encoded(config)),
            ("OPERATOR_OWNER_PROTOCOL.json", owner_raw), ("STUDY_PROTOCOL.json", study_raw)):
        archive.put(root / name, body)
    program = api.load(program_path, "_original_sigmoid_operator", request["program"]["sha256"])
    returned = error = None
    try:
        budget()
        if api.process_wall_upper() >= 5:
            raise TimeoutError("no original operator entry reserve")
        returned = program.execute(config, request["protocol"]["sha256"])
    except BaseException as exc:
        error = dict(type=type(exc).__name__, message_sha256=api.sha(str(exc).encode()))
    receipt = dict(schema="hepta.sigmoid.owned-entry.v1", protocol_sha256=request["protocol"]["sha256"],
        program_sha256=request["program"]["sha256"], scope=owner["scope"],
        returned_complete=None if not isinstance(returned, dict) else returned.get("complete_diagnostic"),
        returned_cause=None if not isinstance(returned, dict) else returned.get("causal_arithmetic_gates_passed"),
        error=error, measured_after_driver=observe_cost(), actual_api="execute(config, protocol_sha256)",
        archive_not_yet_complete=True)
    archive.put(root / "ENTRY.json", archive.encoded(receipt))
    # Only the authenticated package module is used, and uncertain inner writers
    # are rejected before inventory. A partial result never authorizes a retry.
    archive.package(root, request["protocol"]["sha256"], budget)
    budget()
    if error is not None or not isinstance(returned, dict) or returned.get("complete_diagnostic") is not True:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
