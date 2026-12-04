"""Derive an explicit parent materialization group from the complete V1 plan.

Copyright (c) 2026 Muvon Un Limited.
Only source parsing and immutable plan data are used. No project module,
archived program, compiler, original reader, or native gate is executed.
"""
from __future__ import annotations
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import time

ROOT = Path(__file__).resolve().parent
OLD_PLAN = {"bytes": 263253, "git_blob": "f2429595bb73180df36075fe7534dd4056bc6dba",
            "sha256": "d18c7d51f418fcd4a350ef6d34d89e6047329c839e536e06d9dc68db9cc5ab1f"}
SOURCE = {"bytes": 199224, "git_blob": "ece45fb8dc961397c394270e1f3328618e51f328",
          "sha256": "c4fea83804820a9627d525e623dcd78216ddd1df329ff3fbe86037283b609386"}
WRITERS = (76, 77)
EXPECTED_CLOSURE = (56, 57, 58, 59, 60, 61, 63, 64, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79)


def require(value, reason):
    if not value:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def encode(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def full_ast(node):
    return ast.dump(node, annotate_fields=True, include_attributes=False)


def dependencies(nodes):
    edges, latest = [], {}
    for index, node in enumerate(nodes):
        reads = {item.id for item in ast.walk(node) if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load)}
        stores = {item.id for item in ast.walk(node) if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store)}
        for item in ast.walk(node):
            if isinstance(item, ast.Import):
                stores.update(alias.asname or alias.name.split(".")[0] for alias in item.names)
            elif isinstance(item, ast.ImportFrom):
                stores.update(alias.asname or alias.name for alias in item.names)
        edges.extend({"name": name, "producer": latest[name], "consumer": index}
                     for name in sorted(reads - stores) if name in latest)
        latest.update({name: index for name in stores})
    return edges


def connected(edges, seeds):
    result = set(seeds)
    while True:
        previous = set(result)
        for edge in edges:
            pair = {edge["producer"], edge["consumer"]}
            if result & pair:
                result.update(pair)
        if result == previous:
            return sorted(result)


def derive(old_raw, source_raw):
    require(pin(old_raw) == OLD_PLAN and pin(source_raw) == SOURCE, "complete original plan/source differs")
    old = json.loads(old_raw)
    original = old["check_input_pins"]
    function = next(node for node in ast.parse(source_raw).body
                    if isinstance(node, ast.FunctionDef) and node.name == "check_input_pins")
    require(len(function.body) == 144 and len(original["statements"]) == 144
            and hashlib.sha256(full_ast(function).encode()).hexdigest() == original["original_function_ast_sha256"],
            "complete original statement AST differs")
    edges = dependencies(function.body)
    require(edges == original["dependencies"] and len(edges) == 51, "complete original dependency graph differs")
    for index, node in enumerate(function.body):
        row = original["statements"][index]
        require(row["index"] == index and row["ast_sha256"] == hashlib.sha256(full_ast(node).encode()).hexdigest()
                and full_ast(ast.parse(row["source"]).body[0]) == full_ast(node),
                "complete original statement source differs")
    closure = connected(edges, WRITERS)
    require(closure == list(EXPECTED_CLOSURE) and set(closure) <= set(original["groups"]["readers_a"]),
            "the complete materialization dependency closure differs")
    selected = copy.deepcopy(old)
    selected["schema"] = "hepta.runtime.r8-reader-two-process-statement-plan.v2"
    selected.pop("elapsed_seconds")
    current = selected["check_input_pins"]
    current["groups"]["serial_materialization"] = closure
    current["groups"]["readers_a"] = [index for index in original["groups"]["readers_a"] if index not in closure]
    for index in closure:
        current["statements"][index]["owner"] = "serial_materialization"
    owners = {index: name for name, indexes in current["groups"].items() for index in indexes}
    flattened = [index for indexes in current["groups"].values() for index in indexes]
    require(sorted(flattened) == list(range(144)), "every original statement must occur exactly once")
    require(all(indexes == sorted(set(indexes)) for indexes in current["groups"].values()),
            "original statement order within each group differs")
    require(all(owners[edge["producer"]] == owners[edge["consumer"]] and edge["producer"] < edge["consumer"]
                for edge in edges), "cross-group locals or original dependency order differs")
    require(current["cross_domain_dependencies"] == current["parent_values_required_by_workers"] == [],
            "no parent or worker locals may cross groups")
    require({key: len(value) for key, value in current["groups"].items()} == {
        "serial_admission": 11, "serial_materialization": 19, "readers_a": 26, "readers_b": 83, "serial_final": 5},
        "explicit group counts differ")
    selected["partition_successor"] = {
        "schema": "hepta.runtime.reader-parent-materialization.v1", "original_plan": OLD_PLAN,
        "original_schema": old["schema"], "original_author_elapsed_seconds": old["elapsed_seconds"],
        "original_groups": original["groups"], "actual_disk_materialization_statements": list(WRITERS),
        "complete_connected_closure": closure, "unchanged_dependency_edges": len(edges),
        "phase_order": ["serial_admission", "serial_materialization", ["readers_a", "readers_b"], "serial_final"],
        "serial_worker_statement_indices": sorted(current["groups"]["readers_a"] + current["groups"]["readers_b"]),
        "original_total_event_order_preserved": False, "all_original_dependency_orders_preserved": True,
        "cross_group_locals": [], "reader_result_cache": False,
        "worker_write_audit_preserved": True, "every_original_statement_once": True,
        "scope": "explicit source-derived grouping; no original gate or same-corpus AB qualification"}
    raw = encode(selected)
    inverse = copy.deepcopy(selected)
    provenance = inverse.pop("partition_successor")
    inverse["schema"] = provenance["original_schema"]
    inverse["elapsed_seconds"] = provenance["original_author_elapsed_seconds"]
    inverse["check_input_pins"]["groups"] = provenance["original_groups"]
    for index in closure:
        inverse["check_input_pins"]["statements"][index]["owner"] = "readers_a"
    require(encode(inverse) == old_raw, "complete grouping inverse differs from immutable original plan")
    return raw


def main():
    started = time.monotonic()
    deadline = started + 60
    def remaining():
        require(time.monotonic() < deadline, "one source-author deadline expired")
    def expired(signum, frame):
        raise TimeoutError("one source-author deadline expired")
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, 60)
    output = ROOT / sys.argv[1]
    require(not output.exists(), "create-only source-author output already exists")
    output.mkdir(mode=0o700)
    originals = {name: (ROOT / name).read_bytes() for name in ("plan-original-v1.json", "frozen_compare.py")}
    report = {"schema": "hepta.runtime.reader-parent-materialization.author.v1", "status": "HOLD",
              "budget_seconds": 60, "inputs": {name: pin(raw) for name, raw in originals.items()},
              "original_native_gate_executed": False, "project_modules_imported_or_executed": False}
    try:
        raw = derive(originals["plan-original-v1.json"], originals["frozen_compare.py"])
        report["plan"] = pin(raw)
        with (output / "plan.json").open("xb") as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        require(all((ROOT / name).read_bytes() == old for name, old in originals.items()), "complete source input changed")
        report["status"] = "PASS_SOURCE_DERIVATION_ONLY"
        remaining()
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        raw_report = encode(report)
        with (output / "report.json").open("xb") as stream:
            stream.write(raw_report); stream.flush(); os.fsync(stream.fileno())
        completed = False
        try:
            remaining()
            print(json.dumps({"status": report["status"], "plan": report.get("plan"),
                              "elapsed_seconds": report["elapsed_seconds"]}), flush=True)
            remaining()
            completed = report["status"] == "PASS_SOURCE_DERIVATION_ONLY"
        except BaseException as error:
            with (output / "terminal-hold.json").open("xb") as stream:
                stream.write(encode({"status": "HOLD", "first_report": pin(raw_report), "error": type(error).__name__}))
                stream.flush(); os.fsync(stream.fileno())
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    return 0 if completed else 1


if __name__ == "__main__":
    raise SystemExit(main())
