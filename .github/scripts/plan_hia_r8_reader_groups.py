"""Inventory exact original collector reader statements without running project code.
Copyright (c) 2026 Muvon Un Limited.
"""
from __future__ import annotations
import argparse
import ast
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import time
import textwrap

RUNTIME = "6f91f697f1025281f428267b1a871d46bc71fdec"
INPUTS = {
    "frozen_compare.py": ("ece45fb8dc961397c394270e1f3328618e51f328", 199224),
    "frozen_qualifier.py": ("5a5a1ec9e479a125c55df99abfb7e08cc267cf4d", 250617),
    "frozen_pipeline.py": ("0ce2395921ba7c972d658bd05e0a91a0bfb502bf", 38080),
}
BUDGET = 60

def require(value, reason):
    if not value:
        raise ValueError(reason)

def encode(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)+"\n").encode()

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def fingerprint(node):
    return ast.dump(node, annotate_fields=True, include_attributes=False)

def calls(node):
    return sorted(set(ast.unparse(item.func) for item in ast.walk(node) if isinstance(item, ast.Call)))

def names(node):
    reads = {item.id for item in ast.walk(node) if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load)}
    stores = {item.id for item in ast.walk(node) if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store)}
    for item in ast.walk(node):
        if isinstance(item, ast.Import):
            stores.update(alias.asname or alias.name.split(".")[0] for alias in item.names)
        elif isinstance(item, ast.ImportFrom):
            stores.update(alias.asname or alias.name for alias in item.names)
    return reads, stores

def report_keys(node, context):
    result = set()
    dynamic = []
    for item in ast.walk(node):
        if isinstance(item, ast.Subscript) and isinstance(item.value, ast.Name) and item.value.id == "report":
            if isinstance(item.ctx, context):
                if isinstance(item.slice, ast.Constant) and isinstance(item.slice.value, str):
                    result.add(item.slice.value)
                else:
                    dynamic.append(ast.unparse(item))
        if (context is ast.Load and isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute)
                and isinstance(item.func.value, ast.Name) and item.func.value.id == "report"
                and item.func.attr == "get" and item.args):
            if isinstance(item.args[0], ast.Constant) and isinstance(item.args[0].value, str):
                result.add(item.args[0].value)
            else:
                dynamic.append(ast.unparse(item))
    return sorted(result), sorted(set(dynamic))

def describe(raw, function):
    source = raw.decode("utf-8")
    tree = ast.parse(source)
    found = [item for item in tree.body if isinstance(item, ast.FunctionDef) and item.name == function]
    require(len(found) == 1, "exact one original function required")
    fn = found[0]
    rows, edges, latest = [], [], {}
    for index, node in enumerate(fn.body):
        reads, stores = names(node)
        external = reads - stores
        dependencies = []
        for name in sorted(external):
            if name in latest:
                dependencies.append({"name": name, "producer": latest[name], "consumer": index})
        edges.extend(dependencies)
        read_keys, dynamic_reads = report_keys(node, ast.Load)
        written_keys, dynamic_writes = report_keys(node, ast.Store)
        segment = textwrap.dedent("\n".join(source.splitlines()[node.lineno-1:node.end_lineno]))
        row = {"index": index, "kind": type(node).__name__, "first_line": node.lineno,
               "last_line": node.end_lineno, "source": segment,
               "source_pin": pin(segment.encode()), "ast_sha256": hashlib.sha256(fingerprint(node).encode()).hexdigest(),
               "load_names": sorted(reads), "store_names": sorted(stores),
               "external_names": sorted(external), "calls": calls(node),
               "input_report_keys": read_keys, "dynamic_report_reads": dynamic_reads,
               "output_report_keys": written_keys, "dynamic_report_writes": dynamic_writes,
               "dependencies": dependencies}
        rows.append(row)
        latest.update({name: index for name in stores})
    require(all(ast.parse(row["source"]).body for row in rows), "each complete statement must parse")
    rebuilt = ast.FunctionDef(name=fn.name, args=fn.args, body=[ast.parse(row["source"]).body[0] for row in rows],
                              decorator_list=fn.decorator_list, returns=fn.returns, type_comment=fn.type_comment,
                              type_params=getattr(fn, "type_params", []))
    require(fingerprint(rebuilt) == fingerprint(fn), "complete statement concatenation differs from original AST")
    return fn, rows, edges

def reader_plan(raw):
    fn, rows, edges = describe(raw, "check_input_pins")
    prefix_end = next(row["index"] for row in rows
                      if "required matching-source full cold evidence differs" in row["source"]) + 1
    suffix_start = next(row["index"] for row in rows
                        if row["source"].startswith('for collection in ("rust_oracle_inputs", "python_reference_inputs"):'))
    require(0 < prefix_end < suffix_start < len(rows), "exact serial boundaries required")
    middle = set(range(prefix_end, suffix_start))
    parents = {index: index for index in middle}
    def find(index):
        while parents[index] != index:
            index = parents[index]
        return index
    def union(left, right):
        left, right = find(left), find(right)
        if left != right:
            parents[max(left, right)] = min(left, right)
    for edge in edges:
        if edge["producer"] in middle and edge["consumer"] in middle:
            union(edge["producer"], edge["consumer"])
    components = {}
    for index in sorted(middle):
        components.setdefault(find(index), []).append(index)
    assignments = {}
    for component in components.values():
        expressions = [call for index in component for call in rows[index]["calls"]]
        a = any(any(part in call for part in ("shell", "capture_gate", "view_", "runtime_mcp", "filesystem"))
                for call in expressions)
        for index in component:
            assignments[index] = "readers_a" if a else "readers_b"
    for row in rows:
        index = row["index"]
        row["owner"] = "serial_admission" if index < prefix_end else "serial_final" if index >= suffix_start else assignments[index]
    imports = []
    for edge in edges:
        producer, consumer = rows[edge["producer"]]["owner"], rows[edge["consumer"]]["owner"]
        require(not (producer.startswith("readers_") and consumer.startswith("readers_") and producer != consumer),
                "parallel groups cross a local dependency")
        if producer != consumer:
            imports.append({**edge, "from": producer, "to": consumer})
    required_parent_values = sorted({edge["name"] for edge in imports
                                    if edge["from"] == "serial_admission" and edge["to"].startswith("readers_")})
    required_final_values = [edge for edge in imports if edge["from"].startswith("readers_") and edge["to"] == "serial_final"]
    require(not required_final_values, "final serial code requires worker locals")
    require(all(not row["output_report_keys"] and not row["dynamic_report_writes"] for row in rows),
            "original check function directly mutates report")
    groups = {owner: [row["index"] for row in rows if row["owner"] == owner]
              for owner in ("serial_admission", "readers_a", "readers_b", "serial_final")}
    require(all(groups.values()), "all four execution domains must be nonempty")
    require(sorted(index for indexes in groups.values() for index in indexes) == list(range(len(rows))),
            "every original statement exactly once")
    return {"function": fn.name, "original_function_ast_sha256": hashlib.sha256(fingerprint(fn).encode()).hexdigest(),
            "argument_ast": ast.dump(fn.args, include_attributes=False), "statements": rows,
            "dependencies": edges, "cross_domain_dependencies": imports,
            "parent_values_required_by_workers": required_parent_values,
            "groups": groups, "complete_original_function_ast_reconstructed": True,
            "all_statement_indices_once": True, "parallel_reader_evaluation_implemented": False,
            "raw_reader_results_required_not_pass_summaries": True,
            "all_transitive_reader_function_bodies_are_unchanged": True,
            "transitive_reader_write_audit_still_required": True}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    start = time.monotonic()
    deadline = start + BUDGET
    def remaining():
        require(time.monotonic() < deadline, "one absolute source-audit deadline expired")
    def expired(signum, frame):
        raise TimeoutError("one absolute source-audit deadline expired")
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, BUDGET)
    args.output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.r8-reader-two-process-statement-plan.v1", "status": "HOLD",
              "runtime": RUNTIME, "budget_seconds": BUDGET, "native_or_machine_code_executed": False,
              "project_modules_executed_or_imported": False, "parallel_product_qualified": False}
    completed = False
    try:
        originals = {}
        before = {}
        for name, (blob, size) in INPUTS.items():
            raw = (args.inputs / name).read_bytes()
            before[name] = pin(raw)
            require(before[name]["git_blob"] == blob and before[name]["bytes"] == size, "complete frozen source pin differs")
            originals[name] = raw
        report["input_pins"] = before
        report["check_input_pins"] = reader_plan(originals["frozen_compare.py"])
        fn, rows, edges = describe(originals["frozen_qualifier.py"], "collect_native_evidence")
        report["collector"] = {"function": fn.name, "statements": rows, "dependencies": edges,
            "original_function_ast_sha256": hashlib.sha256(fingerprint(fn).encode()).hexdigest(),
            "all_writes_and_retirements_stay_serial": True, "no_parallel_collector_selected": True}
        report["inputs_after"] = {name: pin((args.inputs / name).read_bytes()) for name in INPUTS}
        require(report["inputs_after"] == before, "source audit input changed")
        report["status"] = "SOURCE_STATEMENT_PLAN_COMPLETE"
        remaining()
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        report["elapsed_seconds"] = time.monotonic()-start
        raw = encode(report)
        path = args.output / "plan.json"
        with path.open("xb") as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        try:
            remaining()
            carrier = base64.b64encode(gzip.compress(raw, mtime=0)).decode()
            print("R8_READER_PLAN " + json.dumps({"pin": pin(raw), "gzip_base64": carrier}, sort_keys=True), flush=True)
            remaining()
            completed = report["status"] == "SOURCE_STATEMENT_PLAN_COMPLETE"
        except BaseException as error:
            with (args.output / "terminal-hold.json").open("xb") as stream:
                stream.write(encode({"status": "HOLD", "first_report": pin(raw), "error": type(error).__name__}))
                stream.flush(); os.fsync(stream.fileno())
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    return 0 if completed else 1

if __name__ == "__main__":
    raise SystemExit(main())
