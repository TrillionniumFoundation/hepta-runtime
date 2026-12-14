#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare native HIA sorted queries and the unchanged original Rust query."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
NONE = (1 << 64) - 1
MAX = (1 << 32) - 1
INVALID, SHORT, GROW = 4294967295, 4294967294, 4294967248
PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
U = lambda raw, offset: struct.unpack_from("<Q", raw, offset)[0]

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pack_rows(rows):
    return b"".join(Q(*(NONE if value is None else value for value in row)) for row in rows)

def wire(rows, sources, names, position, payload=None):
    raw = pack_rows(rows) if payload is None else payload
    require(len(raw) == 48 * len(rows), "numeric row payload length differs")
    return b"SMQIN001" + Q(1, len(rows), sources, names, position["line"], position["column"], 0) + raw

def projected_rows(query):
    rows, indexes = [], []
    for mapping in query["mappings"]:
        generated, original = mapping["generated"], mapping["original"]
        row = [generated["line"] - 1, generated["column"]]
        if original is None:
            require(mapping["mapped"] is False, "original mapping flag differs")
            row += [None, None, None, None]
        else:
            require(mapping["mapped"] is True, "original mapping flag differs")
            row += [original["source_index"], original["line"] - 1,
                    original["column"], original["name_index"]]
        rows.append(row)
        indexes.append(int(mapping["section_pointer"].removeprefix("/oracle_rows/")))
    return rows, indexes

def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,
            "run python3 -I -B without optimization")
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("hepta", "oracle-build-manifest", "base-oracle-recipe", "mappings-root", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--smoke", action="store_true")
    a = p.parse_args()
    sys.path.insert(0, str(HERE))
    from query_vectors import fixtures, pipeline_maps
    from verify_query_oracle import verify
    oracle_binary, pins, oracle_proof = verify(a.oracle_build_manifest, a.base_oracle_recipe)
    def read(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        if path in pins:
            require(pins[path] == raw, "input changed after initial read: " + str(path))
        pins[path] = raw
        return raw
    for name in ("qualify_query.py", "query_vectors.py", "verify_query_oracle.py", "application_probe.py"):
        read(HERE / name)
    source_path = HERE / "generated-v1/source_map_query_v1.hepta"
    build = json.loads(read(HERE / "native-v1/BUILD.json"))
    image_path = HERE / "native-v1/source-map-query.image.bin"
    source, image = read(source_path), read(image_path)
    require(build["status"] == "PASS" and build["source"] == PIN(source) and build["image"] == PIN(image),
            "query native build evidence differs")
    require(build["compiler"]["sha256"] == "6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3",
            "query development compiler differs")
    composition = json.loads(read(HERE / "generated-v1/source_map_query_v1_composition.json"))
    errors = composition["errors"]
    core_source_path = a.mappings_root / "generated-v1/source_map_mappings_v1.hepta"
    core_image_path = a.mappings_root / "native-v1/source-map-mappings.image.bin"
    core_source, core_image = read(core_source_path), read(core_image_path)
    require(PIN(core_source)["sha256"] == "488506e3f0d5879eb8f8a2ec6abefad5a6f2f2c965078565889d2729733104f4"
            and PIN(core_image)["sha256"] == "d4a71029516d08371c2833ede5c3b3208c7f4b3b6b94116b9948c0d662989604",
            "upstream stable-sort HIA component differs")
    hepta = a.hepta.resolve(strict=True)
    sys.path.insert(0, str(hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine, _Owner, _View
    programs = {"query": assemble_program(source), "mappings": assemble_program(core_source)}
    images = {"query": (image_path, image), "mappings": (core_image_path, core_image)}
    vm_inputs = {}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(hepta) and path.is_file():
                vm_inputs[str(path.relative_to(hepta))] = PIN(read(path))
    a.output.mkdir(parents=True, exist_ok=False)
    original = subprocess.Popen([str(oracle_binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
    trace_path = a.output / "original-rust.jsonl.gz"
    trace = gzip.open(trace_path, "wb")
    observations = []
    counts = {"native_query_calls": 0, "native_upstream_calls": 0, "vm_complete_buffer_comparisons": 0,
              "original_requests": 0, "selected_rows_compared": 0, "original_error_matches": 0,
              "private_abi_controls": 0, "native_rust_materialized_large_tables": 0,
              "native_stable_sort_to_native_query_cases": 0}
    observed_statuses, observed_errors = set(), set()

    def oracle(request):
        raw = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
        original.stdin.write(raw)
        original.stdin.flush()
        response = original.stdout.readline()
        require(bool(response), "original Rust oracle closed stdout")
        number = counts["original_requests"]
        trace.write(json.dumps({"index": number, "request": raw.decode(), "response": response.decode()},
                               ensure_ascii=False, separators=(",", ":")).encode() + b"\n")
        counts["original_requests"] += 1
        return json.loads(response), number

    def execute(label, incoming, capacity, work_size, compare_vm=True, component="query"):
        directory = a.output / label
        directory.mkdir()
        (directory / "input.bin").write_bytes(incoming)
        selected_image, selected_bytes = images[component]
        request = {"format": "flat-x86-64-application-v1", "source": str(directory / "input.bin"),
                   "source_sha256": PIN(incoming)["sha256"], "image": str(selected_image),
                   "image_sha256": PIN(selected_bytes)["sha256"], "capacity": capacity,
                   "workspace_size": work_size, "output": str(directory / "output.bin"),
                   "workspace": str(directory / "workspace.bin")}
        request_path = directory / "request.json"
        request_path.write_text(json.dumps(request, sort_keys=True) + "\n")
        completed = subprocess.run([sys.executable, "-I", "-B", str(HERE / "application_probe.py"),
                                    str(request_path)], capture_output=True, timeout=25)
        (directory / "native.stdout").write_bytes(completed.stdout)
        (directory / "native.stderr").write_bytes(completed.stderr)
        require(completed.returncode == 0 and not completed.stderr,
                label + ": native observer failed: " + completed.stderr.decode(errors="replace"))
        receipt = json.loads(completed.stdout)
        output = (directory / "output.bin").read_bytes()
        workspace = (directory / "workspace.bin").read_bytes()
        require(receipt["status"] == "returned" and receipt["abi_status"] == 0,
                label + ": native ABI did not return")
        require(receipt["source_unchanged"] and receipt["readonly_source"] and
                receipt["sealed_read_execute_image"] and receipt["inaccessible_buffer_boundary_pages"]
                and receipt["forbidden_compiler_modules_loaded"] == [], label + ": ownership evidence differs")
        require(receipt["input_sha256"] == PIN(incoming)["sha256"] and
                receipt["artifact_sha256"] == PIN(selected_bytes)["sha256"] and
                receipt["output_sha256"] == PIN(output)["sha256"] and
                receipt["workspace_sha256"] == PIN(workspace)["sha256"] and
                receipt["runner_sha256"] == PIN(read(HERE / "application_probe.py"))["sha256"],
                label + ": native receipt hashes differ")
        value = receipt["core_u32"]
        if compare_vm:
            program = programs[component]
            vm_output, vm_work = bytearray([0xa5]) * capacity, bytearray([0x5a]) * work_size
            owners = [_Owner(-1, bytearray(incoming)), _Owner(-2, vm_output), _Owner(-3, vm_work)]
            machine = _Machine(program, 20000000, 64 << 20, None, 128)
            expected = machine.invoke(program.as_dict()["functions"][0],
                                      [_View(owners[0], False), _View(owners[1], True), _View(owners[2], True)])[0]
            require(owners[0].data == incoming and not machine.owners and not machine.chains
                    and machine.loans_started == machine.loans_ended, label + ": Core VM ownership changed")
            require(value == expected and output == vm_output and workspace == vm_work,
                    label + ": native/Core VM complete buffers differ")
            counts["vm_complete_buffer_comparisons"] += 1
        counts["native_query_calls" if component == "query" else "native_upstream_calls"] += 1
        observation = {"case": label, "component": component, "input": PIN(incoming), "output": PIN(output),
                       "workspace": PIN(workspace), "native_receipt": PIN(completed.stdout),
                       "core_u32": value, "vm_complete_buffers_compared": compare_vm,
                       "native_elapsed_ns": receipt["native_elapsed_ns"]}
        observations.append(observation)
        return value, output, workspace, observation

    def query_case(case, payload=None, upstream_case=None):
        request = {"op": "query", "rows": case["rows"], "source_count": case["source_count"],
                   "name_count": case["name_count"], "position": case["position"]}
        reference, reference_index = oracle(request)
        selected, indexes = projected_rows(reference["query"]) if reference["ok"] else ([], [])
        capacity = 64 + 48 * len(selected) + 37
        incoming = wire(case["rows"], case["source_count"], case["name_count"], case["position"], payload)
        value, output, workspace, observation = execute(case["label"], incoming, capacity, 93, case["vm"])
        require(output[:8] == b"SMQOUT01", case["label"] + ": wrong result format")
        if not reference["ok"]:
            status = U(output, 8)
            require(str(status) in errors and errors[str(status)] == reference["error"],
                    case["label"] + ": original error differs")
            require(value == 64 and output[16:64] == Q(NONE, NONE, NONE, NONE, 0, 0),
                    case["label"] + ": failed query released partial rows")
            require(workspace == bytes([0x5a]) * 93, case["label"] + ": failed query changed workspace")
            counts["original_error_matches"] += 1
            observed_errors.add(status)
        else:
            query = reference["query"]
            statuses = {"no_recorded_mapping": 0, "mapped": 1, "explicitly_unmapped": 2, "coincident_mappings": 3}
            status = statuses[query["status"]]
            matched = query["matched_generated_position"]
            line, column = (matched["line"] - 1, matched["column"]) if matched else (NONE, NONE)
            first = indexes[0] if indexes else NONE
            if indexes:
                require(indexes == list(range(first, first + len(indexes))),
                        case["label"] + ": original selection lost stable contiguous indices")
            require(output[:64] == b"SMQOUT01" + Q(0, status, line, column, first, len(selected), 0),
                    case["label"] + ": original selected position or query status differs")
            require(output[64:64 + 48 * len(selected)] == pack_rows(selected),
                    case["label"] + ": original selected rows or stable coincident order differ")
            require(query["requested"] == case["position"], case["label"] + ": original request changed")
            if selected:
                require(query["column_interpolated"] is False, "original unexpectedly interpolated columns")
            require(value == 64 + 48 * len(selected), case["label"] + ": returned extent differs")
            require(workspace[64:] == bytes([0x5a]) * 29, case["label"] + ": workspace tail changed")
            counts["selected_rows_compared"] += len(selected)
            observed_statuses.add(status)
        require(output[value:] == bytes([0xa5]) * (capacity - value), case["label"] + ": output tail changed")
        observation.update({"original_request": reference_index, "original_ok": reference["ok"],
                            "original_error": reference.get("error"), "selected_count": len(selected),
                            "input_row_count": len(case["rows"]), "upstream_native_case": upstream_case})
        if not case["vm"]:
            counts["native_rust_materialized_large_tables"] += 1
        if upstream_case:
            counts["native_stable_sort_to_native_query_cases"] += 1

    try:
        cases = fixtures()
        if a.smoke:
            cases = [cases[index] for index in (0, 1, 6, 12, 18, 28, 33)]
        for number, case in enumerate(cases):
            query_case(case)
            if number % 30 == 29:
                print(json.dumps({"progress": counts, "last": case["label"]}, sort_keys=True), flush=True)
        maps = pipeline_maps()[:2] if a.smoke else pipeline_maps()
        for number, mappings in enumerate(maps):
            label = "native-stable-sort-" + str(number)
            request = {"op": "decode_leaf", "map": {"version": 3, "sources": ["a.js", "b.js"],
                                                       "names": ["x", "y"], "mappings": mappings}}
            reference, reference_index = oracle(request)
            require(reference["ok"], label + ": upstream original fixture is invalid")
            rows = reference["sorted_rows"]
            encoded = mappings.encode()
            incoming = b"SMAPIN01" + Q(1, 2, 2, 2, 0, 0, 0, 0, 0, len(encoded), 0) + encoded
            needed = 32 + 48 * len(rows)
            value, output, work, observation = execute(label, incoming, needed + 37,
                                                       256 + 48 * len(rows) + 29, True, "mappings")
            require(value == needed and output[:32] == b"SMAPOUT1" + Q(0, len(rows), 0)
                    and output[32:needed] == pack_rows(rows), "native upstream stable sort differs from original")
            require(output[needed:] == bytes([0xa5]) * 37 and work[256 + 48 * len(rows):] == bytes([0x5a]) * 29,
                    "native upstream buffer tails changed")
            observation.update({"original_request": reference_index, "original_ok": True,
                                "sorted_row_count": len(rows)})
            for index, (line, column) in enumerate([(1, 0), (1, 5), (2, 0), (MAX, MAX)]):
                query_case({"label": label + "-query-" + str(index), "rows": rows, "source_count": 2,
                            "name_count": 2, "position": {"line": line, "column": column}, "vm": True},
                           output[32:needed], label)
        good_rows = [[0, 5, 0, 7, 9, 1], [0, 5, None, None, None, None]]
        good = wire(good_rows, 2, 2, {"line": 1, "column": 5})
        mutations = [("wrong-magic", b"INVALID!" + good[8:]), ("short-header", good[:63]),
                     ("truncated-row", good[:-1]), ("extra-byte", good + b"x")]
        for label, offset, value in [("version", 8, 2), ("wrong-count", 16, 1), ("source-count", 24, 16385),
                                     ("name-count", 32, 16385), ("query-line-over-u32", 40, 1 << 32),
                                     ("query-column-over-u32", 48, 1 << 32), ("reserved", 56, 1),
                                     ("mapping-line-upper", 64, MAX), ("mapping-column-over-u32", 72, 1 << 32),
                                     ("source-index", 80, 2), ("original-line-upper", 88, MAX),
                                     ("original-column-upper", 96, MAX), ("name-index", 104, 2),
                                     ("unmapped-original-field", 136, 0), ("unmapped-name-field", 152, 0)]:
            mutations.append((label, good[:offset] + Q(value) + good[offset + 8:]))
        unsorted = [[1, 0, None, None, None, None], [0, 5, None, None, None, None]]
        mutations.append(("unsorted-lines", wire(unsorted, 0, 0, {"line": 2, "column": 0})))
        unsorted = [[0, 6, None, None, None, None], [0, 5, None, None, None, None]]
        mutations.append(("unsorted-columns", wire(unsorted, 0, 0, {"line": 1, "column": 6})))
        if not a.smoke:
            mutations.append(("row-count-200001", b"SMQIN001" + Q(1, 200001, 0, 0, 1, 0, 0)
                              + Q(0, 0, NONE, NONE, NONE, NONE) * 200001))
        for label, incoming in mutations:
            value, output, work, observation = execute("abi-" + label, incoming, 256, 93)
            require(value == INVALID and output == bytes([0xa5]) * 256 and work == bytes([0x5a]) * 93,
                    label + ": invalid private frame changed state")
            counts["private_abi_controls"] += 1
        for capacity in (0, 1, 63):
            value, output, work, observation = execute("abi-short-output-" + str(capacity), good, capacity, 93)
            require(value == SHORT and output == bytes([0xa5]) * capacity and work == bytes([0x5a]) * 93,
                    "short output changed state")
            counts["private_abi_controls"] += 1
        for work_size in (0, 1, 63):
            value, output, work, observation = execute("abi-short-workspace-" + str(work_size), good, 256, work_size)
            require(value == SHORT and output == bytes([0xa5]) * 256 and work == bytes([0x5a]) * work_size,
                    "short workspace changed state")
            counts["private_abi_controls"] += 1
        needed = 64 + 48 * len(good_rows)
        for capacity in (64, needed - 1):
            value, output, work, observation = execute("abi-output-growth-" + str(capacity), good, capacity, 93)
            require(value == GROW and output[:32] == b"HGRWS002" + Q(2, needed, 0)
                    and output[32:] == bytes([0xa5]) * (capacity - 32) and work == bytes([0x5a]) * 93,
                    "output growth released partial query rows")
            counts["private_abi_controls"] += 1
        value, output, work, observation = execute("abi-exact-capacity", good, needed, 64)
        require(value == needed and output[64:] == pack_rows(good_rows), "exact capacity refused")
        counts["private_abi_controls"] += 1
        if not a.smoke:
            require(observed_statuses == {0, 1, 2, 3} and observed_errors == {1, 2},
                    "not all original query statuses and errors were exercised")
    finally:
        trace.close()
        original.stdin.close()
        returncode = original.wait(timeout=15)
        stderr = original.stderr.read()
        (a.output / "original.stderr").write_bytes(stderr)
        require(returncode == 0 and not stderr, "original Rust oracle ended abnormally")
    for path, original_bytes in pins.items():
        require(path.read_bytes() == original_bytes, "qualification input drift: " + str(path))
    report = {"schema": "hepta.runtime.source-map-query.equivalence.v1", "status": "SMOKE_PASS" if a.smoke else "PASS",
              "counts": counts, "query_statuses": sorted(observed_statuses), "original_errors": sorted(observed_errors),
              "observations": observations, "native_source": PIN(source), "native_image": PIN(image),
              "upstream_native_source": PIN(core_source), "upstream_native_image": PIN(core_image),
              "original_query_oracle": oracle_proof, "original_trace": PIN(trace_path.read_bytes()),
              "qualifier": PIN(read(Path(__file__))), "vectors": PIN(read(HERE / "query_vectors.py")),
              "oracle_verifier": PIN(read(HERE / "verify_query_oracle.py")),
              "native_probe": PIN(read(HERE / "application_probe.py")), "independent_core_vm_inputs": vm_inputs,
              "whole_sorted_input_validated_before_selected_rows": True, "terminal_inputs_rechecked": True,
              "maximum_native_input_bytes": 9600064, "maximum_selected_rows": 256,
              "large_tables_use_native_and_original_without_vm": True,
              "source_map_json_admission_owned_by_component": False,
              "metadata_and_content_rendering_owned_by_component": False,
              "pagination_owned_by_component": False, "public_route_registered": False,
              "production_activated": False, "whole_runtime_replaced": False, "old_stack_removal_qualified": False}
    (a.output / "RESULT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "counts", "query_statuses", "original_errors",
                                                  "native_source", "native_image")}, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()

