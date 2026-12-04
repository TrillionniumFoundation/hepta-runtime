"""Data-only independent readback of the actual original900 collector.

No archived source is imported, compiled, or executed. AST parsing below only
compares the complete frozen source and retained generated statement bodies.
The original gate has already terminated; this reader grants no new tuple scope.
"""
from __future__ import annotations

import ast
import copy
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import signal
import sys
import time
import traceback
import zipfile

BASE = Path(__file__).resolve().parent
RUN = 47315807199
JOB = 144983929823
CANDIDATE = "a02ac3c02af21e49dd51cbb7d577b70fd86a5c38"
RUNTIME = "6f91f697f1025281f428267b1a871d46bc71fdec"
TREE = "16636b86ff8632d18444d9ff1b61c54b88cd8726"
COMPILER = "d3e2c90173cf733e42b299d0c4274df4b593a12f"
INVOCATION = "47239181793-1"
PREPARED = "2f0350629f5c91a614d5b2c96c3858503a790f386219c84d38c52a47c450b425"
GROUPS = ("serial_admission", "serial_materialization", "readers_a", "readers_b", "serial_final")
EXPECTED_ARTIFACTS = {
    15832686346: (482, "a45a9bb7bccb378df74bca12b8bfc61668c3707d5a69c5d58533f26cd1cdc00b"),
    15832252304: (14371, "afbf6f7c1cb2a0970bb636908a81e2e3d9f25c7f2bbfb3b45139deb095dbce89"),
    15831513625: (9673262, "637e86fe72ece369d51905608b0e19222ba725778422ed8c76c4dfe6804f1583"),
    15830659827: (26844703, "cd4ec9d05b416891d63a129ac2a56ff8e447279d82beaeca274af1069614d660"),
}
START = time.monotonic()
DEADLINE = START + 60
REPORT = {"schema": "hepta.runtime.original900.actual-independent-readback.v1",
          "status": "READING", "run": RUN, "job": JOB, "candidate": CANDIDATE,
          "runtime": RUNTIME, "runtime_tree": TREE, "compiler": COMPILER,
          "invocation": INVOCATION, "data_only_budget_seconds": 60,
          "artifact_source_executed": False, "gate_reexecuted": False,
          "F23_R9_or_installed_qualification_inherited": False,
          "old_cancelled_run_reclassified": False}


def check(value, message):
    if not value:
        raise ValueError(message)
    if time.monotonic() >= DEADLINE:
        raise TimeoutError("data-only independent readback 60 seconds")


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False,
                       separators=(",", ":")) + "\n").encode()


def pairs(items):
    result = {}
    for name, value in items:
        if name in result:
            raise ValueError("duplicate JSON key: " + name)
        result[name] = value
    return result


def loads(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def raw_field(raw, wanted):
    text = raw.decode()
    decoder = json.JSONDecoder(object_pairs_hook=pairs)
    at = text.index("{") + 1
    while True:
        while text[at].isspace() or text[at] == ",":
            at += 1
        if text[at] == "}":
            break
        key, at = decoder.raw_decode(text, at)
        while text[at].isspace():
            at += 1
        check(text[at] == ":", "top-level JSON key delimiter")
        at += 1
        while text[at].isspace():
            at += 1
        start = at
        _, at = decoder.raw_decode(text, at)
        if key == wanted:
            return text[start:at].encode()
    raise ValueError("missing complete raw JSON field: " + wanted)


def cleanup(row, label):
    check(row["complete"] is True and row["observed_echild"] is True
          and row["errors"] == [] and row["remaining_children"] == []
          and row["cleanup_seconds"] == 3 and 0 <= row["elapsed_seconds"] <= 3,
          label + " complete original cleanup")


def full_ast(node):
    return ast.dump(node, annotate_fields=True, include_attributes=False)


class RemoveObservation(ast.NodeTransformer):
    def visit_Call(self, node):
        node = self.generic_visit(node)
        if isinstance(node.func, ast.Name) and node.func.id == "_observed_reader_call":
            check(len(node.args) >= 2 and isinstance(node.args[0], ast.Constant),
                  "generated observation call must have exact explicit label and function")
            return ast.Call(func=node.args[1], args=node.args[2:], keywords=node.keywords)
        return node


def marker(node, function, index):
    return full_ast(node) == full_ast(ast.Expr(value=ast.Call(
        func=ast.Name(id=function, ctx=ast.Load()), args=[ast.Constant(index)], keywords=[])))


def main():
    prior_raw = (BASE / "collector4-readback.json").read_bytes()
    prior = loads(prior_raw)
    check(prior["status"] == "ALL_FOUR_ZIPS_ALL_MEMBERS_CRC_SHA_READ"
          and prior["zip_bytes"] == 36532818 and prior["logical_bytes"] == 236032856,
          "prior four official ZIP readback scope")
    REPORT["prior_complete_zip_reader"] = pin(prior_raw)
    archives, all_member_rows, handles = {}, {}, []
    try:
        for row in prior["artifacts"]:
            ident = row["artifact"]["id"]
            check(ident in EXPECTED_ARTIFACTS, "unexpected original artifact")
            expected = EXPECTED_ARTIFACTS[ident]
            path = Path(row["zip_path"])
            stream = path.open("rb")
            handles.append(stream)
            before = path.stat()
            raw = stream.read()
            check((len(raw), hashlib.sha256(raw).hexdigest()) == expected,
                  "complete official ZIP bytes changed: " + str(ident))
            stream.seek(0)
            z = zipfile.ZipFile(stream)
            archives[ident] = z
            infos = z.infolist()
            check(len(infos) == len({i.filename for i in infos}), "duplicate ZIP namespace")
            rows = {m["name"]: m for m in row["complete_members"]}
            check(set(rows) == set(z.namelist()), "original ZIP complete inventory changed")
            for info in infos:
                check(info.file_size == rows[info.filename]["bytes"]
                      and info.CRC == rows[info.filename]["crc32"], "ZIP central member binding")
            all_member_rows[ident] = rows
            check(before == path.stat(), "official ZIP named identity changed")
        check(set(archives) == set(EXPECTED_ARTIFACTS), "all four official ZIPs required")

        def read(ident, name):
            raw = archives[ident].read(name)
            expected = all_member_rows[ident][name]
            check(pin(raw)["sha256"] == expected["sha256"] and len(raw) == expected["bytes"],
                  "actual selected member full SHA: " + name)
            return raw

        observer = 15831513625
        clock_raw = read(observer, "clock.json")
        jobs_raw = read(observer, "actions-jobs.json")
        clock_record = loads(clock_raw)
        clock = clock_record["clock"]
        jobs = loads(jobs_raw)
        actual_api_raw = (BASE / "exact-attempt-jobs-terminal.json").read_bytes()
        actual_api = loads(actual_api_raw)
        actuals = [j for j in actual_api["jobs"] if j["id"] == JOB]
        check(len(actuals) == 1, "unique actual terminal collector job")
        actual = actuals[0]
        expected_job = clock["actual_job"]
        check(actual["status"] == "completed" and actual["conclusion"] == "success"
              and actual["head_sha"] == CANDIDATE and actual["run_id"] == RUN
              and actual["run_attempt"] == 1, "actual original900 terminal status")
        for key in ("id", "name", "runner_id", "runner_name", "head_sha", "started_at", "run_id", "run_attempt"):
            check(actual[key] == expected_job[key], "clock/terminal exact job field: " + key)
        candidates = [j for j in jobs["jobs"] if j["name"] == actual["name"]
                      and j["runner_name"] == actual["runner_name"]]
        check(len(candidates) == 1 and candidates[0] == expected_job,
              "full initial API exact unique runner/job")
        check(clock["complete_jobs_response"] == pin(jobs_raw), "clock full API response pin")
        elapsed_upper = (parsedate_to_datetime(clock["http_date"])
                         - timestamp(actual["started_at"])).total_seconds() + 1
        check(elapsed_upper == 531 == clock["server_elapsed_seconds_upper"],
              "independent HTTP Date plus conservative second")
        deadline = clock["request_sent_monotonic"] + 900 - elapsed_upper
        check(deadline == clock["absolute_deadline_monotonic"]
              and 0 <= clock["response_received_monotonic"] - clock["request_sent_monotonic"] <= 15
              and clock["request_seconds"] == clock["response_received_monotonic"] - clock["request_sent_monotonic"]
              and clock["job_seconds"] == 900 and clock["fresh_stage_budget_created"] is False
              and clock["local_utc_used"] is False and clock["http_age"] is None,
              "same absolute job clock derived from request start")
        whole_seconds = (timestamp(actual["completed_at"]) - timestamp(actual["started_at"])).total_seconds()
        check(whole_seconds == 877 < 900, "actual complete job including all poststeps within original900")
        step_map = {s["number"]: s for s in actual["steps"]}
        check(len(step_map) == len(actual["steps"]), "unique original actual steps")
        for n in (*range(1, 23), 25, 26, 50, 51, 52, 53):
            check(step_map[n]["status"] == "completed" and step_map[n]["conclusion"] == "success",
                  "required original step and all poststeps: " + str(n))
        for n in (23, 24):
            check(step_map[n]["conclusion"] == "skipped", "success skips only diagnostic failure steps")
        REPORT["actual_whole_job"] = {"seconds": whole_seconds, "budget_seconds": 900,
            "started_at": actual["started_at"], "completed_at": actual["completed_at"],
            "full_terminal_jobs_api": pin(actual_api_raw), "all_actual_steps": actual["steps"],
            "clock": pin(clock_raw), "initial_jobs_api": pin(jobs_raw),
            "request_seconds": clock["request_seconds"], "server_elapsed_seconds_upper": elapsed_upper,
            "absolute_deadline_monotonic": deadline, "new_stage_clock": False}

        log_raw = (BASE / "collector-job-full.log").read_bytes()
        check(pin(log_raw)["git_blob"] == "c4c423a56a1c3f99f7b094faa1b68da45c98b1c6",
              "complete original job log identity")
        final_lines = []
        printed_phases = {}
        for line in log_raw.splitlines(keepends=True):
            at = line.find(b"{")
            if at < 0:
                continue
            try:
                value = loads(line[at:])
            except ValueError:
                continue
            if not isinstance(value, dict):
                continue
            if value.get("profile") == "hepta.runtime.original-reader-pair.r8-job900.v1":
                if value.get("phase") == "final":
                    final_lines.append((line, line[at:], value))
                elif value.get("phase") in ("seal", "transport"):
                    check(value["phase"] not in printed_phases, "unique printed phase result")
                    printed_phases[value["phase"]] = value
        check(len(final_lines) == 1 and set(printed_phases) == {"seal", "transport"},
              "complete original seal, transport, final stdout records")
        final_line, final_raw, final = final_lines[0]
        (BASE / "final-phase-stdout.line").write_bytes(final_line)
        (BASE / "final-phase-stdout.json").write_bytes(final_raw)
        phases = {phase: read(observer, phase + "/report.json") for phase in ("seal", "transport")}
        phases["final"] = final_raw
        decoded = {phase: loads(raw) for phase, raw in phases.items()}
        seal, transport = decoded["seal"], decoded["transport"]
        script_api_raw = (BASE / "runtime-scripts-api.json").read_bytes()
        script_api = {v["path"]: v for v in loads(script_api_raw)}
        manifest_raw = (BASE.parent / "source/manifest.json").read_bytes()
        manifest = loads(manifest_raw)
        observer_pins = {".github/scripts/r8_reader_gate/" + name: expected
                         for name, expected in manifest["files"].items()}
        observer_pins[".github/scripts/r8_reader_gate/manifest.json"] = pin(manifest_raw)
        runtime_rows = None
        for phase, value in decoded.items():
            check(value["phase"] == phase and value["status"] == "COMPLETE_ORIGINAL_COLLECTOR_PHASE"
                  and value["original_returncode"] == 0 and value["runtime"] == RUNTIME
                  and value["runtime_tree"] == TREE and value["compiler"] == COMPILER
                  and value["invocation"] == INVOCATION and value["original_whole_job_seconds"] == 900
                  and value["cleanup_seconds"] == 3 and value["absolute_deadline_monotonic"] == deadline
                  and value["clock_sha256"] == pin(clock_raw)["sha256"]
                  and value["fresh_stage_budget_created"] is False
                  and value["F23_or_R9_qualified"] is False
                  and value["original_run_qualified_retroactively"] is False
                  and value["remaining_original_job_seconds_before_save"] > 0,
                  "exact original phase scope and same deadline: " + phase)
            check(value["actual_job"] == expected_job and value["manifest"] == pin(manifest_raw),
                  "same full recorded original job and implementation manifest")
            for family in ("runtime", "observer"):
                before, after = family + "_implementation_before", family + "_implementation_after"
                check(raw_field(phases[phase], before) == raw_field(phases[phase], after),
                      "raw whole source closure before/after byte equality: " + phase + "/" + family)
                check(value[before] == value[after], "lossless complete source closure equality")
            current_rows = value["runtime_implementation_before"]
            if runtime_rows is None:
                runtime_rows = current_rows
            check(runtime_rows == current_rows and len(runtime_rows) == 9,
                  "same full nine-file runtime implementation across phases")
            for name, row in current_rows.items():
                check(script_api[name]["sha"] == row["git_blob"]
                      and script_api[name]["size"] == row["bytes"] and row["git_mode"] == "100644",
                      "fresh exact R8 source API: " + name)
            check(set(value["observer_implementation_before"]) == set(observer_pins),
                  "all six actual observer inputs retained")
            for name, row in value["observer_implementation_before"].items():
                check({key: row[key] for key in ("bytes", "sha256", "git_blob")} == observer_pins[name]
                      and row["git_mode"] == "100644", "full frozen observer source pin")
            if phase != "final":
                check(printed_phases[phase]["report"] == pin(phases[phase]), "actual report full log pin")
        check(transport["actual_seal_report"] == final["seal_report_sha256"] == pin(phases["seal"])["sha256"]
              and final["transport_report_sha256"] == pin(phases["transport"])["sha256"]
              and final["original_job_uploads_precede_this_check"] is True,
              "actual final report binds both complete prior phase receipts")
        REPORT["phases"] = {phase: {"original_raw": pin(raw), "phase_seconds": decoded[phase]["phase_seconds_before_save"],
                                    "remaining_job_seconds": decoded[phase]["remaining_original_job_seconds_before_save"],
                                    "arguments": decoded[phase]["arguments"]}
                            for phase, raw in phases.items()}
        REPORT["final_report_source"] = "complete original job stdout after all original/observer uploads; not an invented late ZIP member"
        REPORT["complete_runtime_source_inputs"] = runtime_rows
        REPORT["complete_observer_source_inputs"] = observer_pins
        REPORT["fresh_runtime_directory_api"] = pin(script_api_raw)

        owner_raw = read(observer, "seal/reader-execution/owner.json")
        owner = loads(owner_raw)
        check(owner["status"] == "COMPLETE_ORIGINAL_READER_STATEMENTS" and owner["mode"] == "parallel"
              and owner["parent_schedule"] == "after_reader_release_before_join"
              and owner["original_stage_qualification"] is False, "actual explicit reader Owner status")
        cleanup(owner["cleanup"], "pair")
        check(owner["cleanup"] == seal["cleanup"] and owner["cleanup_seconds"] == 3
              and owner["absolute_deadline_monotonic"] == seal["reader_deadline"] <= deadline
              and deadline - owner["absolute_deadline_monotonic"] < 0.001,
              "reader cutoff never extends the original job cutoff")
        check(set(owner["children"]) == {"readers_a", "readers_b"}
              and set(owner["complete_results"]) == set(GROUPS)
              and set(owner["group_files"]) == set(GROUPS), "exact reader groups namespace")
        check(set(owner["exit_codes"]) == {str(c["pid"]) for c in owner["children"].values()}
              and all(type(x) is int and x == 0 for x in owner["exit_codes"].values()),
              "all original direct children actually exited zero")
        for group, child in owner["children"].items():
            check(child["parent_pid"] == owner["identity"]["pid"] and child["start_ticks"] > 0
                  and child["pid"] == child["group"] == child["session"] == owner["direct_children"][group],
                  "complete PID/starttime/process-group identity")
            admitted = [e for e in owner["events"] if e["kind"] == "reader_fork_admitted" and e["pid"] == child["pid"]]
            reaped = [e for e in owner["events"] if e["kind"] == "reaped" and e["pid"] == child["pid"]]
            check(len(admitted) == len(reaped) == 1 and reaped[0]["returncode"] == 0
                  and all(admitted[0][key] == val for key, val in child.items())
                  and admitted[0]["at_ns"] < reaped[0]["at_ns"] < int(deadline * 1e9),
                  "each original child unique full admission and terminal reap")
        check(owner["materialization_inputs"]["complete_before"] is True
              and owner["materialization_inputs"]["complete_after"] is True,
              "overlapped materialization retained before/after input verification")
        original_raw = (BASE / "frozen-compare.py").read_bytes()
        plan_raw = (BASE.parent / "source/plan.json").read_bytes()
        plan_document = loads(plan_raw)
        plan = plan_document["check_input_pins"]
        check(pin(original_raw) == owner["source"] == plan_document["input_pins"]["frozen_compare.py"]
              and pin(plan_raw) == owner["plan"]
              and pin(original_raw)["git_blob"] == "ece45fb8dc961397c394270e1f3328618e51f328",
              "complete original 199224-byte function source and 267296-byte plan")
        source_ast = ast.parse(original_raw)
        functions = [n for n in source_ast.body if isinstance(n, ast.FunctionDef) and n.name == "check_input_pins"]
        check(len(functions) == 1 and len(functions[0].body) == 144, "all original 144 statement bodies")
        original_function = functions[0]
        check(hashlib.sha256(full_ast(original_function).encode()).hexdigest() == plan["original_function_ast_sha256"],
              "complete original function AST matches frozen plan")
        check(len(plan["dependencies"]) == 51, "all 51 original dependency edges retained")
        ownership = {i: group for group, indices in plan["groups"].items() for i in indices}
        check(len(ownership) == 144 and sorted(ownership) == list(range(144)), "144 indices exactly once in plan")
        for row in plan["statements"]:
            i = row["index"]
            check(row["owner"] == ownership[i] and pin(row["source"].encode()) == row["source_pin"]
                  and full_ast(ast.parse(row["source"]).body[0]) == full_ast(original_function.body[i])
                  and hashlib.sha256(full_ast(original_function.body[i]).encode()).hexdigest() == row["ast_sha256"],
                  "original complete statement source and AST: " + str(i))

        semantic_raw = gzip.decompress(read(observer, "seal/complete-semantic-values.json.gz"))
        check(len(semantic_raw) < 128 << 20 and pin(semantic_raw) == seal["complete_semantic_values"],
              "complete retained semantic gzip and uncompressed full pin")
        semantic = loads(semantic_raw)
        values, all_statements, groups_summary = {}, [], {}
        expected_owner_paths = {"seal/reader-execution/owner.json"}
        total_transport = 0
        for group in GROUPS:
            prefix = "seal/reader-execution/" + group + "/"
            names = {"readers.jsonl", "terminal.json"} | ({"stdout", "stderr"} if group.startswith("readers_") else set())
            check(set(owner["group_files"][group]) == names, "exact complete group files")
            retained = {}
            for name in names:
                full_name = prefix + name
                expected_owner_paths.add(full_name)
                content = read(observer, full_name)
                check(len(content) <= 64 << 20 and pin(content) == owner["group_files"][group][name],
                      "all complete group bytes bound by Owner")
                total_transport += len(content)
                retained[name] = content
            check(total_transport <= 128 << 20, "complete original aggregate result limit")
            terminal = loads(retained["terminal.json"])
            expected = owner["complete_results"][group]
            indices = plan["groups"][group]
            check(pin(retained["terminal.json"]) == expected["terminal"]
                  and pin(retained["readers.jsonl"]) == expected["readers"]
                  and len(retained["terminal.json"]) + len(retained["readers.jsonl"]) == expected["transport_bytes"]
                  and terminal["results"] == expected["readers"]
                  and terminal["status"] == "COMPLETE_ORIGINAL_READER_GROUP"
                  and terminal["group"] == group and terminal["entered_statements"] == indices
                  and terminal["completed_statements"] == indices
                  and terminal["deadline_monotonic"] == owner["absolute_deadline_monotonic"]
                  and all(terminal[k] == owner[k] for k in ("input_report", "source", "plan")),
                  "all original complete group results, statements, deadline and terminals")
            check(terminal["identity"] == (owner["children"][group] if group.startswith("readers_") else owner["identity"]),
                  "actual group identity matches original Owner")
            generated = terminal["generated"]
            tree = ast.parse(generated["generated_source"])
            fn = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
            check(len(fn) == 1 and len(fn[0].body) == len(indices) * 3
                  and generated["original_statement_indices"] == indices
                  and generated["all_original_statement_bodies_inverse_equal"] is True,
                  "complete generated original group statement domain")
            check(hashlib.sha256(full_ast(tree).encode()).hexdigest() == generated["generated_ast_sha256"],
                  "full generated AST hash")
            for seq, index in enumerate(indices):
                before, statement, after = fn[0].body[seq*3:seq*3+3]
                check(marker(before, "_begin_reader_statement", index)
                      and marker(after, "_end_reader_statement", index)
                      and full_ast(RemoveObservation().visit(copy.deepcopy(statement))) == full_ast(original_function.body[index]),
                      "generated actual statement complete inverse: " + str(index))
            rows = [loads(line) for line in retained["readers.jsonl"].splitlines()]
            begun, completed, calls, results, open_statement = [], [], [], [], None
            descriptors = {x["id"] for x in generated["call_descriptors"]}
            for row in rows:
                event = row["event"]
                if event == "statement_begin":
                    check(open_statement is None, "no overlapping statements within one group")
                    open_statement = row["index"]
                    begun.append(open_statement)
                elif event == "statement_complete":
                    check(open_statement == row["index"], "every entered statement completes in original order")
                    completed.append(open_statement)
                    open_statement = None
                elif event in ("reader_begin", "reader_result"):
                    check(row["id"] in descriptors and int(row["id"].split(":")[0]) == open_statement,
                          "retained reader call is in its actual active original statement")
                    label = row["id"] + ":" + str(row["occurrence"])
                    if event == "reader_begin":
                        calls.append(label)
                    else:
                        check(label not in values and label in calls and label not in results,
                              "unique complete raw returned reader value")
                        results.append(label)
                        values[label] = row["value"]
                else:
                    raise ValueError("unrecognized or failed reader event: " + event)
            check(open_statement is None and begun == completed == indices
                  and sorted(calls) == sorted(results)
                  and len(results) == terminal["completed_reader_results"] == expected["reader_records"],
                  "all actual reader calls and original statements completed exactly once")
            all_statements.extend(completed)
            groups_summary[group] = {"complete_terminal": pin(retained["terminal.json"]),
                "complete_stream": pin(retained["readers.jsonl"]), "actual_statements": indices,
                "actual_reader_values": len(results), "all_statement_AST_full_inverse": True,
                "identity": terminal["identity"]}
        owner_paths = {n for n in archives[observer].namelist() if n.startswith("seal/reader-execution/")}
        check(owner_paths == expected_owner_paths, "no hidden late HOLD, worker error, or extra owner namespace")
        reconstructed = {"source": owner["source"], "plan": owner["plan"], "input_report": owner["input_report"],
                         "completed_statements": sorted(all_statements), "complete_reader_values": values}
        check(sorted(all_statements) == list(range(144)) and len(values) == 84
              and reconstructed == semantic and encoded(reconstructed) == semantic_raw,
              "all 144 statements and all 84 complete raw values independently byte reconstructed")
        check(seal["statements"] == 144 and seal["reader_values"] == 84,
              "actual gate summary matches complete raw statement/value domain")
        check(owner["owner_binding"] == seal["original_owner"]
              and owner["owner_binding"]["all_method_code_equal"] is True
              and owner["owner_binding"]["source"] == pin((BASE.parent / "original-owner.py").read_bytes())
              and set(owner["owner_binding"]["class_methods"]) == {"__init__", "on_signal", "launch", "observe", "reap", "tick", "cleanup", "close"},
              "whole original Owner and all eight code-identity methods")
        REPORT["readers"] = {"owner": pin(owner_raw), "cleanup": owner["cleanup"],
            "children": owner["children"], "exit_codes": owner["exit_codes"], "events": owner["events"],
            "whole_original_owner": owner["owner_binding"], "groups": groups_summary,
            "statements": 144, "dependency_edges": 51, "full_reader_values": 84,
            "complete_semantic_values": pin(semantic_raw), "aggregate_result_bytes": total_transport,
            "raw_values_independently_byte_reconstructed": True, "all_generated_AST_reversed_to_original": True}

        payload = 15830659827
        native_raw = read(payload, "payload/original-native.json")
        result_raw = read(payload, "payload/result.json")
        native_report_raw = read(payload, "payload/original-native-report.json")
        native = loads(native_raw)
        result = loads(result_raw)
        check(result_raw == native_report_raw and pin(native_report_raw) == seal["seals"]["original-native-report.json"]
              and pin(native_raw) == seal["seals"]["original-native.json"],
              "both actual complete original seals and result copy")
        check(result["status"] == "NATIVE_COMPONENTS_PASS" and result["compiler_commit"] == COMPILER
              and result["native_components_status"] == "PASS" and result["compiler_cold_status"] == "PASS"
              and result["matching_source_full_cold_qualified"] is True
              and result["production_activated"] is False and result["whole_runtime_replaced"] is False
              and result["rust_comparison_status"] == "PENDING", "exact historical native scope remains limited")
        check(len(result["checks"]) == 226 and all(x["exit_code"] == 0 and x["timed_out"] is False for x in result["checks"]),
              "complete original226 check records actually successful")
        check(native["context"]["invocation"] == INVOCATION and len(native["files"]) == 87337
              and len(native["directories"]) == 13949 and len(native["groups"]) == 8
              and sum(map(len, native["groups"].values())) == 81, "original full87,337-file/81recipe sealed corpus")
        transport_raw = read(payload, "transport.json")
        mapping = loads(transport_raw)
        observation_raw = read(15832686346, "hia-native-complete-transport-observation.json")
        observation = loads(observation_raw)
        check(pin(observation_raw) == transport["original_transport_report"] and observation == transport["original_transport_result"]
              and observation["status"] == "TRANSPORT_PACK_COMPLETE" and observation["all_original_bytes_retained"] is True
              and observation["transport_sha256"] == pin(transport_raw)["sha256"], "full actual unchanged transport report")
        check(mapping["binding"] == {"invocation": INVOCATION, "runtime_source": RUNTIME,
              "prepared_sha256": PREPARED, "native_sha256": pin(native_raw)["sha256"]},
              "original/current transport exact source and seal bindings")
        # The original seal records the complete directory-name list; the
        # unchanged transport additionally records actual captured directory modes.
        check(type(native["directories"]) is list
              and len(native["directories"]) == len(set(native["directories"]))
              and set(mapping["directory_modes"]) == set(native["directories"])
              and all(type(mode) is int and 0 <= mode <= 0o7777 for mode in mapping["directory_modes"].values()),
              "all directory names match the original seal; actual transport modes remain fully retained")
        expected_files = {**native["files"], "original-native.json": mapping["native_seal_identity"], "result.json": mapping["result_identity"]}
        check(set(mapping["references"]) == set(expected_files) and len(expected_files) == 87339,
              "all logical87,339 transport references exact original namespace")
        check({k: pin(native_raw)[k] for k in ("bytes", "sha256")} == {k: mapping["native_seal_identity"][k] for k in ("bytes", "sha256")}
              and {k: pin(result_raw)[k] for k in ("bytes", "sha256")} == {k: mapping["result_identity"][k] for k in ("bytes", "sha256")},
              "transport retained exact native/result identity")
        old_readback_raw = (BASE / "transport17-readback.json").read_bytes()
        old_readback = loads(old_readback_raw)
        backing_inventories = {}
        backing_sources = {}
        for entry in old_readback["artifacts"]:
            with zipfile.ZipFile(entry["zip_path"]) as z:
                old_raw = z.read("report.json")
                old = loads(old_raw)
                if old["original"]["key"] == "build":
                    key = "build"
                elif old["original"]["key"].startswith("shard-"):
                    key = old["original"]["key"][6:]
                else:
                    continue
                check(old["status"] == "COMPLETE_ORIGINAL_PAYLOAD_TRANSPORT"
                      and old["original_run"] == 47239181793 and old["original_attempt"] == 1
                      and old["original_native_result_reclassified"] is False,
                      "original full payload transport scope remains unchanged")
                check(any(m["name"] == "report.json" and m["sha256"] == pin(old_raw)["sha256"] for m in entry["all_members"]),
                      "prior full transport report complete pin")
                check(mapping["backings"][key]["artifact_name"] == old["original"]["name"],
                      "exact old original artifact backing name")
                backing_inventories[key] = {v["name"]: v for v in old["inventory"]}
                backing_sources[key] = {"complete_transport_report": pin(old_raw), "original": old["original"]}
        check(set(backing_inventories) == set(mapping["backings"]) and len(backing_inventories) == 12,
              "all12 original complete backing domains")
        counts = {"payload": 0, "reused": 0, "payload_bytes": 0, "reused_bytes": 0}
        payload_names = set()
        for name, reference in mapping["references"].items():
            check(type(reference) is list and len(reference) == 2, "exact transport reference pair")
            backing, relative = reference
            check(not PurePosixPath(relative).is_absolute() and ".." not in PurePosixPath(relative).parts,
                  "relative logical artifact reference")
            expected = expected_files[name]
            if backing == "payload":
                check(relative == name, "payload original path preserved")
                full = "payload/" + relative
                raw = read(payload, full)
                actual_pin = pin(raw)
                check(all(actual_pin[k] == expected[k] for k in ("bytes", "sha256")),
                      "all actual retained payload bytes match original logical identity")
                payload_names.add(full)
                counts["payload"] += 1
                counts["payload_bytes"] += len(raw)
            else:
                check(backing in backing_inventories and relative in backing_inventories[backing],
                      "all reused references exist in full actual backing inventory")
                actual_pin = backing_inventories[backing][relative]
                check(all(actual_pin[k] == expected[k] for k in ("bytes", "sha256")),
                      "every reused original file byte identity cross-bound")
                counts["reused"] += 1
                counts["reused_bytes"] += expected["bytes"]
        check(set(archives[payload].namelist()) == payload_names | {"transport.json"}, "complete delta exact namespace")
        check(counts == {"payload": 20, "reused": 87319, "payload_bytes": 195462704, "reused_bytes": 7359459644}
              and mapping["complete_bytes"] == sum(v["bytes"] for v in expected_files.values()) == 7554922348
              and mapping["complete_files"] == 87339, "complete transport bytes/counts independently summed")
        REPORT["transport"] = {"actual_seals": seal["seals"], "complete_mapping": pin(transport_raw),
            "original_observation": pin(observation_raw), "original_result": observation,
            "native_files": 87337, "native_directories": 13949, "native_checks": 226,
            "original_groups": native["groups"], "complete_reference_counts": counts,
            "all_87339_reference_byte_identities_cross_bound": True, "backing_reports": backing_sources,
            "original_payload_gate_scope": "historical compiler d3e2; current Runtime R8 observer; no F23/R9/installed transfer",
            "local_original_7_5GB_files_reopened": False,
            "actual_pipeline_physical_readback_reported_and_bound": True}

        owner_zip = archives[15832252304]
        admission_raw = read(15832252304, "hia-native-partition-owner-admission.json")
        admission = loads(admission_raw)
        check(admission["status"] == "CURRENT_PARTITION_OWNERS_ADMITTED"
              and admission["historical_full_collector_still_required"] is True
              and admission["whole_runtime_replaced"] is False, "current partition owner admission scope")
        originals = {}
        for name in owner_zip.namelist():
            if name.endswith("/process-owner.json"):
                raw = read(15832252304, name)
                value = loads(raw)
                group = value["binding"]["group"]
                check(group in ("system", "view") and group not in originals
                      and value["status"] == "OWNED_PARTITION_COMPLETED" and value["child_returncode"] == 0
                      and value["quiescent_before_cleanup"] is True and value["error"] is None
                      and value["interrupted_signal"] is None
                      and value["binding"]["invocation"] == INVOCATION
                      and value["binding"]["prepared_sha256"] == PREPARED,
                      "original actual scheduling/wait and exact partition binding")
                cleanup(value["cleanup"], group)
                originals[group] = {"receipt": pin(raw), "cleanup": value["cleanup"],
                                    "binding": value["binding"], "status": value["status"]}
        check(set(originals) == {"system", "view"}, "both original partition owner terminals retained")
        REPORT["original_partition_owners"] = {"admission": pin(admission_raw), "owners": originals,
            "original_api_cancelled_labels_unchanged": True}
        REPORT["full_job_log"] = pin(log_raw)
        REPORT["status"] = "ACTUAL_ORIGINAL900_COLLECTOR_SUCCESS_FULL_READBACK"
        REPORT["elapsed_seconds_before_save"] = time.monotonic() - START
        target = BASE / "collector-independent-readback.json"
        output = (json.dumps(REPORT, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
        target.write_bytes(output)
        check(target.read_bytes() == output, "complete independent report durable readback")
        print(json.dumps({"status": REPORT["status"], "report": pin(output),
                          "actual_original_job_seconds": whole_seconds,
                          "statements": 144, "values": 84, "references": len(expected_files),
                          "elapsed_seconds": time.monotonic() - START}, sort_keys=True), flush=True)
        check(True, "final data-only deadline")
    finally:
        for z in archives.values():
            z.close()
        for stream in handles:
            stream.close()


if __name__ == "__main__":
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError("data readback 60 seconds")))
    signal.setitimer(signal.ITIMER_REAL, 60)
    try:
        main()
    except BaseException:
        REPORT["status"] = "INDEPENDENT_READER_HOLD_NOT_PRODUCT_RECLASSIFICATION"
        REPORT["traceback"] = traceback.format_exc()
        raw = (json.dumps(REPORT, sort_keys=True, indent=2) + "\n").encode()
        target = BASE / "collector-independent-readback-error.json"
        if target.exists():
            target = BASE / ("collector-independent-readback-error-" + hashlib.sha256(raw).hexdigest() + ".json")
        target.write_bytes(raw)
        raise
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
