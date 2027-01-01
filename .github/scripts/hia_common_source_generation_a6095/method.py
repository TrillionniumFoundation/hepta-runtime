"""Frozen official generation and all nine PIE Source controls.

The full fixed Git leaf map is admitted in a separate read-only preparation.
Two original five-command rounds precede nine original PIE
Source controls; no cold, VM/native family, installed-worker or MCP run.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
import sys
import time

SUPERVISOR_GIT = "edb13a84224a58f2d79bca5b95eba22dd8b19573"
AUTHOR_COMMIT = '03567066c1616d175fce4004c7289b8356f3cfa9'
AUTHOR_PARENT = 'dab87763adc007474050d4eb2a43c3e76732b4e4'
AUTHOR_TREE = '58a85b4bfe964a84f17be5c763077b9406715211'
AUTHOR_FILES = 3432
AUTHOR_BYTES = 93417530
DERIVED = (
    "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
    "docs/HIA_AGENT_NATIVE_CONTRACT_SCHEMA_CHECK.json",
    "examples/hia_bootstrap/agent_journal.hepta",
    "docs/HIA_SELFHOST_LANGUAGE_COVERAGE.json",
    "docs/HIA_SELFHOST_CORE_SUPPORT.json",
)
GENERATION = (
    ("catalog", ("-I", "-B", "tools/generate_hia_agent_native_contract.py")),
    ("journal", ("-B", "-m", "tools.generate_hia_agent_journal")),
    ("coverage", ("-I", "-B", "tests/test_hia_selfhost_language_coverage.py", "--generate-inventory")),
    ("support", ("-I", "-B", "tools/generate_hia_selfhost_contract.py")),
    ("check", ("-I", "-B", "tools/generate_hia_selfhost_contract.py", "--check")),
)

SOURCE_IDS = (
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_complete_fixed_object_pie_and_direct_call_bindings',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_explicit_profile_rejects_et_exec_wrong_target_and_mutable_bytes',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_whole_function_symbol_bytes_alias_and_call_encodings_refuse',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_load_mapping_page_alias_and_unsupported_segment_refuse',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_pt_dynamic_tables_formats_flags_and_bookkeeping_refuse',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_relocation_complete_write_extent_type_and_count_refuse',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_one_shared_budget_and_original_five_query_plumbing',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_missing_changed_unknown_and_refuted_object_reports_never_approve',
    'tests.test_hia_arm64_pie_validation.Arm64PieSourceTests.test_late_source_drift_and_diagnostic_publication_fail_closed',
)
SOURCE_PHASE_SECONDS = 120.0
SOURCE_OBSERVATION_SCRIPT = r'''import sys
_control, _export, _map, _evidence = sys.argv[1:5]
_exact_ids = sys.argv[5:]
sys.argv = [_control, _export, _map, _evidence, *_exact_ids]

import contextlib
import faulthandler
import json
import os
import runpy
import signal
import sys
import time
import unittest

# Capture the real builtins before the Source deadline control replaces time.monotonic.
_clock = time.monotonic
_write = os.write
_dumps = json.dumps
_stdout_fd = 1
_began = _clock()
_sequence = 0
_test_starts = {}
_subtest_counts = {}
_original_result_class = unittest.TextTestRunner.resultclass
_original_subtest = unittest.TestCase.subTest


def _emit(event, **fields):
    global _sequence
    _sequence += 1
    row = {"event": event, "sequence": _sequence,
           "elapsed_seconds": _clock() - _began, **fields}
    raw = ("HIA_SOURCE_OBSERVATION_V1 " +
           _dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")
    while raw:
        written = _write(_stdout_fd, raw)
        if written <= 0:
            raise OSError("Source observation stdout made no progress")
        raw = raw[written:]


class _ObservedResult(_original_result_class):
    def startTest(self, test):
        name = test.id()
        _test_starts[name] = _clock()
        _subtest_counts[name] = 0
        _emit("test_start", test_id=name)
        return super().startTest(test)

    def stopTest(self, test):
        try:
            return super().stopTest(test)
        finally:
            name = test.id()
            _emit("test_stop", test_id=name,
                  seconds=_clock() - _test_starts.pop(name))


@contextlib.contextmanager
def _observed_subtest(self, *args, **kwargs):
    name = self.id()
    ordinal = _subtest_counts.get(name, 0) + 1
    _subtest_counts[name] = ordinal
    began = _clock()
    _emit("subtest_enter", test_id=name, subtest_ordinal=ordinal)
    try:
        with _original_subtest(self, *args, **kwargs):
            yield
    finally:
        # Scope exit is timing evidence, never a replacement for unittest's outcome.
        _emit("subtest_exit", test_id=name, subtest_ordinal=ordinal,
              seconds=_clock() - began)


unittest.TextTestRunner.resultclass = _ObservedResult
unittest.TestCase.subTest = _observed_subtest
try:
    faulthandler.register(signal.SIGTERM, file=_stdout_fd, all_threads=True, chain=True)
    faulthandler.dump_traceback_later(30.0, repeat=True, file=_stdout_fd, exit=False)
    _emit("observer_ready", exact_ids=_exact_ids, stack_period_seconds=30,
          sigterm_chains_previous=True)
    _emit("gate_enter")
    runpy.run_path(_control, run_name="__main__")
finally:
    faulthandler.cancel_dump_traceback_later()
    faulthandler.unregister(signal.SIGTERM)
    unittest.TextTestRunner.resultclass = _original_result_class
    unittest.TestCase.subTest = _original_subtest
    _emit("gate_exit")
'''
GATE_ARGUMENTS = ("-I", "-B", "-c", SOURCE_OBSERVATION_SCRIPT,
                  "{source-controls}", "{source}", "{round2-map}", "{evidence}", *SOURCE_IDS)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + bytes([0]) + raw).hexdigest()}


def main():
    if sys.flags.isolated != 1 or not sys.dont_write_bytecode:
        raise ValueError("isolated bytecode-free generation method required")
    parser = argparse.ArgumentParser()
    for name in ("source", "source-map", "prepared-map", "source-controls", "supervisor", "plan", "plan-sha256", "evidence"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    if type(AUTHOR_COMMIT) is not str or re.fullmatch("[0-9a-f]{40}", AUTHOR_COMMIT) is None:
        raise ValueError("WAIT_ROOT_PRODUCT_REVIEW_AND_EXACT_SOURCE_COMMIT")
    began = time.monotonic()
    deadline = began + 600.0
    source = Path(args.source).resolve(strict=True)
    sp = Path(args.supervisor).resolve(strict=True)
    sr = sp.read_bytes()
    if pin(sr)["git_blob"] != SUPERVISOR_GIT:
        raise ValueError("original Source supervisor differs")
    spec = importlib.util.spec_from_file_location("frozen_source_supervisor", sp)
    sup = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sup)
    sup.platform_precheck()
    sup.read_pinned(sp, pin(sr), 1 << 20)
    pr, _ = sup.read_stable(Path(args.plan), 1 << 20)
    if pin(pr)["sha256"] != args.plan_sha256:
        raise ValueError("plan SHA differs")
    plan = json.loads(pr)
    constants = {
        "schema": "hepta.audit.arm64-pie-source9-generation-plan.v1", "enabled": True,
        "author_commit": AUTHOR_COMMIT, "author_parent": AUTHOR_PARENT, "author_tree": AUTHOR_TREE,
        "author_files": AUTHOR_FILES, "author_bytes": AUTHOR_BYTES,
        "derived": list(DERIVED),
        "generation": [{"label": label, "python_arguments": list(argv)} for label, argv in GENERATION],
        "rounds": 2, "source_ids": list(SOURCE_IDS),
        "source_arguments": list(GATE_ARGUMENTS), "source_phase_seconds": 120,
        "whole_seconds": 600, "post_reserve_seconds": 30,
        "phase_seconds": 60, "cleanup_seconds": 3, "stream_bytes": 4 << 20,
        "output_bytes": 16 << 20,
        "scope": "Two original five-command rounds then all nine PIE Source controls; real byte parsing and mocked object-report plumbing; no solver, emission, linker, cold, target, device or MCP run",
    }
    if (set(plan) != set(constants) | {"method", "source_map", "source_controls", "source_preparer"}
            or any(type(plan[k]) is not type(v) or plan[k] != v for k, v in constants.items())):
        raise ValueError("closed active generation plan differs")
    mp = Path(__file__).resolve(strict=True)
    mr = sup.read_pinned(mp, plan["method"], 1 << 20)
    map_path = Path(args.source_map)
    map_raw = sup.read_pinned(map_path, plan["source_map"], 2 << 20)
    author = json.loads(map_raw)
    identity = {
        "schema": "hia.audit.arm64-pie-r3-author-map.v1",
        "source_commit": AUTHOR_COMMIT,
        "base_commit": AUTHOR_PARENT,
        "base_tree": '6d9a817bffefbd4d57896500a32958514bfd8bef',
        "status": "PUBLISHED_SOURCE_ONLY_SUPPORT_STALE_NO_EXECUTION",
        "representation": 'complete fixed Git graph; every leaf is re-read and tree-joined before deriving the full SHA256 snapshot',
        "tree": AUTHOR_TREE, "file_count": AUTHOR_FILES, "total_bytes": AUTHOR_BYTES,
    }
    if (set(author) != set(identity) | {"files"}
            or any(type(author[k]) is not type(v) or author[k] != v for k, v in identity.items())
            or type(author["files"]) is not list or len(author["files"]) != AUTHOR_FILES):
        raise ValueError("fixed complete author-map identity differs")
    prepared_path = Path(args.prepared_map)
    prepared_raw, _ = sup.read_stable(prepared_path, 2 << 20)
    prepared = json.loads(prepared_raw)
    prepared_identity = {**identity, "schema": "hia.audit.arm64-pie-r3-prepared-source-map.v1"}
    if (set(prepared) != set(prepared_identity) | {"files"}
            or any(type(prepared[k]) is not type(v) or prepared[k] != v for k, v in prepared_identity.items())
            or type(prepared["files"]) is not list or len(prepared["files"]) != AUTHOR_FILES):
        raise ValueError("closed prepared complete SHA source map differs")
    for fixed, observed in zip(author["files"], prepared["files"]):
        if (type(fixed) is not dict or set(fixed) not in ({"path", "mode", "git_blob", "bytes"},
                                                        {"path", "mode", "git_blob", "bytes", "sha256"})
                or type(observed) is not dict or set(observed) != {"path", "mode", "git_blob", "bytes", "sha256"}
                or any(type(observed[k]) is not type(v) or observed[k] != v for k, v in fixed.items())
                or type(observed["sha256"]) is not str
                or re.fullmatch("[0-9a-f]{64}", observed["sha256"]) is None):
            raise ValueError("prepared source map changed a fixed Git leaf or omitted SHA256")
    preparation_path = prepared_path.with_name("source-preparation.json")
    preparation_raw, _ = sup.read_stable(preparation_path, 1 << 20)
    preparation = json.loads(preparation_raw)
    if (preparation.get("status") != "READONLY_SOURCE_PREPARATION_COMPLETE"
            or preparation.get("source_commit") != AUTHOR_COMMIT
            or preparation.get("actual_tree") != AUTHOR_TREE
            or preparation.get("source_map") != pin(map_raw)
            or preparation.get("full_SHA_snapshot") != pin(prepared_raw)
            or preparation.get("full_SHA_snapshot_complete") is not True
            or preparation.get("preparer") != plan["source_preparer"]
            or preparation.get("Source_execution") is not False
            or preparation.get("Native_execution") is not False):
        raise ValueError("complete read-only source preparation was not accepted")
    source_controls_path = Path(args.source_controls)
    source_controls_raw = sup.read_pinned(source_controls_path, plan["source_controls"], 1 << 20)
    source_preparer_path = source_controls_path.with_name("prepare_source.py")
    source_preparer_raw = sup.read_pinned(source_preparer_path, plan["source_preparer"], 1 << 20)
    expected = {key: prepared[key] for key in ("schema", "files", "file_count", "total_bytes")}
    rows = {row["path"]: row for row in expected["files"]}
    if len(rows) != AUTHOR_FILES or sum(row["bytes"] for row in rows.values()) != AUTHOR_BYTES:
        raise ValueError("complete source rows are not unique or have different totals")
    evidence = Path(args.evidence)
    if (not evidence.is_absolute() or evidence.exists() or evidence.is_symlink()
            or evidence.parent.resolve(strict=True) != evidence.parent
            or source in evidence.parents or evidence in source.parents):
        raise ValueError("a new separate canonical evidence directory is required")
    evidence.mkdir(mode=0o700, exist_ok=False)
    result = {
        "schema": "hepta.audit.arm64-pie-source9-generation-result.v1", "status": "HOLD",
        "author_commit": AUTHOR_COMMIT, "author_parent": AUTHOR_PARENT, "author_tree": AUTHOR_TREE,
        "method": pin(mr), "supervisor": pin(sr), "plan": pin(pr), "author_map": pin(map_raw),
        "prepared_map": pin(prepared_raw), "source_preparation": pin(preparation_raw),
        "source_controls": pin(source_controls_raw), "source_preparer": pin(source_preparer_raw),
        "source_control_scope": "Nine complete PIE Source methods on the actual generated source with original report mocks; no SMT class or solver invocation",
        "source_tests": 0, "source_ids": list(SOURCE_IDS),
        "native_execution": False, "target_execution": False,
        "cold_execution": False, "proof_checker_execution": False,
        "installed_worker_qualification": False, "MCP_qualification": False,
        "whole_seconds": 600, "post_reserve_seconds": 30, "phase_seconds": 60,
        "cleanup_seconds": 3, "stream_acceptance_bytes": 4 << 20,
        "output_acceptance_bytes": 16 << 20, "derived_allowlist": list(DERIVED),
        "source_map_scope": "Every fixed exported file, mode and complete body; author metadata is checked separately",
    }
    error = None
    round_one = round_two = after_tests = final_map = tools_before = tools_after = None
    first_outputs = initial_outputs = None
    labels = []
    env = dict(os.environ)
    env.update({"PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0", "LC_ALL": "C.UTF-8"})

    def left(*, post=False):
        if time.monotonic() >= deadline - (0 if post else 30):
            raise TimeoutError("original generation method deadline exhausted")

    def keep_map(name, value):
        result[name] = sup.save(evidence / (name + ".json"), sup.wire(value))

    def run(label, argv, budget=60.0):
        labels.append(label)
        return sup.run_phase(label, argv, budget, source=source, env=env,
                             evidence=evidence, deadline=deadline)

    def keep_outputs(prefix, observed, *, required):
        by_path = {} if observed is None else {row["path"]: row for row in observed["files"]}
        bodies, retained = {}, []
        for index, path in enumerate(DERIVED):
            row = {"source_path": path, "stage": prefix, "complete": False, "pin": None}
            try:
                left(post=prefix == "final")
                raw, _ = sup.read_stable(source / path, 16 << 20)
                actual = pin(raw)
                # Preserve the complete observed body before checking its map join.
                saved = sup.save(evidence / (prefix + "-output-" + str(index) + ".raw"), raw)
                row.update({"complete": True, "pin": saved})
                bodies[path] = raw
                expected_pin = ({key: by_path[path][key] for key in ("bytes", "sha256", "git_blob")}
                                if path in by_path else None)
                row["map_match"] = None if expected_pin is None else actual == expected_pin
                if expected_pin is not None and actual != expected_pin:
                    raise ValueError("complete output differs from its observed source-map row")
            except Exception as caught:
                row["failure"] = {"type": type(caught).__name__, "message": str(caught)}
            retained.append(row)
        result[prefix + "_outputs"] = retained
        if required and (len(bodies) != len(DERIVED)
                         or any(row.get("map_match") is not True for row in retained)):
            raise ValueError("required complete generated outputs could not be retained")
        return bodies

    def final_failure(caught):
        nonlocal error
        result.setdefault("final_observation_failures", []).append(
            {"type": type(caught).__name__, "message": str(caught)})
        result["status"] = "HOLD"
        if error is None or not isinstance(caught, Exception):
            error = caught

    try:
        if any(name.startswith("HEPTA_") for name in env):
            raise ValueError("generation method must not inherit a selected product-owner environment")
        tools_before = sup.tools_snapshot()
        result["tools_before"] = sup.save(evidence / "tools-before.json", sup.wire(tools_before))
        before = sup.source_snapshot(source, expected)
        keep_map("source-before", before)
        if before != expected:
            raise ValueError("complete source differs from the frozen author map")
        initial_outputs = keep_outputs("before", before, required=True)
        for number in (1, 2):
            prefix = "round" + str(number)
            for label, arguments in GENERATION:
                run(prefix + "-" + label, [sys.executable, *arguments])
            current = sup.source_snapshot(source, expected)
            keep_map(prefix + "-map", current)
            outputs = keep_outputs(prefix, current, required=True)
            changed = sorted(row["path"] for row in current["files"] if row != rows[row["path"]])
            result.setdefault("round_changes", []).append({"round": number, "paths": changed})
            if not set(changed) <= set(DERIVED):
                raise ValueError("official projection changed a non-derived file")
            if outputs[DERIVED[0]] != initial_outputs[DERIVED[0]]:
                raise ValueError("the complete original catalog bytes changed")
            old_catalog = json.loads(initial_outputs[DERIVED[0]])
            new_catalog = json.loads(outputs[DERIVED[0]])
            old_tools, new_tools = old_catalog["tools"], new_catalog["tools"]
            if (len(old_tools) != 11 or len(new_tools) != 11
                    or [item["name"] for item in old_tools] != [item["name"] for item in new_tools]
                    or sup.wire({item["name"]: item["inputSchema"] for item in old_tools})
                       != sup.wire({item["name"]: item["inputSchema"] for item in new_tools})):
                raise ValueError("the original eleven tool names or caller input schemas changed")
            if number == 1:
                round_one, first_outputs = current, outputs
            else:
                round_two = current
                if current != round_one or outputs != first_outputs:
                    raise ValueError("complete official generation rounds or output bodies differ")
            left()
        after_generation = sup.source_snapshot(source, expected)
        keep_map("source-after-generation", after_generation)
        if after_generation != round_two:
            raise ValueError("complete source changed after the second generation round")
        gate_arguments = list(GATE_ARGUMENTS)
        gate_arguments[4:8] = [str(source_controls_path), str(source), str(evidence / "round2-map.json"), str(evidence)]
        run("source9", [sys.executable, *gate_arguments], SOURCE_PHASE_SECONDS)
        source_stdout, _ = sup.read_stable(evidence / "source9.stdout", 4 << 20)
        source_stderr, _ = sup.read_stable(evidence / "source9.stderr", 4 << 20)
        observed_ids = []
        for line in source_stderr.decode("utf-8", errors="strict").splitlines():
            matched = re.fullmatch(r"([A-Za-z_][A-Za-z_0-9]*) \(([^)]+)\) \.\.\. ok", line)
            if matched:
                name, owner = matched.groups()
                observed_ids.append(owner if owner.endswith("." + name) else owner + "." + name)
        if (observed_ids != list(SOURCE_IDS)
                or len(re.findall(rb"(?m)^Ran 9 tests in [0-9.]+s$", source_stderr)) != 1
                or len(re.findall(rb"(?m)^OK$", source_stderr)) != 1):
            raise ValueError("the real Source loader did not report exactly the frozen nine successful IDs")
        child_raw, _ = sup.read_stable(evidence / "source9-child-result.json", 1 << 20)
        child = json.loads(child_raw)
        if (child.get("schema") != "hepta.audit.arm64-pie-source9-child.v1"
                or child.get("status") != "SOURCE_ONLY_PASS"
                or child.get("source_ids") != list(SOURCE_IDS)
                or child.get("loaded_ids") != list(SOURCE_IDS)
                or sorted(child.get("complete_class_ids", [])) != sorted(SOURCE_IDS)
                or child.get("gate_success") is not True or child.get("blocked_effects") != []
                or child.get("generated_map") != pin(sup.wire(round_two))
                or any(child.get(key) is not False for key in
                       ("native_execution", "vm_execution", "solver_execution", "cold_execution", "target_execution"))):
            raise ValueError("the exact Source9 child or no-effect boundary was not accepted")
        loaded_observations = {}
        generated_rows = {row["path"]: row for row in round_two["files"]}
        for when in ("before", "after"):
            loaded_raw, _ = sup.read_stable(evidence / ("source9-loaded-" + when + ".json"), 1 << 20)
            if pin(loaded_raw) != child.get("loaded_" + when):
                raise ValueError("complete loaded-source original differs from the child result")
            loaded = json.loads(loaded_raw)
            if type(loaded) is not dict or not loaded or any(
                    type(row) is not dict or row != generated_rows.get(row.get("path"))
                    for row in loaded.values()):
                raise ValueError("loaded-source identity is outside the complete generated map")
            loaded_observations[when] = loaded
        if any(name not in loaded_observations["after"] or loaded_observations["after"][name] != row
               for name, row in loaded_observations["before"].items()):
            raise ValueError("a previously loaded source identity changed across the Source9 gate")
        result["source_child"] = pin(child_raw)
        result["source_loaded_before"] = child["loaded_before"]
        result["source_loaded_after"] = child["loaded_after"]
        result["observed_source_ids"] = observed_ids
        result["source_stdout"] = pin(source_stdout)
        result["source_stderr"] = pin(source_stderr)
        after_tests = sup.source_snapshot(source, expected)
        keep_map("source-after-tests", after_tests)
        if after_tests != round_two:
            raise ValueError("Source controls changed the complete generated source tree")
        result.update({
            "status": "OFFICIAL_TWO_ROUNDS_AND_SOURCE9_PASS",
            "official_generation_commands": 10, "source_tests": 9,
            "two_round_full_maps_equal": True, "two_round_complete_outputs_equal": True,
            "whole_catalog_before_after_equal": first_outputs[DERIVED[0]] == initial_outputs[DERIVED[0]],
            "eleven_caller_input_schemas_equal": True,
            "generated_changes": sorted(row["path"] for row in round_two["files"] if row != rows[row["path"]]),
        })
    except BaseException as caught:
        error = caught
        result["failure"] = {"type": type(caught).__name__, "message": str(caught)}
    finally:
        try:
            left(post=True)
            final_map = sup.source_snapshot(source, expected)
            keep_map("source-final", final_map)
        except BaseException as caught:
            final_failure(caught)
        try:
            keep_outputs("final", final_map, required=error is None)
        except BaseException as caught:
            final_failure(caught)
        try:
            left(post=True)
            tools_after = sup.tools_snapshot()
            result["tools_after"] = sup.save(evidence / "tools-after.json", sup.wire(tools_after))
            for path, raw, limit in ((mp, mr, 1 << 20), (sp, sr, 1 << 20),
                                     (Path(args.plan), pr, 1 << 20), (map_path, map_raw, 2 << 20),
                                     (prepared_path, prepared_raw, 2 << 20), (preparation_path, preparation_raw, 1 << 20),
                                     (source_controls_path, source_controls_raw, 1 << 20),
                                     (source_preparer_path, source_preparer_raw, 1 << 20)):
                sup.read_pinned(path, pin(raw), limit)
            if error is None and (after_tests is None or final_map != after_tests
                                  or tools_before != tools_after):
                raise ValueError("final complete source or tool observation differs")
            left(post=True)
        except BaseException as caught:
            final_failure(caught)
        commands = []
        for label in labels:
            path = evidence / (label + ".command.json")
            try:
                raw, _ = sup.read_stable(path, 65536)
                commands.append(json.loads(raw))
            except Exception as caught:
                final_failure(caught)
        result["attempted_labels"] = labels
        result["commands"] = commands
        expected_labels = ["round" + str(number) + "-" + label
                           for number in (1, 2) for label, _arguments in GENERATION] + ["source9"]
        if error is None and (labels != expected_labels or len(commands) != 11
                              or any(row.get("status") != "EXIT_ZERO" for row in commands)):
            final_failure(ValueError("exact ten generation commands and one Source9 gate did not complete"))
        result["command_records"] = sup.save(evidence / "commands.json", sup.wire(commands))
        result["seconds"] = time.monotonic() - began
        if error is not None:
            result["status"] = "HOLD"
        sup.save(evidence / "result.json", sup.wire(result))
    try:
        left(post=True)
        print(json.dumps({"status": result["status"], "source_tests": result["source_tests"],
                          "command_count": len(result["commands"]), "seconds": result["seconds"],
                          "native_execution": False, "target_execution": False,
                          "MCP_qualification": False}, sort_keys=True))
        sys.stdout.flush()
        left(post=True)
    except BaseException as late_error:
        sup.save(evidence / "late-failure.json", sup.wire(
            {"status": "HOLD", "type": type(late_error).__name__, "message": str(late_error)}))
        raise
    if error is not None:
        if not isinstance(error, Exception):
            raise error
        print(type(error).__name__ + ": " + str(error), file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
