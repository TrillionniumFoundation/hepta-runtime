"""Frozen complete-pipeline Agent Source8 and official projections.

The source is exact af5cb52 over 2eed1e5, retaining isolated Source gates
after the reference suite and the original workflow coverage assertion.
Timing and stack observations retain the original Source phase and byte caps.
Two original five-command generation rounds precede eight existing mock-edge
Source controls. This is not Native, installed-worker or MCP qualification.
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
AUTHOR_COMMIT = "af5cb52d43a344ed73d01bc2fa12f8668b9c04eb"
AUTHOR_PARENT = "2eed1e50bf0659c698e9b0e0c48ed14e70aab5f1"
AUTHOR_TREE = "dc43d093282b73d6c659af489a592055ef502c5e"
AUTHOR_FILES = 3454
AUTHOR_BYTES = 94330875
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
    "tests.test_hia_complete_pipeline_agent.CompletePipelineAgentSourceTests.test_default_five_profiles_and_eleven_caller_schemas_are_preserved",
    "tests.test_hia_complete_pipeline_agent.CompletePipelineAgentSourceTests.test_closed_operator_cli_and_actual_worker_forwarding_preserve_guards",
    "tests.test_hia_complete_pipeline_agent.CompletePipelineAgentSourceTests.test_actual_structured_origin_and_unsupported_requests_never_enter_native",
    "tests.test_hia_complete_pipeline_agent.CompletePipelineAgentSourceTests.test_real_service_public_object_route_retains_originals_and_replays_after_restart",
    "tests.test_hia_complete_pipeline_agent.CompletePipelineAgentSourceTests.test_retained_build_requires_nonempty_same_subject_admission_and_exact_bytes",
    "tests.test_hia_complete_pipeline_agent.CompletePipelineAgentSourceTests.test_refusals_and_publication_failure_retain_actual_capture_and_first_cause",
    "tests.test_hia_complete_pipeline_agent.CompletePipelineAgentSourceTests.test_preparation_time_is_charged_and_expiry_precedes_public_api",
    "tests.test_hia_complete_pipeline_agent.CompletePipelineAgentSourceTests.test_fresh_originals_lifetime_and_bounded_failure_inventory_are_required",
)
SOURCE_PHASE_SECONDS = 120.0
SOURCE_OBSERVATION_SCRIPT = r'''import contextlib
import faulthandler
import json
import os
import runpy
import signal
import sys
import time
import unittest

# Capture the real builtins before test 7 temporarily replaces time.monotonic.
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
    _emit("observer_ready", exact_ids=sys.argv[1:], stack_period_seconds=30,
          sigterm_chains_previous=True)
    sys.argv = ["tools/run_hia_unittest_gate.py", *sys.argv[1:]]
    _emit("gate_enter")
    runpy.run_path("tools/run_hia_unittest_gate.py", run_name="__main__")
finally:
    faulthandler.cancel_dump_traceback_later()
    faulthandler.unregister(signal.SIGTERM)
    unittest.TextTestRunner.resultclass = _original_result_class
    unittest.TestCase.subTest = _original_subtest
    _emit("gate_exit")
'''
GATE_ARGUMENTS = ("-I", "-B", "-c", SOURCE_OBSERVATION_SCRIPT, *SOURCE_IDS)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + bytes([0]) + raw).hexdigest()}


def main():
    if sys.flags.isolated != 1 or not sys.dont_write_bytecode:
        raise ValueError("isolated bytecode-free generation method required")
    parser = argparse.ArgumentParser()
    for name in ("source", "source-map", "supervisor", "plan", "plan-sha256", "evidence"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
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
        "schema": "hepta.audit.complete-pipeline-agent-source8-plan.v1", "enabled": True,
        "author_commit": AUTHOR_COMMIT, "author_parent": AUTHOR_PARENT, "author_tree": AUTHOR_TREE,
        "author_files": AUTHOR_FILES, "author_bytes": AUTHOR_BYTES,
        "derived": list(DERIVED),
        "generation": [{"label": label, "python_arguments": list(argv)} for label, argv in GENERATION],
        "rounds": 2, "source_ids": list(SOURCE_IDS),
        "source_arguments": list(GATE_ARGUMENTS), "source_phase_seconds": 120,
        "whole_seconds": 600, "post_reserve_seconds": 30,
        "phase_seconds": 60, "cleanup_seconds": 3, "stream_bytes": 4 << 20,
        "output_bytes": 16 << 20,
        "scope": "Two official five-command rounds then exactly eight mock-edge Source controls; no cold, Native, machine proof, installed-worker or MCP qualification",
    }
    if (set(plan) != set(constants) | {"method", "source_map"}
            or any(type(plan[k]) is not type(v) or plan[k] != v for k, v in constants.items())):
        raise ValueError("closed active generation plan differs")
    mp = Path(__file__).resolve(strict=True)
    mr = sup.read_pinned(mp, plan["method"], 1 << 20)
    map_path = Path(args.source_map)
    map_raw = sup.read_pinned(map_path, plan["source_map"], 2 << 20)
    author = json.loads(map_raw)
    identity = {
        "schema": "hia.audit.complete-pipeline-current-identity-dedup-author-map.v1",
        "base_commit": AUTHOR_PARENT,
        "base_tree": "6da38315ba532ea6da50c6151893dd32f1ed7cd2",
        "status": "STATIC_AUTHOR_SOURCE8_NOT_EXECUTED_SUPPORT_STALE",
        "tree": AUTHOR_TREE, "file_count": AUTHOR_FILES, "total_bytes": AUTHOR_BYTES,
    }
    if (set(author) != set(identity) | {"files"}
            or any(type(author[k]) is not type(v) or author[k] != v for k, v in identity.items())
            or type(author["files"]) is not list or len(author["files"]) != AUTHOR_FILES):
        raise ValueError("fixed complete author-map identity differs")
    expected = {key: author[key] for key in ("schema", "files", "file_count", "total_bytes")}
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
        "schema": "hepta.audit.complete-pipeline-agent-source8-result.v1", "status": "HOLD",
        "author_commit": AUTHOR_COMMIT, "author_parent": AUTHOR_PARENT, "author_tree": AUTHOR_TREE,
        "method": pin(mr), "supervisor": pin(sr), "plan": pin(pr), "author_map": pin(map_raw),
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
        run("source8", [sys.executable, *GATE_ARGUMENTS], SOURCE_PHASE_SECONDS)
        source_stdout, _ = sup.read_stable(evidence / "source8.stdout", 4 << 20)
        source_stderr, _ = sup.read_stable(evidence / "source8.stderr", 4 << 20)
        observed_ids = []
        for line in source_stderr.decode("utf-8", errors="strict").splitlines():
            matched = re.fullmatch(r"([A-Za-z_][A-Za-z_0-9]*) \(([^)]+)\) \.\.\. ok", line)
            if matched:
                name, owner = matched.groups()
                observed_ids.append(owner if owner.endswith("." + name) else owner + "." + name)
        if (observed_ids != list(SOURCE_IDS)
                or len(re.findall(rb"(?m)^Ran 8 tests in [0-9.]+s$", source_stderr)) != 1
                or len(re.findall(rb"(?m)^OK$", source_stderr)) != 1):
            raise ValueError("the real Source loader did not report exactly the frozen eight successful IDs")
        result["observed_source_ids"] = observed_ids
        result["source_stdout"] = pin(source_stdout)
        result["source_stderr"] = pin(source_stderr)
        after_tests = sup.source_snapshot(source, expected)
        keep_map("source-after-tests", after_tests)
        if after_tests != round_two:
            raise ValueError("Source controls changed the complete generated source tree")
        result.update({
            "status": "OFFICIAL_TWO_ROUNDS_AND_SOURCE8_PASS",
            "official_generation_commands": 10, "source_tests": 8,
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
                                     (Path(args.plan), pr, 1 << 20), (map_path, map_raw, 2 << 20)):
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
                           for number in (1, 2) for label, _arguments in GENERATION] + ["source8"]
        if error is None and (labels != expected_labels or len(commands) != 11
                              or any(row.get("status") != "EXIT_ZERO" for row in commands)):
            final_failure(ValueError("exact ten generation commands and one Source8 gate did not complete"))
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
