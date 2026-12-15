"""Offline controls for the independent ordinary-GHA compiler qualification.

These tests use ordinary text, synthetic receipts and mocks. They do not import
Hepta, invoke an owner, load an emitted image, or execute a target. Synthetic
receipts are parser inputs and establish no native result.
"""
from __future__ import annotations
import argparse
import ast
import copy
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError("source module loader unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


METHOD = load("_gha_source_method", HERE / "qualify_compiler_owned_gha_a6095.py")
CONTROL = load("_gha_source_controller", HERE / "hia_compiler_owned_gha_a6095.py")
PLAN = json.loads((HERE / "hia_compiler_owned_gha_plan_a6095.json").read_bytes())


class CompilerOwnedGhaSourceTests(unittest.TestCase):
    def test_activation_must_be_explicit_and_fixed_source_and_caps_are_exact(self):
        self.assertIs(METHOD.EXECUTION_ENABLED, PLAN["execution_enabled"])
        self.assertIs(CONTROL.EXECUTION_ENABLED, PLAN["execution_enabled"])
        disabled = copy.deepcopy(PLAN)
        disabled["execution_enabled"] = False
        with patch.object(METHOD, "EXECUTION_ENABLED", False):
            with self.assertRaises(METHOD.Hold):
                METHOD.require_plan(disabled, execution=True)
        with patch.object(CONTROL, "EXECUTION_ENABLED", False):
            with self.assertRaises(CONTROL.Hold):
                CONTROL.require_plan(disabled)
        self.assertEqual(PLAN["product_commit"], "b5bf60f7b7e693f66871ab79d481cb07221db2b9")
        self.assertEqual(PLAN["product_tree"], "f23b8df1d0627007f665684403fa0dbf714c7f3d")
        self.assertEqual((METHOD.COLD_SECONDS, METHOD.BUILD_SECONDS, METHOD.TARGET_SECONDS,
                          METHOD.CLEANUP_SECONDS, METHOD.COMPILE_ACCEPTANCE_SECONDS,
                          METHOD.POST_SECONDS, METHOD.PER_REGION, METHOD.AGGREGATE),
                         (180, 180, 2, 3, 420, 30, 1048576, 3145728))
        self.assertEqual(CONTROL.PHASE_SECONDS, {"compile": 480, "owned": 120})
        self.assertEqual(CONTROL.BRANCH, "refs/heads/fix/hia-compiler-owned-gha-a6095")
        self.assertEqual(PLAN["activation"]["controller_ref"], CONTROL.BRANCH)
        self.assertEqual(METHOD.ARGUMENT_ROLES,
                         ("compiler_input", "compiler_output", "compiler_workspace"))

    def test_full_map_and_required_sources_match_published_exact_bytes(self):
        raw = (HERE / CONTROL.MAP_BASENAME).read_bytes()
        self.assertEqual(METHOD.pin(raw), PLAN["source_map"])
        inventory = json.loads(raw)
        self.assertEqual((inventory["file_count"], inventory["total_bytes"]),
                         (3390, 91781919))
        rows = {row["path"]: {key: row[key] for key in ("bytes", "sha256", "git_blob")}
                for row in inventory["files"]}
        self.assertEqual(len(rows), 3390)
        for path, expected in PLAN["required_sources"].items():
            self.assertEqual(rows[path], expected)
        self.assertEqual(rows[METHOD.SELFHOST]["bytes"], 466227)
        self.assertEqual(rows[METHOD.SELFHOST]["sha256"], METHOD.SELFHOST_SHA)
        self.assertEqual(PLAN["entry"], "f0")
        self.assertIs(PLAN["caller_supplied_program"], False)

    def test_ordinary_runtime_policy_does_not_accept_the_old_private_plan_or_wrong_version(self):
        old = copy.deepcopy(PLAN)
        old["python"] = {"version": "3.14.10", "jsonschema_version": "4.26.0",
                         "executable": None, "actual_future_interpreter_observation": None}
        with self.assertRaises(ValueError):
            METHOD.runtime_identity(old)
        with patch.object(METHOD.sys, "version_info", (3, 14, 9)), \
                patch.object(METHOD.metadata, "version", return_value="4.26.0"), \
                patch.object(METHOD, "observe_hosted_executable") as observe:
            with self.assertRaises(ValueError):
                METHOD.runtime_identity(PLAN)
            observe.assert_not_called()
        self.assertIs(PLAN["python"]["executable_preapproved"], False)
        self.assertIs(PLAN["python"]["private_runtime_qualification"], False)

    def test_hosted_stat_observation_retains_mode_and_detects_change_without_granting_trust(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name).resolve() / "ordinary-text"
            raw = b"bounded ordinary source control data\n"
            path.write_bytes(raw)
            path.chmod(0o777)
            seen = METHOD.observe_hosted_executable(path)
            self.assertEqual(seen["pin"], METHOD.pin(raw))
            self.assertTrue(seen["group_or_other_writable"])
            self.assertIs(seen["preapproved_executable"], False)
            self.assertIs(seen["private_runtime_qualified"], False)
            # The product file guard still rejects the same writable file.
            with self.assertRaises(ValueError):
                METHOD.read_file(path, len(raw), private=False)
            before = path.stat()
            changed = SimpleNamespace(**{key: getattr(before, key) for key in
                ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
                 "st_size", "st_mtime_ns", "st_ctime_ns")})
            changed.st_ctime_ns += 1
            with patch.object(METHOD.os, "fstat", side_effect=[before, changed]):
                with self.assertRaises(ValueError):
                    METHOD.observe_hosted_executable(path)

    def test_closed_policy_rejects_capacity_or_numeric_type_substitution(self):
        with patch.object(CONTROL, "EXECUTION_ENABLED", True):
            plan = copy.deepcopy(PLAN)
            plan["execution_enabled"] = True
            CONTROL.require_plan(plan)
            for key, value in (("source_file_count", 3390.0),
                               ("source_bytes", 91781919.0),
                               ("source_authority_files_including_contract", 1192.0),
                               ("caller_supplied_program", 0), ("entry", "f1")):
                bad = copy.deepcopy(plan)
                bad[key] = value
                with self.subTest(field=key), self.assertRaises(CONTROL.Hold):
                    CONTROL.require_plan(bad)
            bad = copy.deepcopy(plan)
            bad["transport_limits"]["compile_seconds"] = 481
            with self.assertRaises(CONTROL.Hold):
                CONTROL.require_plan(bad)
        with patch.object(METHOD, "EXECUTION_ENABLED", True):
            plan = copy.deepcopy(PLAN)
            plan["execution_enabled"] = True
            for key in ("target_qualification_seconds", "aggregate_region_bytes"):
                bad = copy.deepcopy(plan)
                bad["bounds"][key] += 1
                with self.subTest(field=key), self.assertRaises(ValueError):
                    METHOD.require_plan(bad, execution=True)

    def test_compile_result_final_failure_and_wrong_entry_count_cannot_authorize_owned(self):
        fake_pin = CONTROL.pin(b"synthetic control only\n")
        expected = {"method": fake_pin, "plan": fake_pin, "source_manifest": {"source": "synthetic"}}
        child = {"schema": "hepta.audit.compiler-owned-rww-public-build-child.v1",
                 "status": "COMPILER_OWNED_CODE_LINKED_UNEXECUTED",
                 "product_commit": CONTROL.SOURCE_COMMIT, "product_tree": CONTROL.SOURCE_TREE,
                 "source_manifest": expected["source_manifest"],
                 "actual_public_entries": {"graph": 1, "module_frontend": 1, "module_object": 1, "resource_linker": 1},
                 "target_executed": False, "full_f0_native_execution_pass": False,
                 "installed_pass": False, "mcp_pass": False}
        value = {"schema": CONTROL.COMPILE_SCHEMA, "status": CONTROL.COMPILE_STATUS,
                 "product_commit": CONTROL.SOURCE_COMMIT, "product_tree": CONTROL.SOURCE_TREE,
                 "method": fake_pin, "plan": fake_pin, "source_map": CONTROL.SOURCE_MAP,
                 "source_manifest": expected["source_manifest"], "target_executed": False,
                 "owned_qualification": "PENDING", "all_input_equivalence_proved": False,
                 "build_child": fake_pin, "child_result": child}
        with patch.object(CONTROL, "accept_owner", return_value=None):
            CONTROL.validate_compile_result(CONTROL.wire(value), expected, {}, failure_present=False)
            with self.assertRaises(CONTROL.Hold):
                CONTROL.validate_compile_result(CONTROL.wire(value), expected, {}, failure_present=True)
            bad = copy.deepcopy(value)
            bad["child_result"]["actual_public_entries"]["module_object"] = True
            with self.assertRaises(CONTROL.Hold):
                CONTROL.validate_compile_result(CONTROL.wire(bad), expected, {}, failure_present=False)
        with self.assertRaises(CONTROL.Hold):
            CONTROL.accept_owner({"status": "TRANSPORT_PROCESS_COMPLETED",
                                  "exit_observed_before_deadline": False}, "compile")

    def test_owned_parser_requires_both_distinct_inputs_without_broader_claims(self):
        fake_pin = CONTROL.pin(b"synthetic control only\n")
        expected = {"method": fake_pin, "plan": fake_pin, "compile_result": fake_pin}
        value = {"schema": CONTROL.OWNED_SCHEMA, "status": CONTROL.OWNED_STATUS,
                 "product_commit": CONTROL.SOURCE_COMMIT, "product_tree": CONTROL.SOURCE_TREE,
                 "method": fake_pin, "plan": fake_pin, "source_map": CONTROL.SOURCE_MAP,
                 "full_input_replaced_by_small_input": False, "all_input_equivalence_proved": False,
                 "three_generation_v2_bootstrap": False, "installed_pass": False, "mcp_pass": False,
                 "absolute_safety": False, "state": {"cases": [
                     {"case": "small-bytesum", "target_outcome": "FINITE_INPUT_COMPILATION_PASS"},
                     {"case": "full-selfhost", "target_outcome": "FINITE_INPUT_COMPILATION_PASS"}],
                     "native_entry_count": 2, "compile_result": fake_pin, "automatic_retry": False}}
        with patch.object(CONTROL, "accept_owner", return_value=None):
            CONTROL.validate_owned_result(CONTROL.wire(value), expected, {}, failure_present=False)
            for key in ("mcp_pass", "all_input_equivalence_proved", "full_input_replaced_by_small_input"):
                bad = copy.deepcopy(value)
                bad[key] = True
                with self.subTest(field=key), self.assertRaises(CONTROL.Hold):
                    CONTROL.validate_owned_result(CONTROL.wire(bad), expected, {}, failure_present=False)
            bad = copy.deepcopy(value)
            bad["state"]["cases"].pop()
            with self.assertRaises(CONTROL.Hold):
                CONTROL.validate_owned_result(CONTROL.wire(bad), expected, {}, failure_present=False)

    def test_fixed_phase_command_and_task_identity_refuse_arbitrary_entry_or_replaced_inode(self):
        args = SimpleNamespace(method=Path("/ordinary/controller/qualify_compiler_owned_gha_a6095.py"),
                               source=Path("/ordinary/source"), task_root=Path("/ordinary/task"),
                               method_plan=Path("/ordinary/controller/plan.json"),
                               source_map=Path("/ordinary/controller/map.json"))
        command = CONTROL.exact_command("compile", args, "a" * 64)
        self.assertEqual(len(command), 16)
        self.assertNotIn("--entry", command)
        with self.assertRaises(CONTROL.Hold):
            CONTROL.exact_command("agent-program", args, "a" * 64)
        with self.assertRaises(CONTROL.Hold):
            CONTROL.exact_command("owned", args, "a" * 64)
        original = {"dev": 1, "ino": 2, "mode": stat.S_IFDIR | 0o700, "uid": 1, "gid": 1}
        CONTROL.same_task(original, dict(original))
        with self.assertRaises(CONTROL.Hold):
            CONTROL.same_task(original, dict(original, ino=3))
        owner_ast = ast.parse((HERE / CONTROL.OWNER_BASENAME).read_text())
        functions = {node.name for node in owner_ast.body if isinstance(node, ast.FunctionDef)}
        self.assertIn("configure_owner", functions)
        self.assertIn("supervise", functions)

    def test_no_space_invalid_and_output_tail_remain_distinct_from_success(self):
        reference = b"source-control-reference"
        capacity = len(reference) + 9
        output = reference + b"\xa5" * 9
        self.assertEqual(METHOD.classify_result(len(reference), output, reference, capacity)["status"],
                         "FINITE_INPUT_COMPILATION_PASS")
        hold = METHOD.classify_result(METHOD.NO_SPACE, output, reference, capacity)
        self.assertEqual(hold["status"], "CAPACITY_HOLD")
        self.assertIs(hold["target_compilation_pass"], False)
        self.assertEqual(METHOD.classify_result(METHOD.INVALID, output, reference, capacity)["status"],
                         "COMPILER_INVALID")
        with self.assertRaises(ValueError):
            METHOD.classify_result(len(reference), output[:-1] + b"\x00", reference, capacity)
        with self.assertRaises(ValueError):
            METHOD.classify_result(False, output, reference, capacity)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-controls", action="store_true", required=True)
    parser.parse_args()
    forbidden = {name: 0 for name in (
        "subprocess.Popen", "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp",
        "ctypes.dlopen", "mmap.__new__")}
    def audit(event, _args):
        if event in forbidden:
            forbidden[event] += 1
            raise RuntimeError("Source control attempted a forbidden effect: " + event)
    sys.addaudithook(audit)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CompilerOwnedGhaSourceTests)
    ids = [case.id() for case in suite]
    if len(ids) != 9 or len(set(ids)) != 9:
        raise RuntimeError("exact nine independent Source controls required")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    clean = (result.testsRun == 9 and result.wasSuccessful() and not result.skipped
             and not result.expectedFailures and not result.unexpectedSuccesses
             and not any(forbidden.values()))
    print(json.dumps({"schema": "hepta.audit.compiler-owned-gha-source-controls.v1",
                      "actual_ids": ids, "tests_run": result.testsRun, "clean": clean,
                      "forbidden_effects": forbidden, "native_qualification": False,
                      "synthetic_receipts_are_originals": False}, sort_keys=True), flush=True)
    return 0 if clean else 1


if __name__ == "__main__":
    raise SystemExit(main())
