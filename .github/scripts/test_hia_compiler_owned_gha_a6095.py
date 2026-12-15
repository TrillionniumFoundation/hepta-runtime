"""Offline controls for the independent ordinary-GHA compiler qualification.

These tests use ordinary text, synthetic receipts and mocks. They do not import
Hepta, invoke an owner, load an emitted image, or execute a target. Synthetic
receipts are parser inputs and establish no native result.
"""
from __future__ import annotations
import argparse
import ast
import copy
from contextlib import nullcontext, redirect_stdout
import io
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace, ModuleType
import unittest
from unittest.mock import patch, Mock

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
        self.assertEqual(PLAN["product_commit"], "2f338f92064e5b67f2d3b77f15ab4469ab4a67b1")
        self.assertEqual(PLAN["product_tree"], "9c9c34ea948af14fa1ab79b5ea017403cf28fae8")
        self.assertEqual((METHOD.COLD_SECONDS, METHOD.BUILD_SECONDS, METHOD.TARGET_SECONDS,
                          METHOD.CLEANUP_SECONDS, METHOD.COMPILE_ACCEPTANCE_SECONDS,
                          METHOD.POST_SECONDS, METHOD.PER_REGION, METHOD.AGGREGATE),
                         (180, 180, 2, 3, 420, 30, 1048576, 3145728))
        self.assertEqual(CONTROL.PHASE_SECONDS, {"compile": 480, "owned": 120})
        self.assertEqual(CONTROL.BRANCH, "refs/heads/audit/hia-compiler-owned-checked-data-gha-a6095")
        self.assertEqual(PLAN["activation"]["controller_ref"], CONTROL.BRANCH)
        self.assertEqual(METHOD.ARGUMENT_ROLES,
                         ("compiler_input", "compiler_output", "compiler_workspace"))

    def test_full_map_and_required_sources_match_published_exact_bytes(self):
        raw = (HERE / CONTROL.MAP_BASENAME).read_bytes()
        self.assertEqual(METHOD.pin(raw), PLAN["source_map"])
        inventory = json.loads(raw)
        self.assertEqual((inventory["file_count"], inventory["total_bytes"]),
                         (3394, 92332666))
        rows = {row["path"]: {key: row[key] for key in ("bytes", "sha256", "git_blob")}
                for row in inventory["files"]}
        self.assertEqual(len(rows), 3394)
        for path, expected in PLAN["required_sources"].items():
            self.assertEqual(rows[path], expected)
        self.assertEqual(rows[METHOD.HISTORICAL_SELFHOST]["bytes"], 466227)
        self.assertEqual(rows[METHOD.HISTORICAL_SELFHOST]["sha256"], METHOD.HISTORICAL_SELFHOST_SHA)
        self.assertEqual(rows[METHOD.ACTIVE_SELFHOST]["bytes"], 469038)
        self.assertEqual(rows[METHOD.ACTIVE_SELFHOST]["sha256"], METHOD.ACTIVE_SELFHOST_SHA)
        self.assertNotEqual(METHOD.ACTIVE_SELFHOST, METHOD.HISTORICAL_SELFHOST)
        self.assertNotEqual(METHOD.ACTIVE_SELFHOST_SHA, METHOD.HISTORICAL_SELFHOST_SHA)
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
            for key, value in (("source_file_count", 3394.0),
                               ("source_bytes", 92332666.0),
                               ("source_authority_files_including_contract", 1196.0),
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


    @staticmethod
    def _plain_compilation(directory, label, compiler, source):
        """Write synthetic parser inputs, never a native executable or receipt."""
        produced = b"plain-source-control-output:" + label.encode()
        output = produced + bytes(METHOD.PER_REGION - len(produced))
        image_path = directory / (label + ".image.bin")
        request = {"format": "flat-x86-64", "image": str(compiler),
                   "image_sha256": sha256(compiler.read_bytes()).hexdigest(),
                   "source": str(directory / (label + ".input.bin")),
                   "source_sha256": sha256(source).hexdigest(),
                   "output": str(directory / (label + ".output.bin")),
                   "capacity": METHOD.PER_REGION, "workspace_size": METHOD.PER_REGION,
                   "workspace_fill": 0}
        receipt = {"status": "returned", "abi_status": 0, "core_u32": len(produced),
                   "case": label, "source_unchanged": True,
                   "forbidden_compiler_modules_loaded": [],
                   "input_sha256": sha256(source).hexdigest(), "input_bytes": len(source),
                   "artifact_sha256": sha256(compiler.read_bytes()).hexdigest(),
                   "produced_sha256": sha256(produced).hexdigest(),
                   "produced_bytes": len(produced), "produced_image": str(image_path),
                   "format": "flat-x86-64", "output_sha256": sha256(output).hexdigest()}
        originals = {
            label + ".input.bin": source,
            label + ".output.bin": output,
            label + ".image.bin": produced,
            label + ".request.json": METHOD.wire(request),
            label + ".receipt.json": METHOD.wire(receipt),
            label + ".stdout.log": METHOD.wire(receipt),
            label + ".stderr.log": b"",
        }
        for name, raw in originals.items():
            (directory / name).write_bytes(raw)
        return image_path, receipt, originals

    def test_active_cold_receipts_do_not_accept_the_historical_fixture_identity(self):
        task = Path("/ordinary/source-control-cold-task")
        nested_path = task / "cold.cold" / "qualification.json"
        sources = {"tools/hia_selfhost_process_owner.py": "a" * 64}
        images = {label: ("plain-" + label).encode() for label in ("B1", "B2", "B3")}
        nested = {"status": "SELF_HOSTED_FIXED_CORE_PASS", "source_manifest": sources,
                  "source_sha256": METHOD.ACTIVE_SELFHOST_SHA,
                  "source_bytes": METHOD.ACTIVE_SELFHOST_BYTES, "generations": []}
        for label, raw in images.items():
            path = nested_path.with_suffix(".evidence") / (label + ".image.bin")
            nested["generations"].append({
                "case": label, "produced_image": str(path), "status": "returned",
                "abi_status": 0, "input_sha256": METHOD.ACTIVE_SELFHOST_SHA,
                "input_bytes": METHOD.ACTIVE_SELFHOST_BYTES, "source_unchanged": True,
                "core_u32": len(raw), "produced_bytes": len(raw),
                "produced_sha256": sha256(raw).hexdigest()})
        module = ModuleType("tools.build_hia_json_preflight")
        module.admit_cold_build = Mock(return_value=sources)
        module.current_sources = Mock(return_value=sources)
        package = ModuleType("tools")
        package.__path__ = []

        def invoke(value):
            body = METHOD.wire(value)
            cold = METHOD.wire({"process_owner": {"synthetic": True},
                                "nested_report": str(nested_path),
                                "nested_report_sha256": sha256(body).hexdigest()})
            table = {str(task / "cold.json"): cold, str(nested_path): body}
            table.update({str(nested_path.with_suffix(".evidence") /
                              (label + ".image.bin")): raw
                          for label, raw in images.items()})
            def read(path, maximum, expected=None, **_kwargs):
                raw = table[str(path)]
                self.assertLessEqual(len(raw), maximum)
                return raw, {}
            module.admit_cold_build.reset_mock()
            with patch.dict(sys.modules, {"tools": package,
                            "tools.build_hia_json_preflight": module}), \
                    patch.object(METHOD, "read_file", side_effect=read), \
                    patch.object(METHOD, "require_owner"), \
                    patch.object(METHOD, "owner_evidence"):
                return METHOD.load_cold(Path("/ordinary/source"), task, sources)

        result = invoke(nested)
        self.assertEqual(result[1], images["B3"])
        module.admit_cold_build.assert_called_once_with(images["B3"], result[2])
        for change in ("nested-hash", "nested-size", "generation-hash", "generation-size"):
            bad = copy.deepcopy(nested)
            if change == "nested-hash":
                bad["source_sha256"] = METHOD.HISTORICAL_SELFHOST_SHA
            elif change == "nested-size":
                bad["source_bytes"] = METHOD.HISTORICAL_SELFHOST_BYTES
            elif change == "generation-hash":
                bad["generations"][1]["input_sha256"] = METHOD.HISTORICAL_SELFHOST_SHA
            else:
                bad["generations"][1]["input_bytes"] = METHOD.HISTORICAL_SELFHOST_BYTES
            with self.subTest(change=change), self.assertRaises(ValueError):
                invoke(bad)
            module.admit_cold_build.assert_not_called()

    def test_full_oracle_requires_complete_input_output_and_compiler_receipts(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name).resolve()
            compiler = folder / "current-compiler-plain-control"
            compiler.write_bytes(b"ordinary non-executable compiler identity\n")
            original = b"ordinary historical input control\n"
            label = "full-selfhost"
            image, receipt, originals = self._plain_compilation(folder, label, compiler, original)
            accepted = METHOD.read_compilation(folder, label, compiler, original)
            self.assertEqual(accepted["image"], METHOD.pin(image.read_bytes()))
            mutations = {
                "missing-receipt": (label + ".receipt.json", None),
                "truncated-unused-tail": (label + ".output.bin", image.read_bytes()),
                "changed-unused-tail": (label + ".output.bin",
                                       originals[label + ".output.bin"][:-1] + b"!"),
                "wrong-input": (label + ".input.bin", b"active source substituted"),
                "wrong-compiler": (label + ".receipt.json",
                                  METHOD.wire(dict(receipt, artifact_sha256="0" * 64))),
                "stdout-receipt-disagreement": (label + ".stdout.log",
                                               METHOD.wire(dict(receipt, output_sha256="0" * 64))),
            }
            for kind, (path, changed) in mutations.items():
                for filename, raw in originals.items():
                    (folder / filename).write_bytes(raw)
                if changed is None:
                    (folder / path).unlink()
                else:
                    (folder / path).write_bytes(changed)
                with self.subTest(kind=kind), self.assertRaises((ValueError, OSError)):
                    METHOD.read_compilation(folder, label, compiler, original)

    def test_build_child_compiles_both_fixed_oracles_and_full_failure_has_no_success_result(self):
        for fail_full in (False, True):
            with self.subTest(fail_full=fail_full), tempfile.TemporaryDirectory() as name:
                base = Path(name).resolve()
                root, task = base / "source", base / "task"
                root.mkdir()
                task.mkdir()
                compiler = task / "plain-current-B3-control"
                compiler_raw = b"plain non-executable active B3 identity\n"
                compiler.write_bytes(compiler_raw)
                small = b"plain fixed small input\n"
                historical = b"plain fixed historical input\n"
                active = b"plain distinct active source\n"
                plan = copy.deepcopy(PLAN)
                for path, raw in ((METHOD.SMALL, small),
                                  (METHOD.HISTORICAL_SELFHOST, historical),
                                  (METHOD.ACTIVE_SELFHOST, active)):
                    target = root / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(raw)
                    plan["required_sources"][path] = METHOD.pin(raw)
                sources = {"source": "synthetic"}
                runtime = {"source_control": True}
                request = {"source_root": str(root), "task": str(task),
                           "plan_path": str(task / "plan.json"),
                           "plan_sha256": "a" * 64, "map_path": str(task / "map.json"),
                           "source_manifest": sources, "runtime_identity": runtime}
                request_path = task / "build-request.json"
                request_raw = METHOD.wire(request)
                request_path.write_bytes(request_raw)
                package_tools, package_hepta = ModuleType("tools"), ModuleType("hepta")
                package_tools.__path__, package_hepta.__path__ = [], []
                workspace_module = ModuleType("tools.hia_compiler_resource_workspace_v2")
                workspace_module.compiler_resource_workspace = Mock(return_value=({"synthetic": True}, {"synthetic": True}))
                compile_module = ModuleType("tools.qualify_hia_selfhost")
                compile_calls = []
                def compile_stage(directory, label, image, source):
                    compile_calls.append((label, image, source))
                    if fail_full and label == "full-selfhost":
                        (directory / (label + ".stderr.log")).write_bytes(b"controlled full oracle failure\n")
                        raise ValueError("controlled full oracle failure")
                    path, receipt, _ = self._plain_compilation(directory, label, image, source)
                    return path, receipt
                compile_module.compile_stage = compile_stage
                builder_module = ModuleType("hepta.hia_compiler_owned_modules")
                builder_module.build_compiler_workspace = Mock(
                    side_effect=lambda output, **_kwargs: output / "linked.elf")
                modules = {"tools": package_tools, "hepta": package_hepta,
                           "tools.hia_compiler_resource_workspace_v2": workspace_module,
                           "tools.qualify_hia_selfhost": compile_module,
                           "hepta.hia_compiler_owned_modules": builder_module}
                owner_records = {"synthetic_owner": True}
                emitted = {"image": METHOD.pin(b"plain linked-image identity only")}
                with patch.dict(sys.modules, modules), \
                        patch.object(METHOD, "load_method_plan", return_value=(plan, b"synthetic-plan")), \
                        patch.object(METHOD, "runtime_identity", return_value=runtime), \
                        patch.object(METHOD, "source_binding", return_value={"synthetic": True}), \
                        patch.object(METHOD, "attach_source", return_value=lambda: sources), \
                        patch.object(METHOD, "load_cold", return_value=(compiler, compiler_raw, b"cold", b"nested")), \
                        patch.object(METHOD, "four_owner_options", return_value=({}, owner_records)), \
                        patch.object(METHOD, "read_owner_bundles", return_value=({}, owner_records)), \
                        patch.object(METHOD, "observe_public_entries",
                                     return_value=(nullcontext(), dict(METHOD.COUNTS))), \
                        patch.object(METHOD, "read_public_build", return_value=emitted), \
                        redirect_stdout(io.StringIO()):
                    if fail_full:
                        with self.assertRaisesRegex(ValueError, "controlled full oracle failure"):
                            METHOD.build_child(request_path, sha256(request_raw).hexdigest())
                    else:
                        METHOD.build_child(request_path, sha256(request_raw).hexdigest())
                self.assertEqual(compile_calls, [
                    ("small-bytesum", compiler, small), ("full-selfhost", compiler, historical)])
                builder_module.build_compiler_workspace.assert_called_once_with(
                    task / "public-f0", memory_authority=METHOD.AUTHORITY)
                self.assertTrue((task / "oracles" / "small-bytesum.receipt.json").is_file())
                if fail_full:
                    self.assertFalse((task / "build-child-result.json").exists())
                else:
                    report = json.loads((task / "build-child-result.json").read_bytes())
                    self.assertEqual(report["oracles"]["full-selfhost"]["input"], METHOD.pin(historical))
                    self.assertEqual(report["oracles"]["full-selfhost"]["compiler"], METHOD.pin(compiler_raw))
                    self.assertEqual(report["full_oracle_compilation"]["image"],
                                     report["oracles"]["full-selfhost"]["pin"])
                    self.assertEqual(report["active_bootstrap_source"]["pin"], METHOD.pin(active))
                    self.assertNotEqual(report["oracles"]["full-selfhost"]["pin"], METHOD.pin(compiler_raw))
                    self.assertIs(report["target_executed"], False)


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
    if len(ids) != 12 or len(set(ids)) != 12:
        raise RuntimeError("exact twelve independent Source controls required")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    clean = (result.testsRun == 12 and result.wasSuccessful() and not result.skipped
             and not result.expectedFailures and not result.unexpectedSuccesses
             and not any(forbidden.values()))
    print(json.dumps({"schema": "hepta.audit.compiler-owned-gha-source-controls.v1",
                      "actual_ids": ids, "tests_run": result.testsRun, "clean": clean,
                      "forbidden_effects": forbidden, "native_qualification": False,
                      "synthetic_receipts_are_originals": False}, sort_keys=True), flush=True)
    return 0 if clean else 1


if __name__ == "__main__":
    raise SystemExit(main())
