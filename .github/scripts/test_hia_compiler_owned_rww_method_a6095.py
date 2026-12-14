"""Offline Source controls for the separate compiler-owned R/W/W method.

All receipts below are explicit unit fixtures. They are never evidence of a
native call, an owner run, a trusted interpreter, or a compiler result.
"""
from __future__ import annotations

import copy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
METHOD_PATH = HERE / "qualify_compiler_owned_rww_a6095.py"
PLAN_PATH = HERE / "hia_compiler_owned_rww_plan_a6095.json"
SPEC = importlib.util.spec_from_file_location("compiler_owned_method_under_test", METHOD_PATH)
method = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(method)
PLAN = json.loads(PLAN_PATH.read_text(encoding="utf-8"))


class CompilerOwnedRwwMethodSourceTests(unittest.TestCase):
    def test_new_plan_binds_independent_source_profile_and_authority(self):
        method.require_plan(PLAN)
        self.assertEqual(PLAN["product_commit"], "16c0d20089eefc270a65229c18b2c42fc9ae61b2")
        self.assertEqual(PLAN["product_tree"], "a269256c9b072e8e6887a7daaab1be9d6c4277f9")
        self.assertEqual(PLAN["method"], method.pin(METHOD_PATH.read_bytes()))
        self.assertEqual(PLAN["source_file_count"], 3382)
        self.assertEqual(PLAN["source_authority_files_including_contract"], 1184)
        self.assertEqual(set(method.ADAPTER_SOURCES), {
            "hepta/hia_json_preflight_native.py", "hepta/hia_borrowed_modules.py",
            "hepta/hia_resource_module_native_v2.py", "hepta/hia_resource_modules_v2.py",
            "tests/hia_borrowed_cfg_owned_adapter.py", "hepta/hia_compiler_owned_profile.py",
            "hepta/hia_compiler_owned_modules.py", "tools/hia_compiler_resource_workspace_v2.py",
            "tests/hia_compiler_owned_adapter.py"})
        self.assertTrue(set(method.ADAPTER_SOURCES) <= PLAN["required_sources"].keys())
        for field, value in (
            ("schema", "hepta.audit.resource-v2-public-plan.v1"),
            ("product_commit", "96c2c0279c2390e3c3d67d52ac36b7d648a289d6"),
            ("product_tree", "839cfc87b7d5bbc8f28bfb975df7167ac28e6626"),
            ("profile", "hia.resource-module-kernel.v2-linux-x86_64"),
            ("memory_authority", method.CODE_AUTHORITY)):
            with self.subTest(field=field):
                changed = copy.deepcopy(PLAN)
                changed[field] = value
                with self.assertRaises(ValueError):
                    method.require_plan(changed)

    def test_both_execution_switches_default_off(self):
        self.assertIs(method.EXECUTION_ENABLED, False)
        self.assertIs(PLAN["execution_enabled"], False)
        self.assertIsNone(PLAN["python"]["executable"])
        self.assertIsNone(PLAN["python"]["actual_future_interpreter_observation"])
        self.assertIsNone(PLAN["transport_compatibility"]["approved_environment"])
        with self.assertRaises(method.Hold):
            method.require_plan(PLAN, execution=True)
        only_plan = copy.deepcopy(PLAN)
        only_plan["execution_enabled"] = True
        with self.assertRaises(method.Hold):
            method.require_plan(only_plan, execution=True)
        with mock.patch.object(method, "EXECUTION_ENABLED", True):
            with self.assertRaises(method.Hold):
                method.require_plan(PLAN, execution=True)

    def test_missing_runtime_evidence_refuses_before_executable_read(self):
        observations = (
            (None, None),
            ({"bytes": 17752, "sha256": "0" * 64}, None),
            ({"bytes": True, "sha256": "0" * 64}, {"offline_fixture": True}),
            ({"bytes": 0, "sha256": "0" * 64}, {"offline_fixture": True}),
            ({"bytes": (16 << 20) + 1, "sha256": "0" * 64}, {"offline_fixture": True}),
            ({"bytes": 17752, "sha256": "not-a-sha256"}, {"offline_fixture": True}))
        for executable, observation in observations:
            with self.subTest(executable=executable):
                changed = copy.deepcopy(PLAN)
                changed["python"]["executable"] = executable
                changed["python"]["actual_future_interpreter_observation"] = observation
                with mock.patch.object(method, "read_file") as read:
                    with self.assertRaises(method.Hold):
                        method.runtime_identity(changed)
                    read.assert_not_called()

    def test_original_budgets_and_exact_integer_policy_remain(self):
        expected = {
            "cold_qualification_seconds": 180, "owner_build_seconds": 180,
            "compiler_child_seconds": 20, "target_qualification_seconds": 2,
            "cleanup_seconds": 3, "per_region_bytes": 1048576,
            "aggregate_region_bytes": 3145728, "loadable_image_bytes": 1048576,
            "compile_phase_admission_seconds": 420, "post_readback_seconds": 30}
        self.assertEqual(PLAN["bounds"], expected)
        self.assertEqual((method.COLD_SECONDS, method.BUILD_SECONDS,
                          method.TARGET_SECONDS, method.CLEANUP_SECONDS), (180, 180, 2, 3))
        for key, value in expected.items():
            for changed_value in (value + 1, float(value), True):
                with self.subTest(key=key, value=changed_value):
                    changed = copy.deepcopy(PLAN)
                    changed["bounds"][key] = changed_value
                    with self.assertRaises(ValueError):
                        method.require_plan(changed)
        changed = copy.deepcopy(PLAN)
        changed["python"]["version"] = "3.14.4"
        with self.assertRaises(ValueError):
            method.require_plan(changed)

    def test_actual_case_layouts_keep_input_output_workspace_order(self):
        for input_size in (1, 1116, 466227, 1 << 20):
            sizes = method.resource_layout(input_size)
            self.assertEqual(sizes, (input_size, 1 << 20, 1 << 20))
            self.assertLessEqual(sum(sizes), 3 << 20)
        self.assertEqual([case["region_bytes_R_outputW_workspaceW"] for case in PLAN["cases"]],
                         [[1116, 1048576, 1048576], [466227, 1048576, 1048576]])
        for invalid in (True, 0, -1, (1 << 20) + 1, 1116.0, "1116"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                method.resource_layout(invalid)

    def test_request_preserves_roles_policy_sha_and_private_originals(self):
        source = b"explicit offline input fixture"
        reference = b"explicit offline output fixture"
        source_pins = {path: PLAN["required_sources"][path]["sha256"]
                       for path in method.ADAPTER_SOURCES}
        build_pin, policy_pin = method.pin(b"offline-build"), method.pin(b"offline-policy")
        with tempfile.TemporaryDirectory(prefix="compiler-owned-source-") as name:
            folder = Path(name)
            request_path, request_pin, request, initial = method.make_owned_request(
                Path("/offline-source"), folder, "small-bytesum", source, reference,
                build_pin, policy_pin, source_pins)
            self.assertEqual(set(request), {
                "schema", "source_root", "source_sha256", "build_root", "build_sha256",
                "arguments", "expectation", "memory_authority", "policy_sha256"})
            self.assertEqual(request["schema"], "hepta.audit.compiler-owned-request.v1")
            self.assertEqual(request["memory_authority"], "owned-compiler-rww-3mib.v1")
            self.assertEqual(request["policy_sha256"], policy_pin["sha256"])
            self.assertEqual(request["source_sha256"], source_pins)
            self.assertEqual(request_pin, method.pin(request_path.read_bytes()))
            self.assertEqual(json.loads(request_path.read_bytes()), request)
            self.assertEqual(tuple(map(len, initial)), (len(source), 1 << 20, 1 << 20))
            self.assertEqual(initial[0], source)
            self.assertEqual(initial[1], b"\xa5" * (1 << 20))
            self.assertEqual(initial[2], bytes(1 << 20))
            for index, (argument, raw) in enumerate(zip(request["arguments"], initial, strict=True)):
                self.assertEqual(set(argument), {
                    "role", "type", "input_name", "input_sha256", "storage_name", "authority"})
                self.assertEqual(argument["role"], method.ARGUMENT_ROLES[index])
                self.assertEqual(argument["type"], ("readbuf", "mutbuf", "mutbuf")[index])
                self.assertEqual(argument["authority"],
                                 "owned-readonly.v1" if index == 0 else "owned-exclusive-mutbuf.v1")
                self.assertTrue(argument["storage_name"].startswith("owned-compiler-resource-"))
                self.assertEqual((folder / argument["input_name"]).read_bytes(), raw)
                self.assertEqual(argument["input_sha256"], sha256(raw).hexdigest())
                self.assertEqual(stat.S_IMODE((folder / argument["input_name"]).stat().st_mode), 0o600)
                self.assertFalse((folder / argument["storage_name"]).exists())
                self.assertFalse((folder / (argument["storage_name"] + ".before.json")).exists())
            with self.assertRaises(ValueError):
                method.make_owned_request(Path("/offline-source"), folder, "other-case",
                                          source, reference, build_pin, policy_pin, source_pins)

    def test_result_requires_whole_expected_output_and_unchanged_suffix(self):
        reference = b"ELF-fixture"
        output_size = len(reference) + 8
        complete = reference + b"\xa5" * 8
        result = method.classify_result(len(reference), complete, reference, output_size)
        self.assertEqual(result["status"], "FINITE_INPUT_COMPILATION_PASS")
        self.assertTrue(result["target_compilation_pass"])
        for actual, output in (
            (len(reference) - 1, complete),
            (len(reference), b"x" + complete[1:]),
            (len(reference), complete[:-1] + b"x"),
            (len(reference), complete[:-1]),
            (True, complete)):
            with self.subTest(actual=actual, output=output), self.assertRaises(ValueError):
                method.classify_result(actual, output, reference, output_size)

    def test_no_space_and_invalid_are_not_compilation_success(self):
        self.assertEqual(method.expected_result(17, 16), method.NO_SPACE)
        self.assertEqual(method.expected_result(16, 16), 16)
        for code, status in ((method.NO_SPACE, "CAPACITY_HOLD"), (method.INVALID, "COMPILER_INVALID")):
            result = method.classify_result(code, b"\xa5" * 16, b"x" * 17, 16)
            self.assertEqual(result["status"], status)
            self.assertIs(result["target_compilation_pass"], False)

    def _fixture(self):
        """Pure report-reader fixture; never an observed owner or native run."""
        folder = Path("/offline-report-reader-fixture")
        label = "small-bytesum"
        reference = b"out"
        initial = (b"input", b"\xa5" * 8, bytes(8))
        after = (initial[0], reference + b"\xa5" * 5, initial[2])
        emitted = {key: method.pin(("offline-" + key).encode())
                   for key in ("build", "compiler_policy", "compiler_provenance", "workspace", "core")}
        emitted["entry_abi"] = {"offline_unit_fixture": True}
        arguments = [{"role": method.ARGUMENT_ROLES[i], "type": typ,
                      "input_name": "owned-input-fixture-" + str(i) + ".bin",
                      "input_sha256": sha256(initial[i]).hexdigest(),
                      "storage_name": "owned-compiler-resource-fixture-" + str(i) + ".bin",
                      "authority": "owned-readonly.v1" if i == 0 else "owned-exclusive-mutbuf.v1"}
                     for i, typ in enumerate(("readbuf", "mutbuf", "mutbuf"))]
        request = {"schema": "hepta.audit.compiler-owned-request.v1",
                   "source_root": "/offline-source", "source_sha256": {"offline": "0" * 64},
                   "build_root": str(folder), "build_sha256": emitted["build"]["sha256"],
                   "policy_sha256": emitted["compiler_policy"]["sha256"],
                   "arguments": arguments, "memory_authority": method.AUTHORITY,
                   "expectation": {"mode": "value", "type": "u32", "value": len(reference)}}
        request_pin = method.pin(method.wire(request))
        files, created, rows = {}, [], []
        for i, argument in enumerate(arguments):
            identity = {"dev": 1, "ino": 100 + i, "mode": stat.S_IFREG | 0o600}
            guarded_before = method.CANARY_BEFORE + initial[i] + method.CANARY_AFTER
            guarded_after = method.CANARY_BEFORE + after[i] + method.CANARY_AFTER
            creation = {
                "schema": "hepta.audit.compiler-owned-region-created.v1",
                "compiler_role": method.ARGUMENT_ROLES[i], "policy_sha256": request["policy_sha256"],
                "memory_authority": method.AUTHORITY, "logical_slot": i,
                "parameter_type": argument["type"], "storage_name": argument["storage_name"],
                "region_authority": argument["authority"], "guarded_bytes": len(guarded_before),
                "guarded_sha256": sha256(guarded_before).hexdigest(),
                "input_sha256": argument["input_sha256"], "payload_bytes": len(initial[i]),
                "identity": identity, "new_exclusive_file": True,
                "actual_mapping_read_only": i == 0, "all_actual_regions_disjoint": True,
                "parent_observation_after_owned_cleanup_only": True}
            row = {
                "logical_slot": i, "parameter_type": argument["type"],
                "storage_name": argument["storage_name"], "payload_bytes": len(initial[i]),
                "identity": identity, "new_exclusive_file": True, "canaries_equal": True,
                "guarded_after_sha256": sha256(guarded_after).hexdigest(),
                "payload_after_sha256": sha256(after[i]).hexdigest(),
                "read_only_bytes_equal": True if i == 0 else None}
            created.append(creation)
            rows.append(row)
            files[folder / argument["storage_name"]] = (guarded_after, identity)
        report = {
            "schema": "hepta.audit.compiler-owned-result.v1", "profile": method.PROFILE,
            "policy_sha256": request["policy_sha256"],
            "compiler_provenance_sha256": emitted["compiler_provenance"]["sha256"],
            "compiler_original_source_sha256": method.SELFHOST_SHA, "original_function_count": 125,
            "ordered_argument_roles": list(method.ARGUMENT_ROLES),
            "aggregate_resource_bytes": sum(map(len, initial)),
            "target_compilation_or_bootstrap_qualified": False,
            "retained_v2_build_was_unexecuted_code_evidence": True,
            "status_u32": 0, "logical_result_type": "u32", "logical_u32_high_bits_zero": True,
            "native_calls": 1, "request_sha256": request_pin["sha256"],
            "build_sha256": request["build_sha256"], "source_sha256": request["source_sha256"],
            "entry_abi": emitted["entry_abi"], "ordered_parameter_types": ["readbuf", "mutbuf", "mutbuf"],
            "logical_argument_count": 3, "expected": request["expectation"],
            "memory_authority": method.AUTHORITY, "workspace_sha256": emitted["workspace"]["sha256"],
            "internal_core_sha256": emitted["core"]["sha256"], "core_scalar_exports": [],
            "logical_entry_source_name": "f0", "per_region_limit_bytes": method.PER_REGION,
            "aggregate_resource_limit_bytes": method.AGGREGATE, "result_canaries_equal": True,
            "all_actual_regions_disjoint": True, "mapping_before_after_identical": True,
            "retained_files_before_after_equal": True, "os_entry_called": False,
            "partial_store_is_atomic": False, "regions": rows, "actual_result_u64": len(reference)}
        return {"folder": folder, "label": label, "reference": reference, "initial": initial,
                "emitted": emitted, "request": request, "request_pin": request_pin, "files": files,
                "created": created, "report": report, "owned": {"offline_unit_fixture": True}}

    def _read_fixture(self, fixture):
        files = dict(fixture["files"])
        folder, label = fixture["folder"], fixture["label"]
        files[folder / (label + ".stdout")] = (method.wire(fixture["report"]), {})
        files[folder / (label + ".stderr")] = (b"", {})
        for argument, created in zip(fixture["request"]["arguments"], fixture["created"], strict=True):
            files[folder / (argument["storage_name"] + ".before.json")] = (method.wire(created), {})
        seen = []
        def read(path, limit, *args, **kwargs):
            seen.append(path)
            raw, identity = files[path]
            self.assertLessEqual(len(raw), limit)
            return raw, identity
        # Only this parser unit is isolated; no fake owner is accepted by the
        # real method or by any execution entry point.
        with mock.patch.object(method, "require_owner") as owner, mock.patch.object(method, "read_file", read):
            result = method.read_owned_observation(
                folder, label, fixture["request_pin"], fixture["request"], fixture["initial"],
                fixture["owned"], fixture["reference"], fixture["emitted"])
            owner.assert_called_once_with(fixture["owned"], 2)
        return result, seen

    def test_owner_failure_precedes_all_parent_file_reads(self):
        fixture = self._fixture()
        with mock.patch.object(method, "require_owner", side_effect=ValueError("offline owner refusal")):
            with mock.patch.object(method, "read_file") as read:
                with self.assertRaisesRegex(ValueError, "offline owner refusal"):
                    method.read_owned_observation(
                        fixture["folder"], fixture["label"], fixture["request_pin"],
                        fixture["request"], fixture["initial"], fixture["owned"],
                        fixture["reference"], fixture["emitted"])
                read.assert_not_called()

    def test_report_reader_fixture_binds_all_three_complete_regions(self):
        fixture = self._fixture()
        result, seen = self._read_fixture(fixture)
        self.assertEqual(result["resource_sizes_in_original_order"], [5, 8, 8])
        self.assertEqual(result["status"], "FINITE_INPUT_COMPILATION_PASS")
        self.assertEqual(len(result["regions"]), 3)
        self.assertEqual(len(seen), 8)
        self.assertEqual(result["regions"][0]["payload"], method.pin(b"input"))
        self.assertEqual(result["regions"][1]["payload"], method.pin(b"out" + b"\xa5" * 5))
        self.assertEqual(result["regions"][2]["payload"], method.pin(bytes(8)))

    def test_new_report_policy_provenance_and_scope_fields_are_required(self):
        for key, changed in (
            ("schema", "hepta.audit.owned-resource-result.v2"),
            ("profile", "hia.resource-module-kernel.v2-linux-x86_64"),
            ("memory_authority", method.CODE_AUTHORITY),
            ("policy_sha256", "1" * 64), ("compiler_provenance_sha256", "2" * 64),
            ("compiler_original_source_sha256", "3" * 64), ("original_function_count", 124),
            ("ordered_argument_roles", list(reversed(method.ARGUMENT_ROLES))),
            ("aggregate_resource_bytes", 20),
            ("target_compilation_or_bootstrap_qualified", True),
            ("retained_v2_build_was_unexecuted_code_evidence", False)):
            with self.subTest(key=key):
                fixture = self._fixture()
                fixture["report"][key] = changed
                with self.assertRaisesRegex(ValueError, "complete original f0 build"):
                    self._read_fixture(fixture)

    def test_created_region_role_and_policy_must_match_the_request(self):
        for key, changed in (("compiler_role", "compiler_output"), ("policy_sha256", "9" * 64)):
            with self.subTest(key=key):
                fixture = self._fixture()
                fixture["created"][0][key] = changed
                with self.assertRaisesRegex(ValueError, "parent full region read differs"):
                    self._read_fixture(fixture)

    def test_original_readonly_and_output_suffix_checks_remain(self):
        for index in (0, 1):
            with self.subTest(region=index):
                fixture = self._fixture()
                argument = fixture["request"]["arguments"][index]
                path = fixture["folder"] / argument["storage_name"]
                raw, identity = fixture["files"][path]
                payload = raw[16:-16]
                payload = (b"X" + payload[1:]) if index == 0 else (payload[:-1] + b"X")
                changed = method.CANARY_BEFORE + payload + method.CANARY_AFTER
                fixture["files"][path] = changed, identity
                row = fixture["report"]["regions"][index]
                row["guarded_after_sha256"] = sha256(changed).hexdigest()
                row["payload_after_sha256"] = sha256(payload).hexdigest()
                with self.assertRaises(ValueError):
                    self._read_fixture(fixture)

    def test_failure_receipt_keeps_new_identity_and_no_qualification(self):
        with mock.patch.object(method, "new_json", side_effect=lambda path, value: value):
            result = method.preserve_failure(Path("/offline-failure"), "offline-source-fixture",
                                             method.Hold("actual observation still required"), {})
        self.assertEqual(result["schema"], "hepta.audit.compiler-owned-rww-public-failure.v1")
        self.assertEqual(result["status"], "HOLD")
        self.assertIs(result["native_qualification"], False)
        self.assertIs(result["automatic_retry"], False)
        self.assertIs(result["late_success_accepted"], False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
