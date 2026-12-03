#!/usr/bin/env python3
"""Refusal controls for the failed-parent component observer."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

PATH = Path(__file__).with_name("hia_current_native_component_diagnosis.py")
SPEC = importlib.util.spec_from_file_location("component_diagnosis", PATH)
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)
RUNTIME = "1" * 40
HEPTA = "2" * 40


def parent():
    return {
        "schema": module.PARENT_SCHEMA, "status": "HOLD",
        "sources": {"runtime": {"commit": RUNTIME}, "hepta": {"commit": HEPTA}},
        "checks": {"both_public_builds_installs_and_full_source_rebuilds": True},
        "error": {"type": "RuntimeError", "message": module.RECEIPT_ERROR},
        "distribution_inputs": [
            {"package_sha256": "3" * 64, "members": {"hia-mcp-service": {}}},
            {"package_sha256": "4" * 64, "members": {"hia-mcp-service": {}}},
        ],
    }


def seal():
    return {
        "schema": "hepta.current-native-E-original-archive-readback.v2",
        "status": "PASS_COMPLETE_ORIGINAL_FAILURE_CUSTODY",
        "original_parent_status": "HOLD", "all_original_metadata_unchanged": True,
        "gzip_full_eof_and_crc": True, "earlier_reader_failure_retained": True,
        "original_tree_modified": False,
    }


def candidate_proof():
    raw = bytes.fromhex("7f454c46020101") + b"candidate" * 10
    old = {"bytes": len(raw) + 1, "sha256": "a" * 64}
    proof = {
        "schema": "hia-operator-initial-cwd-native-service-packer.v1",
        "status": "NATIVE_SERVICE_PACKER_COMPONENT_PASS_PARENT_HOLD",
        "original_parent_status": "HOLD", "whole_installation_qualified": False,
        "original_E_files_modified": False, "model_requests": 0,
        "original_source": HEPTA, "candidate_source": "5" * 40,
        "original": {"service": old, "independent_complete_prefix_and_suffix_equal": True},
        "changed": {"service": module.pin(raw), "independent_complete_prefix_and_suffix_equal": True},
        "original_pack_reproduces_actual_installed_service": True,
        "only_config_role_changed": True, "packer_sealed_rx_memory_before_after_equal": True,
        "native_compile": {"exit_code": 0, "timed_out": False, "work_budget_seconds": 120,
                           "cleanup_budget_seconds": 3, "stderr": module.pin(b"")},
        "captured_original_roles": {name: {"bytes": 2, "sha256": "b" * 64}
                                    for name in module.SERVICE_ROLES},
        "changed_config_image": {"bytes": 1, "sha256": "c" * 64},
        "changed_source": {"bytes": 1, "sha256": "d" * 64},
        "packer": {"bytes": 1, "sha256": "e" * 64},
        "refusals": [{"case": name, "native_return": 4294967295}
                     for name in ("truncated", "trailing", "wrong-magic")],
    }
    return proof, old, raw


class Controls(unittest.TestCase):
    def candidate(self, proof, old, raw):
        return module.validate_candidate_packer(proof, old, raw, HEPTA, "5" * 40)

    def test_pinned_candidate_is_only_a_failed_parent_component(self):
        proof, old, raw = candidate_proof()
        original = copy.deepcopy(proof)
        self.assertIs(self.candidate(proof, old, raw), proof)
        self.assertEqual(proof, original)
        for field, change in (("original_parent_status", "PASS"), ("whole_installation_qualified", True),
                              ("original_E_files_modified", True), ("model_requests", 1),
                              ("model_requests", False)):
            modified = copy.deepcopy(proof)
            modified[field] = change
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.candidate(modified, old, raw)

    def test_candidate_binds_both_sources_and_both_executables(self):
        proof, old, raw = candidate_proof()
        for field in ("candidate_source", "original_source"):
            modified = copy.deepcopy(proof)
            modified[field] = "6" * 40
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.candidate(modified, old, raw)
        with self.assertRaises(ValueError):
            self.candidate(proof, old, raw + b"changed")
        with self.assertRaises(ValueError):
            self.candidate(proof, {**old, "sha256": "f" * 64}, raw)

    def test_candidate_requires_all_composition_and_rx_checks(self):
        proof, old, raw = candidate_proof()
        for field in ("original_pack_reproduces_actual_installed_service", "only_config_role_changed",
                      "packer_sealed_rx_memory_before_after_equal"):
            modified = copy.deepcopy(proof)
            modified[field] = False
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.candidate(modified, old, raw)
        for name in ("original", "changed"):
            modified = copy.deepcopy(proof)
            modified[name]["independent_complete_prefix_and_suffix_equal"] = False
            with self.subTest(product=name), self.assertRaises(ValueError):
                self.candidate(modified, old, raw)

    def test_candidate_refuses_budget_changes_and_incomplete_compile(self):
        proof, old, raw = candidate_proof()
        for key, value in (("exit_code", 1), ("exit_code", False), ("timed_out", True),
                           ("work_budget_seconds", 121), ("work_budget_seconds", 120.0),
                           ("cleanup_budget_seconds", 4), ("stderr", module.pin(b"failure"))):
            modified = copy.deepcopy(proof)
            modified["native_compile"][key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                self.candidate(modified, old, raw)

    def test_candidate_refuses_missing_roles_or_undeclared_bytes(self):
        proof, old, raw = candidate_proof()
        modified = copy.deepcopy(proof)
        modified["captured_original_roles"].pop("admission")
        with self.assertRaises(ValueError):
            self.candidate(modified, old, raw)
        for field, key, value in (("changed_source", "sha256", "missing"),
                                  ("changed_config_image", "bytes", 2),
                                  ("packer", "bytes", True)):
            modified = copy.deepcopy(proof)
            modified[field][key] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.candidate(modified, old, raw)

    def test_candidate_requires_three_real_packer_refusals(self):
        proof, old, raw = candidate_proof()
        for rows in (proof["refusals"][:-1], proof["refusals"] + [proof["refusals"][0]],
                     [dict(row, native_return=0) for row in proof["refusals"]]):
            modified = copy.deepcopy(proof)
            modified["refusals"] = rows
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.candidate(modified, old, raw)

    def test_parent_admission_preserves_original_object(self):
        original = parent()
        preimage = copy.deepcopy(original)
        self.assertEqual(module.validate_parent(original, RUNTIME, HEPTA),
                         original["distribution_inputs"][0])
        self.assertEqual(original, preimage)
        self.assertEqual(original["status"], "HOLD")

    def test_success_parent_cannot_be_reinterpreted(self):
        original = parent()
        original["status"] = "PASS"
        with self.assertRaisesRegex(ValueError, "failed qualification"):
            module.validate_parent(original, RUNTIME, HEPTA)

    def test_both_source_heads_are_bound(self):
        for name in ("runtime", "hepta"):
            with self.subTest(source=name):
                original = parent()
                original["sources"][name]["commit"] = "0" * 40
                with self.assertRaisesRegex(ValueError, "source pair"):
                    module.validate_parent(original, RUNTIME, HEPTA)

    def test_prior_distribution_failure_cannot_skip_to_components(self):
        original = parent()
        original["checks"] = {}
        with self.assertRaisesRegex(ValueError, "distribution gates"):
            module.validate_parent(original, RUNTIME, HEPTA)

    def test_repaired_receipt_cannot_enter_this_profile(self):
        for name in ("worker_install_receipt", "installed_binding"):
            with self.subTest(field=name):
                original = parent()
                original[name] = {}
                with self.assertRaisesRegex(ValueError, "advanced beyond"):
                    module.validate_parent(original, RUNTIME, HEPTA)

    def test_other_failure_is_not_the_receipt_handoff(self):
        original = parent()
        original["error"]["message"] = "another failure"
        with self.assertRaisesRegex(ValueError, "strict receipt refusal"):
            module.validate_parent(original, RUNTIME, HEPTA)

    def test_both_real_build_inputs_are_required(self):
        original = parent()
        original["distribution_inputs"].pop()
        with self.assertRaisesRegex(ValueError, "either actual"):
            module.validate_parent(original, RUNTIME, HEPTA)

    def test_invalid_package_pin_is_rejected(self):
        original = parent()
        original["distribution_inputs"][1]["package_sha256"] = "unknown"
        with self.assertRaisesRegex(ValueError, "distribution identity"):
            module.validate_parent(original, RUNTIME, HEPTA)

    def test_completed_seal_admission(self):
        value = seal()
        self.assertIs(module.validate_seal(value), value)

    def test_missing_failed_or_contradictory_seal_is_rejected(self):
        invalid = [{}, {"status": "HOLD"}, {"passed": True}]
        for field, change in (("schema", "other"), ("original_parent_status", "PASS"),
                              ("all_original_metadata_unchanged", False),
                              ("gzip_full_eof_and_crc", False),
                              ("earlier_reader_failure_retained", False),
                              ("original_tree_modified", True)):
            value = seal()
            value[field] = change
            invalid.append(value)
        for value in invalid:
            with self.subTest(seal=value), self.assertRaises(ValueError):
                module.validate_seal(value)

    def test_new_output_has_new_namespace_and_same_output_is_stable(self):
        one = module.component_namespace("E-v1", Path("/one"), "a" * 64)
        two = module.component_namespace("E-v1", Path("/two"), "a" * 64)
        self.assertNotEqual(one, two)
        self.assertEqual(one, module.component_namespace("E-v1", Path("/one"), "a" * 64))
        self.assertTrue(one.startswith("component-"))
        self.assertFalse(one.startswith("current-native-"))
        with self.assertRaises(ValueError):
            module.component_namespace("../replay", Path("/one"), "a" * 64)

    def test_listing_requires_eleven_original_and_metadata_routes(self):
        catalog = {"tools": [{"name": "hia_" + str(n)} for n in range(11)]}
        listing = catalog["tools"] + [{"name": name} for name in sorted(module.AUDIT_TOOLS)]
        self.assertEqual(module.validate_listing(listing, catalog),
                         {row["name"] for row in catalog["tools"]})
        for missing in (0, 11):
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                module.validate_listing(listing[:missing] + listing[missing + 1:], catalog)

    def test_duplicate_advertised_tool_cannot_hide_a_missing_tool(self):
        catalog = {"tools": [{"name": "hia_" + str(n)} for n in range(11)]}
        listing = catalog["tools"] + [{"name": name} for name in sorted(module.AUDIT_TOOLS)]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            module.validate_listing(listing + [listing[0]], catalog)

    def test_duplicate_json_and_nonfinite_numbers_are_rejected(self):
        for raw in ('{"status":"HOLD","status":"PASS"}', '{"x":NaN}', '{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                module.read_json(raw)

    def test_tampered_physical_parent_pin_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "parent.json"
            path.write_bytes(b"original")
            self.assertEqual(module.pinned(path, module.digest(b"original")), b"original")
            path.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "SHA256 differs"):
                module.pinned(path, module.digest(b"original"))

    def test_symlink_and_hardlink_parent_cannot_replace_original(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original, alias = root / "original", root / "alias"
            original.write_bytes(b"original")
            alias.symlink_to(original)
            with self.assertRaises(OSError):
                module.ordinary(alias)
            alias.unlink()
            alias.hardlink_to(original)
            with self.assertRaisesRegex(ValueError, "unsafe"):
                module.ordinary(original)

    def test_product_observer_must_match_git_before_import(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "tests").mkdir()
            (root / "tests/product.py").write_text("raise AssertionError('must not execute')\n")
            with mock.patch.object(module.subprocess, "check_output",
                                   side_effect=[RUNTIME + "\n", b"original Git bytes"]):
                with self.assertRaisesRegex(ValueError, "differs from Git"):
                    module.load_runtime(root, "product.py", RUNTIME)



class TerminalReaderControls(unittest.TestCase):
    def test_independent_reader_has_exact_published_shared_bytes(self):
        path = PATH.with_name("hia_current_native_acceptance.py")
        reader, raw = module.load_terminal_reader(path)
        self.assertEqual(module.digest(raw), module.TERMINAL_READER_SHA256)
        self.assertEqual(module.TERMINAL_READER_SOURCE, "2de659c36f5e2fdec6713fe14f32c2ce2037286f")
        self.assertTrue(callable(reader.verify_native_terminal_observation))

    def test_changed_reader_is_refused_before_any_python_exec(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "reader.py"
            path.write_text("raise AssertionError('must not execute')\n")
            with self.assertRaisesRegex(ValueError, "SHA256 differs"):
                module.load_terminal_reader(path)

    def test_linked_reader_cannot_replace_the_pinned_independent_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            path, alias = root / "reader.py", root / "alias.py"
            path.write_bytes(PATH.with_name("hia_current_native_acceptance.py").read_bytes())
            alias.symlink_to(path)
            with self.assertRaises(OSError):
                module.load_terminal_reader(alias)
            alias.unlink()
            alias.hardlink_to(path)
            with self.assertRaisesRegex(ValueError, "unsafe"):
                module.load_terminal_reader(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
