#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Hostile data controls for the native slot-status MCP scene.

Synthetic images below are never loaded or executed. These tests cannot replace
the explicitly authorized GitHub-hosted MCP/SSH/native qualification.
"""
from __future__ import annotations

import copy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "hia_native_helper_mcp_integration", Path(__file__).with_name("hia_native_helper_mcp_integration.py"))
integration = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(integration)


class NativeSlotComponentControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.compiler = "c" * 64
        self.cold = "d" * 64
        self.profile = "finite-cold-source-control"
        self.sources, self.inputs = {}, {}
        for item in integration.NATIVE_SLOT_STATUS_COMPONENTS:
            source = ("synthetic " + item["role"]).encode()
            source_sha = sha256(source).hexdigest()
            self.sources[item["source"]] = source_sha
            self.inputs[item["role"]] = {"bytes": len(source), "sha256": source_sha}
        for item in integration.NATIVE_SLOT_STATUS_COMPONENTS:
            role = item["role"]
            directory = self.root / role
            directory.mkdir()
            image = directory / "synthetic.bin"
            raw = ("not executable: " + role).encode()
            image.write_bytes(raw)
            manifest = {"schema": item["schema"], "source_sha256": self.inputs[role]["sha256"],
                "compiler_sha256": self.compiler, "image_path": image.name,
                "image_sha256": sha256(raw).hexdigest()}
            integration.write_json(directory / "manifest.json", manifest)
            receipt = {"status": "returned", "abi_status": 0, "core_u32": len(raw),
                "source_unchanged": True, "forbidden_compiler_modules_loaded": [],
                "input_sha256": self.inputs[role]["sha256"], "input_bytes": self.inputs[role]["bytes"],
                "artifact_sha256": self.compiler, "format": "flat-x86-64",
                "produced_image": str(image), "produced_bytes": len(raw),
                "produced_sha256": manifest["image_sha256"]}
            build = {"schema": item["build_schema"], "status": "NATIVE_CANDIDATE_BUILT",
                "manifest": manifest, "cold_report_sha256": self.cold, "profile": self.profile,
                "source_manifest": self.sources, item["activation_field"]: False,
                "all_input_equivalence_proved": False, "whole_stack_rewritten_in_hia": False,
                "native_compile_receipt": receipt}
            integration.write_json(directory / "build.json", build)

    def inspect(self):
        return integration.inspect_native_slot_status_components(self.root,
            compiler_sha256=self.compiler, cold_report_sha256=self.cold, cold_profile=self.profile,
            source_manifest=self.sources, source_inputs=self.inputs)

    def test_two_original_components_bind_exact_bytes_without_image_execution(self):
        with mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("execution")) as opened:
            observed = self.inspect()
            opened.assert_not_called()
        self.assertEqual(set(observed["identities"]), {"journal", "slot_ledger"})
        self.assertEqual(len(observed["files"]), 6)
        for item in integration.NATIVE_SLOT_STATUS_COMPONENTS:
            identity = observed["identities"][item["role"]]
            self.assertEqual(identity["schema"], item["schema"])
            self.assertEqual(identity["compiler_sha256"], self.compiler)
            self.assertEqual(identity["manifest_sha256"], integration.digest(identity["manifest_path"]))
            self.assertEqual(identity["image_sha256"], integration.digest(identity["image_path"]))

    def test_current_image_and_original_compile_receipt_cannot_be_substituted(self):
        image = self.root / "journal" / "synthetic.bin"
        original = image.read_bytes()
        image.write_bytes(original + b"changed")
        with self.assertRaisesRegex(RuntimeError, "image differs"):
            self.inspect()
        image.write_bytes(original)
        path = self.root / "slot_ledger" / "build.json"
        build = json.loads(path.read_bytes())
        for field, value in [("input_sha256", "f" * 64), ("produced_bytes", True),
                             ("artifact_sha256", "f" * 64), ("source_unchanged", False)]:
            changed = copy.deepcopy(build)
            changed["native_compile_receipt"][field] = value
            integration.write_json(path, changed)
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "compile receipt"):
                self.inspect()
        integration.write_json(path, build)

    def test_foreign_cold_source_or_linked_image_is_refused(self):
        path = self.root / "journal" / "build.json"
        build = json.loads(path.read_bytes())
        changed = copy.deepcopy(build)
        changed["cold_report_sha256"] = "f" * 64
        integration.write_json(path, changed)
        with self.assertRaisesRegex(RuntimeError, "matching-source cold"):
            self.inspect()
        integration.write_json(path, build)
        image = self.root / "journal" / "synthetic.bin"
        outside = self.root / "outside.bin"
        outside.write_bytes(image.read_bytes())
        image.unlink()
        image.symlink_to(outside)
        with self.assertRaisesRegex(RuntimeError, "escaped"):
            self.inspect()


class NativeSlotObservationControls(unittest.TestCase):
    def setUp(self):
        self.arguments = {"catalog_sha256": "a" * 64, "request_key": "observation-1", "target_slot": "main"}
        self.identities = {
            "journal": {"schema": "hepta.hia.agent-journal-native.v2",
                "manifest_sha256": "b" * 64, "source_sha256": "c" * 64, "image_sha256": "d" * 64},
            "slot_ledger": {"schema": "hepta.hia.slot-ledger-native.v1",
                "manifest_sha256": "e" * 64, "source_sha256": "f" * 64, "image_sha256": "1" * 64},
        }
        self.snapshot = {"target_slot": "main", "current": {"generation": "0", "epoch": "2"},
            "active_artifact": {"id": "baseline", "sha256": "2" * 64, "uri": "hia://artifacts/baseline"},
            "context": "context-1", "in_flight_leases": 0, "snapshot_is_adoption_authority": False}
        self.response = {"contract_version": "hepta.hia.agent-native.v1", "request_id": "observation-1",
            "status": "completed", "result": {**self.arguments, **copy.deepcopy(self.snapshot), "present": True,
                "native_observation": {"observation_scope": "original_request",
                    "journal": {**self.identities["journal"], "tool_ordinal": 13, "stage": 5, "action": 1,
                        "state_sha256": "3" * 64, "request_digest": sha256(integration.encoded({
                            "tool": "hia_slot_status", "arguments": self.arguments})).hexdigest()},
                    "slot_ledger": {**self.identities["slot_ledger"], "opcode": 2, "receipt_sha256": "4" * 64},
                    "is_formal_proof": False, "execution_authority_granted": False}}}

    def validate(self, response=None, arguments=None, snapshot=None):
        return integration.validate_native_slot_status_observation(
            self.response if response is None else response,
            arguments=self.arguments if arguments is None else arguments, identities=self.identities,
            expected_snapshot=self.snapshot if snapshot is None else snapshot)

    def test_both_actual_components_accept_generation_zero_without_claiming_authority(self):
        self.assertEqual(self.validate(), self.response["result"])
        absent = copy.deepcopy(self.response)
        snapshot = {**self.snapshot, "current": {"generation": "0", "epoch": "0"},
                    "active_artifact": None, "context": None}
        absent["result"].update(snapshot, present=False)
        self.validate(absent, snapshot=snapshot)

    def test_bundle_identity_and_one_native_component_cannot_substitute_for_two_entries(self):
        for role in ("journal", "slot_ledger"):
            for value in (None, {**self.response["result"]["native_observation"][role],
                                 "image_sha256": "0" * 64}):
                changed = copy.deepcopy(self.response)
                changed["result"]["native_observation"][role] = value
                with self.subTest(role=role, value=value), self.assertRaises(RuntimeError):
                    self.validate(changed)

    def test_old_request_or_foreign_opcode_cannot_claim_this_snapshot(self):
        for role, field, value in [
                ("journal", "tool_ordinal", 12), ("journal", "action", True),
                ("journal", "stage", 8), ("slot_ledger", "opcode", 13)]:
            changed = copy.deepcopy(self.response)
            changed["result"]["native_observation"][role][field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.validate(changed)
        changed = copy.deepcopy(self.response)
        arguments = {**self.arguments, "request_key": "different-observation"}
        changed["result"]["request_key"] = arguments["request_key"]
        with self.assertRaisesRegex(RuntimeError, "journal-13"):
            self.validate(changed, arguments=arguments)
        for field, value in [("observation_scope", "fresh_execution"),
                             ("is_formal_proof", True), ("execution_authority_granted", True)]:
            changed = copy.deepcopy(self.response)
            changed["result"]["native_observation"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "authority"):
                self.validate(changed)

    def test_exact_u64_and_observed_slot_state_cannot_be_relabeled(self):
        for field, value in [("present", False), ("in_flight_leases", True),
                             ("current", {"generation": "0", "epoch": "18446744073709551616"}),
                             ("current", {"generation": "00", "epoch": "2"}),
                             ("active_artifact", None)]:
            changed = copy.deepcopy(self.response)
            changed["result"][field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.validate(changed)


class NativeSlotConflictControls(unittest.TestCase):
    def setUp(self):
        self.arguments = {"catalog_sha256": "a" * 64, "request_key": "same-key", "target_slot": "changed"}
        key = "hia-agent-" + sha256(integration.encoded({
            "tool": "hia_slot_status", "key": self.arguments["request_key"]})).hexdigest()
        self.record = {"request": {"jsonrpc": "2.0", "id": 8, "method": "tools/call",
            "params": {"name": "hia_slot_status", "arguments": self.arguments}},
            "response": {"jsonrpc": "2.0", "id": 8, "error": {"code": -32603,
                "message": "HIA request unavailable: idempotency key `" + key
                    + "` is already bound to a different request",
                "data": {"code": "HIA_OWNER_UNAVAILABLE", "tool": "hia_slot_status",
                    "request_key": "same-key", "retry_action": "observe_original"}}}}

    def test_only_original_owner_key_conflict_qualifies_not_transport_or_other_errors(self):
        integration.validate_slot_status_conflict(self.record, self.arguments)
        samples = []
        for field, value in [("id", 9), ("error", {"code": -32603, "message": "SSH disconnected"})]:
            changed = copy.deepcopy(self.record)
            changed["response"][field] = value
            samples.append(changed)
        changed = copy.deepcopy(self.record)
        changed["response"]["error"]["message"] = "HIA catalog mismatch"
        samples.append(changed)
        changed = copy.deepcopy(self.record)
        changed["response"]["error"]["data"]["retry_action"] = "correct_input"
        samples.append(changed)
        for value in samples:
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                integration.validate_slot_status_conflict(value, self.arguments)


    def test_missing_or_wrong_protocol_identity_and_numeric_aliases_are_refused(self):
        samples = []
        missing = copy.deepcopy(self.record)
        del missing["request"]["id"]
        del missing["response"]["id"]
        samples.append(missing)
        for side in ("request", "response"):
            for value in (None, True, 8.0, "8", 0):
                changed = copy.deepcopy(self.record)
                changed[side]["id"] = value
                samples.append(changed)
            changed = copy.deepcopy(self.record)
            changed[side]["jsonrpc"] = "wrong"
            samples.append(changed)
        changed = copy.deepcopy(self.record)
        changed["request"]["jsonrpc"] = changed["response"]["jsonrpc"] = "wrong"
        samples.append(changed)
        changed = copy.deepcopy(self.record)
        changed["response"]["error"]["code"] = -32603.0
        samples.append(changed)
        for value in samples:
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                integration.validate_slot_status_conflict(value, self.arguments)

    def test_new_scene_keeps_the_original_disposable_runner_guard(self):
        arguments = ["--runtime", "unused", "--runtime-source", "unused", "--hepta", "unused",
            "--expected-runtime-source", "a" * 40, "--expected-hepta-source", "b" * 40,
            "--cold-report", "unused", "--output", "unused", "--allow-disposable-sshd",
            "--native-slot-status"]
        original_flags = integration.sys.flags

        class IsolatedFlags:
            isolated = 1

            def __getattr__(self, name):
                return getattr(original_flags, name)

        with mock.patch.object(integration.sys, "flags", IsolatedFlags()), \
                mock.patch.object(integration.sys, "dont_write_bytecode", True), \
                mock.patch.dict(integration.os.environ,
                    {"GITHUB_ACTIONS": "false", "RUNNER_ENVIRONMENT": "self-hosted"}, clear=True), \
                mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("execution")) as opened, \
                mock.patch.object(integration.Path, "mkdir", side_effect=AssertionError("directory created")) as mkdir:
            with self.assertRaisesRegex(RuntimeError, "explicitly authorized disposable GitHub-hosted"):
                integration.main(arguments)
            opened.assert_not_called()
            mkdir.assert_not_called()


if __name__ == "__main__":
    unittest.main()
