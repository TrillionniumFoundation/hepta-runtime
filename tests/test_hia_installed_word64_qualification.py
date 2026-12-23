#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Inert word64 boundary controls. No compiler, Worker, SSH or target is entered."""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "installed_word64_qualification_controls", ROOT / "deploy/qualify_hia_installed_word64_mcp.py")
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)
preparation, entry, base = gate.preparation, gate.entry, gate.base
PROFILE = "installed-module-m3-word64-workspace-elf-v1"


def paired_data():
    """Evaluate only issued metadata definitions from the actual paired checkout.

    No product imports or constructors are available in this restricted namespace.
    These data checks grant no installed qualification and cannot execute images.
    """
    root = ROOT / "hia-source" / "hepta"
    selection_tree = ast.parse((root / "hia_installed_word64_workspace_selection.py").read_bytes())
    agent_tree = ast.parse((root / "hia_installed_word64_workspace_agent.py").read_bytes())
    constants = {"PROFILE", "IDENTITY_SCHEMA", "TARGET", "ENTRY_PROTOCOL", "SCOPE", "BUDGETS"}
    assignments = [node for node in selection_tree.body if isinstance(node, ast.Assign)
        and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id in constants]
    if len(assignments) != len(constants) or any(
            isinstance(child, (ast.Call, ast.Attribute, ast.Subscript)) for node in assignments for child in ast.walk(node)):
        raise AssertionError("selected metadata constants no longer form inert source data")
    selected_class = next(node for node in selection_tree.body
        if isinstance(node, ast.ClassDef) and node.name == "InstalledWord64Selection")
    description = copy.deepcopy(next(node for node in selected_class.body
        if isinstance(node, ast.FunctionDef) and node.name == "description"))
    description.name = "source_description"
    names = {"retained_originals_profile", "profile_bodies", "discovery_examples"}
    bodies = [node for node in agent_tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    if len(bodies) != len(names):
        raise AssertionError("actual paired source omitted one required issued data function")
    namespace = {"__builtins__": {"str": str},
        "RAW_SCHEMA": "hepta.hia.agent.installed-word64-originals.v2",
        "MAX_ORIGINAL_CHUNK_BYTES": 1 << 20,
        "bridge": types.SimpleNamespace(MAX_RETAINED_BYTES=64 << 20)}
    module = ast.Module(body=[*assignments, description, *bodies], type_ignores=[])
    exec(compile(ast.fix_missing_locations(module), "<paired-inert-word64-data>", "exec"), namespace)
    identity = {"schema": namespace["IDENTITY_SCHEMA"], "profile": PROFILE,
        "wrapper_path": "/inert/native/installed-word64-manifest.json", "wrapper_sha256": "a" * 64,
        "scope": namespace["SCOPE"], "budgets": namespace["BUDGETS"],
        "entry_protocol": namespace["ENTRY_PROTOCOL"]}
    selected = types.SimpleNamespace(check_selection=lambda: None, identity=lambda: copy.deepcopy(identity),
        codegen_backend="hia-native-installed-m3-word64-workspace")
    producer = namespace["source_description"](selected)
    namespace["check_current"] = lambda service: types.SimpleNamespace(description=lambda: copy.deepcopy(producer))
    pins = {name: char * 64 for name, char in
        (("worker_sha256", "b"), ("backend_sha256", "c"), ("catalog_sha256", "d"))}
    service = types.SimpleNamespace(identities=pins, catalog_sha256=pins["catalog_sha256"])
    profiles = namespace["profile_bodies"](service)
    binding = {"profile": PROFILE, "manifest_path": identity["wrapper_path"],
        "manifest_identity": {"sha256": identity["wrapper_sha256"]}, "installed_identity": identity}
    return namespace["discovery_examples"](), profiles, binding, pins


def profile_session(profiles):
    registry = {"registry_sha256": "e" * 64, "capability_layers": {"schema": "inert-capabilities.v1"}}
    values = {**copy.deepcopy(profiles), "registry": registry}
    capabilities = {"schema": registry["capability_layers"]["schema"],
        "registry_sha256": registry["registry_sha256"],
        "compiler": {"producer": profiles["compiler"]["producer"]},
        "frontend": {"source_formats": ["core-workspace-json.v1"],
            "core_schemas": ["hepta.hia.program.v8", "hepta.hia.program.v9"]},
        "backend": {"output_kinds": ["executable"], "machine_plan_schemas": []},
        "execution": {"selected_profile_permits_target_execution": False,
            "execution_authority_granted": False, "whole_native_delivery_qualified": False}}
    session = types.SimpleNamespace(
        manifest={"profile_manifests": {name: name for name in profiles},
            "resources": {"language_registry": "registry"}, "selected_capabilities": capabilities},
        read_json=lambda reference: copy.deepcopy(values[reference]))
    return session, values


class IssuedMetadataControls(unittest.TestCase):
    def test_paired_complete_example_and_all_six_issued_profiles_match_the_consumer(self):
        examples, profiles, binding, _ = paired_data()
        before = copy.deepcopy((examples, profiles, binding))
        workspace = gate.complete_workspace(examples)
        session, _ = profile_session(profiles)
        selected = gate.selected_profile(session, binding)
        self.assertEqual(workspace, examples["workspace"])
        self.assertEqual(workspace["entry"], "app")
        self.assertEqual(selected["entry_protocol"]["parameters"], ["readbuf", "mutbuf", "mutbuf"])
        self.assertEqual((examples, profiles, binding), before)
        self.assertEqual(set(selected["profiles"]), {"compiler", "target", "backend", "validation", "lowering", "plan"})

    def test_missing_module_body_scalar_entry_and_claimed_execution_are_refused(self):
        examples, _, _, _ = paired_data()
        changes = [
            lambda value: value["workspace"]["modules"][0].pop("core"),
            lambda value: value["workspace"]["modules"][0]["core"]["functions"][0].update(params=[]),
            lambda value: value.update(examples_admitted_or_executed=True),
            lambda value: value.update(generated_target_execution=True),
            lambda value: value["workspace"].update(entry="entry"),
            lambda value: value["workspace"]["modules"][1]["core"]["functions"][0]["blocks"][0]["ops"].pop(3),
        ]
        for index, change in enumerate(changes):
            value = copy.deepcopy(examples)
            change(value)
            with self.subTest(index=index), self.assertRaises(ValueError):
                gate.complete_workspace(value)

    def test_real_capture_limits_and_syntax_bound_cannot_be_promoted_to_capacity(self):
        _, profiles, binding, _ = paired_data()
        for key, wrong in (("workspace_modules", True), ("workspace_modules", 65),
            ("workspace_modules_bound_kind", "all-modules-admitted"),
            ("retained_originals", {**gate.ORIGINALS_PROFILE, "aggregate_byte_limit": str(128 << 20)})):
            changed = copy.deepcopy(profiles)
            changed["backend"][key] = wrong
            session, _ = profile_session(changed)
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.selected_profile(session, binding)

    def test_old_proof_target_helpers_and_missing_plan_schema_do_not_enter_new_profile(self):
        _, profiles, binding, _ = paired_data()
        for profile, key, value in (
            ("backend", "native_Core_helper_called", True),
            ("validation", "supported_claims", ["core_admission", "encoding_check"]),
            ("target", "triple", "aarch64-unknown-linux-gnu"),
            ("plan", "supported_schemas", None),
            ("compiler", "llvm_codegen", True),
        ):
            changed = copy.deepcopy(profiles)
            changed[profile][key] = value
            session, _ = profile_session(changed)
            with self.subTest(profile=profile, key=key), self.assertRaises(ValueError):
                gate.selected_profile(session, binding)


class ExplicitProtocolControls(unittest.TestCase):
    def setUp(self):
        self.profile = {"host": "loopback", "python_executable": "/private/entry",
            "working_directory": "/private/empty", "state_root": "/private/state",
            "artifact_roots": ["/private/artifacts"], "worker_sha256": "a" * 64,
            "backend_sha256": "b" * 64, "catalog_sha256": "c" * 64,
            "timeout_seconds": 120, "memory_max_bytes": 1073741824,
            "selfhost_module_profile": PROFILE,
            "selfhost_compiler_manifest": "/installed/native/installed-word64-manifest.json",
            "selfhost_compiler_sha256": "d" * 64}
        self.launcher = {"path": "/private/entry", "configuration": {
            "mode": "worker", "state_root": "/private/state", "artifact_root": "/private/artifacts",
            "object_compiler": {"profile": PROFILE,
                "manifest_path": self.profile["selfhost_compiler_manifest"],
                "manifest_identity": {"sha256": "d" * 64}}}}

    def test_exact_worker_and_discovery_argv_without_any_helper_authority(self):
        expected = ["/private/entry", *entry.WORKER_PREFIX,
            "--state-root", "/private/state", "--expected-worker-sha256", "a" * 64,
            "--expected-backend-sha256", "b" * 64, "--expected-catalog-sha256", "c" * 64,
            "--artifact-root", "/private/artifacts",
            "--selfhost-compiler-manifest", self.profile["selfhost_compiler_manifest"],
            "--selfhost-compiler-sha256", "d" * 64, "--selfhost-module-profile", PROFILE,
            "--request-json-stdin"]
        with mock.patch.object(entry, "ordinary", side_effect=AssertionError("no file opens")):
            self.assertEqual(gate.worker_argv(self.profile), expected)
            self.assertEqual(gate.discovery_argv(self.launcher), [
                "/private/entry", *entry.WORKER_PREFIX, "--installation-manifest",
                "--selfhost-compiler-manifest", self.profile["selfhost_compiler_manifest"],
                "--selfhost-compiler-sha256", "d" * 64, "--selfhost-module-profile", PROFILE])
        self.assertNotIn("--native-helpers-manifest", expected)

    def test_every_original_field_and_integer_budget_is_required(self):
        for name in self.profile:
            changed = copy.deepcopy(self.profile)
            del changed[name]
            with self.subTest(missing=name), self.assertRaises(ValueError):
                gate.worker_argv(changed)
        for name, values in {
            "timeout_seconds": (True, 120.0, 119, 121, "120"),
            "memory_max_bytes": (True, 1073741824.0, 1073741823, 1073741825),
        }.items():
            for value in values:
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    gate.worker_argv({**self.profile, name: value})

    def test_old_profiles_external_helpers_and_extra_targets_are_refused(self):
        for profile in ("installed-module-m3-native-core-object-v1",
                        "module-built-classic-v9-generational-native-core-object-development-v1",
                        "installed-primitive-v8-object-v1", ""):
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                gate.worker_argv({**self.profile, "selfhost_module_profile": profile})
        for name in ("selfhost_module_native_helpers_sha256", "native_helpers_manifest",
                     "native_helpers_sha256", "selfhost_execution_profile",
                     "complete_pipeline_source_profile", "typed_scalar_workspace_profile"):
            with self.subTest(extra=name), self.assertRaises(ValueError):
                gate.worker_argv({**self.profile, name: "a" * 64})

    def test_pins_and_canonical_paths_are_not_coerced_or_inferred(self):
        for name in ("worker_sha256", "backend_sha256", "catalog_sha256", "selfhost_compiler_sha256"):
            for value in (None, True, "A" * 64, "a" * 63, "z" * 64):
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    gate.worker_argv({**self.profile, name: value})
        for name in ("python_executable", "working_directory", "state_root", "selfhost_compiler_manifest"):
            for value in (True, "relative", "/private/../other", "/private//other", "/private\\other", "/private/\0other"):
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    gate.worker_argv({**self.profile, name: value})
        for roots in ([], "/private/artifacts", [True], ["/private/a", "/private/b"]):
            with self.subTest(roots=roots), self.assertRaises(ValueError):
                gate.worker_argv({**self.profile, "artifact_roots": roots})

    def test_entry_refuses_duplicates_extra_effects_and_old_profile_without_io(self):
        paths = {"manifest_path": self.profile["selfhost_compiler_manifest"],
            "state_root": self.profile["state_root"], "artifact_root": self.profile["artifact_roots"][0]}
        argv = gate.worker_argv(self.profile)[6:]
        bad = [
            [*argv, "--selfhost-module-profile", PROFILE],
            [*argv, "--native-helpers-manifest", "/inert/helpers"],
            [*argv, "--request-json-stdin"],
            [*argv, "--installation-manifest"],
            [*argv, "--selfhost-execution-profile", "not-authority"],
        ]
        old = list(argv)
        old[old.index("--selfhost-module-profile") + 1] = "installed-module-m3-native-core-object-v1"
        bad.append(old)
        with mock.patch.object(entry, "ordinary", side_effect=AssertionError("no file opens")):
            for value in bad:
                with self.subTest(argv=value), self.assertRaises(ValueError):
                    entry.check_installed_word64_arguments(value, **paths)
            with self.assertRaises(ValueError):
                entry.check_installed_m3_arguments(argv, **paths)
            wrong_pin = list(argv)
            wrong_pin[wrong_pin.index("--selfhost-compiler-sha256") + 1] = "9" * 64
            self.assertIsNone(entry.check_installed_word64_arguments(wrong_pin, **paths))

    def test_operator_discovery_requires_exact_three_pins_without_old_helper_digest(self):
        pins = {name: self.profile[name] for name in ("worker_sha256", "backend_sha256", "catalog_sha256")}
        self.assertEqual(gate.operator_pins(pins, {"profile": PROFILE}), pins)
        for value in ({**pins, "native_helpers_sha256": "e" * 64},
                      {**pins, "backend_sha256": True}, {"worker_sha256": pins["worker_sha256"]}):
            with self.assertRaises(ValueError):
                gate.operator_pins(value, {"profile": PROFILE})


class OriginalM3PathControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-word64-entry-inert-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.native = self.root / "native"
        self.m3root = self.native / "m3"
        self.m3root.mkdir(parents=True)
        self.wrapper = self.native / "installed-word64-manifest.json"
        base.write_new(self.wrapper, b'{"inert_metadata_only":true}\n')
        pin = entry.ordinary(self.wrapper)[1]
        self.old_identity = {"same_semantic_identity_without_path": True}
        self.original = types.SimpleNamespace(root=self.m3root,
            manifest_path=self.m3root / "installed-m3-manifest.json",
            identity=lambda: copy.deepcopy(self.old_identity), check=mock.Mock())
        self.identity = {"separate_word64_identity": True}
        self.selected = types.SimpleNamespace(path=self.wrapper, original=self.original,
            identity=lambda: copy.deepcopy(self.identity), check=mock.Mock())
        self.config = {"mode": "worker", "native_root": str(self.native),
            "native_files": {self.wrapper.name: pin}, "state_root": "/inert/state",
            "artifact_root": "/inert/artifacts", "object_compiler": {
                "profile": PROFILE, "manifest_path": str(self.wrapper), "manifest_identity": pin,
                "installed_identity": self.identity, "original_m3": {
                    "profile": "installed-module-m3-native-core-object-v1",
                    "manifest_path": str(self.original.manifest_path),
                    "manifest_identity": {"sha256": "a" * 64}, "installed_identity": self.old_identity}}}
        self.arguments = ["--installation-manifest", "--selfhost-module-profile", PROFILE,
            "--selfhost-compiler-manifest", str(self.wrapper),
            "--selfhost-compiler-sha256", pin["sha256"]]

    def check(self):
        module = types.ModuleType("hepta.hia_installed_word64_workspace_selection")
        module.InstalledWord64Selection = mock.Mock(return_value=self.selected)
        with (mock.patch.dict(sys.modules, {"hepta": types.ModuleType("hepta"),
                   "hepta.hia_installed_word64_workspace_selection": module}),
              mock.patch.object(entry, "check_installed_m3_selection", return_value=self.original)):
            return entry.check_installed_word64_selection(self.config, self.arguments)

    def test_actual_inner_m3_path_and_external_wrapper_are_admitted_without_native_entry(self):
        self.assertIs(self.check(), self.selected)
        self.assertEqual(self.original.check.call_count, 1)
        self.assertEqual(self.selected.check.call_count, 1)

    def test_same_semantic_identity_from_another_copy_cannot_replace_original_m3(self):
        other = self.native / "other-copy"
        self.selected.original = types.SimpleNamespace(root=other,
            manifest_path=other / "installed-m3-manifest.json",
            identity=lambda: copy.deepcopy(self.old_identity), check=mock.Mock())
        with self.assertRaisesRegex(ValueError, "actual original M3 path"):
            self.check()
        self.selected.check.assert_not_called()

    def test_wrapper_cannot_add_a_file_inside_closed_original_m3_tree(self):
        self.original.root = self.native
        with self.assertRaisesRegex(ValueError, "outside the unchanged closed M3"):
            self.check()
        self.selected.check.assert_not_called()


def chunk_fixture(files):
    pins = {name: char * 64 for name, char in
        (("worker_sha256", "a"), ("backend_sha256", "b"), ("catalog_sha256", "c"))}
    context = {"id": "context-inert", "sha256": "d" * 64, "uri": "hia://inert/context"}
    inventory = {"schema": "hepta.hia.agent.installed-word64-originals.v2",
        "installation": pins, "context": context, "operation": "full_compile",
        "historical_inode_custody_restored": False, "chunk_byte_limit": "1048576", "files": {}}
    raw_chunks, sequence = {}, 0
    for name, raw in sorted(files.items()):
        chunks = []
        for offset in range(0, max(1, len(raw)), 1 << 20):
            piece = raw[offset:offset + (1 << 20)]
            identity = "inert-chunk-" + str(sequence)
            reference = {"id": identity, "sha256": base.sha256(piece), "uri": "hia://inert/" + identity}
            raw_chunks[identity] = piece
            chunks.append({"artifact": reference, "offset": str(offset), "byte_length": str(len(piece)),
                "sha256": base.sha256(piece)})
            sequence += 1
        inventory["files"][name] = {"byte_length": str(len(raw)), "sha256": base.sha256(raw), "chunks": chunks}
    seen = []
    def read(reference):
        seen.append(copy.deepcopy(reference))
        return raw_chunks[reference["id"]]
    session = types.SimpleNamespace(read=read)
    return inventory, session, seen, raw_chunks, context, pins


class CompleteChunkControls(unittest.TestCase):
    def read(self, fixture):
        inventory, session, _, _, context, pins = fixture
        return gate.read_original_chunks(session, inventory, context=context, pins=pins, operation="full_compile")

    def test_larger_than_public_artifact_is_reassembled_from_every_bounded_chunk(self):
        raw = bytes(range(256)) * ((9 << 20) // 256) + b"last-original-byte"
        fixture = chunk_fixture({"native/owned-workspace-005-workspace.bin": raw})
        self.assertEqual(self.read(fixture), {"native/owned-workspace-005-workspace.bin": raw})
        self.assertEqual(len(fixture[2]), 10)
        self.assertTrue(all(len(fixture[3][row["id"]]) <= 1 << 20 for row in fixture[2]))
        self.assertGreater(len(raw), 8 << 20)

    def test_empty_and_exact_boundary_each_have_one_original_chunk(self):
        fixture = chunk_fixture({"empty.log": b"", "native/exact.bin": b"x" * (1 << 20)})
        self.assertEqual(self.read(fixture), {"empty.log": b"", "native/exact.bin": b"x" * (1 << 20)})
        self.assertEqual(len(fixture[2]), 2)
        self.assertEqual(fixture[0]["files"]["empty.log"]["chunks"][0]["byte_length"], "0")
        self.assertEqual(len(fixture[0]["files"]["native/exact.bin"]["chunks"]), 1)

    def test_every_inventory_shape_scope_and_numeric_drift_is_refused_before_reads(self):
        mutations = [
            lambda value: value.update(schema="hepta.hia.agent.installed-word64-originals.v1"),
            lambda value: value.update(chunk_byte_limit=1048576),
            lambda value: value.update(historical_inode_custody_restored=True),
            lambda value: value.update(operation="graph_admit"),
            lambda value: value["installation"].update(worker_sha256="e" * 64),
            lambda value: value["context"].update(sha256="f" * 64),
            lambda value: value.update(unissued=True),
            lambda value: value["files"]["native/raw.bin"].update(byte_length=True),
            lambda value: value["files"]["native/raw.bin"].update(byte_length="01"),
            lambda value: value["files"]["native/raw.bin"]["chunks"][0].update(offset=0),
            lambda value: value["files"]["native/raw.bin"]["chunks"][0].update(byte_length="0"),
            lambda value: value["files"]["native/raw.bin"]["chunks"][0].update(sha256="F" * 64),
            lambda value: value["files"]["native/raw.bin"]["chunks"][0]["artifact"].update(extra=True),
        ]
        for index, mutate in enumerate(mutations):
            fixture = chunk_fixture({"native/raw.bin": b"x"})
            # Expected installation/context are independent caller originals.
            fixture = (*fixture[:4], copy.deepcopy(fixture[4]), copy.deepcopy(fixture[5]))
            mutate(fixture[0])
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.read(fixture)
            self.assertEqual(fixture[2], [], index)

    def test_missing_duplicate_reordered_or_noncontiguous_chunks_are_refused_before_reads(self):
        for operation in ("missing", "duplicate", "reordered", "gap", "zero-trailer"):
            fixture = chunk_fixture({"native/raw.bin": b"x" * ((1 << 20) + 1)})
            chunks = fixture[0]["files"]["native/raw.bin"]["chunks"]
            if operation == "missing":
                chunks.pop()
            elif operation == "duplicate":
                chunks[1] = copy.deepcopy(chunks[0])
            elif operation == "reordered":
                chunks.reverse()
            elif operation == "gap":
                chunks[1]["offset"] = str((1 << 20) + 1)
            else:
                chunks.append(copy.deepcopy(chunks[-1]))
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                self.read(fixture)
            self.assertEqual(fixture[2], [])

    def test_bad_chunk_bytes_and_wrong_whole_file_hash_are_refused_after_actual_reads(self):
        fixture = chunk_fixture({"native/raw.bin": b"original"})
        fixture[3][fixture[0]["files"]["native/raw.bin"]["chunks"][0]["artifact"]["id"]] = b"changed!"
        with self.assertRaisesRegex(ValueError, "chunk bytes"):
            self.read(fixture)
        self.assertEqual(len(fixture[2]), 1)
        fixture = chunk_fixture({"native/raw.bin": b"original"})
        fixture[0]["files"]["native/raw.bin"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "whole-file"):
            self.read(fixture)
        self.assertEqual(len(fixture[2]), 1)

    def test_aggregate_overflow_is_rejected_before_fetching_even_the_first_valid_file(self):
        fixture = chunk_fixture({"first.bin": b"x"})
        inventory = fixture[0]
        reference = copy.deepcopy(inventory["files"]["first.bin"]["chunks"][0]["artifact"])
        for name, count in (("native/a.bin", 40), ("native/b.bin", 40)):
            inventory["files"][name] = {"byte_length": str(count << 20), "sha256": "a" * 64,
                "chunks": [{"artifact": reference, "sha256": reference["sha256"],
                    "offset": str(index << 20), "byte_length": str(1 << 20)} for index in range(count)]}
        with self.assertRaisesRegex(ValueError, "aggregate"):
            self.read(fixture)
        self.assertEqual(fixture[2], [])

    def test_escaping_names_and_count_only_receipts_cannot_substitute_complete_originals(self):
        for name in ("../raw.bin", "native/../raw.bin", "/raw.bin", "native/raw\\x.bin", "raw\0.bin"):
            fixture = chunk_fixture({name: b"x"})
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.read(fixture)
            self.assertEqual(fixture[2], [])
        with self.assertRaises(ValueError):
            gate.read_original_chunks(types.SimpleNamespace(read=lambda ref: self.fail("no reads")),
                {"native_calls": 6, "complete": True}, context={}, pins={}, operation="full_compile")


class MetadataOwnerControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-word64-metadata-owner-inert-")
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name).resolve()
        self.launcher = {"path": str(self.output / "inert-nonexecutable-entry")}
        self.cwd, self.environment, self.seconds = self.output, {"PATH": "/usr/bin:/bin", "LANG": "C"}, 17.5
        self.implementation = "a" * 64
        self.request = {"schema": "hepta.hia.selfhost-process-owner.v1",
            "command": [self.launcher["path"]], "cwd": str(self.cwd), "env": self.environment,
            "stdout_path": str(self.output / "wrapper.stdout.json"),
            "stderr_path": str(self.output / "wrapper.stderr.log"),
            "receipt_path": str(self.output / "wrapper.owner.json"), "parent_pid": os.getpid(),
            "started_ns": 1_000_000_000, "deadline_ns": 18_500_000_000,
            "qualification_seconds": self.seconds, "cleanup_seconds": 3,
            "implementation_sha256": self.implementation}
        self.terminal = {"schema": self.request["schema"], "status": "OWNED_PROCESS_COMPLETED",
            "returncode": 0, "supervisor_pid": 310, "parent_pid": os.getpid(), "qualification_pid": 311,
            "qualification_seconds": self.seconds, "cleanup_seconds": 3, "qualification_started": True,
            "subreaper_enabled": True, "exit_observed_before_deadline": True, "timed_out": False,
            "event_overflow": False, "interrupted_signals": [],
            "implementation_sha256": self.implementation,
            "cleanup": {"complete": True, "observed_echild": True, "leader_reaped": True,
                "deadline_exceeded": False, "errors": [], "remaining_direct_children": [], "elapsed_ns": 100},
            "direct_and_adopted_children": [
                {"pid": 311, "ppid": 310, "pgid": 310, "sid": 310, "start_ticks": 900}],
            "events": [
                {"kind": "qualification_exit_observed", "pid": 311, "si_code": os.CLD_EXITED,
                    "si_status": 0, "monotonic_ns": 2_000_000_000},
                {"kind": "owned_child_reaped", "pid": 311, "returncode": 0, "start_ticks": 900,
                    "monotonic_ns": 2_000_000_001}]}
        self.publish()

    def publish(self):
        request_raw = base.canonical(self.request) + b"\n"
        self.terminal["request_sha256"] = base.sha256(request_raw)
        terminal_raw = base.canonical(self.terminal) + b"\n"
        self.process = {**copy.deepcopy(self.terminal), "supervisor_returncode": 0,
            "receipt_sha256": base.sha256(terminal_raw)}
        # Synthetic ordinary files only. No executable, mapping or child exists.
        for name, raw in (("wrapper.owner.json", terminal_raw),
            ("wrapper.owner.json.request.json", request_raw),
            ("wrapper.owner.json.stdout.log", b""), ("wrapper.owner.json.stderr.log", b"")):
            (self.output / name).write_bytes(raw)

    def check(self):
        with mock.patch.object(gate.subprocess, "Popen", side_effect=AssertionError("no child launch")):
            return preparation.metadata_owner_originals(self.process, self.output, self.launcher,
                self.cwd, self.environment, self.seconds, self.implementation)

    def test_fractional_remaining_budget_joins_raw_request_receipt_birth_exit_and_cleanup(self):
        value = self.check()
        self.assertEqual(set(value), {"wrapper.owner.json", "wrapper.owner.json.request.json",
            "wrapper.owner.json.stdout.log", "wrapper.owner.json.stderr.log"})
        self.assertEqual(value["wrapper.owner.json"]["sha256"], self.process["receipt_sha256"])

    def test_returned_owner_cannot_replace_different_original_raw_receipt(self):
        self.process["cleanup"]["observed_echild"] = False
        with self.assertRaisesRegex(ValueError, "original successful owner"):
            self.check()
        self.publish()
        (self.output / "wrapper.owner.json.request.json").write_bytes(b'{"changed":true}\n')
        with self.assertRaises(ValueError):
            self.check()

    def test_same_consistent_metadata_with_changed_environment_parent_or_duration_is_refused(self):
        original = copy.deepcopy(self.request)
        mutations = [
            lambda row: row.update(parent_pid=os.getpid() + 1),
            lambda row: row.update(command=["/other"]),
            lambda row: row.update(env={"PATH": "/other"}),
            lambda row: row.update(stdout_path=str(self.output / "other.stdout")),
            lambda row: row.update(deadline_ns=row["deadline_ns"] + 1),
            lambda row: row.update(qualification_seconds=True),
            lambda row: row.update(cleanup_seconds=3.0),
        ]
        for index, mutate in enumerate(mutations):
            self.request = copy.deepcopy(original)
            mutate(self.request)
            self.publish()
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.check()

    def test_late_exit_failed_reap_missing_birth_or_incomplete_echild_cannot_be_metadata_pass(self):
        original = copy.deepcopy(self.terminal)
        mutations = [
            lambda row: row["events"][0].update(monotonic_ns=self.request["deadline_ns"]),
            lambda row: row["events"][0].update(si_status=1),
            lambda row: row["events"][1].update(returncode=1),
            lambda row: row["events"][1].update(start_ticks=901),
            lambda row: row["direct_and_adopted_children"].clear(),
            lambda row: row["cleanup"].update(observed_echild=False),
            lambda row: row["cleanup"].update(elapsed_ns=3_000_000_000),
            lambda row: row["cleanup"].update(remaining_direct_children=[312]),
            lambda row: row.update(qualification_pid=True),
            lambda row: row.update(timed_out=True),
            lambda row: row.update(event_overflow=True),
        ]
        for index, mutate in enumerate(mutations):
            self.terminal = copy.deepcopy(original)
            mutate(self.terminal)
            self.publish()
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.check()


class ActualRefusalSchemaControls(unittest.TestCase):
    """Check every proposed negative request against the unchanged actual catalog."""
    def fixture(self, wrong_code=False):
        from jsonschema import Draft202012Validator
        catalog = json.loads((ROOT / "deploy/contracts/hepta-hia-agent-native-v1.json").read_bytes())
        schemas = {tool["name"]: tool["inputSchema"] for tool in catalog["tools"]}
        def reference(name):
            return {"id": "fixture-" + name, "sha256": "1" * 64}
        def artifact(name):
            return {**reference(name), "uri": "hia://artifacts/fixture-" + name}
        class InertSession:
            def __init__(self):
                self.sequence = 0
                self.context = reference("context")
                self.profiles = {name: reference(name) for name in ("backend", "validation", "plan", "lowering")}
                self.catalog_sha256 = catalog["catalog_sha256"]
            def key(self, label):
                self.sequence += 1
                return "word64-inert/" + str(self.sequence) + "/" + label
            def arguments(self, *, mutable=True, context=True, **fields):
                value = {"catalog_sha256": self.catalog_sha256}
                if mutable:
                    value["request_key"] = self.key("call")
                if context:
                    value["context"] = copy.deepcopy(self.context)
                return {**value, **fields}
            def artifact(self, value):
                return artifact("plan")
        expected = [
            ("hia_emit", "E_HIA_INSTALLED_WORD64"), ("hia_emit", "E_HIA_INSTALLED_WORD64"),
            ("hia_emit", "E_HIA_INSTALLED_WORD64"), ("hia_candidate", "E_HIA_INSTALLED_WORD64"),
            ("hia_describe", "E_HIA_PROFILE"), ("hia_emit", "E_HIA_PROFILE_STALE"),
            *[("hia_verify", "E_HIA_WORD64_WORKSPACE_PROFILE") for _ in range(5)],
            ("hia_evaluate", "E_HIA_WORD64_WORKSPACE_PROFILE"),
            ("hia_slot_status", "E_HIA_WORD64_WORKSPACE_PROFILE"),
            ("hia_rollback", "E_HIA_WORD64_WORKSPACE_PROFILE"), ("hia_adopt", "E_HIA_WORD64_WORKSPACE_PROFILE")]
        testcase = self
        class InertClient:
            def __init__(self):
                self.records = []
            def call(self, tool, arguments, *, expected_status):
                Draft202012Validator(schemas[tool]).validate(arguments)
                testcase.assertEqual(expected_status, "rejected")
                expected_tool, code = expected[len(self.records)]
                testcase.assertEqual(tool, expected_tool)
                response = {"status": "rejected", "error": {"code": "wrong" if wrong_code else code}}
                self.records.append({"tool": tool, "arguments": copy.deepcopy(arguments), "response": response})
                return response
        controller = gate.Qualification.__new__(gate.Qualification)
        controller.session, controller.client = InertSession(), InertClient()
        controller.report = {"checks": {}}
        controller.keep, controller.save = mock.Mock(), mock.Mock()
        session = controller.session
        controller.subject = {"source": artifact("workspace"), "candidate": artifact("candidate"),
            "admitted": {"verification_receipt": artifact("verification")},
            "emitted": {"native_artifact": artifact("native"), "build_receipt": artifact("build")},
            "arguments": session.arguments(candidate=artifact("candidate"),
                backend_profile=session.profiles["backend"], output_kind="executable",
                codegen={"kind": "canonical", "lowering_profile": session.profiles["lowering"]},
                verification_receipts=[artifact("verification")])}
        return controller

    def test_all_fifteen_refusals_use_real_catalog_valid_requests_and_exact_error_classes(self):
        controller = self.fixture()
        before = copy.deepcopy((controller.subject, controller.session.profiles))
        gate.Qualification.refuse_requests(controller)
        self.assertEqual(len(controller.client.records), 15)
        self.assertEqual(len(controller.report["refusals"]), 15)
        self.assertEqual(controller.keep.call_count, 15)
        self.assertEqual(controller.report["checks"], {
            "unsupported_format_output_backend_claims_and_execution_refused": True,
            "adoption_rollback_and_slot_access_refused_before_effects": True})
        self.assertEqual(list(controller.report["refusals"]), [
            "object", "shared", "missing-core-receipt", "non-workspace-format",
            "unissued-backend", "stale-backend", "encoding_check", "lowering_refinement",
            "behavior_equivalence", "base-program", "machine-plan", "target-execution",
            "hia_slot_status", "hia_rollback", "hia_adopt"])
        records = controller.client.records[6:9]
        self.assertEqual([record["tool"] for record in records], ["hia_verify"] * 3)
        self.assertEqual([record["arguments"]["claims"] for record in records], [
            ["encoding_check"], ["lowering_refinement"], ["behavior_equivalence"]])
        expected = [
            (None, {"kind": "native_artifact", "backend_profile": controller.session.profiles["backend"],
                "native_artifact": controller.subject["emitted"]["native_artifact"],
                "build_receipt": controller.subject["emitted"]["build_receipt"]}),
            (None, {"kind": "canonical_lowering", "backend_profile": controller.session.profiles["backend"],
                "lowering_profile": controller.session.profiles["lowering"]}),
            (controller.subject["candidate"], {"kind": "core"}),
        ]
        for record, (base_program, verification_subject) in zip(records, expected):
            arguments = record["arguments"]
            self.assertEqual(arguments["candidate"], controller.subject["candidate"])
            self.assertEqual(arguments["validation_profile"], controller.session.profiles["validation"])
            self.assertEqual(arguments["base_program"], base_program)
            self.assertEqual(arguments["subject"], verification_subject)
        self.assertEqual((controller.subject, controller.session.profiles), before)

    def test_claim_subject_or_base_drift_is_refused_by_real_schema_before_recording(self):
        from jsonschema.exceptions import ValidationError
        controller = self.fixture()
        gate.Qualification.refuse_requests(controller)
        requests = {record["arguments"]["claims"][0]: record["arguments"]
            for record in controller.client.records[6:9]}
        mutations = (
            ("encoding-core-subject", "encoding_check", lambda value: value.update(subject={"kind": "core"})),
            ("encoding-missing-native", "encoding_check", lambda value: value["subject"].pop("native_artifact")),
            ("encoding-missing-build", "encoding_check", lambda value: value["subject"].pop("build_receipt")),
            ("lowering-core-subject", "lowering_refinement", lambda value: value.update(subject={"kind": "core"})),
            ("lowering-missing-profile", "lowering_refinement", lambda value: value["subject"].pop("lowering_profile")),
            ("equivalence-null-base", "behavior_equivalence", lambda value: value.update(base_program=None)),
            ("equivalence-incomplete-base", "behavior_equivalence", lambda value: value.update(base_program={
                "id": value["base_program"]["id"], "sha256": value["base_program"]["sha256"]})),
        )
        for label, claim, mutate in mutations:
            request = copy.deepcopy(requests[claim])
            mutate(request)
            self.assertEqual(request["candidate"], controller.subject["candidate"])
            fresh = self.fixture()
            with self.subTest(label=label), self.assertRaises(ValidationError):
                fresh.client.call("hia_verify", request, expected_status="rejected")
            self.assertEqual(fresh.client.records, [])
            fresh.keep.assert_not_called()
            self.assertEqual(fresh.report["checks"], {})

    def test_an_unrelated_failure_cannot_count_as_the_required_refusal(self):
        controller = self.fixture(wrong_code=True)
        with self.assertRaisesRegex(ValueError, "actual boundary"):
            gate.Qualification.refuse_requests(controller)
        controller.keep.assert_not_called()
        self.assertEqual(controller.report["checks"], {})


def synthetic_completed_report():
    """Synthetic parser input only; never accepted as native execution evidence."""
    source = {"runtime": {"commit": "a" * 40, "tree": "b" * 40},
        "hepta": {"commit": gate.pair.HEPTA_SOURCE, "tree": gate.pair.HEPTA_TREE}}
    subject = {"canonical_core_sha256": "a" * 64, "canonical_core_bytes": 17,
        "workspace_sha256": "b" * 64, "elf_sha256": "c" * 64, "elf_bytes": 16,
        "descriptor_sha256": "d" * 64, "generated_target_invocations": 0,
        "original_core_bytes_retained": True, "machine_refinement_proved": False}
    operations = {}
    for index, label in enumerate(("candidate", "verification", "emission")):
        operation = "full_compile" if label == "emission" else "graph_admit"
        roles = ["graph", "frontend", "object", "frontend", "object", "linker"] if index == 2 else ["graph"]
        stdin_hash, outer_hash, inner_hash = (str(index + increment) * 64 for increment in (1, 4, 7))
        files = {name: {"bytes": 0, "sha256": base.sha256(b"")}
                 for name in gate.expected_original_names(operation)}
        files["native/complete-core.json"] = {"bytes": 17, "sha256": subject["canonical_core_sha256"]}
        for name in ("workspace.json", "native/workspace.json"):
            files[name] = {"bytes": 19, "sha256": subject["workspace_sha256"]}
        files["worker-request.original.json"] = {"bytes": 24, "sha256": stdin_hash}
        files["controller-request.json"] = {"bytes": 25, "sha256": outer_hash}
        files["native/request.json"] = {"bytes": 26, "sha256": inner_hash}
        if label == "emission":
            files["native/compiled.elf"] = {"bytes": 16, "sha256": subject["elf_sha256"]}
            files["native/compiled.abi"] = {"bytes": 8, "sha256": subject["descriptor_sha256"]}
            files["expected-core.json"] = copy.deepcopy(files["native/complete-core.json"])
            files["native/expected-core.json"] = copy.deepcopy(files["native/complete-core.json"])
        operations[label] = {
            "operation": operation, "roles": roles, "completed_native_calls": len(roles),
            "canonical_core_sha256": subject["canonical_core_sha256"], "canonical_core_bytes": 17,
            "workspace_sha256": subject["workspace_sha256"], "entry": "entry", "worker": {"pid": 100 + index},
            "actual_owner_join_pending": False, "worker_stdin_sha256": stdin_hash,
            "actual_owner_join": {"terminal_publication_confirmed": True, "actual_entry_pid": 100 + index,
                "stdin_sha256": stdin_hash},
            "generated_target_invocations": 0, "original_terminal_and_ECHILD_verified": True,
            "reconstructed_bytes_used_as_original": False, "historical_inode_custody_restored": False,
            "machine_refinement_proved": False,
            "product_policy_recheck": {"original_source_product_policy_rechecked": True,
                "native_calls": len(roles), "generated_target_invocations": 0,
                "historical_inode_custody_restored": False, "independent_machine_refinement_proved": False},
            "chunk_bytes": 1 << 20, "original_file_pins": files,
            "original_retained_bytes": sum(row["bytes"] for row in files.values()),
            "outer_request_sha256": outer_hash, "inner_request_sha256": inner_hash}
    expected = {name: "E_HIA_INSTALLED_WORD64" for name in
        ("object", "shared", "missing-core-receipt", "non-workspace-format")}
    expected.update({"unissued-backend": "E_HIA_PROFILE", "stale-backend": "E_HIA_PROFILE_STALE"})
    expected.update({name: "E_HIA_WORD64_WORKSPACE_PROFILE" for name in (
        "encoding_check", "lowering_refinement", "behavior_equivalence", "base-program", "machine-plan",
        "target-execution", "hia_slot_status", "hia_rollback", "hia_adopt")})
    prepared = {"schema": preparation.SCHEMA, "status": "PREPARED_NOT_QUALIFIED", "profile": PROFILE,
        "object_compiler": {"profile": PROFILE},
        **{name: False for name in ("available", "default_selected", "installed_MCP_verified",
            "original_M3_qualification_transferred", "generated_target_execution", "whole_worker_native",
            "production_activated")},
        "metadata_owner_originals": {name: {"sha256": "e" * 64} for name in
            ("wrapper.owner.json", "wrapper.owner.json.request.json",
             "wrapper.owner.json.stdout.log", "wrapper.owner.json.stderr.log")}}
    epoch = {"worker_count": 1, "workers": [{"synthetic_parser_input_only": True}],
        "all_loaded_hepta_origins_inside_installation": True,
        "original_stdin_preserved_without_reencoding": True, "old_qualification_inherited": False}
    report = {"schema": gate.SCHEMA, "status": "PASS", "profile": PROFILE, "cleanup_errors": [],
        "checks": {name: True for name in gate.CHECKS}, "sources": source, "sources_after": copy.deepcopy(source),
        "runtime_binary_sha256": "f" * 64, "runtime_binary": {"sha256": "f" * 64}, "client_sha256": "e" * 64,
        "source_reference_is_installed_qualification": False, "scope": gate.scope(True),
        "budgets": copy.deepcopy(gate.BUDGETS),
        "installation": {name: "2" * 64 for name in ("worker_sha256", "backend_sha256", "catalog_sha256")},
        "original_inputs": {**{name: "1" * 64 for name in ("cold_sha256", "module_manifest_sha256",
            "wheel_installation_report_sha256", "helper_manifests_input_sha256")}, "cold_binding": {"synthetic": True}},
        "preparation": prepared, "refusals": {name: {"status": "rejected", "error": {"code": code}}
            for name, code in expected.items()}, "operations": operations, "subject": subject,
        "original_controller_epoch": copy.deepcopy(epoch), "fresh_controller_epoch": copy.deepcopy(epoch),
        "full_protocol_values_retained_separately": True,
        "calls": [{"synthetic_parser_input_only": True}],
        "original_tool_client_records": [{"synthetic_parser_input_only": True}],
        "transport_sessions": [{"returncode": 0, "complete_original_values_retained": True,
            "protocol_record_count": 1, "protocol_records": [{"synthetic_parser_input_only": True}]}]}
    for name, fresh in (("controller_restart", False), ("fresh_worker", True)):
        report[name] = {"new_codegen_claimed": False, "new_native_invocations": 0,
            "original_native_directory_snapshot_equal": True,
            "owners": {label: {"owner_id": ("fresh-" if fresh else "original-") + label,
                "original_owner_id": "original-" + label,
                "exact_worker_receipt_equal": True, "exact_response_equal": True}
                for label in ("emission", "verification")}}
    return report


class IndependentReportControls(unittest.TestCase):
    def setUp(self):
        self.report = synthetic_completed_report()

    def test_report_parser_exposes_only_independent_artifact_qualification(self):
        before = copy.deepcopy(self.report)
        value = gate.admit_completed(self.report)
        self.assertEqual(value["profile"], PROFILE)
        self.assertTrue(value["installed_word64_MCP_verified"])
        self.assertFalse(value["previous_qualification_inherited"])
        self.assertFalse(value["generated_target_executed"])
        self.assertFalse(value["independent_machine_refinement_proved"])
        self.assertFalse(value["production_activated"])
        self.assertEqual(self.report, before)

    def test_old_m3_pass_and_partial_metadata_never_satisfy_word64_gate(self):
        for key, wrong in (
            ("profile", "installed-module-m3-native-core-object-v1"),
            ("schema", "hepta.runtime.installed-m3-native-core-mcp.v1"),
            ("status", "PREPARED_NOT_QUALIFIED"), ("cleanup_errors", ["unknown"]),
            ("source_reference_is_installed_qualification", True),
            ("sources", None), ("sources_after", None), ("operations", {}),
        ):
            value = copy.deepcopy(self.report)
            value[key] = wrong
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.admit_completed(value)

    def test_every_check_and_original_budget_is_strict_and_cannot_be_dropped(self):
        for name in gate.CHECKS:
            for wrong in (None, False, 1):
                value = copy.deepcopy(self.report)
                if wrong is None:
                    del value["checks"][name]
                else:
                    value["checks"][name] = wrong
                with self.subTest(name=name, wrong=wrong), self.assertRaises(ValueError):
                    gate.admit_completed(value)
        for name in gate.BUDGETS:
            value = copy.deepcopy(self.report)
            value["budgets"][name] += 1
            with self.subTest(budget=name), self.assertRaises(ValueError):
                gate.admit_completed(value)

    def test_source_pair_helper_absence_and_no_transfer_scope_remain_exact(self):
        values = []
        for name in ("commit", "tree"):
            value = copy.deepcopy(self.report)
            value["sources"]["hepta"][name] = "0" * 40
            value["sources_after"] = copy.deepcopy(value["sources"])
            values.append(value)
        value = copy.deepcopy(self.report)
        value["installation"]["native_helpers_sha256"] = "a" * 64
        values.append(value)
        for name in gate.FALSE_SCOPES:
            value = copy.deepcopy(self.report)
            value["scope"][name] = True
            values.append(value)
        for value in values:
            with self.subTest(value=value.get("scope")), self.assertRaises(ValueError):
                gate.admit_completed(value)

    def test_complete_owner_roles_bytes_and_fresh_graphs_cannot_be_replaced_by_counts(self):
        mutations = [
            lambda row: row.update(roles=["graph", "frontend", "object", "linker"]),
            lambda row: row.update(completed_native_calls=True),
            lambda row: row.update(actual_owner_join_pending=True),
            lambda row: row["actual_owner_join"].update(terminal_publication_confirmed=False),
            lambda row: row["original_file_pins"].pop("native/owned-workspace-005-workspace.bin"),
            lambda row: row["original_file_pins"]["native/complete-core.json"].update(sha256="0" * 64),
            lambda row: row["original_file_pins"]["native/compiled.elf"].update(sha256="0" * 64),
            lambda row: row.update(original_retained_bytes=64 << 20),
            lambda row: row.update(chunk_bytes=8 << 20),
            lambda row: row["product_policy_recheck"].update(historical_inode_custody_restored=True),
            lambda row: row["product_policy_recheck"].update(generated_target_invocations=True),
        ]
        for index, mutate in enumerate(mutations):
            value = copy.deepcopy(self.report)
            mutate(value["operations"]["emission"])
            with self.subTest(index=index), self.assertRaises(ValueError):
                gate.admit_completed(value)
        value = copy.deepcopy(self.report)
        value["operations"]["verification"]["outer_request_sha256"] = value["operations"]["candidate"]["outer_request_sha256"]
        with self.assertRaises(ValueError):
            gate.admit_completed(value)

    def test_all_refusals_and_both_distinct_replay_owner_relations_are_required(self):
        for label in self.report["refusals"]:
            value = copy.deepcopy(self.report)
            del value["refusals"][label]
            with self.subTest(label=label), self.assertRaises(ValueError):
                gate.admit_completed(value)
        for phase in ("controller_restart", "fresh_worker"):
            value = copy.deepcopy(self.report)
            owner = value[phase]["owners"]["verification"]
            owner["owner_id"] = "changed" if phase == "controller_restart" else owner["original_owner_id"]
            with self.subTest(phase=phase), self.assertRaises(ValueError):
                gate.admit_completed(value)
        value = copy.deepcopy(self.report)
        del value["preparation"]["metadata_owner_originals"]["wrapper.owner.json"]
        with self.assertRaises(ValueError):
            gate.admit_completed(value)


class CompleteProtocolRetentionControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-word64-protocol-inert-")
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name).resolve()
        self.controller = gate.Qualification.__new__(gate.Qualification)
        self.controller.output = self.output
        self.controller.transcripts = self.output / "original-protocol-records"
        self.controller.transcripts.mkdir()
        self.controller.started = gate.time.monotonic_ns()
        self.controller.call_records, self.controller.client_records = [], []
        self.controller.report = {"status": "INERT_CONTROL_NOT_QUALIFICATION"}
        self.controller.client = types.SimpleNamespace(records=[])

    def test_complete_values_are_retained_once_and_report_only_contains_exact_references(self):
        original = {"tool": "hia_read", "arguments": {"max_bytes": 65536},
            "response": {"content": "保留原字节" * 2000, "literal_types": [True, 1, 1.0, None]}}
        self.controller.client.records.append(copy.deepcopy(original))
        self.controller.call_records.append(self.controller.retain_protocol_record("actual-call-000000.json", original))
        self.controller.save()
        self.controller.save()
        report = base.document((self.output / "report.json").read_bytes())
        self.assertEqual(len(report["original_tool_client_records"]), 1)
        self.assertEqual(len(list(self.controller.transcripts.iterdir())), 2)
        for reference in [*report["calls"], *report["original_tool_client_records"]]:
            raw, pin = base.capture(self.output / reference["path"], maximum=8 << 20)
            self.assertTrue(gate.same(pin, reference["identity"]))
            self.assertTrue(gate.same(base.document(raw), original))
            self.assertEqual(pin["mode"], "0400")
        self.assertNotIn("response", report["calls"][0])
        self.controller.client.records.append({"tool": "hia_read", "response": {"content": "last-page"}})
        self.controller.save()
        self.assertEqual(len(self.controller.client_records), 2)
        self.assertEqual(len(list(self.controller.transcripts.iterdir())), 3)

    def test_protocol_record_bound_and_exclusive_writes_are_preserved(self):
        with self.assertRaises(ValueError):
            self.controller.retain_protocol_record("too-large.json", {"original": "x" * (8 << 20)})
        self.assertFalse((self.controller.transcripts / "too-large.json").exists())
        self.controller.retain_protocol_record("exclusive.json", {"original": "first"})
        with self.assertRaises(FileExistsError):
            self.controller.retain_protocol_record("exclusive.json", {"original": "replacement"})
        self.assertEqual(base.document((self.controller.transcripts / "exclusive.json").read_bytes()), {"original": "first"})


class IndependentStageOutcomeControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-word64-outcomes-inert-")
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name).resolve()
        self.adapter = gate.pair.load_module("word64_inert_original_stage_authority",
            ROOT / "scripts/hia_generation_core_ci.py")
        self.required = (*self.adapter.STAGES[:-1], "python_prefix", "installed_source_controls",
            "installed_environment", "installed_m3_mcp", "installed_word64_mcp")

    def outcome(self, *, report=None, changes=None):
        report = synthetic_completed_report() if report is None else report
        path = self.output / "synthetic-parser-input-not-qualification.json"
        path.write_bytes(base.canonical(report))
        steps = {name: {"outcome": "success"} for name in self.required}
        for name, result in (changes or {}).items():
            if result is None:
                steps.pop(name, None)
            else:
                steps[name]["outcome"] = result
        # This test isolates stage aggregation. Real referenced bytes have their
        # separate full-read controls and are mandatory in the actual CLI.
        with (mock.patch.object(gate, "retain_report_files", return_value={"synthetic_parser_control_only": True}),
              mock.patch.object(gate, "Qualification", side_effect=AssertionError("no qualification")),
              mock.patch.object(preparation, "prepare", side_effect=AssertionError("no preparation"))):
            return gate.stage_outcomes(steps, path, "a" * 40, gate.pair.HEPTA_SOURCE)

    def test_new_profile_requires_its_own_stage_and_its_own_schema(self):
        value = self.outcome()
        self.assertEqual(value["status"], "PASS")
        self.assertEqual(set(value["required_stage_outcomes"]), set(self.required))
        for result in (None, "failure", "skipped", "cancelled"):
            with self.subTest(result=result):
                self.assertEqual(self.outcome(changes={"installed_word64_mcp": result})["status"], "HOLD")
        report = synthetic_completed_report()
        report["profile"] = "installed-module-m3-native-core-object-v1"
        self.assertEqual(self.outcome(report=report)["status"], "HOLD")

    def test_no_original_precondition_is_removed_by_the_new_gate(self):
        for name in self.required:
            for result in (None, "failure", "skipped", "cancelled"):
                with self.subTest(stage=name, result=result):
                    value = self.outcome(changes={name: result})
                    self.assertEqual(value["status"], "HOLD")
                    self.assertFalse(value["installed_word64_MCP_qualified"])
        self.assertNotIn("generation_core_mcp", self.required)

    def test_source_mismatch_or_missing_original_files_cannot_hide_behind_successful_steps(self):
        report = synthetic_completed_report()
        report["sources"]["runtime"]["commit"] = "b" * 40
        report["sources_after"] = copy.deepcopy(report["sources"])
        self.assertEqual(self.outcome(report=report)["status"], "HOLD")
        path = self.output / "absent.json"
        value = gate.stage_outcomes({name: {"outcome": "success"} for name in self.required},
            path, "a" * 40, gate.pair.HEPTA_SOURCE)
        self.assertEqual(value["status"], "HOLD")
        self.assertIsNotNone(value["report_read_or_admission_error"])


def workflow_parts():
    raw = (ROOT / ".github/workflows/hia-installed-m3.yml").read_text()
    parts = raw.split("\n      - name: ")[1:]
    steps = {}
    for part in parts:
        names = [line.removeprefix("        id: ") for line in part.splitlines()
                 if line.startswith("        id: ")]
        if names:
            if len(names) != 1 or names[0] in steps:
                raise AssertionError("workflow contains an ambiguous original step identity")
            steps[names[0]] = part
    return raw, parts, steps


class OriginalWorkflowControls(unittest.TestCase):
    def test_new_independent_stage_preserves_old_profile_and_original_inputs_and_budget(self):
        raw, parts, steps = workflow_parts()
        old, new = steps["installed_m3_mcp"], steps["installed_word64_mcp"]
        self.assertIn("deploy/qualify_hia_installed_m3_mcp.py qualify", old)
        self.assertIn("--profile installed-module-m3-native-core-object-v1", old)
        self.assertNotIn("word64", old)
        self.assertIn("deploy/qualify_hia_installed_word64_mcp.py qualify", new)
        self.assertIn("--profile " + PROFILE, new)
        self.assertIn("steps.installed_environment.outcome == 'success'", new)
        self.assertNotIn("steps.installed_m3_mcp.outcome", new)
        for suffix in ("cold.json", "generation-core-build/installation-files/module-generation-core-manifest.json",
            "generation-core-worker", "installed-environment/helper-manifests.json",
            "installed-environment/wheel-installation/installed",
            "installed-environment/wheel-installation/wheel-installation.json"):
            self.assertIn('"' + "$RUNNER_TEMP/hia-installed-m3/" + suffix + '"', new)
        self.assertIn('steps.generation_core_manifest.outputs.manifest_sha256', new)
        self.assertIn('installed-word64-mcp/report.json', raw)
        self.assertIn('stage-outcomes-word64.json', raw)
        self.assertIn("    runs-on: ubuntu-24.04\n", raw)
        self.assertIn("    timeout-minutes: 60\n", raw)
        self.assertIn("permissions:\n  contents: read\n", raw)
        self.assertNotIn("--timeout-seconds", new)

    def test_all_old_source_controls_remain_and_new_outcome_is_always_retained(self):
        raw, parts, steps = workflow_parts()
        controls = steps["installed_source_controls"]
        for name in ("test_hia_installed_mcp.py", "test_hia_installed_object_compiler.py",
                     "test_hia_installed_m3_compiler.py", "test_hia_installed_m3_qualification.py",
                     "test_hia_installed_word64_qualification.py"):
            self.assertIn("python -I -B tests/" + name + " -v", controls)
        self.assertIn("tests.test_hia_compiler_stdin_custody", controls)
        self.assertIn("tests.test_hia_module_core_observation", controls)
        self.assertIn("tests.test_hia_installed_m3_core", controls)
        outcomes = [part for part in parts if "deploy/qualify_hia_installed_word64_mcp.py outcomes" in part]
        self.assertEqual(len(outcomes), 1)
        self.assertIn("        if: always()\n", outcomes[0])
        self.assertIn('"status": "HOLD", "installed_word64_MCP_qualified": False', outcomes[0])
        self.assertLess(raw.index("stage-outcomes-word64.json"), raw.index("uses: actions/upload-artifact@"))
        self.assertIn("${{ runner.temp }}/hia-installed-m3/", raw)

    def test_original_trigger_header_is_not_replaced_by_a_word64_only_workflow(self):
        raw, _, _ = workflow_parts()
        trigger = raw.split("\njobs:", 1)[0]
        self.assertIn("branches: [main, 'fix/hia-installed-m3-*']", trigger)
        self.assertIn("branches: [main, 'dot/**']", trigger)
        self.assertIn("  workflow_dispatch:", trigger)
        self.assertNotIn("word64", trigger)
        adapter = gate.pair.load_module("word64_inert_workflow_roster", ROOT / "scripts/hia_generation_core_ci.py")
        _, _, steps = workflow_parts()
        self.assertEqual(set(steps), set(adapter.STAGES[:-1]) | {
            "python_prefix", "installed_source_controls", "installed_environment", "installed_m3_mcp",
            "installed_word64_mcp"})

    def test_replays_finish_before_context_free_bulk_custody_without_renewing_context(self):
        tree = ast.parse((ROOT / "deploy/qualify_hia_installed_word64_mcp.py").read_bytes())
        cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Qualification")
        lifecycle = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "lifecycle_scene")
        calls = sorted((node for node in ast.walk(lifecycle) if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)), key=lambda node: node.lineno)
        ordered = [node.func.attr for node in calls if node.func.attr in ("replay_subject", "retain_native_originals")]
        self.assertEqual(ordered, ["replay_subject", "replay_subject", "retain_native_originals"])
        self.assertNotIn("freeze", [node.func.attr for node in calls])

    def test_preparation_shares_one_deadline_and_only_installed_metadata_constructs_wrapper(self):
        tree = ast.parse((ROOT / "deploy/prepare_hia_installed_word64_compiler.py").read_bytes())
        method = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "prepare")
        m3_calls = [node for node in ast.walk(method) if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "m3" and node.func.attr == "prepare"]
        self.assertEqual(len(m3_calls), 1)
        deadline = next(row.value for row in m3_calls[0].keywords if row.arg == "deadline")
        self.assertIsInstance(deadline, ast.Name)
        self.assertEqual(deadline.id, "deadline")
        owner_calls = [node for node in ast.walk(method) if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute) and node.func.attr == "run_owned"]
        self.assertEqual(len(owner_calls), 1)
        arguments = {row.arg: row.value for row in owner_calls[0].keywords}
        self.assertEqual(arguments["qualification_seconds"].id, "seconds")
        self.assertEqual(ast.literal_eval(arguments["cleanup_seconds"]), 3)
        body = ast.parse((ROOT / "deploy/hia_installed_worker_entry.py").read_bytes())
        installed = next(node for node in body.body if isinstance(node, ast.FunctionDef)
            and node.name == "bound_word64_preparation")
        names = [node.func.id for node in ast.walk(installed)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)]
        self.assertEqual(names.count("prepare_wrapper"), 1)
        self.assertNotIn("compile_workspace", names)
        self.assertNotIn("invoke", names)


if __name__ == "__main__":
    unittest.main()


