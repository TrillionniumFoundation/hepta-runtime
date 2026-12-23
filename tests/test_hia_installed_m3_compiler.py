#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Inert controls for explicit installed M3 selection; no HIA or native execution."""
from __future__ import annotations

import copy
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "installed_m3_entry_controls", ROOT / "deploy/hia_installed_worker_entry.py")
entry = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(entry)
PROFILE = "installed-module-m3-native-core-object-v1"


class InstalledM3ArgumentControls(unittest.TestCase):
    def setUp(self):
        self.paths = {"manifest_path": "/installed/native/m3/installed-m3-manifest.json",
                      "state_root": "/private/state", "artifact_root": "/private/artifacts"}
        self.selection = ["--selfhost-module-profile", PROFILE,
                          "--selfhost-compiler-manifest", self.paths["manifest_path"],
                          "--selfhost-compiler-sha256", "a" * 64]
        self.discovery = ["--installation-manifest", *self.selection]
        self.request = [*self.selection, "--state-root", self.paths["state_root"],
                        "--artifact-root", self.paths["artifact_root"],
                        "--expected-worker-sha256", "b" * 64,
                        "--expected-backend-sha256", "c" * 64,
                        "--expected-catalog-sha256", "d" * 64, "--request-json-stdin"]

    def check(self, argv):
        with mock.patch.object(entry, "ordinary", side_effect=AssertionError("unexpected IO")):
            return entry.check_installed_m3_arguments(argv, **self.paths)

    def test_explicit_discovery_and_original_request_are_admitted_without_io(self):
        before = copy.deepcopy((self.discovery, self.request))
        self.assertIsNone(self.check(self.discovery))
        self.assertIsNone(self.check(tuple(self.request)))
        self.assertEqual((self.discovery, self.request), before)

    def test_selection_never_infers_profile_from_a_manifest_name(self):
        for option in ("--selfhost-module-profile", "--selfhost-compiler-manifest",
                       "--selfhost-compiler-sha256"):
            changed = list(self.discovery)
            offset = changed.index(option)
            del changed[offset:offset + 2]
            with self.subTest(option=option), self.assertRaises(ValueError):
                self.check(changed)

    def test_legacy_or_other_module_profiles_cannot_enter_installed_m3(self):
        for profile in ("installed-primitive-v8-object-v1",
                        "module-built-classic-v9-generational-native-core-object-development-v1",
                        "module-built-classic-v9-native-core-object-development-v1",
                        "installed-module-m3-native-core-object-v2", ""):
            changed = list(self.discovery)
            changed[changed.index("--selfhost-module-profile") + 1] = profile
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                self.check(changed)

    def test_unbound_portable_manifest_is_refused(self):
        for value in ("relative.json", "/source/old-manifest.json", "", "../manifest.json"):
            changed = list(self.discovery)
            changed[changed.index("--selfhost-compiler-manifest") + 1] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.check(changed)

    def test_well_formed_wrong_compiler_pin_reaches_original_worker_refusal(self):
        changed = list(self.discovery)
        changed[changed.index("--selfhost-compiler-sha256") + 1] = "9" * 64
        self.assertIsNone(self.check(changed))

    def test_malformed_compiler_pin_never_reaches_worker(self):
        for value in ("", "a" * 63, "a" * 65, "A" * 64, "g" * 64, "--request-json-stdin"):
            changed = list(self.discovery)
            changed[changed.index("--selfhost-compiler-sha256") + 1] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.check(changed)

    def test_external_helper_path_or_hash_is_always_refused(self):
        for extras in (
            ["--native-helpers-manifest", "/installed/native/native-helpers.json"],
            ["--expected-native-helpers-sha256", "e" * 64],
            ["--native-helpers-manifest", "/installed/native/native-helpers.json",
             "--expected-native-helpers-sha256", "e" * 64],
        ):
            for original in (self.discovery, self.request):
                with self.subTest(extras=extras), self.assertRaises(ValueError):
                    self.check([*original, *extras])

    def test_no_other_effect_producer_or_budget_override_is_admitted(self):
        for option in ("--selfhost-execution-profile", "--selfhost-delivery-profile",
                       "--complete-pipeline-source-profile", "--typed-scalar-workspace-profile",
                       "--hosted-scalar-object-profile", "--scalar-call-execution-profile",
                       "--selfhost-module-native-helpers-sha256", "--timeout-seconds",
                       "--memory-max-bytes", "--artifact-root-other"):
            with self.subTest(option=option), self.assertRaises(ValueError):
                self.check([*self.request, option, "inert-not-authority"])

    def test_duplicate_selection_options_are_refused_even_when_identical(self):
        for option in ("--selfhost-module-profile", "--selfhost-compiler-manifest",
                       "--selfhost-compiler-sha256"):
            value = self.selection[self.selection.index(option) + 1]
            with self.subTest(option=option), self.assertRaises(ValueError):
                self.check([*self.discovery, option, value])

    def test_zero_two_or_duplicate_worker_operations_are_refused(self):
        for argv in (self.selection,
                     [*self.discovery, "--request-json-stdin"],
                     [*self.discovery, "--installation-manifest"],
                     [*self.request, "--request-json-stdin"]):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                self.check(argv)

    def test_request_state_and_artifact_roots_are_exact_original_bindings(self):
        for option in ("--state-root", "--artifact-root"):
            for value in ("/source", "/private/replacement", "", "../other"):
                changed = list(self.request)
                changed[changed.index(option) + 1] = value
                with self.subTest(option=option, value=value), self.assertRaises(ValueError):
                    self.check(changed)
            changed = list(self.request)
            offset = changed.index(option)
            del changed[offset:offset + 2]
            with self.subTest(option=option, missing=True), self.assertRaises(ValueError):
                self.check(changed)

    def test_duplicate_or_extra_artifact_roots_do_not_expand_installed_access(self):
        for value in (self.paths["artifact_root"], "/extra"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.check([*self.request, "--artifact-root", value])

    def test_discovery_does_not_gain_state_or_worker_pin_arguments(self):
        for option, value in (("--state-root", self.paths["state_root"]),
                              ("--artifact-root", self.paths["artifact_root"]),
                              ("--expected-worker-sha256", "b" * 64)):
            with self.subTest(option=option), self.assertRaises(ValueError):
                self.check([*self.discovery, option, value])

    def test_request_worker_identity_pins_are_required_strict_lowercase_sha256(self):
        for option in ("--expected-worker-sha256", "--expected-backend-sha256",
                       "--expected-catalog-sha256"):
            for value in ("", "d" * 63, "D" * 64, "x" * 64):
                changed = list(self.request)
                changed[changed.index(option) + 1] = value
                with self.subTest(option=option, value=value), self.assertRaises(ValueError):
                    self.check(changed)
            changed = list(self.request)
            offset = changed.index(option)
            del changed[offset:offset + 2]
            with self.subTest(option=option, missing=True), self.assertRaises(ValueError):
                self.check(changed)

    def test_non_string_or_truncated_argument_vectors_are_refused(self):
        for argv in ("--installation-manifest", {}, [*self.discovery, True],
                     [*self.discovery, "--selfhost-compiler-manifest"],
                     [*self.discovery, "--unknown"]):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                self.check(argv)

    def test_existing_primitive_entry_does_not_silently_admit_new_profile(self):
        config = {"mode": "worker", "object_compiler": {"profile": PROFILE}}
        with self.assertRaisesRegex(ValueError, "unknown installed object"):
            entry.check_object_compiler_selection(config, self.discovery)



GATE_SPEC = importlib.util.spec_from_file_location(
    "installed_m3_gate_controls", ROOT / "deploy/qualify_hia_installed_m3_mcp.py")
gate = importlib.util.module_from_spec(GATE_SPEC)
GATE_SPEC.loader.exec_module(gate)


class InstalledM3ProtocolControls(unittest.TestCase):
    def setUp(self):
        self.profile = {
            "host": "loopback", "python_executable": "/private/entry",
            "working_directory": "/private/empty", "state_root": "/private/state",
            "artifact_roots": ["/private/artifacts"], "worker_sha256": "a" * 64,
            "backend_sha256": "b" * 64, "catalog_sha256": "c" * 64,
            "timeout_seconds": 120, "memory_max_bytes": 1073741824,
            "selfhost_module_profile": PROFILE,
            "selfhost_compiler_manifest": "/installed/native/m3/installed-m3-manifest.json",
            "selfhost_compiler_sha256": "d" * 64,
            "selfhost_module_native_helpers_sha256": "e" * 64,
        }
        self.launcher = {
            "path": "/private/entry",
            "configuration": {
                "mode": "worker", "state_root": "/private/state",
                "artifact_root": "/private/artifacts",
                "object_compiler": {
                    "profile": PROFILE,
                    "manifest_path": self.profile["selfhost_compiler_manifest"],
                    "manifest_identity": {"sha256": "d" * 64},
                },
            },
        }

    def test_worker_command_is_exact_original_order_with_only_internal_selection(self):
        before = copy.deepcopy(self.profile)
        expected = [
            "/private/entry", "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
            "--state-root", "/private/state", "--expected-worker-sha256", "a" * 64,
            "--expected-backend-sha256", "b" * 64, "--expected-catalog-sha256", "c" * 64,
            "--artifact-root", "/private/artifacts",
            "--selfhost-compiler-manifest", self.profile["selfhost_compiler_manifest"],
            "--selfhost-compiler-sha256", "d" * 64,
            "--selfhost-module-profile", PROFILE, "--request-json-stdin"]
        self.assertEqual(gate.worker_argv(self.profile), expected)
        self.assertEqual(self.profile, before)
        self.assertNotIn("--native-helpers-manifest", expected)
        self.assertNotIn("--expected-native-helpers-sha256", expected)

    def test_fixed_worker_budget_and_memory_are_strict_integers(self):
        for key, values in {
            "timeout_seconds": (True, 120.0, 119, 121, "120"),
            "memory_max_bytes": (True, 1073741824.0, 1073741823, 1073741825, "1073741824"),
        }.items():
            for value in values:
                profile = {**self.profile, key: value}
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    gate.worker_argv(profile)

    def test_protocol_does_not_inherit_old_profiles_or_another_host(self):
        for field, value in (
            ("host", "remote"), ("selfhost_module_profile", "installed-primitive-v8-object-v1"),
            ("selfhost_module_profile",
             "module-built-classic-v9-generational-native-core-object-development-v1"),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                gate.worker_argv({**self.profile, field: value})

    def test_any_additional_external_or_effect_field_is_refused(self):
        for name in ("native_helpers_manifest", "native_helpers_sha256",
                     "worker_release_manifest", "selfhost_execution_profile",
                     "selfhost_delivery_profile", "complete_pipeline_source_profile"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                gate.worker_argv({**self.profile, name: "not-authority"})

    def test_profile_missing_any_original_field_is_refused(self):
        for name in self.profile:
            changed = copy.deepcopy(self.profile)
            changed.pop(name)
            with self.subTest(name=name), self.assertRaises(ValueError):
                gate.worker_argv(changed)

    def test_every_selected_identity_is_a_strict_sha256_pin(self):
        for name in ("worker_sha256", "backend_sha256", "catalog_sha256",
                     "selfhost_compiler_sha256", "selfhost_module_native_helpers_sha256"):
            for value in (True, None, "F" * 64, "f" * 63, "g" * 64):
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    gate.worker_argv({**self.profile, name: value})

    def test_noncanonical_local_paths_are_refused_without_opening_them(self):
        for name in ("python_executable", "working_directory", "state_root",
                     "selfhost_compiler_manifest"):
            for value in ("relative", "/private/../other", "/private//entry",
                          "/private\\other", "/private/\0x", True):
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    gate.worker_argv({**self.profile, name: value})

    def test_artifact_roots_cannot_be_missing_multiple_or_renamed_into_a_string(self):
        for roots in ([], ["/private/artifacts", "/other"], "/private/artifacts", ["relative"], [True]):
            with self.subTest(roots=roots), self.assertRaises(ValueError):
                gate.worker_argv({**self.profile, "artifact_roots": roots})

    def test_discovery_is_the_separate_internal_profile_without_source_arguments(self):
        expected = [
            "/private/entry", *entry.WORKER_PREFIX, "--installation-manifest",
            "--selfhost-compiler-manifest", self.profile["selfhost_compiler_manifest"],
            "--selfhost-compiler-sha256", "d" * 64, "--selfhost-module-profile", PROFILE]
        self.assertEqual(gate.discovery_argv(self.launcher), expected)
        for key, value in (("profile", "installed-primitive-v8-object-v1"),
                           ("profile", "")):
            changed = copy.deepcopy(self.launcher)
            changed["configuration"]["object_compiler"][key] = value
            with self.assertRaises(ValueError):
                gate.discovery_argv(changed)

    def test_one_discovery_has_exact_bytes_and_no_consumer_authority(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="installed-m3-protocol-inert-") as temporary:
            output = Path(temporary)
            raw = b'{ "inert": "original exact bytes" }\n'
            gate.base.write_new(output / "installation.stdout.json", raw)
            row = {"mode": "worker", "argv": gate.discovery_argv(self.launcher), "returncode": 0}
            observation = (output / "unused.json", row, {"stdin": b"", "stdout": raw})
            result = gate.bind_support_processes(
                [observation], {"worker": self.launcher}, output, None)
            self.assertEqual(result, {"discovery_processes": 1, "consumer_processes": 0,
                                      "consumer_protocol_messages": 0})
            for observations in ([], [observation, observation],
                                 [(observation[0], {**row, "mode": "consumer"}, observation[2])]):
                with self.assertRaises(ValueError):
                    gate.bind_support_processes(
                        observations, {"worker": self.launcher}, output, None)
            for code in (True, 0.0, 2, -1):
                changed = (observation[0], {**row, "returncode": code}, observation[2])
                with self.assertRaises(ValueError):
                    gate.bind_support_processes(
                        [changed], {"worker": self.launcher}, output, None)
            for streams in ({"stdin": b"unexpected", "stdout": raw},
                            {"stdin": b"", "stdout": b'{"inert":"original exact bytes"}\n'}):
                with self.assertRaises(ValueError):
                    gate.bind_support_processes(
                        [(observation[0], row, streams)], {"worker": self.launcher}, output, None)


class InstalledM3ImportControls(unittest.TestCase):
    def test_package_safe_import_guard_rejects_checkout_experiment_names(self):
        guard = entry.InstalledM3Imports(Path("/inert/installed"), {}, ())
        for name in ("experiments", "experiments.hia_compiler_modules_v9_worker",
                     "tools", "tools.prepare_hia_installed_m3_core", "tests", "tests.private"):
            with self.subTest(name=name), self.assertRaises(ModuleNotFoundError):
                guard.find_spec(name)

    def test_preloaded_checkout_experiment_cannot_survive_the_final_origin_check(self):
        guard = entry.InstalledM3Imports(Path("/inert/installed"), {}, ())
        with mock.patch.dict(entry.sys.modules, {"experiments.inert_fixture": object()}):
            with self.assertRaisesRegex(ValueError, "checkout experiment"):
                guard.check_origins()



# The preparation fixture intentionally contains no executable image. It tests
# Runtime's boundary against the public API shape; Hepta's real file selector is
# covered separately with its own inert custody fixture.
import json
import os
import sys
import tempfile
import time
from types import SimpleNamespace
import package_private_release as base
import prepare_hia_installed_m3_compiler as preparation


class InstalledM3PreparationControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-m3-preparation-control-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.source, self.output = self.root / "source", self.root / "new-copies"
        self.source.mkdir(mode=0o700)
        names = ("hepta/__init__.py", "hepta/unloaded.py",
                 "docs/HIA_SELFHOST_CORE_SUPPORT.json")
        self.sources = {"schema": "inert-complete-source-not-native-evidence",
                        "commit": "1" * 40, "tree": "2" * 40, "files": {}}
        self.installed_files = {}
        for name in names:
            raw = ("INERT SOURCE " + name).encode()
            base.write_new(self.source / name, raw, 0o644)
            pin = base.capture(self.source / name)[1]
            self.sources["files"][name] = pin
            target = name if name.startswith("hepta/") else "hepta/_data/" + name
            self.installed_files[target] = copy.deepcopy(pin)
        self.package_sources = {name: {key: pin[key] for key in ("bytes", "sha256")}
                                for name, pin in self.sources["files"].items()}
        self.scope = {"installed_MCP_verified": False, "default_selected": False,
                      "target_execution_authority": False, "whole_worker_native": False,
                      "production_activated": False, "native_helpers": 4}
        self.contract = {"schema": preparation.MANIFEST_SCHEMA, "profile": PROFILE,
                         "target": "linux-x86_64-lp64", "scope": self.scope,
                         "prepare_api": preparation.SOURCE_API, "external_helpers_allowed": False}
        self.calls = []
        self.deadline = time.monotonic() + 30

    def public_prepare(self, output, **arguments):
        self.calls.append((output, copy.deepcopy(arguments)))
        native = output / "native"
        base.write_new(native / "originals/generation/compiler-manifest.json",
                       b'{"INERT":"not an executable compiler"}\n')
        base.write_new(native / "native-helpers.json", b'{"INERT":"four unmapped roles"}\n')
        base.write_new(native / "originals/physical-source-record.json",
                       b' { "original_path" : "/old/inode/is/provenance" } \n')
        files = entry.inventory(native)
        source = {name: self.sources[name] for name in ("commit", "tree")}
        source["support_sha256"] = self.sources["files"][
            "docs/HIA_SELFHOST_CORE_SUPPORT.json"]["sha256"]
        compiler_name = "originals/generation/compiler-manifest.json"
        compiler_pin, helpers_pin = files[compiler_name]["sha256"], files["native-helpers.json"]["sha256"]
        body = {"schema": preparation.MANIFEST_SCHEMA, "profile": PROFILE,
                "target": self.contract["target"], "qualification": "source-prepared-not-installed-qualified",
                "source": source, "scope": copy.deepcopy(self.scope),
                "compiler": {"path": compiler_name, "sha256": compiler_pin},
                "native_helpers": {"path": "native-helpers.json", "sha256": helpers_pin},
                "package_sources": copy.deepcopy(self.package_sources), "files": files}
        manifest = native / "installed-m3-manifest.json"
        base.write_json(manifest, body)
        manifest_pin = base.capture(manifest)[1]["sha256"]
        identity = {"schema": preparation.MANIFEST_SCHEMA, "profile": PROFILE,
                    "manifest_sha256": manifest_pin, "source": source,
                    "scope": copy.deepcopy(self.scope), "native_helpers_sha256": helpers_pin,
                    "compiler_manifest_sha256": compiler_pin}
        report = {"schema": preparation.SOURCE_SCHEMA, "status": "PREPARED_NOT_QUALIFIED",
                  "profile": PROFILE, "manifest_path": str(manifest), "manifest_sha256": manifest_pin,
                  "compiler_manifest_path": str(native / compiler_name),
                  "compiler_manifest_sha256": compiler_pin,
                  "native_helpers_path": str(native / "native-helpers.json"),
                  "native_helpers_sha256": helpers_pin, "identity": identity,
                  "native_files": files, "source": source,
                  **{name: False for name in preparation.FALSE_SOURCE_SCOPES}}
        base.write_json(output / "preparation.json", report)
        return report

    def call(self, api=None, snapshots=None, deadline=None):
        with mock.patch.object(base, "source_snapshot",
                               side_effect=snapshots or [copy.deepcopy(self.sources)] * 2), \
             mock.patch.object(preparation.pair, "resource_names",
                               return_value=("docs/HIA_SELFHOST_CORE_SUPPORT.json",)), \
             mock.patch.object(preparation, "source_api",
                               return_value=(api or self.public_prepare, self.contract)):
            return preparation.prepare(self.source, self.output, sources=self.sources,
                installed_files=self.installed_files, module_manifest=self.root / "original-core.json",
                module_manifest_sha256="3" * 64, helper_manifests={
                    role: self.root / (role + ".json")
                    for role in ("identity", "assembly-core", "assembly-renderer")},
                compiler=self.root / "original-B3.image", cold_report=self.root / "original-cold.json",
                deadline=self.deadline if deadline is None else deadline)

    def test_public_source_api_called_once_with_original_deadline_and_verbatim_records(self):
        report = self.call()
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][0], self.output)
        self.assertEqual(self.calls[0][1]["deadline"], self.deadline)
        self.assertEqual(set(self.calls[0][1]["helper_manifests"]),
                         {"identity", "assembly-core", "assembly-renderer"})
        self.assertEqual(report["status"], "PREPARED_NOT_QUALIFIED")
        self.assertEqual(report["object_compiler"]["profile"], PROFILE)
        for flag in ("available", "default_selected", "installed_MCP_verified",
                     "qualification_inherited", "target_program_executed",
                     "whole_worker_native", "production_activated"):
            self.assertIs(report[flag], False)
        self.assertEqual(entry.inventory(self.output / "native"), report["native_files"])
        self.assertEqual((self.output / "native/originals/physical-source-record.json").read_bytes(),
                         b' { "original_path" : "/old/inode/is/provenance" } \n')

    def test_expired_nonfinite_and_boolean_deadlines_never_call_source_api(self):
        for deadline in (time.monotonic() - 1, float("inf"), float("nan"), True, None):
            actual = False if deadline is None else deadline
            with self.subTest(deadline=deadline), self.assertRaises(ValueError):
                self.call(deadline=actual)
            self.assertFalse(self.output.exists())
        self.assertEqual(self.calls, [])

    def test_existing_or_source_nested_output_never_overwrites_originals(self):
        for destination in (self.source / "new", self.root / "existing"):
            if destination.name == "existing":
                destination.mkdir(mode=0o700)
                base.write_new(destination / "retained", b"original")
            self.output = destination
            with self.subTest(destination=destination), self.assertRaises(ValueError):
                self.call()
        self.assertEqual(self.calls, [])
        self.assertEqual((self.root / "existing/retained").read_bytes(), b"original")

    def test_unloaded_module_or_explicit_resource_mismatch_stops_before_prepare(self):
        original = copy.deepcopy(self.installed_files)
        for name in original:
            self.installed_files = copy.deepcopy(original)
            self.installed_files[name]["sha256"] = "0" * 64
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.call()
            self.assertFalse(self.output.exists())
        self.assertEqual(self.calls, [])

    def test_complete_source_before_or_after_change_never_grants_runtime_preparation(self):
        changed = copy.deepcopy(self.sources)
        changed["files"]["hepta/unloaded.py"]["sha256"] = "0" * 64
        for snapshots in ([changed], [copy.deepcopy(self.sources), changed]):
            self.output = self.root / ("output-" + str(len(snapshots)))
            with self.subTest(snapshots=len(snapshots)), self.assertRaises(ValueError):
                self.call(snapshots=snapshots)
            self.assertFalse((self.output / "runtime-preparation.json").exists())

    def test_source_partial_wrong_profile_scope_and_boolean_identity_are_refused(self):
        def changed_return(output, **arguments):
            report = self.public_prepare(output, **arguments)
            report.update(self.change)
            return report
        for i, change in enumerate(({"profile": "installed-primitive-v8-object-v1"},
                                    {"installed_MCP_verified": True}, {"installed_MCP_verified": 0},
                                    {"status": "PASS"}, {"manifest_sha256": True},
                                    {"extra_authority": True})):
            self.change = change
            self.output = self.root / ("bad-return-" + str(i))
            with self.subTest(change=change), self.assertRaises((ValueError, TypeError)):
                self.call(api=changed_return)
            self.assertFalse((self.output / "runtime-preparation.json").exists())

    def test_source_return_must_equal_its_durable_original_without_reencoding(self):
        def altered(output, **arguments):
            report = self.public_prepare(output, **arguments)
            path = output / "preparation.json"
            body = base.document(path.read_bytes())
            body["identity"]["scope"]["native_helpers"] = True
            path.write_bytes(base.canonical(body))
            return report
        with self.assertRaisesRegex(ValueError, "durable original"):
            self.call(api=altered)
        self.assertFalse((self.output / "runtime-preparation.json").exists())

    def test_manifest_and_helper_changed_after_source_prepare_are_refused(self):
        for i, member in enumerate(("installed-m3-manifest.json", "native-helpers.json",
                                    "originals/physical-source-record.json")):
            self.output = self.root / ("changed-" + str(i))
            def changed(output, **arguments):
                report = self.public_prepare(output, **arguments)
                (output / "native" / member).write_bytes(b"changed after admission")
                return report
            with self.subTest(member=member), self.assertRaises(ValueError):
                self.call(api=changed)
            self.assertFalse((self.output / "runtime-preparation.json").exists())

    def test_missing_extra_symlink_and_hardlink_payload_are_refused(self):
        for i, mode in enumerate(("missing", "extra", "symlink", "hardlink")):
            self.output = self.root / ("inventory-" + str(i))
            def changed(output, **arguments):
                report = self.public_prepare(output, **arguments)
                victim = output / "native/originals/physical-source-record.json"
                if mode == "missing":
                    victim.unlink()
                elif mode == "extra":
                    base.write_new(output / "native/unlisted", b"not admitted")
                elif mode == "symlink":
                    victim.unlink()
                    victim.symlink_to(output / "native/native-helpers.json")
                else:
                    os.link(victim, self.root / ("second-name-" + str(i)))
                return report
            with self.subTest(mode=mode), self.assertRaises((ValueError, OSError)):
                self.call(api=changed)
            self.assertFalse((self.output / "runtime-preparation.json").exists())

    def test_preparation_failure_is_preserved_without_runtime_success_or_replay(self):
        def failed(output, **arguments):
            self.public_prepare(output, **arguments)
            raise OSError("inert source preparation failure")
        with self.assertRaisesRegex(OSError, "inert source"):
            self.call(api=failed)
        self.assertEqual(len(self.calls), 1)
        self.assertTrue((self.output / "preparation.json").is_file())
        self.assertFalse((self.output / "runtime-preparation.json").exists())

    def test_source_api_import_path_sha_and_closed_contract_are_bound(self):
        for name in (preparation.SOURCE_MODULE, preparation.POLICY_MODULE):
            base.write_new(self.source / name, b"# exact inert API\n")
            self.sources["files"][name] = base.capture(self.source / name)[1]
        module = SimpleNamespace(__file__=str(self.source / preparation.SOURCE_MODULE),
                                 prepare=self.public_prepare)
        policy = SimpleNamespace(__file__=str(self.source / preparation.POLICY_MODULE),
                                 contract=lambda: copy.deepcopy(self.contract))
        mapping = {"tools.prepare_hia_installed_m3_core": module,
                   "hepta.hia_installed_m3_core_producer": policy}
        with mock.patch.object(preparation.importlib, "import_module", side_effect=mapping.__getitem__):
            self.assertEqual(preparation.source_api(self.source, self.sources),
                             (self.public_prepare, self.contract))
            module.__file__ = str(self.source / "not-original.py")
            with self.assertRaises((ValueError, FileNotFoundError)):
                preparation.source_api(self.source, self.sources)
            module.__file__ = str(self.source / preparation.SOURCE_MODULE)
            self.contract["external_helpers_allowed"] = True
            with self.assertRaises(ValueError):
                preparation.source_api(self.source, self.sources)


def original_entry_fixture_module():
    spec = importlib.util.spec_from_file_location(
        "installed_m3_original_entry_fixture", ROOT / "tests/test_hia_installed_mcp.py")
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


ORIGINAL_ENTRY = original_entry_fixture_module()
INERT_SELECTOR = '''"""Explicit inert control fixture; never loads a real image."""
from pathlib import Path
import hashlib
import json
class InstalledM3Selection:
    def __init__(self, path, expected_sha256):
        self.manifest_path = Path(path)
        raw = self.manifest_path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise ValueError("inert manifest pin mismatch")
        self.value = json.loads(raw)
        self.sha256 = expected_sha256
        self.compiler_manifest_path = self.manifest_path.parent / self.value["compiler"]
        self.helper_path = self.manifest_path.parent / self.value["helpers"]
        self.helper_sha256 = hashlib.sha256(self.helper_path.read_bytes()).hexdigest()
        self.checks = 0
    def check(self):
        self.checks += 1
        if self.value.get("reject_recheck") and self.checks > 1:
            raise ValueError("inert selector final recheck failed")
        if hashlib.sha256(self.manifest_path.read_bytes()).hexdigest() != self.sha256:
            raise ValueError("inert portable manifest changed")
    def identity(self):
        return dict(self.value["identity"], manifest_sha256=self.sha256,
                    native_helpers_sha256=self.helper_sha256)
'''


class InstalledM3ActualEntryControls(unittest.TestCase):
    def setUp(self):
        self.fixture = ORIGINAL_ENTRY.InstalledEntryControls()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.source = {"commit": "1" * 40, "tree": "2" * 40, "support_sha256": "3" * 64}
        self.base_identity = {"schema": preparation.MANIFEST_SCHEMA, "profile": PROFILE,
                              "source": self.source, "qualification": "inert-control-not-qualification"}
        self.manifest = self.fixture.native / "installed-m3-manifest.json"
        self.compiler = self.fixture.native / "originals/generation/compiler-manifest.json"
        self.helpers = self.fixture.native / "native-helpers.json"
        base.write_new(self.compiler, b'{"INERT":"M3 compiler not executed"}\n')
        base.write_new(self.helpers, b'{"INERT":"four helper roles not mapped"}\n')
        base.write_new(self.fixture.installed / "hepta/hia_installed_m3_core_producer.py",
                       INERT_SELECTOR.encode(), 0o644)

    def setup_launcher(self, body=None, changes=None, reject_recheck=False):
        base.write_json(self.manifest, {
            "identity": self.base_identity, "compiler": self.compiler.relative_to(self.fixture.native).as_posix(),
            "helpers": self.helpers.name, "reject_recheck": reject_recheck})
        self.binding = {
            "profile": PROFILE, "manifest_path": str(self.manifest),
            "manifest_identity": base.capture(self.manifest)[1],
            "compiler_manifest_path": str(self.compiler),
            "compiler_manifest_identity": base.capture(self.compiler)[1],
            "native_helpers_path": str(self.helpers),
            "native_helpers_identity": base.capture(self.helpers)[1],
            "source": self.source,
            "installed_identity": dict(self.base_identity,
                manifest_sha256=base.capture(self.manifest)[1]["sha256"],
                native_helpers_sha256=base.capture(self.helpers)[1]["sha256"]),
        }
        updates = {"object_compiler": self.binding, "bundle": str(self.helpers),
                   "bundle_sha256": base.capture(self.helpers)[1]["sha256"]}
        if changes:
            updates.update(changes)
        self.launcher = self.fixture.prepare(body=body, changes=updates)
        config = self.launcher["configuration"]
        self.profile = {
            "host": "loopback", "python_executable": self.launcher["path"],
            "working_directory": str(self.fixture.cwd), "state_root": config["state_root"],
            "artifact_roots": [config["artifact_root"]], "worker_sha256": "a" * 64,
            "backend_sha256": "b" * 64, "catalog_sha256": "c" * 64,
            "timeout_seconds": 120, "memory_max_bytes": 1073741824,
            "selfhost_module_profile": PROFILE, "selfhost_compiler_manifest": str(self.manifest),
            "selfhost_compiler_sha256": self.binding["manifest_identity"]["sha256"],
            "selfhost_module_native_helpers_sha256": self.binding["native_helpers_identity"]["sha256"],
        }
        return gate.worker_argv(self.profile)

    def read_failure(self):
        paths = list(self.fixture.observations.glob("*.json"))
        self.assertEqual(len(paths), 1)
        return base.document(paths[0].read_bytes())

    def test_real_isolated_entry_keeps_original_stdin_and_installed_selector_origin(self):
        argv = self.setup_launcher()
        raw = ' { "request_key": "原始 M3", "n": 1 } \n'.encode()
        result = self.fixture.execute(raw, command=argv)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, raw, b""))
        _, (row, streams) = self.fixture.observation()
        self.assertEqual(streams, {"stdin": raw, "stdout": raw})
        self.assertEqual(row["argv"], argv)
        self.assertEqual(set(row["hepta_origins"]),
                         {"hepta", "hepta.hia_agent_worker", "hepta.hia_installed_m3_core_producer"})
        self.assertEqual(row["installed_m3_selection"], {
            "identity": self.binding["installed_identity"], "selector_admitted_before_worker": True,
            "selector_rechecked_after_worker": True, "original_source_records_rewritten": False,
            "original_physical_custody_restored": False})
        self.assertEqual(row["stdin_product_bytes"], len(raw))
        self.assertEqual(row["stdin_after_product_bytes"], 0)
        self.assertFalse(list(self.fixture.installed.rglob("*.pyc")))

    def test_actual_discovery_passes_no_external_helper_scope_or_state_authority(self):
        self.setup_launcher()
        argv = gate.discovery_argv(self.launcher)
        result = self.fixture.execute(b"", command=argv)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))
        for option in ("--native-helpers-manifest", "--expected-native-helpers-sha256",
                       "--state-root", "--artifact-root"):
            self.assertNotIn(option, argv)
        _, (row, _) = self.fixture.observation()
        self.assertIs(row["installed_m3_selection"]["selector_rechecked_after_worker"], True)

    def test_well_formed_wrong_pin_keeps_actual_worker_refusal_and_unconsumed_stdin(self):
        argv = self.setup_launcher("def main(argv):\n    return 2\n")
        argv[argv.index("--selfhost-compiler-sha256") + 1] = "0" * 64
        raw = b'{ "original": "not consumed by product" } \n'
        result = self.fixture.execute(raw, command=argv)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b"", b""))
        _, (row, streams) = self.fixture.observation()
        self.assertEqual(streams["stdin"], raw)
        self.assertEqual(row["stdin_product_bytes"], 0)
        self.assertEqual(row["stdin_after_product_bytes"], len(raw))

    def test_real_entry_refuses_external_bundle_before_fake_worker(self):
        argv = self.setup_launcher()
        result = self.fixture.execute(command=[
            *argv, "--native-helpers-manifest", str(self.helpers),
            "--expected-native-helpers-sha256", self.binding["native_helpers_identity"]["sha256"]])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"external helper", result.stderr)
        row = self.read_failure()
        self.assertIs(row["installed_m3_selection"]["selector_admitted_before_worker"], False)

    def test_package_missing_selector_does_not_fall_back_to_source_checkout(self):
        argv = self.setup_launcher()
        (self.fixture.installed / "hepta/hia_installed_m3_core_producer.py").unlink()
        base.write_new(self.fixture.checkout / "hepta/hia_installed_m3_core_producer.py",
                       INERT_SELECTOR.encode(), 0o644)
        result = self.fixture.execute(command=argv)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")

    def test_installed_m3_rejects_repository_experiments_import(self):
        body = "def main(argv):\n    import experiments\n    return 0\n"
        argv = self.setup_launcher(body)
        base.write_new(self.fixture.checkout / "experiments/__init__.py", b"# forbidden\n", 0o644)
        result = self.fixture.execute(command=argv)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"experiments", result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_selector_final_failure_does_not_claim_success_or_restored_custody(self):
        argv = self.setup_launcher(reject_recheck=True)
        raw = b' { "already returned": "retained raw" } \n'
        result = self.fixture.execute(raw, command=argv)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, raw)
        row = self.read_failure()
        self.assertIs(row["installed_scope_preserved"], False)
        self.assertIs(row["installed_m3_selection"]["selector_admitted_before_worker"], True)
        self.assertIs(row["installed_m3_selection"]["selector_rechecked_after_worker"], False)
        self.assertIs(row["installed_m3_selection"]["original_physical_custody_restored"], False)

    def test_manifest_mutation_during_worker_preserves_output_and_failed_postcheck(self):
        body = ("from pathlib import Path\nimport sys\n"
                "def main(argv):\n"
                "    raw = sys.stdin.buffer.read()\n"
                "    sys.stdout.buffer.write(raw)\n"
                "    Path(" + repr(str(self.manifest)) + ").write_bytes(b'changed')\n"
                "    return 0\n")
        argv = self.setup_launcher(body)
        raw = b"original raw fake worker output"
        result = self.fixture.execute(raw, command=argv)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, raw)
        row = self.read_failure()
        self.assertIn("changed", row["error"]["message"])
        self.assertIs(row["installed_m3_selection"]["selector_rechecked_after_worker"], False)

    def test_new_object_selection_never_authorizes_consumer(self):
        self.setup_launcher(changes={"mode": "consumer"})
        result = self.fixture.execute(command=[self.launcher["path"]])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"does not authorize a consumer", result.stderr)
        self.assertEqual(result.stdout, b"")

if __name__ == "__main__":
    unittest.main()
