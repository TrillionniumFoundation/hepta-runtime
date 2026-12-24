# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Dispatch and fail-closed controls for current helper graph integration.

These tests use small mock artifacts to test dispatch only. Real image identity
and native semantics are qualified by the separate complete native command.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import public_current_member_compiler as current
import public_current_service_helper as helper
import public_current_service_helper_images as images
import public_hia_service_build as service
import public_retained_dependencies as retained
import public_nine_build as public

PROFILE = "native/current_service_helper_d5e29598.json"
COMPILER_PROFILE = "native/current_hia_compiler_d5e29598.json"


class CurrentHelperDispatchControls(unittest.TestCase):
    def test_current_helper_cli_option_requires_explicit_current_compiler(self):
        parser = argparse.ArgumentParser()
        public.add_current_compiler_arguments(parser)
        args = parser.parse_args(["--service-helper-image-profile", PROFILE])
        with self.assertRaisesRegex(ValueError, "requires --current-public-compiler"):
            public.current_compiler_from_arguments(args, ROOT, self.folder / "unused")
        self.assertFalse((self.folder / "unused").exists())

    def test_current_helper_profile_cannot_enter_frozen_fixture_graph(self):
        with mock.patch.object(public, "source_check", return_value={}):
            with self.assertRaisesRegex(ValueError, "retained fixtures require"):
                public.build_runtime_mcp(ROOT, self.folder, source_root=ROOT, private_fixture=True,
                    bellman_port_build=ROOT, bellman_port_package=ROOT, bellman_worker_build=ROOT,
                    service_helper_image_profile=PROFILE)

    def test_current_helper_profile_cannot_enter_legacy_public_graph(self):
        with mock.patch.object(public, "source_check", return_value={}):
            with self.assertRaisesRegex(ValueError, "requires the current public compiler"):
                public.build_runtime_mcp(ROOT, self.folder, source_root=ROOT,
                    bellman_port_build=ROOT, bellman_port_package=ROOT, bellman_worker_build=ROOT,
                    service_helper_image_profile=PROFILE)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name).resolve()
        self.cold = self.folder / "cold.json"
        self.cold.write_bytes(b"{}")
        self.service = self.folder / "service.elf"
        # Explicit unit-only sparse artifact, never executed as a service.
        with self.service.open("wb") as stream:
            stream.write(b"\x7fELFunit-dispatch-not-a-service")
            stream.truncate(9128893)
        self.helper = self.folder / "helper.elf"
        self.helper.write_bytes(b"\x7fELFunit-dispatch-helper")
        self.owner = object.__new__(current.CurrentPublicCompiler)
        self.owner.runtime, self.owner.hepta = ROOT, ROOT
        self.owner.identity = {"commit": "a" * 40, "tree": "b" * 40}
        self.owner.runtime_tuple = {"commit": "c" * 40, "tree": "d" * 40}
        self.owner._core = types.SimpleNamespace(cold=self.cold, profile_path=ROOT / COMPILER_PROFILE,
                                                compiler_sha256="e" * 64)
        self.service_report = {"status": "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS", "fresh_role_count": 24,
            "fresh_compile_count": 64, "reused_native_images": 0, "runtime_hia_image_instances": 61,
            "executable": service.identity(self.service.read_bytes())}
        self.helper_report = {"status": "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS", "fresh_module_compiles": 8,
            "runtime_hia_image_instances": 8, "all_eight_images_use_current_compiler": True,
            "all_original_native_qualification_bodies_executed": True,
            "compiler_dependency": self.owner.identity, "compiler_image_sha256": self.owner.compiler_sha256,
            "runtime_source": self.owner.runtime_tuple, "executable": service.identity(self.helper.read_bytes())}

    def arguments(self):
        return dict(service_hepta=ROOT, service_cold=self.cold, service_compiler_profile=COMPILER_PROFILE)

    def test_explicit_current_helper_cannot_use_a_legacy_or_duck_typed_compiler(self):
        with mock.patch.object(service, "module_at") as service_owner:
            with self.assertRaisesRegex(ValueError, "admitted current public compiler"):
                service.build_dependencies(ROOT, types.SimpleNamespace(runtime=ROOT), self.folder,
                    **self.arguments(), service_helper_image_profile=PROFILE)
            service_owner.assert_not_called()

    def test_explicit_current_and_retained_helper_are_mutually_exclusive(self):
        with mock.patch.object(service, "module_at") as service_owner:
            with self.assertRaisesRegex(ValueError, "cannot also consume a retained helper"):
                service.build_dependencies(ROOT, self.owner, self.folder, **self.arguments(),
                    service_helper_image_profile=PROFILE, retained_helper=(self.helper, self.helper_report))
            service_owner.assert_not_called()

    def test_mismatched_service_compiler_is_rejected_before_building(self):
        args = self.arguments()
        args["service_compiler_profile"] = service.SERVICE_COMPILER_PROFILE
        with mock.patch.object(service, "module_at") as service_owner:
            with self.assertRaisesRegex(ValueError, "compiler inputs differ"):
                service.build_dependencies(ROOT, self.owner, self.folder, **args,
                    service_helper_image_profile=PROFILE)
            service_owner.assert_not_called()

    def test_named_current_profile_dispatches_only_to_current_helper(self):
        service_owner = types.SimpleNamespace(build_fresh_service=mock.Mock(return_value=(self.service, self.service_report)))
        with mock.patch.object(service, "module_at", return_value=service_owner), \
             mock.patch.object(service, "build_linux_helper") as original, \
             mock.patch.object(helper, "build_current_service_helper", return_value=(self.helper, self.helper_report)) as selected, \
             mock.patch.object(images, "load_profile", return_value=({}, {})) as admission:
            outputs, report = service.build_dependencies(ROOT, self.owner, self.folder, **self.arguments(),
                                                        service_helper_image_profile=PROFILE)
            original.assert_not_called()
            admission.assert_called_once_with(ROOT, self.owner, PROFILE)
            selected.assert_called_once_with(ROOT, self.owner, self.folder, helper_image_profile=PROFILE)
        raw = outputs["service_helpers"].read_bytes()
        self.assertEqual(raw[:8], b"SVCHLP01")
        self.assertEqual(struct.unpack_from("<7Q", raw, 8), (len(self.helper.read_bytes()), 0, 0, 0, 0, 0, 0))
        self.assertEqual(raw[64:], self.helper.read_bytes())
        self.assertEqual(report["runtime_hia_image_instances"], 69)
        self.assertEqual(report["service_helper_image_profile"], PROFILE)
        self.assertFalse(report["public_routes_qualified"])
        self.assertFalse(report["whole_cold_qualified"])

    def test_default_helper_dispatch_remains_the_complete_original_constructor(self):
        service_owner = types.SimpleNamespace(build_fresh_service=mock.Mock(return_value=(self.service, self.service_report)))
        with mock.patch.object(service, "module_at", return_value=service_owner), \
             mock.patch.object(service, "build_linux_helper", return_value=(self.helper, self.helper_report)) as original, \
             mock.patch.object(helper, "build_current_service_helper") as selected:
            _, report = service.build_dependencies(ROOT, self.owner, self.folder, **self.arguments())
            original.assert_called_once_with(ROOT, self.owner, self.folder)
            selected.assert_not_called()
        self.assertNotIn("service_helper_image_profile", report)

    def test_current_helper_cannot_return_another_compiler_image_or_unqualified_gate(self):
        for field, value in (("compiler_image_sha256", "f" * 64),
                             ("all_original_native_qualification_bodies_executed", False),
                             ("all_eight_images_use_current_compiler", False),
                             ("fresh_module_compiles", 7)):
            with self.subTest(field=field):
                row = dict(self.helper_report, **{field: value})
                service_owner = types.SimpleNamespace(build_fresh_service=mock.Mock(return_value=(self.service, self.service_report)))
                with mock.patch.object(service, "module_at", return_value=service_owner), \
                     mock.patch.object(helper, "build_current_service_helper", return_value=(self.helper, row)), \
                     mock.patch.object(images, "load_profile", return_value=({}, {})):
                    with self.assertRaisesRegex(ValueError, "compiler ownership differs"):
                        service.build_dependencies(ROOT, self.owner, self.folder, **self.arguments(),
                                                   service_helper_image_profile=PROFILE)
                self.assertFalse((self.folder / "service-helper-images.bin").exists())


class RetainedSelectionControls(unittest.TestCase):
    def catalog_input(self, root, folder, report):
        from hia_native_build import ABI, BUFFER_PROFILES
        area = folder / "modules" / retained.CATALOG_COMPILE_NAME
        area.mkdir(parents=True)
        source = b"unit-only original retained catalog source"
        (root / "native").mkdir()
        (root / "native/runtime_mcp_catalog_ninth.hepta").write_bytes(source)
        compiled = area / (retained.CATALOG_COMPILE_NAME + ".hepta")
        compiled.write_bytes(source)
        image = area / "module.image.bin"
        image.write_bytes(b"unit-only freshly compiled retained catalog")
        manifest = {"schema": "hepta.runtime.native-module.v1", "name": retained.CATALOG_COMPILE_NAME,
            "abi": ABI, "target": "linux-x86_64", "qualification": "development_fixed_point",
            "source": compiled.name, "source_sha256": retained.pin(compiled)["sha256"],
            "image": image.name, "image_sha256": retained.pin(image)["sha256"],
            "compiler_commit": report["compiler_dependency"]["commit"],
            "compiler_sha256": report["compiler_image"]["sha256"],
            "buffer_profile": "history.v1", "standalone": None,
            **dict(zip(("input_capacity", "output_capacity", "workspace_capacity"),
                       BUFFER_PROFILES["history.v1"], strict=True))}
        (area / "manifest.json").write_text(json.dumps(manifest))
        (area / "build.json").write_text(json.dumps({"compiler_dependency": report["compiler_dependency"],
            "whole_runtime_replaced": False, "compile_receipt": {"source_test_fixture": True}}))
        return retained.checked_catalog_input(root, folder, report["compiler_dependency"], report["compiler_image"])

    def selected_receipt(self, mutation=None):
        from hia_native_build import HEPTA_COMMIT, HEPTA_TREE, HEPTA_GENERATION_SHA256
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        driver = root / retained.SELF
        driver.parent.mkdir()
        driver.write_bytes(b"unit-only retained dispatcher\n")
        folder = root / "build"
        folder.mkdir()
        def child(command, **kwargs):
            self.assertIn("--without-service-helper", command)
            output = Path(command[command.index("--output") + 1])
            output.mkdir()
            image = output / "read-image.bin"
            image.write_bytes(b"unit-only native-image placeholder")
            report = {"schema": retained.WITHOUT_HELPER_SCHEMA, "status": "ACTUAL_SELECTED_SOURCE_NATIVE_PASS",
                "runtime": str(root), "hepta": str(root), "build_root": str(folder),
                "compiler_dependency": {"commit": HEPTA_COMMIT, "tree": HEPTA_TREE},
                "compiler_image": {"sha256": HEPTA_GENERATION_SHA256},
                "all_original_dependency_constructors_executed": False,
                "all_selected_original_dependency_constructors_executed": True,
                "selected_dependency_groups": ["io", "catalog"], "omitted_dependency_groups": ["service_status_helper"],
                "compiler_interpreter_isolated": True, "current_compiler_modules_reused": False,
                "historical_compiler_identity_changed": False, "reused_native_images": 0,
                "whole_public_graph_current": False, "service_helper": None, "service_helper_build": None,
                "images": {"read": {"path": str(image), **retained.pin(image)}}}
            report["catalog_input"] = self.catalog_input(root, folder, report)
            if mutation:
                mutation(report)
            (output / "RETAINED_DEPENDENCIES.json").write_text(json.dumps(report))
            return types.SimpleNamespace(returncode=0)
        return root, folder, child

    def test_selected_original_dependency_child_does_not_return_a_service_helper(self):
        root, folder, child = self.selected_receipt()
        with mock.patch.object(retained.subprocess, "run", side_effect=child) as run:
            products, service_helper, receipt = retained.build_retained_dependencies(
                root, root, folder, folder, include_service_helper=False)
        self.assertEqual(run.call_count, 1)
        self.assertIsNone(service_helper)
        self.assertEqual(set(products), {"read"})
        self.assertEqual(receipt["schema"], retained.WITHOUT_HELPER_SCHEMA)
        self.assertFalse(receipt["all_original_dependency_constructors_executed"])

    def test_selected_dependency_receipt_cannot_claim_all_original_constructors(self):
        root, folder, child = self.selected_receipt(lambda row: row.update(all_original_dependency_constructors_executed=True))
        with mock.patch.object(retained.subprocess, "run", side_effect=child):
            with self.assertRaisesRegex(ValueError, "compiler ownership differs"):
                retained.build_retained_dependencies(root, root, folder, folder, include_service_helper=False)

    def test_selected_dependency_receipt_cannot_smuggle_a_retained_service_helper(self):
        root, folder, child = self.selected_receipt(lambda row: row.update(service_helper={"path": "retained"}))
        with mock.patch.object(retained.subprocess, "run", side_effect=child):
            with self.assertRaisesRegex(ValueError, "dependency domain differs"):
                retained.build_retained_dependencies(root, root, folder, folder, include_service_helper=False)

    def test_retained_selection_requires_a_boolean(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            for value in (0, 1, None, "false"):
                with self.subTest(value=value):
                    with self.assertRaisesRegex(ValueError, "explicit retained helper selection"):
                        retained.produce(root, root, root, root / "out", include_service_helper=value)
                    self.assertFalse((root / "out").exists())
                    with self.assertRaisesRegex(ValueError, "explicit retained helper selection"):
                        retained.build_retained_dependencies(root, root, root, root, include_service_helper=value)

    def test_original_and_selected_dependency_schemas_are_distinct(self):
        self.assertNotEqual(retained.SCHEMA, retained.WITHOUT_HELPER_SCHEMA)
        self.assertEqual(retained.produce.__kwdefaults__["include_service_helper"], True)
        self.assertEqual(retained.build_retained_dependencies.__kwdefaults__["include_service_helper"], True)


if __name__ == "__main__":
    unittest.main()
