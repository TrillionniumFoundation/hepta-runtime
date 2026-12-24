# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Current graph compiler selection, isolation and unchanged packer controls.

These are source/selection controls. Native compiler, packing, and full graph
execution are separate gates; the stubs here grant no native qualification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import public_current_member_compiler as current
import public_current_pack as packing
import public_hia_service_build as service_build
import public_hia_service_compiler as service
import public_hia_service_external as external
import public_nine_build as public
import public_retained_dependencies as retained

PROFILE = "native/current_hia_compiler_d5e29598.json"
EXTERNAL = "native/current_hia_service_external_d5e29598.json"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def put(path, raw=b"test source\n"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    path.chmod(0o644)
    return path


def unit_extent_fixture(path, *, size=9128893):
    # Nonexecutable sparse unit artifact, never a built or packed service image.
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as stream:
        stream.write(b"\x7fELFunit-only-not-a-service")
        stream.truncate(size)
    path.chmod(0o644)
    return path


class SelectionControls(unittest.TestCase):
    def arguments(self, *extra):
        parser = argparse.ArgumentParser()
        public.add_current_compiler_arguments(parser)
        args = parser.parse_args(extra)
        args.service_hepta = Path("/selected/hepta")
        args.service_cold = Path("/selected/cold.json")
        return args

    def test_default_still_selects_legacy_without_creating_a_current_area(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "unused"
            self.assertIsNone(public.current_compiler_from_arguments(self.arguments(), ROOT, output))
            self.assertFalse(output.exists())

    def test_g3_service_locations_are_explicit_cli_inputs(self):
        args = self.arguments('--service-g3-baseline', '/selected/baseline.json',
                              '--service-g3-generations', '/selected/generations.json')
        self.assertEqual(args.service_g3_baseline, Path('/selected/baseline.json'))
        self.assertEqual(args.service_g3_generations, Path('/selected/generations.json'))

    def test_explicit_current_selection_requires_all_four_tuples(self):
        with self.assertRaisesRegex(ValueError, "exact Runtime and Hepta tuples"):
            public.current_compiler_from_arguments(self.arguments("--current-public-compiler"), ROOT, ROOT)

    def test_legacy_selection_cannot_silently_ignore_expected_tuples(self):
        with self.assertRaisesRegex(ValueError, "require --current-public-compiler"):
            public.current_compiler_from_arguments(
                self.arguments("--expected-runtime-commit", "a" * 40), ROOT, ROOT)

    def test_explicit_factory_forwards_profile_cold_and_all_exact_tuples(self):
        args = self.arguments("--current-public-compiler", "--service-compiler-profile", PROFILE,
            "--service-external-sources", EXTERNAL,
            "--expected-runtime-commit", "a" * 40, "--expected-runtime-tree", "b" * 40,
            "--expected-hepta-commit", "c" * 40, "--expected-hepta-tree", "d" * 40)
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(current, "CurrentPublicCompiler") as cls:
            output = Path(temporary) / "build"
            result = public.current_compiler_from_arguments(args, ROOT, output)
            self.assertIs(result, cls.return_value)
            cls.assert_called_once_with(ROOT, args.service_hepta, args.service_cold,
                output / "current-public-compiler", compiler_profile=PROFILE,
                expected_runtime_commit="a" * 40, expected_runtime_tree="b" * 40,
                expected_hepta_commit="c" * 40, expected_hepta_tree="d" * 40)

    def test_public_owner_rejects_a_duck_typed_identity_before_use(self):
        fake = types.SimpleNamespace(runtime=ROOT, identity={"commit": "a" * 40},
                                     _recheck=mock.Mock())
        with self.assertRaisesRegex(ValueError, "admitted CurrentPublicCompiler"):
            public.admit_public_compiler(ROOT, fake, ROOT, ROOT / "cold", PROFILE)
        fake._recheck.assert_not_called()

    def test_admitted_owner_must_use_the_selected_service_receipt_and_profile(self):
        owner = object.__new__(current.CurrentPublicCompiler)
        owner.runtime, owner.hepta = ROOT, ROOT / "hepta"
        owner._core = types.SimpleNamespace(cold=ROOT / "cold", profile_path=ROOT / PROFILE)
        with mock.patch.object(owner, "_recheck") as recheck:
            for cold, profile in ((ROOT / "other-cold", PROFILE), (ROOT / "cold", service.PROFILE)):
                with self.subTest(cold=cold, profile=profile), self.assertRaisesRegex(ValueError, "named profile differs"):
                    public.admit_public_compiler(ROOT, owner, owner.hepta, cold, profile)
            self.assertEqual(recheck.call_count, 2)

    def test_historical_fixture_rejects_current_options_before_any_build(self):
        with mock.patch.object(public, "source_check", return_value={}), \
                mock.patch.object(public, "build_retained_fixture") as historical:
            with self.assertRaisesRegex(ValueError, "original compiler profiles"):
                public.build_runtime_mcp(ROOT, ROOT, source_root=ROOT, private_fixture=True,
                    bellman_port_build=ROOT, bellman_port_package=ROOT, bellman_worker_build=ROOT,
                    service_compiler_profile=PROFILE)
            historical.assert_not_called()


class ServicePropagationControls(unittest.TestCase):
    def prepare(self, temporary):
        root = Path(temporary) / "runtime"
        folder = Path(temporary) / "build"
        folder.mkdir()
        for name in (service.SELF, service.BUILDER, service.PROFILE, PROFILE, EXTERNAL,
                     "native/public_hia_service_external_sources.json"):
            put(root / name, (name + "\n").encode())
        process = (ROOT / service_build.SERVICE_PROCESS_SOURCE).read_bytes()
        put(root / service_build.SERVICE_PROCESS_SOURCE, process)
        put(root / "native/runtime_mcp_sources.json", json.dumps({"sources": {
            service_build.SERVICE_PROCESS_SOURCE: pin(process)}}).encode())
        return root, folder

    def completed_construction(self, command, **kwargs):
        area = Path(command[command.index("--output") + 1])
        binary = put(area / "service" / "service.elf", b"\x7fELFcontrolled-test-output")
        report = {"executable": pin(binary.read_bytes())}
        raw = (json.dumps(report) + "\n").encode()
        put(area / "service" / "report.json", raw)
        outcome = {"status": "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS", "fresh_compile_count": 64,
            "fresh_role_count": 24, "runtime_hia_image_instances": 61,
            "executable": str(binary), "executable_pin": pin(binary.read_bytes()),
            "service_report": "service/report.json", "service_report_pin": pin(raw)}
        put(area / "RESULT.json", json.dumps(outcome).encode())
        return types.SimpleNamespace(returncode=0)

    def test_selected_profile_and_external_manifest_reach_isolated_construction(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, folder = self.prepare(temporary)
            original = (root / service.PROFILE).read_bytes()
            with mock.patch.object(service.subprocess, "run", side_effect=self.completed_construction) as run:
                service.build_fresh_service(root, root, root / "cold", folder,
                    compiler_profile=PROFILE, external_sources=EXTERNAL)
            command = run.call_args.args[0]
            self.assertEqual(command[command.index("--compiler-profile") + 1], PROFILE)
            self.assertEqual(command[command.index("--external-sources") + 1], EXTERNAL)
            process = json.loads((folder / "public-hia-current-compiler/PROCESS.json").read_bytes())
            self.assertIn(PROFILE, process["source_inputs"])
            self.assertIn(EXTERNAL, process["source_inputs"])
            self.assertNotIn(service.PROFILE, process["source_inputs"])
            self.assertEqual((root / service.PROFILE).read_bytes(), original)

    def test_complete_dependency_builder_forwards_both_selected_sources(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, folder = self.prepare(temporary)
            cold = put(root / "cold.json", b"{}")
            binary = unit_extent_fixture(folder / "unit-service-extent.fixture")
            helper = put(folder / "helper.elf", b"\x7fELFtest helper")
            report = {"status": "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS", "fresh_role_count": 24,
                "fresh_compile_count": 64, "reused_native_images": 0, "runtime_hia_image_instances": 61,
                "executable": pin(binary.read_bytes())}
            compiler = types.SimpleNamespace(build_fresh_service=mock.Mock(return_value=(binary, report)))
            with mock.patch.object(service_build, "module_at", return_value=compiler), \
                    mock.patch.object(service_build, "build_linux_helper", return_value=(helper, {})):
                _, result = service_build.build_dependencies(root, object(), folder,
                    service_hepta=root, service_cold=cold,
                    service_compiler_profile=PROFILE, service_external_sources=EXTERNAL)
            compiler.build_fresh_service.assert_called_once_with(root, root, cold, folder,
                compiler_profile=PROFILE, external_sources=EXTERNAL)
            self.assertEqual(result["runtime_hia_image_instances"], 69)
            self.assertEqual(result["service_compiler_profile"], PROFILE)
            self.assertEqual(result["service_external_sources"], EXTERNAL)

    def test_dependency_builder_forwards_both_g3_records(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, folder = self.prepare(temporary)
            cold = put(root / 'cold.json', b'{}')
            baseline = put(root / 'baseline.json', b'{}')
            generations = put(root / 'generations.json', b'{}')
            binary = unit_extent_fixture(folder / 'unit-service-extent.fixture')
            helper = put(folder / 'helper.elf', b'\x7fELFtest helper')
            report = {'status': 'ACTUAL_COMPLETE_SOURCE_NATIVE_PASS', 'fresh_role_count': 24,
                'fresh_compile_count': 64, 'reused_native_images': 0, 'runtime_hia_image_instances': 61,
                'executable': pin(binary.read_bytes())}
            compiler = types.SimpleNamespace(build_fresh_service=mock.Mock(return_value=(binary, report)))
            with mock.patch.object(service_build, 'module_at', return_value=compiler), \
                    mock.patch.object(service_build, 'build_linux_helper', return_value=(helper, {})):
                _, result = service_build.build_dependencies(root, object(), folder,
                    service_hepta=root, service_cold=cold, service_compiler_profile=PROFILE,
                    service_external_sources=EXTERNAL, service_g3_baseline=baseline,
                    service_g3_generations=generations)
            compiler.build_fresh_service.assert_called_once_with(root, root, cold, folder,
                compiler_profile=PROFILE, external_sources=EXTERNAL,
                g3_baseline=baseline, g3_generations=generations)
            self.assertEqual(result['service_g3_sources'],
                {'g3_baseline': str(baseline), 'g3_generations': str(generations)})

    def test_actual_original_process_copy_extent_is_parsed(self):
        self.assertEqual(service_build.embedded_service_copy_extent(ROOT), 9128893)

    def test_wrong_service_extent_refuses_before_helper_or_public_report(self):
        for size in (13, 9128892, 9128894):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as temporary:
                root, folder = self.prepare(temporary)
                cold = put(root / "cold.json", b"{}")
                binary = unit_extent_fixture(folder / "unit-wrong-size.fixture", size=size)
                report = {"status": "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS", "fresh_role_count": 24,
                    "fresh_compile_count": 64, "reused_native_images": 0,
                    "runtime_hia_image_instances": 61, "executable": pin(binary.read_bytes())}
                compiler = types.SimpleNamespace(build_fresh_service=mock.Mock(return_value=(binary, report)))
                with mock.patch.object(service_build, "module_at", return_value=compiler), \
                     mock.patch.object(service_build, "build_linux_helper") as helper:
                    with self.assertRaisesRegex(ValueError, "length differs from original fixed-copy extent"):
                        service_build.build_dependencies(root, object(), folder,
                            service_hepta=root, service_cold=cold)
                    compiler.build_fresh_service.assert_called_once()
                    helper.assert_not_called()
                self.assertFalse((folder / "service-helper-images.bin").exists())
                self.assertFalse((folder / "PUBLIC_HIA_SERVICE_BUILD.json").exists())

    def test_same_extent_wrong_hash_still_refuses_before_helper(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, folder = self.prepare(temporary)
            cold = put(root / "cold.json", b"{}")
            binary = unit_extent_fixture(folder / "unit-same-size.fixture")
            report = {"status": "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS", "fresh_role_count": 24,
                "fresh_compile_count": 64, "reused_native_images": 0,
                "runtime_hia_image_instances": 61, "executable": pin(binary.read_bytes())}
            with binary.open("r+b") as stream:
                stream.seek(-1, 2)
                stream.write(b"!")
            compiler = types.SimpleNamespace(build_fresh_service=mock.Mock(return_value=(binary, report)))
            with mock.patch.object(service_build, "module_at", return_value=compiler), \
                 mock.patch.object(service_build, "build_linux_helper") as helper:
                with self.assertRaisesRegex(ValueError, "fresh embedded HIA service image differs"):
                    service_build.build_dependencies(root, object(), folder,
                        service_hepta=root, service_cold=cold)
                helper.assert_not_called()
            self.assertFalse((folder / "service-helper-images.bin").exists())
            self.assertFalse((folder / "PUBLIC_HIA_SERVICE_BUILD.json").exists())

    def test_changed_process_extent_or_source_binding_cannot_follow_a_new_image(self):
        for rehash in (False, True):
            with self.subTest(rehash=rehash), tempfile.TemporaryDirectory() as temporary:
                root, folder = self.prepare(temporary)
                path = root / service_build.SERVICE_PROCESS_SOURCE
                raw = path.read_bytes().replace(b".equ HIP_SERVICE_BYTES,9128893",
                                                 b".equ HIP_SERVICE_BYTES,9128894")
                path.write_bytes(raw)
                if rehash:
                    put(root / "native/runtime_mcp_sources.json", json.dumps({"sources": {
                        service_build.SERVICE_PROCESS_SOURCE: pin(raw)}}).encode())
                with self.assertRaisesRegex(ValueError, "fixed-copy extent differs" if rehash else "process source identity differs"):
                    service_build.embedded_service_copy_extent(root)

    def test_partial_g3_inputs_refuse_before_constructing_a_compiler(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, folder = self.prepare(temporary)
            cold = put(root / 'cold.json', b'{}')
            record = put(root / 'record.json', b'{}')
            with mock.patch.object(service_build, 'module_at') as load:
                for inputs in ({'service_g3_baseline': record}, {'service_g3_generations': record}):
                    with self.subTest(inputs=inputs), self.assertRaisesRegex(ValueError, 'both original'):
                        service_build.build_dependencies(root, object(), folder,
                            service_hepta=root, service_cold=cold, **inputs)
                load.assert_not_called()

    def test_paired_pack_admission_reads_the_selected_profile(self):
        class StopAfterProfileRead(Exception):
            pass
        helper = types.SimpleNamespace(require=service.require, identity=pin,
            read_regular=mock.Mock(side_effect=StopAfterProfileRead))
        public_build = {"embedded_hia_service": {"fresh_compile_count": 64, "reused_native_images": 0,
            "paired_audit_intent": {"schema": "hepta.runtime.current-paired-audit-inner-build.v1",
                "fresh_compile_count": 2, "roles": {"audit": {}, "registry": {}},
                "outer_pair_required": True, "paired_native_execution_qualified": False}}}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            put(root / PROFILE)
            with mock.patch.object(public, "audit_intent_module", return_value=helper):
                with self.assertRaises(StopAfterProfileRead):
                    public.verify_paired_native_build(root, None, {}, [], public_build,
                                                       service_compiler_profile=PROFILE)
            helper.read_regular.assert_called_once_with(root / PROFILE)

    def test_selected_source_mutation_is_refused_without_fallback(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, folder = self.prepare(temporary)
            def mutate(command, **kwargs):
                (root / EXTERNAL).write_bytes(b"changed selected manifest")
                return types.SimpleNamespace(returncode=0)
            with mock.patch.object(service.subprocess, "run", side_effect=mutate) as run:
                with self.assertRaisesRegex(ValueError, "sources changed"):
                    service.build_fresh_service(root, root, root / "cold", folder,
                        compiler_profile=PROFILE, external_sources=EXTERNAL)
            self.assertEqual(run.call_count, 1)

    def test_failed_current_construction_does_not_retry_the_default_profile(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, folder = self.prepare(temporary)
            with mock.patch.object(service.subprocess, "run", return_value=types.SimpleNamespace(returncode=9)) as run:
                with self.assertRaisesRegex(ValueError, "construction failed"):
                    service.build_fresh_service(root, root, root / "cold", folder,
                        compiler_profile=PROFILE, external_sources=EXTERNAL)
            self.assertEqual(run.call_count, 1)
            process = json.loads((folder / "public-hia-current-compiler/PROCESS.json").read_bytes())
            self.assertEqual((process["returncode"], process["status"]), (9, "FAIL"))

    def test_omitted_selectors_keep_the_entire_original_subprocess_command(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, folder = self.prepare(temporary)
            with mock.patch.object(service.subprocess, "run", side_effect=self.completed_construction) as run:
                service.build_fresh_service(root, root, root / "cold", folder)
            self.assertEqual(run.call_args.args[0], [sys.executable, "-I", "-B", str(root / service.SELF),
                "--runtime", str(root), "--hepta", str(root), "--cold", str(root / "cold"),
                "--output", str(folder / "public-hia-current-compiler/construction")])

    def test_external_manifest_selector_rejects_escape_and_symlink_alias(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("../outside.json", "/native/profile.json", "native/a/../b.json", "native/x.py", "native//a.json"):
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "named native manifest"):
                    external.selected_manifest_path(root, name)
            target = put(root / "native/target.json", b"{}")
            (root / "native/alias.json").symlink_to(target)
            with self.assertRaisesRegex(ValueError, "alias differs"):
                external.selected_manifest_path(root, "native/alias.json")


class NativePackingBoundaryControls(unittest.TestCase):
    def test_complete_original_packer_and_every_guard_are_reversibly_retained(self):
        source, relation = packing.derive(ROOT)
        original = (ROOT / packing.ORIGINAL).read_text()
        for row in reversed(relation["changes"]):
            self.assertEqual(source.count(row["after"]), row["count"])
            source = source.replace(row["after"], row["before"])
        self.assertEqual(source, original)
        self.assertTrue(relation["whole_original_source_inverse_exact"])
        self.assertFalse(relation["native_compilation_or_execution_granted_by_derivation"])

    def test_original_packer_guard_mutation_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = (ROOT / packing.ORIGINAL).read_bytes()
            put(root / packing.ORIGINAL, original.replace(b"code!=32", b"code!=31"))
            with self.assertRaisesRegex(ValueError, "complete packer source differs"):
                packing.derive(root)

    def test_current_pack_rejects_an_unadmitted_owner_before_native_execution(self):
        with self.assertRaisesRegex(ValueError, "admitted CurrentPublicCompiler"):
            packing.pack(ROOT, object(), {}, {}, {}, {}, [], None, ROOT,
                         create_images=[], body_images=[], authority_images=[], batch_images=[], extract_images=[])

    def test_fixed_linker_requires_the_exact_cold_source_entry(self):
        with tempfile.TemporaryDirectory() as temporary:
            owner = object.__new__(current.CurrentPublicCompiler)
            owner.hepta = Path(temporary)
            relative = "examples/hia_bootstrap/elf_static_linker.hepta"
            path = put(owner.hepta / relative, b"controlled linker source")
            for sources in ({}, {relative: pin(b"different linker source")}):
                owner._core = types.SimpleNamespace(sources=sources)
                with self.subTest(sources=sources), self.assertRaisesRegex(ValueError, "admitted compiler source"):
                    owner.compile_linker("actual-linker")
            owner._core = types.SimpleNamespace(sources={relative: pin(path.read_bytes())})
            with mock.patch.object(owner, "_compile_admitted") as compile_admitted:
                owner.compile_linker("actual-linker")
            compile_admitted.assert_called_once_with("actual-linker", path, path.read_bytes(), "standard")

    def test_generic_compile_still_rejects_arbitrary_external_sources(self):
        with tempfile.TemporaryDirectory() as temporary:
            owner = object.__new__(current.CurrentPublicCompiler)
            owner.runtime = Path(temporary) / "runtime"
            owner.runtime.mkdir()
            source = put(Path(temporary) / "unbound.hepta")
            with self.assertRaisesRegex(ValueError, "outside Runtime"):
                owner.compile("unbound", source)

    def test_retained_dependency_cannot_claim_the_current_compiler_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            put(root / retained.SELF)
            folder = root / "build"
            folder.mkdir()
            def substitute(command, **kwargs):
                output = Path(command[command.index("--output") + 1])
                row = {"schema": retained.SCHEMA, "status": "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS",
                    "runtime": str(root), "hepta": str(root), "build_root": str(folder),
                    "compiler_dependency": {"commit": "d5e29598a4834e65e283099c20b3cfb6cb69c0e2"}}
                put(output / "RETAINED_DEPENDENCIES.json", json.dumps(row).encode())
                return types.SimpleNamespace(returncode=0)
            with mock.patch.object(retained.subprocess, "run", side_effect=substitute) as run:
                with self.assertRaisesRegex(ValueError, "compiler ownership differs"):
                    retained.build_retained_dependencies(root, root, folder, folder)
            self.assertEqual(run.call_count, 1)


class RetainedCatalogConstructionControls(unittest.TestCase):
    """Exercise the isolated constructor with the real read-only output shape."""
    def prepare(self, temporary):
        from hia_native_build import ABI, BUFFER_PROFILES, HEPTA_COMMIT, HEPTA_TREE
        root = Path(temporary).resolve()
        runtime, hepta, build_root = (root / name for name in ("runtime", "hepta", "build"))
        for path in (runtime, hepta, build_root):
            path.mkdir()
        source = put(runtime / "native/runtime_mcp_catalog_ninth.hepta", b"test original catalog source")
        compiler = put(build_root / "bootstrap/B3.image.bin", b"test original compiler image")
        native = types.SimpleNamespace(identity={"commit": HEPTA_COMMIT, "tree": HEPTA_TREE},
            compiler_sha256=pin(compiler.read_bytes())["sha256"], bootstrap=mock.Mock(return_value=compiler),
            _recheck=mock.Mock())
        area = build_root / "modules" / retained.CATALOG_COMPILE_NAME

        def compile_member(name, selected_source, *, standalone, buffer_profile):
            self.assertEqual((name, selected_source, standalone, buffer_profile),
                (retained.CATALOG_COMPILE_NAME, source, None, "history.v1"))
            image = put(area / "module.image.bin", b"test freshly compiled catalog image")
            compiled = put(area / (name + ".hepta"), source.read_bytes())
            row = {"schema": "hepta.runtime.native-module.v1", "name": name,
                "abi": ABI, "target": "linux-x86_64", "qualification": "development_fixed_point",
                "compiler_commit": HEPTA_COMMIT, "compiler_sha256": native.compiler_sha256,
                "source": compiled.name, "source_sha256": pin(compiled.read_bytes())["sha256"],
                "image": image.name, "image_sha256": pin(image.read_bytes())["sha256"],
                "buffer_profile": buffer_profile, "standalone": None,
                **dict(zip(("input_capacity", "output_capacity", "workspace_capacity"),
                           BUFFER_PROFILES[buffer_profile], strict=True))}
            put(area / "build.json", json.dumps({"compiler_dependency": native.identity,
                "compile_receipt": {"source_test_fixture": True}, "whole_runtime_replaced": False}).encode())
            return put(area / "manifest.json", json.dumps(row).encode())

        native.compile = mock.Mock(side_effect=compile_member)
        return runtime, hepta, build_root, native, area, compiler

    def test_read_dependencies_without_catalog_trigger_a_real_member_construction(self):
        with tempfile.TemporaryDirectory() as temporary:
            runtime, hepta, build_root, native, area, compiler = self.prepare(temporary)
            folder = build_root / "retained"
            read_images = {name: put(build_root / (name + ".bin"), name.encode())
                           for name in ("read_ssh", "read_helpers")}
            binding = {"files": {retained.SELF: "bound source"}, "manifest_sha256": "source binding"}
            passed = []

            def catalog(root, build, output, retained_image):
                self.assertEqual((root, build, output, retained_image),
                                 (runtime, native, folder, area / "module.image.bin"))
                self.assertEqual(native.compile.call_count, 1)
                passed.append(retained_image.read_bytes())
                return put(output / "full-catalog/image.bin", b"test complete catalog"), {"test_fixture": True}

            with mock.patch.object(public, "source_check", return_value=binding), \
                    mock.patch.object(public, "NativeBuild", return_value=native), \
                    mock.patch.object(public, "build_prior_public_dependencies", return_value=(read_images, {})), \
                    mock.patch.object(public, "build_catalog_image", side_effect=catalog):
                result = retained.produce(runtime, hepta, build_root, folder, include_service_helper=False)
            self.assertEqual(set(result["images"]), {"read_ssh", "read_helpers", "catalog"})
            self.assertEqual(passed, [b"test freshly compiled catalog image"])
            self.assertEqual(result["catalog_input"], retained.checked_catalog_input(
                runtime, build_root, native.identity, pin(compiler.read_bytes())))
            self.assertEqual(result["catalog_input"]["fresh_compile_count"], 1)
            native._recheck.assert_called_once_with()

    def test_catalog_reader_rejects_a_current_compiler_or_changed_capacities(self):
        with tempfile.TemporaryDirectory() as temporary:
            runtime, _, build_root, native, _, compiler = self.prepare(temporary)
            manifest = native.compile(retained.CATALOG_COMPILE_NAME,
                runtime / "native/runtime_mcp_catalog_ninth.hepta", standalone=None, buffer_profile="history.v1")
            original = manifest.read_bytes()
            for key, value in (("compiler_commit", "d5e29598a4834e65e283099c20b3cfb6cb69c0e2"),
                               ("input_capacity", 8 << 20)):
                changed = json.loads(original)
                changed[key] = value
                manifest.write_text(json.dumps(changed))
                with self.subTest(key=key), self.assertRaises(ValueError):
                    retained.checked_catalog_input(runtime, build_root, native.identity, pin(compiler.read_bytes()))
                manifest.write_bytes(original)

    def test_catalog_reader_rechecks_the_complete_image_and_compile_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            runtime, _, build_root, native, area, compiler = self.prepare(temporary)
            native.compile(retained.CATALOG_COMPILE_NAME,
                runtime / "native/runtime_mcp_catalog_ninth.hepta", standalone=None, buffer_profile="history.v1")
            for path, changed in ((area / "module.image.bin", b"changed native image"),
                    (area / "build.json", json.dumps({"compiler_dependency": {"commit": "another owner"},
                        "compile_receipt": {"source_test_fixture": True}, "whole_runtime_replaced": False}).encode())):
                original = path.read_bytes()
                path.write_bytes(changed)
                with self.subTest(path=path.name), self.assertRaises(ValueError):
                    retained.checked_catalog_input(runtime, build_root, native.identity, pin(compiler.read_bytes()))
                path.write_bytes(original)


if __name__ == "__main__":
    unittest.main()
