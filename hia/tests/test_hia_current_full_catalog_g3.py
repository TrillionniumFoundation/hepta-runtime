# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Catalog custody controls. All producer observations here are synthetic."""
import ast
import copy
import gzip
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]
import public_current_full_catalog_g3 as catalog
import public_current_full_catalog_controls_g3 as controls
import public_current_full_catalog_qualify_g3 as qualification
import public_current_member_compiler as current
import public_full_catalog_build as original
import test_hia_current_paired_audit as paired_controls


class CurrentCatalogControls(unittest.TestCase):
    def fixture(self):
        f = paired_controls.PairedCustodyControls()
        f.setUp()
        self.addCleanup(f.doCleanups)
        owner = f.owner
        owner.runtime = f.root / "runtime"
        owner.hepta = f.hepta
        owner.runtime_tuple = {"commit": "a" * 40, "tree": "b" * 40}
        names = {*catalog.CURRENT_INPUTS, *original.source_paths(ROOT)}
        owner.binding = {"sources": {}}
        for name in sorted(names):
            raw = (ROOT / name).read_bytes()
            f.put(owner.runtime / name, raw)
            owner.binding["sources"][name] = current.pin(raw)
        owner.binding_raw = current.encode(owner.binding)
        f.put(owner.runtime / current.BINDING, owner.binding_raw)
        f.output = f.root / "catalog"
        f.output.mkdir()
        owner.area = f.output / "build"
        owner.area.mkdir()
        f.construction = owner.area
        f.inner_custody = f.add_slot(f.outer_custody, owner.area)
        f.update_inner()
        descriptor = f.service["compiler_custody"]
        owner._core.descriptor = copy.deepcopy(descriptor)
        owner.bootstrap = mock.Mock(return_value=descriptor)
        owner.identity = f.service["compiler_dependency"]
        owner._core.authority = f.inner_custody
        owner._core.cold = f.cold
        owner._core._recheck = mock.Mock()
        owner._core.bootstrap = owner.bootstrap
        owner._core.root = owner.area / "modules-build"
        owner.public_root = owner.area / "public-members"
        owner.manifests = {}
        module_name = "synthetic_catalog_owner_" + f.root.name.replace("-", "_")
        self.addCleanup(sys.modules.pop, module_name, None)
        f.catalog = current.source_module(module_name, owner.runtime / catalog.SELF,
                                          (owner.runtime / catalog.SELF).read_bytes())
        f.captured = f.catalog.capture(owner)
        _, f.relation = f.catalog.derive(f.captured[catalog.ORIGINAL])
        f.gate_value = f.gate()
        members = {}
        for name, source_name, profile in catalog.MEMBERS:
            label = "full-catalog-" + name
            source = f.captured[source_name]
            image = ("synthetic image " + name).encode()
            folder = owner._core.root / label
            native = f.cold_fixture(f.gate_value, folder, image, source)
            projected = current.project_manifest(native, profile)
            target = owner.public_root / label
            path = f.put(target / "current-public.manifest.json", current.encode(projected))
            f.put(target / projected["source"], source)
            f.put(target / projected["image"], image)
            record = {"schema": "hepta.runtime.current-public-member.v2", "name": label,
                "runtime_source": owner.runtime_tuple, "compiler_dependency": owner.identity,
                "original_native_manifest": f.record(folder / "manifest.json"), "public_manifest": f.record(path),
                "original_build_receipt": current.pin((folder / "build.json").read_bytes()),
                "original_build_receipt_path": str(folder / "build.json"),
                "source": current.pin(source), "image": current.pin(image), "buffer_profile": profile,
                "all_seven_original_profiles_preserved": True,
                "complete_original_compilation_manifest_inverse_exact": True,
                "native_compilation_executed": True, "native_behavior_executed": False,
                "public_behavior_qualified": False, "whole_public_graph_current": False,
                "complete_original_producer_directory_preserved": True,
                "producer_admission": current.admit_current_manifest(native, descriptor, f.source, f.sources)}
            f.put(target / "CURRENT_PUBLIC_MEMBER.json", current.encode(record))
            owner.manifests[str(path)] = record
            members[name] = {"source_path": source_name, "source": current.pin(source), "profile": profile,
                "manifest": path.relative_to(f.output).as_posix(), "manifest_pin": current.pin(path.read_bytes()),
                "image": (target / projected["image"]).relative_to(f.output).as_posix(), "image_pin": current.pin(image)}
        packed = bytearray(4096)
        offsets, patches = {}, []
        for index, name in enumerate(catalog.RUNTIME_IMAGES):
            image = (f.output / members[name]["image"]).read_bytes()
            at = 512 + index * 64
            offsets[name] = at
            packed[at:at + len(image)] = image
            patch = 300 + index * 8
            packed[patch - 1] = 0xe9
            struct.pack_into("<i", packed, patch, at - patch - 4)
            patches.append([2, patch, index])
        work = f.output / "capability"
        for name in ("combined.S", "bridge.o", "declarations.bin", "link.input.bin", "link.output.bin",
                     "link.workspace.bin", "prefix.elf", "pack.input.bin", "pack.workspace.bin"):
            f.put(work / name, ("synthetic artifact " + name).encode())
        f.put(work / "pack.output.bin", b"HIAIMR02" + struct.pack("<3Q", 0, len(packed), 0) + packed)
        f.put(work / "full-catalog.elf", bytes(packed))
        f.put(work / "full-catalog.image.bin", bytes(packed[256:]))
        f.built = {"schema": "hepta.runtime.full-catalog-capability-build.v2", "status": "PASS",
            "compiler": owner.identity, **f.catalog.compiler_fields(owner), "members": members,
            "runtime_images": catalog.RUNTIME_IMAGES, "runtime_hia_images": 5, "declaration": {"tools": 136},
            "public_dispatch_qualified": False, "whole_runtime_replaced": False, "precomputed_result_wire_used": False,
            "source_files": {catalog.ORIGINAL: current.pin(f.captured[catalog.ORIGINAL])},
            "artifacts": {p.name: current.pin(p.read_bytes()) for p in work.iterdir() if p.name not in
                          ("full-catalog.elf", "full-catalog.image.bin")},
            "container": {"path": "capability/full-catalog.elf", **current.pin(bytes(packed))},
            "flat_image": {"path": "capability/full-catalog.image.bin", **current.pin(bytes(packed[256:])),
                           "entry_offset": 0, "container_offset": 256},
            "pack_return": 32, "image_offsets": offsets, "patches": patches}
        f.put(f.output / "BUILD.json", current.encode(f.built))
        return f

    def admit(self, fixture):
        return fixture.catalog.admit(fixture.owner, fixture.output, fixture.captured, fixture.relation, fixture.built)

    def test_original_construction_and_all_six_test_functions_are_preserved(self):
        derived, proof = catalog.derive((ROOT / catalog.ORIGINAL).read_bytes())
        self.assertTrue(proof["whole_original_source_inverse_exact"])
        self.assertTrue(proof["all_nonidentity_require_nodes_exact"])
        compile(derived, "catalog-construction-control", "exec")
        for name in (controls.LOADER, controls.TESTS):
            derived, proof = controls.derive(name, (ROOT / name).read_bytes())
            self.assertTrue(proof["whole_original_source_inverse_exact"])
            compile(derived, "catalog-control", "exec")
        names = [node.name for node in ast.walk(ast.parse((ROOT / controls.TESTS).read_bytes()))
                 if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
        self.assertEqual(len(names), 6)

    def test_whole_original_source_mutation_is_refused(self):
        for name in (catalog.ORIGINAL, controls.LOADER, controls.TESTS):
            raw = (ROOT / name).read_bytes()
            raw = raw[:-1] + b"X"
            with self.assertRaises(ValueError):
                catalog.derive(raw) if name == catalog.ORIGINAL else controls.derive(name, raw)

    def test_all_seven_original_producers_and_composite_are_read_back(self):
        f = self.fixture()
        with mock.patch("subprocess.Popen", side_effect=AssertionError("source controls must not execute targets")):
            record = self.admit(f).recheck()
        self.assertEqual(set(record["members"]), catalog.NAMES)
        self.assertEqual(record["complete_declaration_input_count"], 136)
        self.assertFalse(record["new_137_tool_catalog_qualified"])
        self.assertFalse(record["public_behavior_qualified"])
        for row in record["members"].values():
            producer = row["producer"]["complete_cold_producer"]
            self.assertEqual(producer["schema"], "hepta.runtime.paired-original-b3-readback.v1")
            self.assertEqual(producer["new_native_calls"], 0)

    def test_readback_requires_every_original_source_input(self):
        f = self.fixture()
        f.captured.pop(catalog.AUTHOR_SUPPORT)
        with self.assertRaisesRegex(ValueError, "complete original source domain"):
            self.admit(f)

    def test_missing_member_and_wrong_capacity_profile_refuse(self):
        for operation in ("missing", "profile"):
            with self.subTest(operation=operation):
                f = self.fixture()
                if operation == "missing":
                    f.owner.manifests.pop(next(iter(f.owner.manifests)))
                else:
                    f.built["members"]["owner"]["profile"] = "standard"
                    f.put(f.output / "BUILD.json", current.encode(f.built))
                with self.assertRaises(ValueError):
                    self.admit(f)

    def test_changed_original_raw_compiler_output_is_refused(self):
        f = self.fixture()
        path = f.owner._core.root / "full-catalog-owner/module.output.bin"
        raw = path.read_bytes()
        path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, "B3 child output"):
            self.admit(f)

    def test_original_build_receipt_cannot_be_replaced_by_projection_receipt(self):
        f = self.fixture()
        path = f.owner._core.root / "full-catalog-owner/build.json"
        raw = path.read_bytes()
        path.write_bytes(raw.replace(b'"target_executed": false', b'"target_executed": true'))
        f.put(f.owner.public_root / "full-catalog-owner/build.json", raw)
        with self.assertRaisesRegex(ValueError, "original native compile receipt"):
            self.admit(f)

    def test_terminal_new_file_and_same_size_raw_mutations_refuse(self):
        for operation in ("new-file", "raw"):
            with self.subTest(operation=operation):
                f = self.fixture()
                held = self.admit(f)
                path = f.output / "capability" / ("unexpected" if operation == "new-file" else "link.workspace.bin")
                raw = b"new" if operation == "new-file" else path.read_bytes()
                path.write_bytes(raw if operation == "new-file" else bytes([raw[0] ^ 1]) + raw[1:])
                with self.assertRaises(ValueError):
                    held.recheck()

    def test_foreign_or_legacy_owner_refuses_before_execution(self):
        f = self.fixture()
        with self.assertRaises(ValueError):
            f.catalog.admit_compiler(types.SimpleNamespace(_v2=True), f.owner.runtime, f.owner.hepta)
        f.owner._v2 = False
        with self.assertRaises(ValueError):
            f.catalog.admit_compiler(f.owner, f.owner.runtime, f.owner.hepta)

    def test_cached_constructor_cannot_replace_bound_control_owner(self):
        f = self.fixture()
        bad = types.SimpleNamespace(loaders=lambda *args: self.fail("cached module was executed"))
        with mock.patch.dict(sys.modules, {"public_current_full_catalog_controls_g3": bad}):
            module = f.catalog.captured_module(f.owner, catalog.CONTROLS, f.captured[catalog.CONTROLS])
        self.assertEqual(module.catalog.SOURCE_BYTES, f.catalog.SOURCE_BYTES)
        self.assertIs(module.catalog.CatalogAdmission, f.catalog.CatalogAdmission)
        self.assertIsNot(module, bad)

    def admitted_loader(self):
        f = self.fixture()
        held = self.admit(f)
        name = "synthetic_catalog_native_loader_" + f.root.name.replace("-", "_")
        self.addCleanup(sys.modules.pop, name, None)
        path = f.owner.runtime / "scripts/hia_native_loader.py"
        f.owner._loader = current.source_module(name, path, path.read_bytes())
        adapter = f.catalog.captured_module(f.owner, catalog.CONTROLS, f.captured[catalog.CONTROLS])
        composite, member, proof = adapter.loaders(held)
        self.assertTrue(proof["all_nonidentity_loader_guards_exact"])
        return f, held, composite, member

    def test_original_loader_maps_and_closes_without_entering_native_code(self):
        f, held, composite, _ = self.admitted_loader()
        with mock.patch.object(f.owner._loader.NativeModule, "invoke_raw",
                               side_effect=AssertionError("source control entered HIA")):
            with composite(f.output, build_sha256=current.pin(held.build_raw)["sha256"]) as module:
                self.assertIsNotNone(module._address)
                self.assertIsNotNone(module._entry)
                self.assertEqual(module.metadata["workspace_capacity"], 256 << 20)
            self.assertIsNone(module._address)
            self.assertIsNone(module._entry)

    def test_changed_build_refuses_before_mapping(self):
        f, held, composite, _ = self.admitted_loader()
        f.put(f.output / "new-unadmitted-output", b"changed")
        with mock.patch("os.memfd_create", side_effect=AssertionError("mapping occurred after source change")):
            with self.assertRaises(ValueError):
                composite(f.output, build_sha256=current.pin(held.build_raw)["sha256"])

    def test_original_loader_closes_actual_mapping_on_post_admission_failure(self):
        f, held, composite, _ = self.admitted_loader()
        record = held.recheck()
        closed = []
        original_close = f.owner._loader.NativeModule.close

        def close(module):
            address = module._address
            original_close(module)
            closed.append((address, module._address, module._entry))

        with mock.patch.object(held, "recheck", side_effect=(record, ValueError("changed after actual mapping"))) as check:
            with mock.patch.object(f.owner._loader.NativeModule, "close", new=close):
                with self.assertRaisesRegex(ValueError, "changed after actual mapping"):
                    composite(f.output, build_sha256=current.pin(held.build_raw)["sha256"])
        self.assertEqual(check.call_count, 2)
        self.assertEqual(len(closed), 1)
        self.assertIsNotNone(closed[0][0])
        self.assertEqual(closed[0][1:], (None, None))

    def test_outer_deadline_records_timeout_without_a_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            args = types.SimpleNamespace(source=ROOT, output=Path(temporary).resolve() / "build",
                hepta=ROOT, cold=ROOT / "absent-cold", compiler_profile="native/control.json",
                g3_baseline=ROOT, g3_generations=ROOT, expected_runtime_commit="a" * 40,
                expected_runtime_tree="b" * 40, expected_hepta_commit="c" * 40, expected_hepta_tree="d" * 40)
            import subprocess
            with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("source-control", 180)) as run:
                with self.assertRaisesRegex(ValueError, "180-second"):
                    catalog.bounded_construct(args)
            self.assertEqual(run.call_args.kwargs["timeout"], 180)
            report = json.loads((args.output.parent / "build.current-build.process.json").read_bytes())
            self.assertEqual(report["status"], "TIMEOUT")
            self.assertIsNone(report["exit_code"])
            self.assertFalse((args.output.parent / "build.current-construction.json").exists())


class CompleteRawBufferControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-catalog-raw-controls-")
        self.addCleanup(temporary.cleanup)
        self.output = Path(temporary.name).resolve()
        self.document = {"details": {"raw_declarations": 136, "old_comparisons": 187,
            "malformed_queries": 19, "capacity_controls": 12, "owner_controls": 12,
            "rows": [{"flags": flags, "modern": modern} for flags in (0, *range(1, 16, 2))
                     for modern in (0, 1)], "calls": []}}
        self.raw_bytes = 0
        for number in range(492):
            row = {"number": number, "label": "synthetic", "code": 32, "buffers": {}}
            for kind in ("input", "output", "workspace"):
                raw = f"synthetic only {number} {kind}".encode()
                encoded = gzip.compress(raw, mtime=0)
                name = f"{number:03d}-synthetic.{kind}.gz"
                (self.output / name).write_bytes(encoded)
                row["buffers"][kind] = {"path": name, **current.pin(raw), "compressed": current.pin(encoded)}
                self.raw_bytes += len(raw)
            self.document["details"]["calls"].append(row)
        (self.output / "result.json").write_bytes(current.encode(self.document))

    def row(self):
        return self.document["details"]["calls"][0]["buffers"]["workspace"]

    def validate(self):
        return controls.validate_raw(self.output, self.document)

    def test_all_492_three_buffer_records_are_physically_reopened(self):
        result = self.validate()
        self.assertEqual((result["calls"], result["buffers"], result["raw_bytes"]), (492, 1476, self.raw_bytes))
        self.assertEqual(result["new_native_calls"], 0)

    def test_same_length_compressed_mutation_is_refused(self):
        row = self.row()
        path = self.output / row["path"]
        raw = path.read_bytes()
        path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, "compressed buffer identity"):
            self.validate()

    def test_matching_compressed_pin_cannot_replace_original_raw_pin(self):
        row = self.row()
        raw = gzip.compress(b"changed original buffer", mtime=0)
        (self.output / row["path"]).write_bytes(raw)
        row["compressed"] = current.pin(raw)
        with self.assertRaisesRegex(ValueError, "complete uncompressed buffer"):
            self.validate()

    def test_extra_uncompressed_bytes_are_not_hidden_by_declared_size(self):
        row = self.row()
        path = self.output / row["path"]
        raw = gzip.decompress(path.read_bytes()) + b"extra"
        encoded = gzip.compress(raw, mtime=0)
        path.write_bytes(encoded)
        row["compressed"] = current.pin(encoded)
        with self.assertRaisesRegex(ValueError, "complete uncompressed buffer"):
            self.validate()


    def test_complete_case_domain_and_three_buffers_are_required(self):
        cases = (lambda: self.document["details"]["calls"].pop(),
                 lambda: self.document["details"]["calls"][0]["buffers"].pop("input"),
                 lambda: self.document["details"]["rows"].pop(),
                 lambda: self.document["details"].update(raw_declarations=137))
        original = copy.deepcopy(self.document)
        for change in cases:
            self.document = copy.deepcopy(original)
            change()
            with self.assertRaises(ValueError):
                self.validate()

    def test_unlisted_file_is_refused(self):
        (self.output / "unlisted").write_bytes(b"not in original result")
        with self.assertRaisesRegex(ValueError, "file domain"):
            self.validate()

    def test_missing_raw_file_is_refused(self):
        (self.output / self.row()["path"]).unlink()
        with self.assertRaises(FileNotFoundError):
            self.validate()

    def test_noncanonical_path_and_unbounded_size_refuse_before_read(self):
        original = copy.deepcopy(self.document)
        for update in ({"path": "../workspace.gz"}, {"bytes": (128 << 20) + 1},
                       {"compressed": {"bytes": (128 << 20) + 1, "sha256": "0" * 64}}):
            self.document = copy.deepcopy(original)
            self.row().update(update)
            with self.assertRaisesRegex(ValueError, "path or bounded extent"):
                self.validate()


class QualificationSupervisorControls(unittest.TestCase):
    def pipe(self, content):
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        if content:
            os.write(write_fd, content)
        os.close(write_fd)
        return read_fd

    def test_exact_construction_marker_is_admitted_within_180_seconds(self):
        descriptor = self.pipe(qualification.READY)
        with mock.patch.object(qualification.time, "monotonic", side_effect=(10, 20)):
            self.assertEqual(qualification.construction_progress(descriptor, 0), 20)
        self.assertEqual(qualification.BUILD_SECONDS, 180)

    def test_early_eof_and_malformed_markers_refuse(self):
        for raw in (b"", b"unrelated success\n", qualification.READY + b"extra"):
            with self.subTest(raw=raw):
                descriptor = self.pipe(raw)
                with self.assertRaises(ValueError):
                    qualification.construction_progress(descriptor, qualification.time.monotonic())

    def test_late_complete_marker_is_refused(self):
        descriptor = self.pipe(qualification.READY)
        with mock.patch.object(qualification.time, "monotonic", side_effect=(179, 181)):
            with self.assertRaisesRegex(ValueError, "after the original deadline"):
                qualification.construction_progress(descriptor, 0)

    def test_missing_progress_uses_remaining_original_deadline(self):
        descriptor = self.pipe(b"")
        with mock.patch.object(qualification.time, "monotonic", return_value=40):
            with mock.patch.object(qualification.select, "select", return_value=([], [], [])) as select_call:
                with self.assertRaisesRegex(TimeoutError, "original 180-second"):
                    qualification.construction_progress(descriptor, 0)
        self.assertEqual(select_call.call_args.args[-1], 140)

    def test_expired_deadline_never_waits_again(self):
        descriptor = self.pipe(qualification.READY)
        with mock.patch.object(qualification.time, "monotonic", return_value=181):
            with mock.patch.object(qualification.select, "select") as select_call:
                with self.assertRaises(TimeoutError):
                    qualification.construction_progress(descriptor, 0)
        select_call.assert_not_called()

    def test_cleanup_never_signals_a_reaped_pid(self):
        child = types.SimpleNamespace(returncode=1, pid=987654321)
        with mock.patch.object(qualification.os, "killpg") as kill:
            result = qualification.stop_owned_group(child)
        kill.assert_not_called()
        self.assertFalse(result["owned_process_group_kill_sent"])
        self.assertFalse(result["escaped_descendant_absence_qualified"])


if __name__ == "__main__":
    unittest.main()
