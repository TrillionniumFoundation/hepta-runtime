# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Physical v2 admission controls. No compiler or HIA target is executed.

Synthetic admitted-context fixtures test refusals and immutable projections;
they grant no cold, G3, packer or public behavior qualification.
"""
from __future__ import annotations
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "current_public_g3_controls", ROOT / "scripts/public_current_member_compiler.py")
current = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(current)


class CurrentPublicG3Controls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-public-g3-control-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.source_identity = {"commit": "1" * 40, "tree": "2" * 40}
        self.source_manifest = {"tools/compiler.py": {"bytes": 4, "sha256": "a" * 64}}
        self.custody_path = self.root / "custody.json"
        self.custody_path.write_bytes(current.encode({
            "schema": "hepta.runtime.current-service-compiler-custody.v2",
            "mode": current.CURRENT_MODE, "source_identity": self.source_identity,
            "source_manifest": self.source_manifest}))
        self.descriptor = {"schema": "hepta.runtime.current-service-compiler-bootstrap.v2",
            "record": str(self.custody_path), "pin": current.pin(self.custody_path.read_bytes())}
        self.producer = self.root / "producers" / "sample"
        self.producer.mkdir(parents=True)
        self.source_path = self.root / "input.hepta"
        self.source_raw = b"complete controlled source bytes\n"
        self.source_path.write_bytes(self.source_raw)
        (self.producer / "sample.hepta").write_bytes(self.source_raw)
        (self.producer / "module.image.bin").write_bytes(b"\xc3")
        records = {}
        for name in ("compilation", "projection", "bridge"):
            path = self.producer / (name + ".json")
            path.write_bytes(current.encode({"synthetic_source_control": name}))
            records[name] = {"path": str(path), **current.pin(path.read_bytes())}
        self.manifest = {
            "schema": "hepta.runtime.native-module.v2", "name": "sample",
            "abi": current.ABI, "target": "linux-x86_64",
            "compiler_commit": self.source_identity["commit"],
            "compiler_custody": self.descriptor,
            "compiler_custody_sha256": self.descriptor["pin"]["sha256"],
            "producer_path": "recursive-bool-g3", "producer_receipts": records,
            "source": "sample.hepta", "source_sha256": current.pin(self.source_raw)["sha256"],
            "image": "module.image.bin", "image_sha256": current.pin(b"\xc3")["sha256"],
            "entry_offset": 0, "buffer_profile": "history.v1", "standalone": None,
            "qualification": current.CURRENT_QUALIFICATION,
            **dict(zip(current.CAPACITIES, current.BUFFER_PROFILES["history.v1"])),
        }

    def admit(self, value=None, descriptor=None, manifest=None):
        return current.admit_current_manifest(
            self.manifest if value is None else value,
            self.descriptor if descriptor is None else descriptor, self.source_identity,
            self.source_manifest if manifest is None else manifest)

    def owner(self):
        path = self.producer / "manifest.json"
        path.write_bytes(current.encode(self.manifest))
        (self.producer / "build.json").write_bytes(current.encode({"source_control": True}))
        captures = {p.name: p.read_bytes() for p in self.producer.iterdir()}
        def recheck():
            if {p.name: p.read_bytes() for p in self.producer.iterdir()} != captures:
                raise ValueError("complete original producer directory changed")
        owner = current.CurrentPublicCompiler.__new__(current.CurrentPublicCompiler)
        owner._v2 = True
        owner.expected_hepta = dict(self.source_identity)
        owner.identity = dict(self.source_identity)
        owner.runtime_tuple = {"commit": "3" * 40, "tree": "4" * 40}
        owner.area = self.root / "public"
        owner.public_root = owner.area / "public-members"
        owner.public_root.mkdir(parents=True)
        owner.manifests = {}
        owner._core = types.SimpleNamespace(
            _recheck=recheck, bootstrap=lambda: copy.deepcopy(self.descriptor),
            sources=self.source_manifest, root=self.producer.parent,
            compile=mock.Mock(return_value=path))
        owner._recheck = recheck
        return owner, captures

    def test_all_seven_capacity_projections_keep_full_v2_provenance(self):
        original = copy.deepcopy(self.manifest)
        for profile, capacities in current.BUFFER_PROFILES.items():
            with self.subTest(profile=profile):
                result = current.project_manifest(original, profile)
                self.assertEqual(tuple(result[k] for k in current.CAPACITIES), capacities)
                result["buffer_profile"] = "history.v1"
                result.update(zip(current.CAPACITIES, current.BUFFER_PROFILES["history.v1"]))
                self.assertEqual(result, original)
        self.assertEqual(original, self.manifest)
        self.assertNotIn("compiler_sha256", original)

    def test_original_v1_keeps_its_single_compiler_identity(self):
        original = copy.deepcopy(self.manifest)
        for key in ("compiler_custody", "compiler_custody_sha256", "producer_path",
                    "producer_receipts", "entry_offset"):
            del original[key]
        original.update(schema="hepta.runtime.native-module.v1",
            qualification="original_native_cold_admission", compiler_sha256="5" * 64)
        for profile in current.BUFFER_PROFILES:
            result = current.project_manifest(original, profile)
            self.assertEqual(result["compiler_sha256"], "5" * 64)
            self.assertEqual(result["schema"], "hepta.runtime.native-module.v1")

    def test_entry_and_single_digest_substitutions_are_refused(self):
        for edits in ({"entry_offset": True}, {"entry_offset": 1},
                      {"compiler_sha256": "5" * 64}, {"standalone": "process"}):
            with self.subTest(edits=edits):
                changed = dict(self.manifest, **edits)
                with self.assertRaises(ValueError): self.admit(changed)
                with self.assertRaises(ValueError): current.project_manifest(changed, "standard")

    def test_full_source_manifest_is_bound_even_when_commit_matches(self):
        self.admit()
        with self.assertRaisesRegex(ValueError, "same-source"):
            self.admit(manifest={"tools/compiler.py": {"bytes": 4, "sha256": "b" * 64}})
        with self.assertRaisesRegex(ValueError, "descriptor"):
            self.admit(dict(self.manifest, compiler_commit="6" * 40))

    def test_custody_and_each_producer_record_are_actually_read(self):
        self.admit()
        paths = [self.custody_path, *(Path(row["path"])
                  for row in self.manifest["producer_receipts"].values())]
        for path in paths:
            original = path.read_bytes()
            with self.subTest(path=path.name):
                path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                with self.assertRaisesRegex(ValueError, "record bytes changed"): self.admit()
                path.write_bytes(original)
        self.admit()

    def test_duplicate_custody_json_is_refused_after_valid_hash(self):
        raw = self.custody_path.read_bytes()
        self.custody_path.write_bytes(b'{"mode":"duplicate",' + raw[1:])
        descriptor = dict(self.descriptor, pin=current.pin(self.custody_path.read_bytes()))
        changed = dict(self.manifest, compiler_custody=descriptor,
                       compiler_custody_sha256=descriptor["pin"]["sha256"])
        with self.assertRaisesRegex(ValueError, "duplicate JSON"): self.admit(changed, descriptor)

    def test_only_the_declared_producer_record_domain_is_admitted(self):
        self.admit()
        cold = dict(self.manifest, producer_path="cold-b3",
                    producer_receipts={"compilation": self.manifest["producer_receipts"]["compilation"]})
        self.assertEqual(self.admit(cold)["producer_path"], "cold-b3")
        for changed in (dict(cold, producer_path="recursive-bool-g3"),
                        dict(self.manifest, producer_path="cold-b3"),
                        dict(self.manifest, producer_path="fallback")):
            with self.assertRaisesRegex(ValueError, "record domain"): self.admit(changed)

    def test_symlink_hardlink_and_inexact_pin_cannot_supply_a_receipt(self):
        original = self.manifest["producer_receipts"]["compilation"]
        for name, kind in (("symlink.json", "symlink"), ("hardlink.json", "hardlink")):
            alias = self.root / name
            getattr(alias, kind + "_to")(Path(original["path"]))
            try:
                with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "canonical ordinary"):
                    current.read_pinned_record(dict(original, path=str(alias)))
            finally:
                alias.unlink()
        for edits in ({"bytes": True}, {"bytes": 0}, {"path": "relative.json"}):
            with self.subTest(edits=edits), self.assertRaises(ValueError):
                current.read_pinned_record(dict(original, **edits))

    def test_loader_transition_recovers_the_complete_original_program(self):
        raw = (ROOT / current.LEGACY_LOADER).read_bytes()
        derived, proof = current.rebase_current_loader(raw, self.source_identity["commit"])
        inverse = derived.decode()
        for before, after in reversed(proof["changes"]):
            self.assertEqual(inverse.count(after), 1)
            inverse = inverse.replace(after, before, 1)
        inverse = inverse.replace('COMPILER_COMMIT = "' + self.source_identity["commit"] + '"',
                                  'COMPILER_COMMIT = "' + current.LEGACY_COMMIT + '"', 1)
        self.assertEqual(inverse.encode(), raw)
        self.assertTrue(proof["all_original_capacity_source_image_sealing_and_guard_checks_retained"])
        self.assertNotIn("compiler_sha256", derived.decode())

    def test_native_loader_checks_custody_before_creating_an_executable_mapping(self):
        derived, _ = current.rebase_current_loader(
            (ROOT / current.LEGACY_LOADER).read_bytes(), self.source_identity["commit"])
        loader = types.ModuleType("source_control_derived_loader")
        exec(compile(derived, "source-control-loader", "exec", dont_inherit=True), loader.__dict__)
        path = self.producer / "current-public.manifest.json"
        path.write_bytes(current.encode(self.manifest))
        class ExpectedRefusal(Exception):
            pass
        refusal = mock.Mock(side_effect=ExpectedRefusal)
        loader._admit_current_custody = refusal
        with mock.patch.object(loader.platform, "system", return_value="Linux"), \
                mock.patch.object(loader.platform, "machine", return_value="x86_64"), \
                mock.patch.object(loader.os, "memfd_create") as create:
            with self.assertRaises(ExpectedRefusal):
                loader.NativeModule(path, manifest_sha256=current.pin(path.read_bytes())["sha256"])
            create.assert_not_called()
        refusal.assert_called_once()
        self.assertEqual(refusal.call_args.args, (path, path.read_bytes(), self.manifest))

    def test_projection_does_not_amend_the_immutable_producer_directory(self):
        owner, original = self.owner()
        path = owner._compile_admitted("sample", self.source_path, self.source_raw, "standard")
        self.assertEqual({p.name: p.read_bytes() for p in self.producer.iterdir()}, original)
        self.assertEqual(path.parent.parent, owner.public_root)
        self.assertNotEqual(path.parent, self.producer)
        metadata = owner.admit_member(path)
        owner._admit_current_loader(path, path.read_bytes(), metadata)
        self.assertEqual(metadata["compiler_custody"], self.descriptor)
        owner._core.compile.assert_called_once_with(
            "sample", self.source_path, standalone=None, buffer_profile="history.v1", _public_b3_source=True)

    def test_mutated_projection_record_is_refused_before_mapping(self):
        owner, _ = self.owner()
        path = owner._compile_admitted("sample", self.source_path, self.source_raw, "standard")
        record = path.parent / "CURRENT_PUBLIC_MEMBER.json"
        changed = json.loads(record.read_bytes())
        changed["producer_admission"]["producer_path"] = "cold-b3"
        record.write_bytes(current.encode(changed))
        with self.assertRaisesRegex(ValueError, "immutable projection"):
            owner._admit_current_loader(path, path.read_bytes(), json.loads(path.read_bytes()))

    def test_producer_drift_is_refused_even_when_public_copies_are_unchanged(self):
        owner, _ = self.owner()
        path = owner._compile_admitted("sample", self.source_path, self.source_raw, "standard")
        (self.producer / "bridge.json").write_bytes(b"changed producer\n")
        with self.assertRaisesRegex(ValueError, "original producer directory changed"):
            owner._admit_current_loader(path, path.read_bytes(), json.loads(path.read_bytes()))

    def test_unproduced_manifest_and_single_seed_identity_are_not_public_authority(self):
        owner, _ = self.owner()
        with self.assertRaisesRegex(ValueError, "not produced"):
            owner._admit_registered(self.root / "foreign.json", b"{}")
        with self.assertRaisesRegex(ValueError, "bootstrap descriptor"):
            _ = owner.compiler
        with self.assertRaisesRegex(ValueError, "one image SHA256"):
            _ = owner.compiler_sha256


    def test_open_binds_admitted_bytes_even_if_the_path_changes(self):
        path = self.root / "manifest.json"
        original = b'{"original_admitted_bytes":true}\n'
        path.write_bytes(original)
        owner = current.CurrentPublicCompiler.__new__(current.CurrentPublicCompiler)
        owner._recheck = lambda: None
        def admit(actual, raw):
            self.assertEqual(raw, original)
            actual.write_bytes(b'{"unadmitted_replacement":true}\n')
        owner._admit_registered = admit
        owner._loader = types.SimpleNamespace(NativeModule=mock.Mock(return_value="captured"))
        self.assertEqual(owner.open_module(path), "captured")
        owner._loader.NativeModule.assert_called_once_with(
            path, manifest_sha256=current.pin(original)["sha256"])


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CurrentPublicG3Controls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun == 15
        and not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses else 1)
