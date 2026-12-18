# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Synthetic custody refusals; no HIA compiler or target is executed."""
from __future__ import annotations

import copy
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
import public_current_paired_audit as paired


class PairedCustodyControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-paired-custody-controls-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.construction = self.root / "service-construction"
        self.outer = self.root / "outer-construction"
        self.construction.mkdir(); self.outer.mkdir()
        self.source = {"commit": "1" * 40, "tree": "2" * 40}
        self.sources = {"tools/compiler.py": {"bytes": 4, "sha256": "3" * 64}}
        self.profile = {"schema": "hepta.runtime.public-hia-service-compiler.v2",
            "mode": current.CURRENT_MODE, "source_commit": self.source["commit"],
            "source_tree": self.source["tree"], "compiler": current.pin(b"controlled-B3")}
        self.profile_raw = current.encode(self.profile)
        self.profile_path = self.put(self.root / "profile.json", self.profile_raw)
        self.cold = self.put(self.root / "cold.json", b'{"synthetic_source_control":true}\n')
        self.packer_source = self.put(self.root / "slot_bridge.hepta", b"controlled source\n")
        self.packer_image = b"controlled-source-packer-ELF"
        self.packer_abi = {"callable_offset": 300, "returns": ["u32"]}
        self.capture = types.SimpleNamespace(recheck=mock.Mock())
        admission = types.SimpleNamespace(
            admit_consumer=mock.Mock(return_value=(self.packer_image, self.packer_abi, (self.capture,))),
            admit_bridge=mock.Mock(return_value=(b"controlled-actual-bridge", {}, (self.capture,))))
        self.owner = object.__new__(current.CurrentPublicCompiler)
        self.owner._v2 = True
        self.owner.expected_hepta = self.source
        self.owner.identity = self.source
        self.owner._recheck = mock.Mock()
        self.owner._core = types.SimpleNamespace(profile_raw=self.profile_raw,
            sources=self.sources, context=object(), admission=admission)
        self.helper = types.SimpleNamespace(require=current.require, identity=current.pin,
            unique=current.unique, read_regular=current.read)
        base = {"schema": "hepta.runtime.current-service-compiler-custody.v2",
            "mode": current.CURRENT_MODE, "source_identity": self.source,
            "source_manifest": self.sources, "profile": self.record(self.profile_path),
            "cold_compiler": {"report": current.pin(self.cold.read_bytes()),
                "image": {"sha256": self.profile["compiler"]["sha256"]}},
            "baseline": {"sha256": "4" * 64}, "generations": {"sha256": "5" * 64},
            "owners": {role: {"synthetic_source_control": role}
                for role in ("graph", "frontend", "object", "linker")},
            "adapters": {"synthetic_source_control": True}, "source_map": {"sha256": "6" * 64},
            "driver_source_map": {"sha256": "7" * 64},
            "original_owned_process_budgets": {"wall_seconds": 20, "cpu_seconds": 10, "cleanup_seconds": 3},
            "owner_memory_bytes": 256 << 20, "owner_stack_bytes": 8 << 20,
            "all_original_16_stages_160_calls_admitted": True,
            "whole_public_runtime_qualified": False, "production_activated": False}
        self.inner_custody = self.add_slot(base, self.construction)
        self.outer_custody = self.add_slot(base, self.outer)
        self.outer_descriptor = self.write_custody(self.outer, self.outer_custody)
        self.owner.bootstrap = mock.Mock(return_value=self.outer_descriptor)
        self.service = {}
        self.update_inner()

    def put(self, path, raw):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return path

    def record(self, path):
        return {"path": str(path), **current.pin(path.read_bytes())}

    def add_slot(self, base, folder):
        compilation = self.put(folder / "slot-packer/report.json", b'{"synthetic_source_control":true}\n')
        image = self.put(folder / "slot-packer/compiled.elf", self.packer_image)
        result = copy.deepcopy(base)
        result["slot_packer"] = {"source": self.record(self.packer_source),
            "compilation": self.record(compilation), "image": self.record(image),
            "slot_abi": self.packer_abi, "actual_complete_image": current.pin(self.packer_image),
            "native_compile_calls": 6}
        return result

    def write_custody(self, folder, value):
        path = self.put(folder / "COMPILER_CUSTODY.json", current.encode(value))
        return {"schema": "hepta.runtime.current-service-compiler-bootstrap.v2",
            "record": str(path), "pin": current.pin(path.read_bytes())}

    def update_inner(self):
        descriptor = self.write_custody(self.construction, self.inner_custody)
        self.service["compiler_custody"] = descriptor
        self.service["compiler_dependency"] = {**self.source, "admission": descriptor["pin"],
            "compiler_custody_sha256": descriptor["pin"]["sha256"], "mode": current.CURRENT_MODE}

    def gate(self):
        return paired.CompilerPair(self.owner, self.service, self.profile, self.profile_raw,
            self.construction, self.cold, self.helper)

    def inner_manifest(self, gate, producer="recursive-bool-g3"):
        names = ("compilation",) if producer == "cold-b3" else ("compilation", "projection", "bridge")
        records = {name: self.record(self.put(self.root / "inner-role" / (name + ".json"),
            current.encode({"synthetic_source_control": name}))) for name in names}
        return {"schema": "hepta.runtime.native-module.v2", "abi": current.ABI,
            "target": "linux-x86_64", "qualification": current.CURRENT_QUALIFICATION,
            "standalone": None, "entry_offset": 0,
            "compiler_custody": gate.descriptor, "compiler_custody_sha256": gate.descriptor["pin"]["sha256"],
            "compiler_commit": self.source["commit"], "producer_path": producer,
            "producer_receipts": records}

    def test_distinct_packers_use_same_original_chain_and_actual_admission(self):
        gate = self.gate()
        self.assertNotEqual(gate.descriptor, gate.outer_descriptor)
        self.owner._core.admission.admit_consumer.assert_called_once_with(
            self.owner._core.context, self.construction / "slot-packer",
            self.inner_custody["slot_packer"]["compilation"]["sha256"])
        self.assertEqual(self.inner_custody["original_owned_process_budgets"],
            {"wall_seconds": 20, "cpu_seconds": 10, "cleanup_seconds": 3})
        gate.recheck()

    def test_same_commit_with_changed_full_source_is_refused(self):
        self.inner_custody["source_manifest"]["tools/compiler.py"]["sha256"] = "f" * 64
        self.update_inner()
        with self.assertRaisesRegex(ValueError, "lineages differ"): self.gate()
        self.owner._core.admission.admit_consumer.assert_not_called()

    def test_every_cold_generation_owner_and_budget_field_is_compared(self):
        original = copy.deepcopy(self.inner_custody)
        for key in ("cold_compiler", "baseline", "generations", "owners", "adapters",
                    "source_map", "driver_source_map", "original_owned_process_budgets",
                    "owner_memory_bytes", "owner_stack_bytes", "all_original_16_stages_160_calls_admitted"):
            with self.subTest(field=key):
                self.inner_custody = copy.deepcopy(original)
                self.inner_custody[key] = {"changed": True}
                self.update_inner()
                with self.assertRaisesRegex(ValueError, "lineages differ"): self.gate()
        self.owner._core.admission.admit_consumer.assert_not_called()

    def test_single_seed_identity_cannot_replace_multiowner_custody(self):
        self.service["compiler"] = self.profile["compiler"]
        with self.assertRaisesRegex(ValueError, "profile or source"): self.gate()
        self.owner._core.admission.admit_consumer.assert_not_called()

    def test_physical_custody_hash_and_path_are_read(self):
        path = Path(self.service["compiler_custody"]["record"])
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "record bytes changed"): self.gate()
        self.update_inner()
        alias = self.root / "foreign-record.json"
        alias.write_bytes(path.read_bytes())
        self.service["compiler_custody"]["record"] = str(alias)
        with self.assertRaisesRegex(ValueError, "constructed service record"): self.gate()

    def test_actual_packer_image_and_full_receipt_cannot_be_substituted(self):
        self.owner._core.admission.admit_consumer.return_value = (b"wrong image", self.packer_abi, ())
        with self.assertRaisesRegex(ValueError, "actual source compilation"): self.gate()
        self.owner._core.admission.admit_consumer.side_effect = ValueError("original owner refused")
        with self.assertRaisesRegex(ValueError, "original owner refused"): self.gate()

    def test_full_g3_inner_bridge_is_readmitted_and_compared_to_image(self):
        gate = self.gate()
        manifest = self.inner_manifest(gate)
        gate.admit_inner(manifest, b"controlled-actual-bridge")
        self.owner._core.admission.admit_bridge.assert_called_once()
        with self.assertRaisesRegex(ValueError, "actual HIA bridge image"):
            gate.admit_inner(manifest, b"changed bridge")

    def test_missing_or_changed_producer_record_refuses_before_bridge(self):
        gate = self.gate()
        manifest = self.inner_manifest(gate)
        path = Path(manifest["producer_receipts"]["projection"]["path"])
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "record bytes changed"):
            gate.admit_inner(manifest, b"controlled-actual-bridge")
        self.owner._core.admission.admit_bridge.assert_not_called()
        del manifest["producer_receipts"]["projection"]
        with self.assertRaisesRegex(ValueError, "record domain"):
            gate.admit_inner(manifest, b"controlled-actual-bridge")

    def test_cold_route_retains_original_receipt_without_g3_fallback(self):
        gate = self.gate()
        manifest = self.inner_manifest(gate, "cold-b3")
        self.assertEqual(gate.admit_inner(manifest, b"controlled-cold-image")["producer_path"], "cold-b3")
        self.owner._core.admission.admit_bridge.assert_not_called()

    def test_end_recheck_retains_all_physical_records_and_native_captures(self):
        gate = self.gate()
        self.cold.write_bytes(self.cold.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "physical custody changed"): gate.recheck()
        self.capture.recheck.side_effect = ValueError("native mutable backing changed")
        with self.assertRaisesRegex(ValueError, "mutable backing changed"): gate.recheck()

    def full_fixture(self):
        gate = self.gate()
        runtime_source = {"commit": "8" * 40, "tree": "9" * 40}
        inner_rows, inner_pins, compiled_images = {}, {}, {}
        for role, route in (("audit", "recursive-bool-g3"), ("registry", "cold-b3")):
            folder = self.root / ("compiled-" + role)
            source = self.put(folder / "input.hepta", ("controlled-" + role + "-source\n").encode())
            raw_image = b"controlled-actual-bridge" if role == "audit" else b"controlled-registry-image"
            image = self.put(folder / "module.image.bin", raw_image)
            manifest = self.inner_manifest(gate, route)
            manifest.update(source=source.name, image=image.name,
                source_sha256=current.pin(source.read_bytes())["sha256"],
                image_sha256=current.pin(raw_image)["sha256"], buffer_profile="history.v1",
                **dict(zip(current.CAPACITIES, current.BUFFER_PROFILES["history.v1"])))
            path = self.put(folder / "manifest.json", current.encode(manifest))
            row = {"source": "controlled-" + role, "source_pin": current.pin(source.read_bytes()),
                "image": current.pin(raw_image), "manifest": str(path), "manifest_pin": current.pin(path.read_bytes()),
                **{key: manifest[key] for key in ("compiler_custody", "producer_path", "producer_receipts")}}
            self.service.setdefault("images", {})["bridge-" + role] = row
            inner_rows[role] = {**row, "source_path": str(source)}
            inner_pins[role] = row["source_pin"]
            compiled_images[role] = raw_image
        bridge_raw = b"bridge-template" + compiled_images["audit"] + compiled_images["registry"]
        output = self.construction / "public-hia-service-fresh"
        self.put(output / "hia-mcp-job-bridge", bridge_raw)
        service_raw = b"service-template" + bridge_raw
        executable = self.put(output / "service.elf", service_raw)
        author = self.put(self.root / "inner-author.json", current.encode({
            "runtime_source": runtime_source, "hepta_source": self.source, "role_count": 2,
            "complete_original_author_inverse_exact": True,
            "all_original_native_role_outputs_byte_exact": True}))
        self.service.update(fresh_compile_count=64, reused_native_images=0, executable=current.pin(service_raw),
            source_compiler_relation={"source_identity": self.source,
                "all_original_sources_from_compiler_commit": True},
            paired_audit_intent={"schema": "hepta.runtime.current-paired-audit-inner-build.v1",
                "fresh_compile_count": 2, "roles": inner_rows, "outer_pair_required": True,
                "paired_native_execution_qualified": False, "hepta_source": self.source,
                "runtime_source": runtime_source, "author_receipt": self.record(author), "source_pins": inner_pins},
            composites={"bridge": {"executable": current.pin(bridge_raw),
                "template": {"bytes": len(b"bridge-template")}, "roles": ["audit", "registry"]},
                "service": {"template": {"bytes": len(b"service-template")}, "roles": ["bridge"]}})
        outer_image = self.put(self.root / "outer.image.bin", b"controlled-current-outer")
        row = {"name": "jobs_audit", "source": "native/jobs_audit_inode_append_intent.hepta",
            "source_sha256": "a" * 64, "manifest": str(self.root / "outer.manifest.json"),
            "manifest_sha256": "b" * 64, "image_sha256": current.pin(outer_image.read_bytes())["sha256"],
            "image_bytes": outer_image.stat().st_size}
        self.helper.INNER_PINS = inner_pins
        self.helper.OUTER_SOURCE, self.helper.OUTER_PIN = row["source"], {"sha256": row["source_sha256"]}
        self.helper.verify_paired_sources = mock.Mock(return_value=inner_pins)
        checked = mock.Mock(return_value=(row, outer_image))
        def run():
            with mock.patch.object(paired.subprocess, "check_output",
                    side_effect=[(runtime_source["commit"] + "\n").encode(),
                                 (runtime_source["tree"] + "\n").encode()]):
                return paired.verify(self.root, self.owner,
                    {"hia_service_image": executable, "jobs_audit": outer_image}, [row],
                    {"embedded_hia_service": self.service, "service_cold_receipt": str(self.cold)},
                    helper=self.helper, checked_member=checked,
                    profile_path=self.profile_path, profile_raw=self.profile_raw)
        return run, executable, checked

    def test_complete_pair_rechecks_both_inner_images_and_current_outer(self):
        run, _, checked = self.full_fixture()
        result = run()
        self.assertEqual(result["schema"], "hepta.runtime.paired-audit-before-pack.v2")
        self.assertTrue(result["all_three_use_current_compiler"])
        self.assertFalse(result["paired_native_execution_qualified"])
        self.assertFalse(result["production_activated"])
        self.assertEqual(set(result["inner_roles"]), {"audit", "registry"})
        checked.assert_called_once()

    def test_changed_embedded_bridge_is_refused_even_with_updated_service_digest(self):
        run, executable, checked = self.full_fixture()
        raw = executable.read_bytes()
        executable.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        self.service["executable"] = current.pin(executable.read_bytes())
        with self.assertRaisesRegex(ValueError, "service role extent differs"): run()
        checked.assert_not_called()

    def test_mixed_inner_manifest_cannot_retain_the_successful_service_row(self):
        run, _, checked = self.full_fixture()
        row = self.service["images"]["bridge-audit"]
        path = Path(row["manifest"])
        value = json.loads(path.read_bytes()); value["entry_offset"] = 1
        path.write_bytes(current.encode(value))
        row["manifest_pin"] = current.pin(path.read_bytes())
        self.service["paired_audit_intent"]["roles"]["audit"]["manifest_pin"] = row["manifest_pin"]
        with self.assertRaisesRegex(ValueError, "multi-owner manifest"): run()
        checked.assert_not_called()

    def test_v1_pair_body_is_preserved_byte_for_byte_after_removing_v2_dispatch(self):
        text = (ROOT / "scripts/public_nine_build.py").read_text()
        begin = text.index("def verify_paired_native_build(")
        end = text.index("\ndef add_current_compiler_arguments(", begin)
        function = text[begin:end]
        first = function.index("    if profile.get('schema') == 'hepta.runtime.public-hia-service-compiler.v2':")
        last = function.index("    current = service['compiler_dependency']", first)
        original = function[:first] + function[last:]
        self.assertEqual(len(original.encode()), 9419)
        self.assertEqual(hashlib.sha256(original.encode()).hexdigest(),
            "ca0254c3cd8ef6a89b0aa3cb1f846fa1aefa8e82fec9781ace60f34904b9d2f7")


if __name__ == "__main__":
    unittest.main()
