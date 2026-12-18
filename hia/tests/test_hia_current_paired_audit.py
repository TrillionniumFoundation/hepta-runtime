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
sys.path.insert(0, str(ROOT / "authoring/public_hia_service_current"))
import public_current_member_compiler as current
import public_current_paired_audit as paired
import public_hia_service_g3 as service_g3
from service_current_g3.current_consumer_admission import EvidenceTree
from hepta.hia_agent_assembly import assemble_program, render_assembly
from hepta.hia_program import verify_program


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
        self.compiler = self.put(self.root / "B3.image.bin", b"controlled-B3")
        self.hepta = self.root / "Hepta"
        self.runner = self.put(self.hepta / "tools/hia_selfhost_child.py", b"# controlled runner\n")
        self.sources["tools/hia_selfhost_child.py"] = current.pin(self.runner.read_bytes())
        self.packer_source = self.put(self.root / "slot_bridge.hepta", b"controlled source\n")
        self.packer_image = b"controlled-source-packer-ELF"
        self.packer_abi = {"callable_offset": 300, "returns": ["u32"]}
        self.capture = types.SimpleNamespace(recheck=mock.Mock())
        admission = types.SimpleNamespace(
            admit_consumer=mock.Mock(return_value=(self.packer_image, self.packer_abi, (self.capture,))),
            admit_bridge=mock.Mock(return_value=(b"controlled-actual-bridge", {}, (self.capture,))),
            EvidenceTree=EvidenceTree)
        self.owner = object.__new__(current.CurrentPublicCompiler)
        self.owner._v2 = True
        self.owner.expected_hepta = self.source
        self.owner.identity = self.source
        self.owner._recheck = mock.Mock()
        selection = types.SimpleNamespace(capture_file=self.capture_file)
        self.owner._core = types.SimpleNamespace(profile_raw=self.profile_raw, profile=self.profile,
            hepta=self.hepta, sources=self.sources,
            context=types.SimpleNamespace(selection=selection), admission=admission)
        core = self.owner._core
        core.runtime = self.root / 'runtime'
        core.assemble_program, core.render_assembly = assemble_program, render_assembly
        core.source_identity = self.source
        core.adapters = {}
        modules = {}
        for name in ('service_word64/project_word64_v1.py',
                     'service_word64/project_word64_workspace.py',
                     'service_bulk/project_buffer_fill_range.py'):
            raw = current.read(ROOT / 'scripts' / name)
            path = self.put(core.runtime / 'scripts' / name, raw)
            core.adapters[name] = service_g3.PhysicalFile(path, current.read)
            module = types.ModuleType('source_control_' + name.replace('/', '_'))
            module.__file__ = str(path)
            exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
            modules[name] = module
        core.lowering_base = modules['service_word64/project_word64_v1.py']
        core.lowering = modules['service_word64/project_word64_workspace.py']
        core.bulk_lowering = modules['service_bulk/project_buffer_fill_range.py']
        base = types.SimpleNamespace(SourceBoundCompilerModules=object,
            CurrentServiceCompiler=object, PROFILE='synthetic-source-control',
            write_json=lambda path, value: self.put(path, current.encode(value)))
        core.projection = types.MethodType(service_g3.compiler_type(base).projection, core)
        self.helper = types.SimpleNamespace(require=current.require, identity=current.pin,
            unique=current.unique, read_regular=current.read)
        base = {"schema": "hepta.runtime.current-service-compiler-custody.v2",
            "mode": current.CURRENT_MODE, "source_identity": self.source,
            "source_manifest": self.sources, "profile": self.record(self.profile_path),
            "cold_compiler": {"report": self.record(self.cold), "image": self.record(self.compiler)},
            "baseline": {"sha256": "4" * 64}, "generations": {"sha256": "5" * 64},
            "owners": {role: {"synthetic_source_control": role}
                for role in ("graph", "frontend", "object", "linker")},
            "adapters": {name: captured.record() for name, captured in core.adapters.items()},
            "source_map": {"sha256": "6" * 64},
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

    def capture_file(self, path, limit):
        raw = current.read(path)
        current.require(len(raw) <= limit, "bounded fixture capture required")
        info = path.stat()
        return types.SimpleNamespace(raw=raw, identity=tuple(getattr(info, name) for name in
            ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")))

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

    @staticmethod
    def g3_source(*, version=8, word=False, fill=False):
        params = [{'name': 's', 'type': 'readbuf'}, {'name': 'o', 'type': 'mutbuf'},
                  {'name': 'w', 'type': 'mutbuf'}]
        def const(name, kind, value):
            return {'op': 'const', 'args': [], 'out': [{'name': name, 'type': kind}], 'attrs': {'value': value}}
        ops = [const('at', 'usize', 0), const('count', 'usize', 1), const('byte', 'u8', 113)]
        if word:
            ops += [const('wide', 'u64', 0x102030405060708),
                    {'op': 'buffer.store.u64.le', 'args': ['o', 'at', 'wide'], 'out': [], 'attrs': {}}]
        if fill:
            ops += [{'op': 'buffer.fill_range', 'args': ['w', 'at', 'count', 'byte'], 'out': [], 'attrs': {}}]
        ops.append(const('answer', 'u32', 0))
        document = {'schema': 'hepta.hia.program.v' + str(version), 'module': 'paired_projection_control',
            'functions': [{'name': 'f0', 'params': params, 'returns': ['u32'],
                'effects': ['read', 'write', 'trap'], 'entry': 'b0',
                'blocks': [{'id': 'b0', 'params': params, 'ops': ops,
                            'term': {'op': 'ret', 'values': ['answer']}}]}]}
        return render_assembly(verify_program(document)).encode()

    def inner_manifest(self, gate, producer="recursive-bool-g3", *, folder=None,
                       image=None, source=None):
        if producer == "cold-b3":
            return self.cold_fixture(gate, folder or self.root / "inner-cold-role",
                b"controlled-cold-image" if image is None else image,
                b"controlled-cold-source\n" if source is None else source)
        folder = folder or self.root / 'inner-role'
        source = self.g3_source() if source is None else source
        image = b'controlled-actual-bridge' if image is None else image
        self.put(folder / 'input.hepta', source)
        self.put(folder / 'module.image.bin', image)
        self.owner._core.custody = types.SimpleNamespace(pin=gate.descriptor['pin'])
        projected = self.owner._core.projection(source, assemble_program(source), folder)
        self.put(folder / 'consumer/input.hepta', projected.read_bytes())
        records = {'projection': self.record(folder / 'PROJECTION.json'),
            'compilation': self.record(self.put(folder / 'consumer/report.json',
                current.encode({'synthetic_source_control': 'compilation'}))),
            'bridge': self.record(self.put(folder / 'bridge/bridge.json',
                current.encode({'synthetic_source_control': 'bridge'})))}
        self.owner._core.admission.admit_bridge.return_value = (image,
            {'source_sha256': current.pin(projected.read_bytes())['sha256']}, (self.capture,))
        manifest = {"schema": "hepta.runtime.native-module.v2", "abi": current.ABI,
            "target": "linux-x86_64", "qualification": current.CURRENT_QUALIFICATION,
            "standalone": None, "entry_offset": 0,
            "compiler_custody": gate.descriptor, "compiler_custody_sha256": gate.descriptor["pin"]["sha256"],
            "compiler_commit": self.source["commit"], "producer_path": producer,
            "producer_receipts": records, 'source': 'input.hepta', 'image': 'module.image.bin',
            'source_sha256': current.pin(source)['sha256'], 'image_sha256': current.pin(image)['sha256'],
            'buffer_profile': 'history.v1', **dict(zip(current.CAPACITIES, current.BUFFER_PROFILES['history.v1']))}
        self.put(folder / 'manifest.json', current.encode(manifest))
        return manifest

    def cold_fixture(self, gate, folder, image, source):
        """Exact original record shape, but deliberately no native execution."""
        pin = current.pin
        source_path = self.put(folder / "module.input.bin", source)
        self.put(folder / "input.hepta", source)
        self.put(folder / "module.image.bin", image)
        # A non-A5 tail is valid for the original compiler publication contract.
        output = image + b"\x19" * ((1 << 20) - len(image))
        output_path = self.put(folder / "module.output.bin", output)
        request = {"format": "flat-x86-64", "image": str(self.compiler),
            "image_sha256": pin(self.compiler.read_bytes())["sha256"], "source": str(source_path),
            "source_sha256": pin(source)["sha256"], "capacity": 1 << 20,
            "workspace_size": 1 << 20, "workspace_fill": 0, "output": str(output_path)}
        self.put(folder / "module.request.json", current.encode(request))
        child = {"status": "returned", "result_u64": len(image), "abi_status": 0,
            "return_encoding": "zero-extended-u32", "core_u32": len(image),
            "source_sha256": pin(source)["sha256"], "image_sha256": request["image_sha256"],
            "output_sha256": pin(output)["sha256"], "source_unchanged": True,
            "output_unchanged": False,
            "workspace_header": {str(i): 0 for i in
                (0, 8, 16, 24, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 224, 248, 1024)},
            "native_elapsed_ns": 20, "forbidden_compiler_modules_loaded": [],
            "loader_operations": "copy; sealed shared loader or RW-to-RX mmap; fixed ABI call",
            "limits": {"cpu_seconds": 10, "address_bytes": 256 << 20, "core_dumpable": False,
                       "stack_bytes": 8 << 20, "output_capacity": 1 << 20, "workspace_bytes": 1 << 20}}
        self.put(folder / "module.stdout.log", current.encode(child))
        self.put(folder / "module.stderr.log", b"")
        receipt = {**child, "case": "module", "input_sha256": pin(source)["sha256"],
            "input_bytes": len(source), "artifact_sha256": request["image_sha256"], "format": "flat-x86-64",
            "runner_sha256": pin(self.runner.read_bytes())["sha256"], "wall_elapsed_ns": 30,
            "produced_image": str(folder / "module.image.bin"), "produced_bytes": len(image),
            "produced_sha256": pin(image)["sha256"]}
        receipt_path = self.put(folder / "module.receipt.json", current.encode(receipt))
        records = {"compilation": self.record(receipt_path)}
        manifest = {"schema": "hepta.runtime.native-module.v2", "abi": current.ABI,
            "target": "linux-x86_64", "qualification": current.CURRENT_QUALIFICATION,
            "standalone": None, "entry_offset": 0,
            "compiler_custody": gate.descriptor, "compiler_custody_sha256": gate.descriptor["pin"]["sha256"],
            "compiler_commit": self.source["commit"], "producer_path": "cold-b3",
            "producer_receipts": records, "source": "input.hepta", "image": "module.image.bin",
            "source_sha256": pin(source)["sha256"], "image_sha256": pin(image)["sha256"],
            "buffer_profile": "history.v1", **dict(zip(current.CAPACITIES, current.BUFFER_PROFILES["history.v1"]))}
        route = {"producer_path": "cold-b3", "synthetic_source_control": True}
        self.put(folder / "ROUTE.json", current.encode(route))
        self.put(folder / "build.json", current.encode({"compiler_dependency": self.service["compiler_dependency"],
            "route": route, "producer_receipts": records, "target_executed": False, "whole_runtime_replaced": False}))
        self.put(folder / "manifest.json", current.encode(manifest))
        return manifest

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
        with self.assertRaisesRegex(ValueError, "published image|actual HIA bridge image"):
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

    def test_complete_v8_v9_word_and_fill_projection_replays_the_actual_producer(self):
        for index, options in enumerate(({}, {'fill': True}, {'version': 9},
                {'version': 9, 'word': True}, {'version': 9, 'word': True, 'fill': True})):
            with self.subTest(source=options):
                gate = self.gate()
                source = self.g3_source(**options)
                folder = self.root / ('source-projection-' + str(index))
                manifest = self.inner_manifest(gate, folder=folder, source=source)
                result = gate.admit_inner(manifest, b'controlled-actual-bridge')
                proof = result['complete_original_source_projection']
                self.assertEqual(proof['schema'], 'hepta.runtime.paired-complete-source-projection-readback.v1')
                for flag in ('complete_original_document_inverse_rechecked',
                             'whole_original_source_inverse_exact', 'consumer_input_byte_exact',
                             'complete_physical_directory_retained'):
                    self.assertIs(proof[flag], True)
                self.assertEqual(proof['original_source'], current.pin(source))
                self.assertEqual(proof['consumer_input'], current.pin((folder / 'consumer/input.hepta').read_bytes()))
                self.assertEqual(proof['projected_source'], proof['consumer_input'])
                self.assertEqual(proof['new_native_calls'], 0)
                gate.recheck()

    def test_all_complete_projected_inputs_refuse_changed_bytes_before_bridge(self):
        for index, name in enumerate(('word64.hepta', 'projected.hepta', 'consumer/input.hepta')):
            with self.subTest(file=name):
                gate = self.gate(); folder = self.root / ('changed-projection-' + str(index))
                manifest = self.inner_manifest(gate, folder=folder,
                    source=self.g3_source(version=9, word=True, fill=True))
                path = folder / name
                path.write_bytes(path.read_bytes() + b'\n')
                self.owner._core.admission.admit_bridge.reset_mock()
                with self.assertRaisesRegex(ValueError, 'complete projection proof or actual consumer input'):
                    gate.admit_inner(manifest, b'controlled-actual-bridge')
                self.owner._core.admission.admit_bridge.assert_not_called()

    def test_recomputed_projection_digest_cannot_hide_changed_proof_or_json_type(self):
        for index, value in enumerate((False, 1)):
            with self.subTest(value=value):
                gate = self.gate(); folder = self.root / ('changed-proof-' + str(index))
                manifest = self.inner_manifest(gate, folder=folder,
                    source=self.g3_source(version=9, word=True, fill=True))
                path = folder / 'PROJECTION.json'
                proof = json.loads(path.read_bytes())
                proof['complete_original_document_inverse_exact'] = value
                path.write_bytes(current.encode(proof))
                manifest['producer_receipts']['projection'] = self.record(path)
                (folder / 'manifest.json').write_bytes(current.encode(manifest))
                self.owner._core.admission.admit_bridge.reset_mock()
                with self.assertRaisesRegex(ValueError, 'complete projection proof or actual consumer input'):
                    gate.admit_inner(manifest, b'controlled-actual-bridge')
                self.owner._core.admission.admit_bridge.assert_not_called()

    def test_updated_original_source_hash_cannot_keep_an_old_projection(self):
        gate = self.gate(); folder = self.root / 'changed-original'
        manifest = self.inner_manifest(gate, folder=folder, source=self.g3_source())
        replacement = self.g3_source(fill=True)
        (folder / 'input.hepta').write_bytes(replacement)
        manifest['source_sha256'] = current.pin(replacement)['sha256']
        (folder / 'manifest.json').write_bytes(current.encode(manifest))
        with self.assertRaisesRegex(ValueError, 'complete projection proof or actual consumer input'):
            gate.admit_inner(manifest, b'controlled-actual-bridge')
        self.owner._core.admission.admit_bridge.assert_not_called()

    def test_actual_consumer_metadata_must_name_the_complete_projected_source(self):
        gate = self.gate(); manifest = self.inner_manifest(gate)
        self.owner._core.admission.admit_bridge.return_value = (
            b'controlled-actual-bridge', {'source_sha256': 'f' * 64}, (self.capture,))
        with self.assertRaisesRegex(ValueError, 'actual consumer source differs'):
            gate.admit_inner(manifest, b'controlled-actual-bridge')
        self.owner._core.admission.admit_bridge.assert_called_once()

    def test_foreign_consumer_record_directory_is_refused_before_bridge(self):
        gate = self.gate(); manifest = self.inner_manifest(gate)
        old = Path(manifest['producer_receipts']['compilation']['path'])
        replacement = self.put(self.root / 'foreign-consumer/report.json', old.read_bytes())
        manifest['producer_receipts']['compilation'] = self.record(replacement)
        (self.root / 'inner-role/manifest.json').write_bytes(current.encode(manifest))
        with self.assertRaisesRegex(ValueError, 'producer layout differs'):
            gate.admit_inner(manifest, b'controlled-actual-bridge')
        self.owner._core.admission.admit_bridge.assert_not_called()

    def test_lowering_path_change_is_refused_before_replacement_source_execution(self):
        gate = self.gate(); manifest = self.inner_manifest(gate)
        captured = self.owner._core.adapters['service_word64/project_word64_v1.py']
        marker = self.root / 'replacement-executed'
        Path(captured.record()['path']).write_text(
            'from pathlib import Path\nPath(' + repr(str(marker)) + ').write_text("unexpected")\n')
        with self.assertRaisesRegex(ValueError, 'retained producer file changed'):
            gate.admit_inner(manifest, b'controlled-actual-bridge')
        self.assertFalse(marker.exists())
        self.owner._core.admission.admit_bridge.assert_not_called()

    def test_lowering_module_cache_is_not_executed(self):
        gate = self.gate()
        manifest = self.inner_manifest(gate, source=self.g3_source(version=9, word=True, fill=True))
        name = 'paired_captured_service_word64_project_word64_workspace_py'
        substitute = types.ModuleType(name)
        substitute.project = mock.Mock(side_effect=AssertionError('cached replacement executed'))
        with mock.patch.dict(sys.modules, {name: substitute}):
            result = gate.admit_inner(manifest, b'controlled-actual-bridge')
            self.assertIs(sys.modules[name], substitute)
        substitute.project.assert_not_called()
        self.assertIs(result['complete_original_source_projection']['whole_original_source_inverse_exact'], True)

    def test_complete_g3_directory_is_retained_after_admission(self):
        gate = self.gate(); manifest = self.inner_manifest(gate)
        gate.admit_inner(manifest, b'controlled-actual-bridge')
        (self.root / 'inner-role/consumer/extra-capture.bin').write_bytes(b'late change')
        with self.assertRaisesRegex(ValueError, 'file inventory changed'):
            gate.recheck()

    def test_cold_route_retains_original_receipt_without_g3_fallback(self):
        gate = self.gate()
        manifest = self.inner_manifest(gate, "cold-b3")
        result = gate.admit_inner(manifest, b"controlled-cold-image")
        self.assertEqual(result["producer_path"], "cold-b3")
        self.assertEqual(result["complete_cold_producer"]["full_output"]["bytes"], 1 << 20)
        self.assertTrue(result["complete_cold_producer"]["complete_physical_directory_retained"])
        self.assertEqual(result["complete_cold_producer"]["new_native_calls"], 0)
        gate.recheck()
        self.owner._core.admission.admit_bridge.assert_not_called()

    def test_cold_report_requires_the_actual_pinned_record_path(self):
        self.inner_custody["cold_compiler"]["report"] = current.pin(self.cold.read_bytes())
        self.outer_custody["cold_compiler"]["report"] = current.pin(self.cold.read_bytes())
        self.update_inner()
        self.owner.bootstrap.return_value = self.write_custody(self.outer, self.outer_custody)
        with self.assertRaises((ValueError, KeyError)):
            self.gate()

    def test_cold_input_and_full_output_tail_are_bound(self):
        for label, filename in (("input", "module.input.bin"), ("tail", "module.output.bin")):
            with self.subTest(member=label):
                gate = self.gate()
                manifest = self.inner_manifest(gate, "cold-b3", folder=self.root / label)
                path = self.root / label / filename
                raw = path.read_bytes(); path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
                with self.assertRaisesRegex(ValueError, "B3 (input|child output)"):
                    gate.admit_inner(manifest, b"controlled-cold-image")

    def test_cold_request_capacity_path_and_extra_fields_are_refused(self):
        for key, value in (("capacity", 1 << 21), ("image", str(self.root / "foreign.bin")),
                           ("workspace_fill", False), ("observe_trap_writes", True)):
            with self.subTest(member=key):
                gate = self.gate(); folder = self.root / ("request-" + key)
                manifest = self.inner_manifest(gate, "cold-b3", folder=folder)
                path = folder / "module.request.json"
                request = json.loads(path.read_bytes()); request[key] = value
                path.write_bytes(current.encode(request))
                with self.assertRaisesRegex(ValueError, "request or capacities"):
                    gate.admit_inner(manifest, b"controlled-cold-image")

    def test_cold_child_status_encoding_limits_and_hash_are_refused(self):
        for key, value in (("abi_status", False), ("core_u32", 21.0),
                ("return_encoding", "packed-ABI-status-and-u32"), ("source_unchanged", 1),
                ("image_sha256", "f" * 64), ("forbidden_compiler_modules_loaded", ["hepta.fake"]),
                ("limits", {"cpu_seconds": 11})):
            with self.subTest(member=key):
                gate = self.gate(); folder = self.root / ("child-" + key)
                manifest = self.inner_manifest(gate, "cold-b3", folder=folder)
                path = folder / "module.stdout.log"
                child = json.loads(path.read_bytes()); child[key] = value
                path.write_bytes(current.encode(child))
                with self.assertRaisesRegex(ValueError, "child output or status"):
                    gate.admit_inner(manifest, b"controlled-cold-image")

    def test_cold_successful_summary_cannot_replace_full_child_output(self):
        gate = self.gate(); manifest = self.inner_manifest(gate, "cold-b3")
        path = Path(manifest["producer_receipts"]["compilation"]["path"]).parent / "module.stdout.log"
        path.write_bytes(b'{"status":"returned","core_u32":21}\n')
        with self.assertRaisesRegex(ValueError, "original B3 timings"):
            gate.admit_inner(manifest, b"controlled-cold-image")

    def test_cold_directory_is_retained_after_admission(self):
        gate = self.gate(); manifest = self.inner_manifest(gate, "cold-b3")
        gate.admit_inner(manifest, b"controlled-cold-image")
        folder = Path(manifest["producer_receipts"]["compilation"]["path"]).parent
        extra = self.put(folder / "late-member", b"changed inventory")
        with self.assertRaisesRegex(ValueError, "file inventory changed"): gate.recheck()
        extra.unlink()
        path = folder / "module.stderr.log"
        raw = path.read_bytes(); path.unlink(); path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "bytes or custody changed"): gate.recheck()

    def test_cold_parent_and_build_records_are_reconciled(self):
        for name in ("receipt", "build", "route", "runner"):
            with self.subTest(member=name):
                gate = self.gate(); folder = self.root / ("parent-" + name)
                manifest = self.inner_manifest(gate, "cold-b3", folder=folder)
                if name == "runner":
                    original_runner = self.runner.read_bytes()
                    self.runner.write_bytes(original_runner + b"changed\n")
                else:
                    path = folder / {"receipt": "module.receipt.json", "build": "build.json",
                                     "route": "ROUTE.json"}[name]
                    value = json.loads(path.read_bytes())
                    if name == "receipt": value["produced_bytes"] = True
                    elif name == "build": value["target_executed"] = True
                    else: value["producer_path"] = "recursive-bool-g3"
                    path.write_bytes(current.encode(value))
                    if name == "receipt":
                        manifest["producer_receipts"]["compilation"] = self.record(path)
                        self.put(folder / "manifest.json", current.encode(manifest))
                try:
                    with self.assertRaisesRegex(ValueError, "B3|child runner"):
                        gate.admit_inner(manifest, b"controlled-cold-image")
                finally:
                    if name == "runner": self.runner.write_bytes(original_runner)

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
            source = self.put(folder / "input.hepta", self.g3_source() if route == 'recursive-bool-g3'
                              else ("controlled-" + role + "-source\n").encode())
            raw_image = b"controlled-actual-bridge" if role == "audit" else b"controlled-registry-image"
            image = self.put(folder / "module.image.bin", raw_image)
            manifest = self.inner_manifest(gate, route, folder=folder,
                image=raw_image, source=source.read_bytes())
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
