#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Real filesystem/Git transfer controls; no native qualification is fabricated.

The small report fixtures test transport bindings only. Tests of import routing
stub Hepta's independent native gate explicitly and require its refusal to
propagate. Actual cold, Store, installed ELF and MCP gates run in the workflow.
"""
from contextlib import contextmanager
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch


PATH = Path(__file__).with_name("hia_installed_native_inputs.py")
subject = types.ModuleType("native_input_transport_under_test")
subject.__file__ = str(PATH)
exec(compile(PATH.read_bytes(), str(PATH), "exec"), subject.__dict__)


class NativeInputTransportTests(unittest.TestCase):
    @contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            (source / "tools").mkdir(parents=True)
            (source / "native.hepta").write_bytes(b"native source fixture\n")
            author = source / "tools/installer.py"
            author.write_bytes(b"# hosted author outside the native contract\n")
            env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                GIT_AUTHOR_NAME="HIA fixture", GIT_AUTHOR_EMAIL="hia-fixture@example.invalid",
                GIT_COMMITTER_NAME="HIA fixture", GIT_COMMITTER_EMAIL="hia-fixture@example.invalid")
            def git(*arguments, raw=None):
                return subprocess.check_output(["/usr/bin/git", "-C", str(source), *arguments],
                    input=raw, env=env, stderr=subprocess.PIPE, timeout=3)
            git("init", "--quiet")
            git("add", ".")
            tree = git("write-tree").decode().strip()
            head = git("commit-tree", tree, raw=b"fixture only\n").decode().strip()
            git("update-ref", "HEAD", head)
            captured = subject.capture_committed_source(source, head)
            runtime = {"commit": "b" * 40, "tree": "c" * 40}
            native = {"native.hepta": sha256((source / "native.hepta").read_bytes()).hexdigest()}
            cold_raw = b'{"fixture_only":true,"not_native_qualification":true}\n'
            image = b"fixture generation, not a qualified compiler"
            originals = ["/original/cold.json", "/original/cold.generations.json",
                         "/original/B1.flat", "/original/B2.flat", "/original/B3.flat"]
            index = {"schema": "hepta.hia.native-cold-generation-index.v1", "source_head": head,
                "native_report": {"path": originals[0], **subject.pin(cold_raw)},
                "generations": [{"name": "B" + str(i), "produced_image": originals[i + 1],
                    "produced_bytes": len(image), "produced_sha256": sha256(image).hexdigest()}
                    for i in range(1, 4)], "location_index_only": True, "hosted_qualification_claimed": False}
            payload = {"native-input-0.bin": cold_raw, "native-input-1.bin": subject.encoded(index),
                **{"native-input-" + str(i) + ".bin": image for i in range(2, 5)},
                "observer-reference.bin": b"fixture observer, not native authority",
                "original-chain.json": subject.encoded({
                    "schema": "hepta.hia.current-native-production-chain.v1", "passed": True,
                    "whole_cold_qualified": True, "source_head": head, "fixture_only": True}),
                "original-current-readback.json": subject.encoded({"passed": True, "source_head": head,
                    "scope": "NATIVE_COLD_COMPILER_ONLY", "qualification_wall_limit_seconds": 180,
                    "cleanup_wall_limit_seconds": 3, "fixture_only": True}),
                "original-ci-outcomes.json": subject.encoded({"expected_head": head,
                    "steps": {name: {"outcome": "success", "conclusion": "success"}
                              for name in subject.SOURCE_CHECKS}})}
            binding = {"domain": "native-v2", "source_head": head,
                "source_closure_sha256": sha256(subject.encoded(native)).hexdigest(), "source_files": 1,
                "cold_report_sha256": sha256(cold_raw).hexdigest(), "compiler_sha256": sha256(image).hexdigest(),
                "compiler_bytes": len(image), "qualification_granted_by_client": False}
            manifest = {"schema": subject.SCHEMA, "runtime_source": runtime, "hepta_source": captured,
                "native_contract_sources": native,
                "native_inputs": [{"kind": kind, "artifact": "native-input-" + str(i) + ".bin",
                    "original_path": originals[i]} for i, kind in enumerate(("report", "location", "B1", "B2", "B3"))],
                "payload": {name: subject.pin(raw) for name, raw in payload.items()}, "native_binding": binding,
                "observation": {"original_cold_execution": True, "copied_files_are_new_cold_execution": False,
                    "native_contract_covers_hosted_authors": False, "complete_committed_source_captured": True},
                "qualification_granted_by_transfer": False}
            incoming = root / "incoming"
            incoming.mkdir()
            destination = root / "imported"
            destination.mkdir()
            def save():
                manifest["payload"] = {name: subject.pin(raw) for name, raw in payload.items()}
                for name, raw in payload.items():
                    (incoming / name).write_bytes(raw)
                raw = subject.encoded(manifest) + b"\n"
                (incoming / "manifest.json").write_bytes(raw)
                return sha256(raw).hexdigest()
            transfer_sha = save()
            args = types.SimpleNamespace(transfer=incoming, output=destination, hepta=source,
                expected_transfer_sha256=transfer_sha, expected_hepta_source=head, expected_runtime_source=runtime["commit"])
            gate_calls = []
            def gate(*arguments):
                gate_calls.append(arguments)
                return types.SimpleNamespace(sources=native, unchanged=lambda: None), deepcopy(binding)
            client = types.SimpleNamespace(admit_installed_cold_compiler=gate,
                                           source_identity=lambda *unused: deepcopy(runtime))
            observer = types.ModuleType("tools.generate_hia_native_observer")
            observer.reference_image = lambda: payload["observer-reference.bin"]
            with patch.dict(sys.modules, {"tools": types.ModuleType("tools"), observer.__name__: observer}):
                yield types.SimpleNamespace(root=root, source=source, head=head, author=author, captured=captured,
                    runtime=runtime, native=native, index=index, payload=payload, manifest=manifest,
                    incoming=incoming, destination=destination, save=save, args=args, git=git,
                    client=client, gate_calls=gate_calls, observer=observer)

    def test_complete_git_capture_includes_hosted_author_outside_native_contract(self):
        with self.fixture() as fixture:
            self.assertEqual(fixture.captured["file_count"], 2)
            self.assertIn("tools/installer.py", fixture.captured["files"])
            self.assertNotIn("tools/installer.py", fixture.native)
            self.assertEqual(fixture.captured["files"]["tools/installer.py"]["sha256"],
                             sha256(fixture.author.read_bytes()).hexdigest())

    def test_complete_git_capture_accepts_real_scoped_package_names_without_widening_payloads(self):
        with self.fixture() as fixture:
            name = "docs/oracle-metadata/node_modules/@babel/parser/package.json"
            path = fixture.source / name
            path.parent.mkdir(parents=True)
            path.write_bytes(b'{"name":"@babel/parser","fixture_only":true}\n')
            fixture.git("add", name)
            tree = fixture.git("write-tree").decode().strip()
            head = fixture.git("commit-tree", tree, raw=b"tracked scoped package source\n").decode().strip()
            fixture.git("update-ref", "HEAD", head)
            captured = subject.capture_committed_source(fixture.source, head)
            self.assertEqual(captured["file_count"], 3)
            self.assertEqual(captured["files"][name]["sha256"], sha256(path.read_bytes()).hexdigest())
            with self.assertRaisesRegex(RuntimeError, "transfer path is not"):
                subject.relative(name)
            for invalid in ("/@scope/package", "@scope/../escape", "@scope//package", "@scope/./package"):
                with self.subTest(invalid=invalid), self.assertRaisesRegex(RuntimeError, "source path is not"):
                    subject.source_relative(invalid)

    def test_same_size_author_change_cannot_hide_behind_git_assume_unchanged(self):
        with self.fixture() as fixture:
            fixture.git("update-index", "--assume-unchanged", "tools/installer.py")
            raw = fixture.author.read_bytes()
            fixture.author.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            self.assertEqual(fixture.git("status", "--porcelain", "--untracked-files=no"), b"")
            with self.assertRaisesRegex(RuntimeError, "differs from its Git blob"):
                subject.capture_committed_source(fixture.source, fixture.head)

    def test_actual_source_mode_must_match_git_even_when_bytes_and_status_match(self):
        with self.fixture() as fixture:
            fixture.git("update-index", "--assume-unchanged", "tools/installer.py")
            raw = fixture.author.read_bytes()
            for mode in (0o600, 0o755, 0o4644):
                with self.subTest(mode=oct(mode)):
                    fixture.author.chmod(mode)
                    self.assertEqual(fixture.author.stat().st_mode & 0o7777, mode)
                    self.assertEqual(fixture.author.read_bytes(), raw)
                    self.assertEqual(fixture.git("status", "--porcelain", "--untracked-files=no"), b"")
                    with self.assertRaisesRegex(RuntimeError, "mode differs from its Git mode"):
                        subject.capture_committed_source(fixture.source, fixture.head)
            fixture.author.chmod(0o644)
            self.assertEqual(subject.capture_committed_source(fixture.source, fixture.head), fixture.captured)

    def test_parent_replacement_is_rejected_even_when_named_leaf_is_same_inode(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parent = root / "parent"
            parent.mkdir()
            path = parent / "input"
            raw = b"same inode, different absolute parent binding"
            path.write_bytes(raw)
            replacement = root / "replacement"
            replacement.mkdir()
            os.link(path, replacement / path.name)
            self.assertEqual(path.stat().st_ino, (replacement / path.name).stat().st_ino)
            original_fdopen = os.fdopen
            @contextmanager
            def swap_parent_after_read(*arguments, **keywords):
                with original_fdopen(*arguments, **keywords) as stream:
                    def read(limit):
                        observed = stream.read(limit)
                        parent.rename(root / "moved-parent")
                        replacement.rename(parent)
                        self.assertEqual(path.stat().st_ino, os.fstat(stream.fileno()).st_ino)
                        return observed
                    yield types.SimpleNamespace(read=read)
            with patch.object(subject.os, "fdopen", side_effect=swap_parent_after_read):
                with self.assertRaisesRegex(RuntimeError, "absolute directory binding changed"):
                    subject.read_regular(path)
            self.assertEqual(path.read_bytes(), raw)

    def test_payload_requires_exact_complete_file_set_and_content(self):
        with self.fixture() as fixture:
            self.assertEqual(subject.check_payload_directory(fixture.incoming, fixture.manifest), fixture.payload)
            extra = fixture.incoming / "undeclared"
            extra.write_bytes(b"extra")
            with self.assertRaisesRegex(RuntimeError, "missing or undeclared"):
                subject.check_payload_directory(fixture.incoming, fixture.manifest)
            extra.unlink()
            path = fixture.incoming / "native-input-4.bin"
            raw = path.read_bytes()
            path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            with self.assertRaisesRegex(RuntimeError, "payload bytes differ"):
                subject.check_payload_directory(fixture.incoming, fixture.manifest)
            path.unlink()
            with self.assertRaisesRegex(RuntimeError, "missing or undeclared"):
                subject.check_payload_directory(fixture.incoming, fixture.manifest)

    def test_relative_traversal_and_symbolic_payloads_are_refused(self):
        with self.fixture() as fixture:
            for name in ("../escape", "/absolute", "double//part", "same/./part"):
                with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, "normalized relative"):
                    subject.relative(name)
            path = fixture.incoming / "native-input-4.bin"
            path.unlink()
            path.symlink_to(fixture.incoming / "native-input-3.bin")
            with self.assertRaises(OSError):
                subject.check_payload_directory(fixture.incoming, fixture.manifest)

    def test_relocation_changes_only_physical_paths_and_preserves_original_bytes(self):
        with self.fixture() as fixture:
            original = fixture.payload["native-input-1.bin"]
            new = subject.relocated_index(fixture.manifest, fixture.payload, fixture.destination)
            self.assertEqual(new["native_report"]["path"], str(fixture.destination / "cold-report.json"))
            reverse = deepcopy(new)
            reverse["native_report"]["path"] = fixture.index["native_report"]["path"]
            for before, after in zip(fixture.index["generations"], reverse["generations"], strict=True):
                after["produced_image"] = before["produced_image"]
            self.assertEqual(reverse, fixture.index)
            self.assertEqual(fixture.payload["native-input-1.bin"], original)

    def test_foreign_paths_source_duplicate_generation_and_report_hash_are_refused(self):
        with self.fixture() as fixture:
            mutations = []
            value = deepcopy(fixture.manifest)
            value["native_inputs"][2]["original_path"] = "/another/B1.flat"
            mutations.append(value)
            value = deepcopy(fixture.manifest)
            value["native_inputs"][3]["artifact"] = value["native_inputs"][2]["artifact"]
            mutations.append(value)
            value = deepcopy(fixture.manifest)
            value["hepta_source"]["head"] = "a" * 40
            mutations.append(value)
            for value in mutations:
                with self.subTest(value=value), self.assertRaises(RuntimeError):
                    subject.relocated_index(value, fixture.payload, fixture.destination)
            payload = dict(fixture.payload)
            payload["native-input-0.bin"] += b" "
            with self.assertRaisesRegex(RuntimeError, "report binding"):
                subject.relocated_index(fixture.manifest, payload, fixture.destination)

    def test_failed_skipped_original_stage_or_changed_source_cannot_be_qualified_by_copy(self):
        with self.fixture() as fixture:
            subject.validate_provenance(fixture.manifest, fixture.payload, fixture.head,
                                        fixture.captured, fixture.runtime)
            for outcome in ("failure", "skipped", "cancelled"):
                payload = dict(fixture.payload)
                stages = json.loads(payload["original-ci-outcomes.json"])
                stages["steps"]["cold"] = {"outcome": outcome, "conclusion": outcome}
                payload["original-ci-outcomes.json"] = subject.encoded(stages)
                with self.subTest(outcome=outcome), self.assertRaisesRegex(RuntimeError, "complete original"):
                    subject.validate_provenance(fixture.manifest, payload, fixture.head,
                                                fixture.captured, fixture.runtime)
            value = deepcopy(fixture.manifest)
            value["hepta_source"]["files"]["tools/installer.py"]["sha256"] = "0" * 64
            with self.assertRaisesRegex(RuntimeError, "source tree, physical files"):
                subject.validate_provenance(value, fixture.payload, fixture.head,
                                            fixture.captured, fixture.runtime)
            value = deepcopy(fixture.manifest)
            value["qualification_granted_by_transfer"] = True
            with self.assertRaisesRegex(RuntimeError, "authority or shape"):
                subject.validate_provenance(value, fixture.payload, fixture.head,
                                            fixture.captured, fixture.runtime)

    def test_import_calls_full_gate_and_keeps_report_and_original_index_bytes(self):
        with self.fixture() as fixture:
            result = subject.import_inputs(fixture.args, fixture.client, fixture.runtime)
            self.assertEqual(len(fixture.gate_calls), 1)
            self.assertEqual(fixture.gate_calls[0], (fixture.source,
                             fixture.destination / "cold-report.json", fixture.head))
            self.assertEqual((fixture.destination / "cold-report.json").read_bytes(), fixture.payload["native-input-0.bin"])
            self.assertEqual((fixture.destination / "original-generations.json").read_bytes(), fixture.payload["native-input-1.bin"])
            self.assertIs(result["copied_cold_executed_again"], False)
            self.assertIs(result["qualification_granted_by_transfer"], False)

    def test_full_native_gate_refusal_is_never_converted_to_success_receipt(self):
        with self.fixture() as fixture:
            with patch.object(fixture.client, "admit_installed_cold_compiler",
                              side_effect=ValueError("real gate refusal fixture")):
                with self.assertRaisesRegex(ValueError, "real gate refusal fixture"):
                    subject.import_inputs(fixture.args, fixture.client, fixture.runtime)
            self.assertFalse((fixture.destination / "import-receipt.json").exists())

    def test_wrong_producer_digest_or_observer_is_rejected_before_new_inputs(self):
        with self.fixture() as fixture:
            fixture.args.expected_transfer_sha256 = "0" * 64
            with self.assertRaisesRegex(RuntimeError, "producer job output"):
                subject.import_inputs(fixture.args, fixture.client, fixture.runtime)
            fixture.args.expected_transfer_sha256 = fixture.save()
            with patch.object(fixture.observer, "reference_image", return_value=b"wrong observer"):
                with self.assertRaisesRegex(RuntimeError, "observer differs"):
                    subject.import_inputs(fixture.args, fixture.client, fixture.runtime)
            self.assertEqual(list(fixture.destination.iterdir()), [])

    def test_hosted_author_changed_after_gate_is_caught_by_final_complete_source_capture(self):
        with self.fixture() as fixture:
            original_gate = fixture.client.admit_installed_cold_compiler
            def gate(*arguments):
                value = original_gate(*arguments)
                raw = fixture.author.read_bytes()
                fixture.author.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                return value
            with patch.object(fixture.client, "admit_installed_cold_compiler", side_effect=gate):
                with self.assertRaisesRegex(RuntimeError, "differs from its Git blob"):
                    subject.import_inputs(fixture.args, fixture.client, fixture.runtime)
            self.assertFalse((fixture.destination / "import-receipt.json").exists())

    def test_transfer_changed_after_gate_is_caught_by_terminal_readback(self):
        with self.fixture() as fixture:
            original_gate = fixture.client.admit_installed_cold_compiler
            def gate(*arguments):
                value = original_gate(*arguments)
                path = fixture.incoming / "native-input-2.bin"
                raw = path.read_bytes()
                path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                return value
            with patch.object(fixture.client, "admit_installed_cold_compiler", side_effect=gate):
                with self.assertRaisesRegex(RuntimeError, "payload bytes differ"):
                    subject.import_inputs(fixture.args, fixture.client, fixture.runtime)
            self.assertFalse((fixture.destination / "import-receipt.json").exists())

    def test_duplicate_json_authority_keys_are_refused(self):
        with self.assertRaisesRegex(RuntimeError, "duplicate transfer JSON key"):
            subject.read_json(b'{"schema":"first","schema":"second"}')


if __name__ == "__main__":
    unittest.main()
