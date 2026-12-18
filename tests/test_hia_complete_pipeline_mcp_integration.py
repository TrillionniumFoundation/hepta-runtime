#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Data/source controls for the MCP qualifier; no native compiler or MCP PASS."""
from __future__ import annotations

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("complete_pipeline_mcp_controls",
    Path(__file__).with_name("hia_complete_pipeline_mcp_integration.py"))
integration = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(integration)


def ref(raw, label="data-fixture"):
    return {"id": label, "sha256": integration.digest(raw), "uri": "hia://artifacts/" + label}


class SourceBoundaryTests(unittest.TestCase):
    def test_environment_is_preserved_and_even_empty_producer_selectors_are_refused(self):
        original = {"PATH": "/bin", "PYTHONPATH": "/irrelevant-with-I", "HIA_TRANSPORT_TEST": "unchanged",
                    "HEPTA_HIA_SELFHOST_NATIVE": "1"}
        result = integration.preserved_environment(original)
        self.assertEqual(result, original)
        self.assertIsNot(result, original)
        for value in ("", "/original/operator.json"):
            dirty = {**original, "HEPTA_HIA_CONTROL_MANIFEST": value}
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "inherit a producer manifest"):
                integration.preserved_environment(dirty)
            self.assertEqual(dirty["HEPTA_HIA_CONTROL_MANIFEST"], value)

    def test_selection_uses_original_canonical_files_and_fixed_isolated_launcher(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = root / "source"
            source.mkdir()
            manifest, cold = root / "build.json", root / "cold.json"
            manifest.write_bytes(b"data-only operator fixture")
            cold.write_bytes(b"data-only cold fixture")
            (root / "hia-workspace-compile").write_bytes(b"data only, never executed")
            fields = integration.selection_fields(source, manifest, cold)
            self.assertEqual(fields[integration.FIELDS[3]], integration.digest(manifest.read_bytes()))
            self.assertEqual(fields[integration.FIELDS[5]], integration.digest(cold.read_bytes()))
            argv = integration.installation_command("/test/python", source, fields)
            self.assertEqual(argv[:4], ["/test/python", "-I", "-B",
                str(source / "tools/run_hia_complete_pipeline_source_worker.py")])
            self.assertEqual(dict(zip(argv[4:-1:2], argv[5:-1:2])),
                {"--" + key.replace("_", "-"): value for key, value in fields.items()})
            self.assertEqual(argv[-1], "--installation-manifest")
            linked = root / "linked.json"
            linked.symlink_to(manifest)
            with self.assertRaisesRegex(RuntimeError, "canonical nonsymlink"):
                integration.selection_fields(source, linked, cold)
            with self.assertRaisesRegex(RuntimeError, "distinct"):
                integration.selection_fields(source, manifest, manifest)
            for missing in integration.FIELDS:
                with self.subTest(missing=missing), self.assertRaisesRegex(RuntimeError, "all six"):
                    integration.installation_command("/test/python", source,
                        {key: value for key, value in fields.items() if key != missing})

    def test_git_source_bytes_cannot_hide_behind_assume_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "tests").mkdir()
            driver = root / "tests/hia_complete_pipeline_mcp_integration.py"
            support = driver.with_name("hia_native_helper_mcp_integration.py")
            driver.write_bytes(b"# data-only test driver identity\n")
            support.write_bytes(b"SOURCE_CONTROL_ONLY = True\n")

            def git(*args):
                return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()

            git("init", "-q", "--template=", "--initial-branch=fixture")
            git("add", "tests")
            git("-c", "user.name=HIA source control", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", "source fixture")
            commit = git("rev-parse", "HEAD")
            with patch.object(integration, "__file__", str(driver)):
                # The admitted source must run even when every import-cache
                # execution path is unavailable before private cache setup.
                with patch("importlib.machinery.SourceFileLoader.exec_module",
                           side_effect=AssertionError("support consulted the bytecode cache loader")):
                    self.assertIs(integration.load_reviewed_support(root, commit).SOURCE_CONTROL_ONLY, True)
                git("update-index", "--assume-unchanged", "tests/hia_native_helper_mcp_integration.py")
                support.write_bytes(b"raise AssertionError('modified support must never load')\n")
                self.assertEqual(git("status", "--porcelain", "--untracked-files=no"), "")
                with self.assertRaisesRegex(RuntimeError, "qualification code differs from Git"):
                    integration.load_reviewed_support(root, commit)

    def test_complete_readback_is_saved_as_bytes_and_wrong_digest_cannot_publish(self):
        raw = b"binary\x00data\xff fixture; never executed"

        class SourceSession:
            def read(self, artifact, *, max_bytes):
                return raw

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            reader = integration.ToolReadback(SourceSession(), output)
            self.assertEqual(reader.read(ref(raw), "object-fixture"), raw)
            row = json.loads((output / "readback.json").read_bytes())[0]
            self.assertEqual((output / row["path"]).read_bytes(), raw)
            self.assertEqual(row["bytes"], len(raw))
            before = set(output.iterdir())
            with self.assertRaisesRegex(RuntimeError, "digest differs"):
                reader.read(ref(b"another original"), "wrong")
            with self.assertRaisesRegex(RuntimeError, "invalid retained artifact label"):
                reader.read(ref(raw), "../outside")
            self.assertEqual(set(output.iterdir()), before)


class ReceiptDataControls(unittest.TestCase):
    """Synthetic immutable data only: these are not successful native receipts."""

    def setUp(self):
        self.pins = {key + "_sha256": integration.digest((key + " fixture").encode())
                     for key in ("worker", "backend", "catalog")}
        self.context, self.candidate = ref(b"context"), ref(b"canonical Core fixture")
        self.binding, self.verification = ref(b"binding"), ref(b"Core receipt fixture")
        self.operator = {"executable_sha256": integration.digest(b"unexecuted fixture compiler")}
        source_context = {"loaded_source_paths": ["fixture.py"], "exports": ["entry"]}
        self.observations = {"workspace.json": b"data-only workspace fixture",
            "operator-build.json": integration.encoded(self.operator),
            "source-context.json": integration.encoded(source_context),
            "source-manifest.json": integration.encoded({"fixture.py": integration.digest(b"fixture source")})}
        data = bytearray(64)
        data[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HH", data, 16, 1, 62)
        self.object = bytes(data)  # Header-only inert data, never loaded or invoked.
        wire = self.observations["workspace.json"]
        capture = {"data_fixture_only": True, "execution": "sealed-memfd-exec",
            "runtime_executable_dependencies": [], "returncode": 0, "stdin_bytes": len(wire),
            "stdin_written_bytes": len(wire), "stdin_sha256": integration.digest(wire),
            "stdout_bytes": len(data), "stdout_sha256": integration.digest(data), "stderr_bytes": 0,
            "stderr_sha256": integration.digest(b""), "stdout_complete": True, "stderr_complete": True,
            "leader_reaped": True, "wall_seconds": 0.01}
        source = {"context": source_context, "loaded_source_sha256": json.loads(self.observations["source-manifest.json"]),
            **dict.fromkeys(("hosted_Core_admission_and_workspace_framing", "inner_native_payload_scope_only",
                            "source_export_only", "object_only"), True),
            **dict.fromkeys(("generated_object_executed", "operator_pin_is_correctness_proof",
                "machine_refinement_proved", "installed_worker_qualified", "Agent_MCP_integrated"), False)}
        self.inner = {"schema": "hepta.hia.core-workspace-pipeline-compilation.v1", "data_fixture_only": True,
            "status": "NATIVE_LINKED_CORE_COMPILED", "workspace_sha256": integration.digest(wire),
            "output_sha256": integration.digest(self.object), "operator_manifest": self.operator,
            "manifest_sha256": integration.digest(self.observations["operator-build.json"]),
            "executable_sha256": self.operator["executable_sha256"], "source_export": source, "capture": capture,
            **dict.fromkeys(("mandatory_native_semantic_compiler", "sealed_code_descriptor",
                "mandatory_complete_primitive_Core_admission", "host_filesystem_build_install_custody"), True),
            **dict.fromkeys(("host_payload_decoder_materializer_renderer_and_semantic_checker",
                            "whole_native_delivery_qualified", "production_activated"), False)}
        self.emission = {"candidate": self.candidate, "native_artifact": ref(self.object),
            "backend_profile": ref(b"backend"), "target_profile": ref(b"target"),
            "codegen_backend": "hia-native-complete-pipeline-source",
            "complete_pipeline_source_profile": integration.PROFILE,
            "target_triple": integration.TARGET, "object_format": "elf",
            **dict.fromkeys(("llvm_codegen_used", "external_assembler_used", "linker_used",
                            "native_execution_observed", "adopted"), False)}
        self.build = {**self.emission, "schema": "hepta.hia.agent.complete-pipeline-build.v1",
            "installation": self.pins, "context": self.context, "core_sha256": self.candidate["sha256"],
            "complete_pipeline_binding": self.binding, "source_scope": integration.SOURCE_SCOPE,
            "output_kind": "object", "codegen": {"kind": "canonical"},
            "verification_receipts": [self.verification], "target_executed": False,
            "machine_refinement_proved": False, "inner_stream_bodies_retained": False,
            "inner_stream_evidence": "original pipeline capture metadata only; no invented stderr body"}
        self.retain()

    def retain(self):
        self.files = {"core.o": self.object, "workspace.receipt.json": integration.encoded(self.inner)}
        self.inventory = {"schema": "hepta.hia.agent.complete-pipeline-build-files.v1",
            "installation": self.pins, "complete": True,
            "files": {name: {"artifact": ref(raw, name), "sha256": integration.digest(raw),
                "byte_length": str(len(raw))} for name, raw in self.files.items()}}
        self.build["producer_receipt"] = deepcopy(self.inner)
        self.build["producer_receipt_artifact"] = self.inventory["files"]["workspace.receipt.json"]["artifact"]

    def validate(self):
        return integration.validate_delivery(self.emission, self.build, self.inventory, self.files,
            pins=self.pins, context=self.context, candidate=self.candidate, binding_ref=self.binding,
            observations=self.observations, verification=self.verification)

    def test_consistent_data_can_be_compared_without_any_native_execution(self):
        self.assertEqual(self.validate(), self.inner)
        self.assertIs(self.inner["data_fixture_only"], True)

    def test_self_consistent_outer_rehash_cannot_promote_inner_MCP_qualification(self):
        self.inner["source_export"]["Agent_MCP_integrated"] = True
        self.retain()
        with self.assertRaisesRegex(RuntimeError, "original limitations"):
            self.validate()

    def test_source_control_capture_cannot_qualify_actual_native_execution(self):
        self.inner["capture"]["source_control_observation"] = True
        self.retain()
        with self.assertRaisesRegex(RuntimeError, "original completed native compiler capture"):
            self.validate()

    def test_rehashed_changed_object_still_requires_the_original_process_capture(self):
        self.object += b"changed object bytes"
        self.emission["native_artifact"] = self.build["native_artifact"] = ref(self.object)
        self.inner["output_sha256"] = integration.digest(self.object)
        self.retain()
        with self.assertRaisesRegex(RuntimeError, "original completed native compiler capture"):
            self.validate()

    def test_missing_or_extra_originals_and_incomplete_inventory_are_rejected(self):
        for change in ("missing", "extra", "incomplete"):
            self.retain()
            if change == "missing":
                self.files.pop("workspace.receipt.json")
            elif change == "extra":
                self.files["invented.stderr"] = b""
            else:
                self.inventory["complete"] = False
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "complete original object"):
                self.validate()

    def test_same_subject_and_required_loaded_sources_cannot_be_dropped(self):
        self.build["verification_receipts"] = [ref(b"other subject")]
        with self.assertRaisesRegex(RuntimeError, "original proof, bytes, subject"):
            self.validate()
        self.build["verification_receipts"] = [self.verification]
        self.inner["source_export"]["loaded_source_sha256"] = {}
        self.retain()
        with self.assertRaisesRegex(RuntimeError, "complete original loaded source closure"):
            self.validate()

    def test_completed_capture_requires_exact_types_full_streams_and_finite_wall_time(self):
        original = deepcopy(self.inner["capture"])
        for field, value in (("leader_reaped", 1), ("stdout_complete", False), ("stderr_complete", False),
                ("runtime_executable_dependencies", ["unreviewed"]),
                ("wall_seconds", -1.0), ("wall_seconds", 20.001)):
            self.inner["capture"] = {**original, field: value}
            self.retain()
            with self.subTest(field=field, value=value), self.assertRaisesRegex(RuntimeError, "native compiler capture"):
                self.validate()

    def test_original_JSON_nonfinite_numbers_and_duplicate_keys_are_refused(self):
        self.inner["capture"]["wall_seconds"] = float("nan")
        self.retain()
        with self.assertRaisesRegex(RuntimeError, "retained original JSON contains a nonfinite number"):
            self.validate()
        with self.assertRaisesRegex(RuntimeError, "retained original JSON contains a duplicate key"):
            integration.decode_json(b'{"approved":false,"approved":true}')


if __name__ == "__main__":
    unittest.main(verbosity=2)
