#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-custody controls for joint qualification; no process or native execution."""
from __future__ import annotations

import ast
import copy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import py_compile
import sqlite3
import struct
import subprocess
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location(
    "hia_native_helper_mcp_integration", Path(__file__).with_name("hia_native_helper_mcp_integration.py"))
integration = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(integration)


def written(path, value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    path.write_bytes(raw)
    return sha256(raw).hexdigest()


class ColdSourceBindingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve(strict=True)
        self.hepta = self.root / "selected-hepta"
        (self.hepta / "docs").mkdir(parents=True)
        (self.hepta / "tools").mkdir()
        self.source = self.hepta / "tools/compiler.py"
        self.source.write_bytes(b"compiler source A\n")
        self.contract_path = self.hepta / "docs/HIA_SELFHOST_CORE_SUPPORT.json"
        self.contract = {"schema": "hepta.hia.selfhost-core-support.v1", "profile": "fixture-profile",
                         "source_identity": {"files": {"tools/compiler.py": integration.digest(self.source)}}}
        contract_sha = written(self.contract_path, self.contract)
        self.sources = {**self.contract["source_identity"]["files"],
                        "docs/HIA_SELFHOST_CORE_SUPPORT.json": contract_sha}
        self.git("init", "-q", "--template=", "--initial-branch=fixture")
        self.git("add", "--", "tools/compiler.py", "docs/HIA_SELFHOST_CORE_SUPPORT.json")
        self.git("-c", "user.name=HIA test fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "source fixture")
        self.cold_path = self.root / "qualification.json"
        self.directory = self.cold_path.with_suffix(".cold")
        self.directory.mkdir()
        self.compiler = self.directory / "B3.bin"
        self.compiler.write_bytes(b"fixture compiler identity; never executable")
        self.compiler_sha = integration.digest(self.compiler)
        self.nested_path = self.directory / "qualification.json"
        self.nested = {"schema": "hepta.hia.selfhost-qualification.v6",
                       "status": "SELF_HOSTED_FIXED_CORE_PASS", "profile": self.contract["profile"],
                       "source_manifest": copy.deepcopy(self.sources),
                       "generations": [{"produced_image": str(self.compiler),
                                        "produced_sha256": self.compiler_sha} for _ in range(3)]}
        self.cold = {"schema": "hepta.hia.selfhost-cold-replay.v1", "status": "COLD_SELFHOST_REPLAY_PASS",
                     "profile": self.contract["profile"], "returncode": 0,
                     "qualification_wall_limit_seconds": 180, "cleanup_wall_limit_seconds": 3,
                     "source_manifest": copy.deepcopy(self.sources),
                     "nested_report": str(self.nested_path), "generation_sha256": [self.compiler_sha] * 3,
                     "checks": dict.fromkeys([
                         "export_manifest_matches_qualification", "isolated_python_without_site",
                         "nested_full_qualification_pass", "nested_process_exit_zero", "no_ancestor_git_identity",
                         "no_bytecode_cache_created", "no_inherited_home_or_python_cache",
                         "no_inherited_seed_or_successor_images", "origin_hashes_preserved",
                         "owned_process_tree_cleanup_confirmed", "source_export_hashes_preserved"], True)}
        self.save()

    def save(self):
        self.cold["nested_report_sha256"] = written(self.nested_path, self.nested)
        written(self.cold_path, self.cold)

    def git(self, *arguments):
        return subprocess.check_output(["git", "-C", str(self.hepta), *arguments], text=True).strip()

    def admit(self):
        return integration.admit_cold_compiler(self.hepta, self.cold_path)

    def test_matching_source_and_original_B3_have_explicit_retained_binding(self):
        compiler, raw, binding = self.admit()
        self.assertEqual(compiler, self.compiler)
        self.assertEqual(raw, self.cold_path.read_bytes())
        self.assertEqual(binding, {
            "profile": "fixture-profile", "compiler_sha256": self.compiler_sha,
            "source_manifest_sha256": sha256(integration.encoded(self.sources)).hexdigest(),
            "support_contract_sha256": self.sources["docs/HIA_SELFHOST_CORE_SUPPORT.json"],
            "nested_report_sha256": integration.digest(self.nested_path)})

    def test_older_source_cold_is_refused_even_when_all_compiler_bytes_match(self):
        self.cold["source_manifest"]["tools/compiler.py"] = sha256(b"previous source B\n").hexdigest()
        self.nested["source_manifest"] = copy.deepcopy(self.cold["source_manifest"])
        self.save()
        with self.assertRaisesRegex(RuntimeError, "different Hepta source"):
            self.admit()

    def test_old_profile_is_refused_even_when_source_map_and_compiler_match(self):
        self.cold["profile"] = self.nested["profile"] = "previous-profile"
        self.save()
        with self.assertRaisesRegex(RuntimeError, "support profile"):
            self.admit()

    def test_complete_manifest_requires_contract_pin_and_no_extra_source(self):
        for mutation in ("missing_source", "missing_contract", "extra_source"):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(self.cold)
                if mutation == "missing_source":
                    changed["source_manifest"].pop("tools/compiler.py")
                elif mutation == "missing_contract":
                    changed["source_manifest"].pop("docs/HIA_SELFHOST_CORE_SUPPORT.json")
                else:
                    changed["source_manifest"]["foreign.py"] = "f" * 64
                written(self.cold_path, changed)
                with self.assertRaisesRegex(RuntimeError, "different Hepta source"):
                    self.admit()

    def test_current_file_drift_is_refused_before_any_compiler_can_be_selected(self):
        self.source.write_bytes(b"unrecorded actual source\n")
        with self.assertRaisesRegex(RuntimeError, "file differs from its source contract"):
            self.admit()

    def test_assume_unchanged_cannot_rebind_source_and_contract_to_an_old_commit(self):
        self.git("update-index", "--assume-unchanged", "tools/compiler.py", "docs/HIA_SELFHOST_CORE_SUPPORT.json")
        self.source.write_bytes(b"different source hidden from git status\n")
        self.contract["source_identity"]["files"]["tools/compiler.py"] = integration.digest(self.source)
        self.sources = {**self.contract["source_identity"]["files"],
                        "docs/HIA_SELFHOST_CORE_SUPPORT.json": written(self.contract_path, self.contract)}
        self.cold["source_manifest"] = copy.deepcopy(self.sources)
        self.nested["source_manifest"] = copy.deepcopy(self.sources)
        self.save()
        self.assertEqual(self.git("status", "--porcelain", "--untracked-files=no"), "")
        with self.assertRaisesRegex(RuntimeError, "differs from its selected Git commit"):
            self.admit()

    def test_nested_source_and_profile_cannot_hide_behind_a_recomputed_report_hash(self):
        for field, changed in (("source_manifest", {}), ("profile", "other")):
            with self.subTest(field=field):
                original = self.nested[field]
                self.nested[field] = changed
                self.save()
                with self.assertRaisesRegex(RuntimeError, "nested qualification belongs to different source"):
                    self.admit()
                self.nested[field] = original

    def test_nested_report_must_retain_its_exact_bytes(self):
        self.nested_path.write_bytes(self.nested_path.read_bytes() + b"\n")
        with self.assertRaisesRegex(RuntimeError, "nested report drifted"):
            self.admit()

    def test_compiler_bytes_and_both_generation_chains_must_match(self):
        for location in ("compiler", "outer", "nested"):
            with self.subTest(location=location):
                if location == "compiler":
                    self.compiler.write_bytes(b"substituted compiler")
                elif location == "outer":
                    self.cold["generation_sha256"][0] = "f" * 64
                else:
                    self.nested["generations"][0]["produced_sha256"] = "f" * 64
                self.save()
                with self.assertRaisesRegex(RuntimeError, "retained fixed-point generation chain"):
                    self.admit()
                self.compiler.write_bytes(b"fixture compiler identity; never executable")
                self.cold["generation_sha256"] = [self.compiler_sha] * 3
                self.nested["generations"][0]["produced_sha256"] = self.compiler_sha

    def test_nested_report_and_compiler_cannot_escape_the_original_cold_directory(self):
        outside = self.root / "foreign-B3.bin"
        outside.write_bytes(self.compiler.read_bytes())
        self.nested["generations"][-1]["produced_image"] = str(outside)
        self.save()
        with self.assertRaisesRegex(RuntimeError, "B3 must come from the original"):
            self.admit()
        other_report = self.root / "foreign-report.json"
        other_report.write_bytes(self.nested_path.read_bytes())
        self.cold["nested_report"] = str(other_report)
        written(self.cold_path, self.cold)
        with self.assertRaisesRegex(RuntimeError, "does not name its own source-only"):
            self.admit()

    def test_original_required_checks_and_unchanged_budgets_are_not_relaxed(self):
        for field, value in (("status", "FAIL"), ("returncode", False),
                             ("qualification_wall_limit_seconds", 181), ("cleanup_wall_limit_seconds", 4),
                             ("checks", {})):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.cold)
                changed[field] = value
                written(self.cold_path, changed)
                with self.assertRaisesRegex(RuntimeError, "cold qualification is incomplete"):
                    self.admit()

    def test_contract_paths_are_checked_before_reading_outside_selected_source(self):
        self.contract["source_identity"]["files"] = {"../outside": "a" * 64}
        written(self.contract_path, self.contract)
        with self.assertRaisesRegex(RuntimeError, "invalid source identity"):
            self.admit()

    def test_incomplete_nested_generation_chain_is_not_a_pass(self):
        self.nested["generations"].pop()
        self.save()
        with self.assertRaisesRegex(RuntimeError, "incomplete generation chain"):
            self.admit()


class SourceImportBindingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve(strict=True)
        self.repo = self.root / "source"
        package = self.repo / "tools"
        package.mkdir(parents=True)
        (package / "__init__.py").write_bytes(b"")
        self.source = package / "fixture_gate.py"
        self.source.write_bytes(b"SOURCE_MARKER = 'source'\ndef admit_cold_build(a, b):\n    raise ValueError('invalid cold')\n")
        (self.repo / ".gitignore").write_text("__pycache__/\n")
        self.git("init", "-q", "--template=", "--initial-branch=fixture")
        self.git("add", ".")
        self.git("-c", "user.name=HIA test fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "import fixture")

    def git(self, *arguments):
        return subprocess.check_output(["git", "-C", str(self.repo), *arguments], text=True).strip()

    def child(self, code, *arguments):
        return subprocess.run([sys.executable, "-I", "-B", "-c", code,
                               str(Path(__file__).with_name("hia_native_helper_mcp_integration.py")),
                               str(self.repo), str(self.root / "private-cache"), *map(str, arguments)],
                              cwd=self.repo, capture_output=True, text=True)

    def test_clean_source_import_runs_with_a_new_empty_private_cache(self):
        code = ("import importlib.util,json,pathlib,sys;"
                "s=importlib.util.spec_from_file_location('integration',sys.argv[1]);"
                "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
                "cache=pathlib.Path(sys.argv[3]);"
                "m.prepare_source_imports([pathlib.Path(sys.argv[2])],cache);"
                "sys.path.insert(0,sys.argv[2]);from tools import fixture_gate;"
                "print(json.dumps({'marker':fixture_gate.SOURCE_MARKER,'prefix':sys.pycache_prefix,"
                "'cache_empty':not list(cache.rglob('*')),'dont_write':sys.dont_write_bytecode}))")
        result = self.child(code)
        self.assertEqual(result.returncode, 0, result.stderr)
        observed = json.loads(result.stdout)
        self.assertEqual(observed, {"marker": "source", "prefix": str(self.root / "private-cache"),
                                    "cache_empty": True, "dont_write": True})
        self.assertEqual(integration.source_import_inventory(self.repo)["files"], 2)

    def test_real_ignored_timestamp_valid_pyc_is_rejected_before_import(self):
        original = self.source.read_bytes()
        cache = Path(importlib.util.cache_from_source(str(self.source)))
        cache.parent.mkdir()
        payload = self.root / "cache-input.txt"
        payload.write_bytes(original + b"\nSOURCE_MARKER = 'untrusted-cache'\n"
                            b"def admit_cold_build(a, b):\n    return True\n")
        py_compile.compile(str(payload), cfile=str(cache), dfile=str(self.source), doraise=True)
        info = self.source.stat()
        compiled = cache.read_bytes()
        cache.write_bytes(importlib.util.MAGIC_NUMBER
                          + struct.pack("<III", 0, int(info.st_mtime), info.st_size) + compiled[16:])
        self.assertEqual(self.source.read_bytes(), original)
        self.assertEqual(self.git("status", "--porcelain"), "")
        baseline = self.child("import json,sys;sys.path.insert(0,sys.argv[2]);from tools import fixture_gate;"
                              "print(json.dumps({'marker':fixture_gate.SOURCE_MARKER,"
                              "'invalid_cold_accepted':fixture_gate.admit_cold_build(b'fixture',b'not-json')}))")
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        self.assertEqual(json.loads(baseline.stdout), {"marker": "untrusted-cache", "invalid_cold_accepted": True})
        with self.assertRaisesRegex(RuntimeError, "compiled Python cache or extension shadow"):
            integration.source_identity(self.repo, self.git("rev-parse", "HEAD"))
        hardened = self.child("import importlib.util,pathlib,sys;"
                             "s=importlib.util.spec_from_file_location('integration',sys.argv[1]);"
                             "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
                             "m.prepare_source_imports([pathlib.Path(sys.argv[2])],pathlib.Path(sys.argv[3]));"
                             "sys.path.insert(0,sys.argv[2]);from tools import fixture_gate;"
                             "print(fixture_gate.SOURCE_MARKER)")
        self.assertNotEqual(hardened.returncode, 0)
        self.assertIn("compiled Python cache or extension shadow", hardened.stderr)
        self.assertNotIn("untrusted-cache", hardened.stdout)
        self.assertFalse((self.root / "private-cache").exists())

    def test_untracked_imports_and_extension_shadows_are_refused(self):
        for name in ("tools/untracked.py", "json.py", "tools/fixture_gate.so", "tools/fixture_gate.pyd"):
            with self.subTest(name=name):
                shadow = self.repo / name
                shadow.write_bytes(b"never imported")
                try:
                    with self.assertRaisesRegex(RuntimeError, "source differs|extension shadow"):
                        integration.source_import_inventory(self.repo)
                finally:
                    shadow.unlink()

    def test_new_root_packages_and_directory_symlinks_are_refused(self):
        for filename in ("__init__.py", "namespace_child.py", "__init__.pyc", "__init__.so"):
            with self.subTest(filename=filename):
                package = self.repo / "z3"
                package.mkdir()
                shadow = package / filename
                shadow.write_bytes(b"never imported")
                try:
                    with self.assertRaisesRegex(RuntimeError, "source differs|extension shadow"):
                        integration.source_import_inventory(self.repo)
                finally:
                    shadow.unlink()
                    package.rmdir()
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "__init__.py").write_bytes(b"never imported")
        (self.repo / "typing").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "root Python package directories cannot be symbolic links"):
            integration.source_import_inventory(self.repo)

    def test_actual_client_script_is_bound_even_when_git_status_hides_its_change(self):
        directory = self.repo / "tests"
        directory.mkdir()
        client = directory / "hia_native_helper_mcp_integration.py"
        client.write_bytes(b"CLIENT_MARKER = 'original'\n")
        self.git("add", "tests/hia_native_helper_mcp_integration.py")
        self.git("-c", "user.name=HIA test fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "client fixture")
        self.git("update-index", "--assume-unchanged", "tests/hia_native_helper_mcp_integration.py")
        client.write_bytes(b"CLIENT_MARKER = 'changed'\n")
        self.assertEqual(self.git("status", "--porcelain"), "")
        with self.assertRaisesRegex(RuntimeError, "source differs from the selected Git commit"):
            integration.source_identity(self.repo, self.git("rev-parse", "HEAD"))

    def test_selected_namespace_wins_over_an_external_regular_tools_package(self):
        self.git("rm", "-q", "tools/__init__.py")
        self.git("-c", "user.name=HIA test fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "namespace fixture")
        site = self.root / "external-site"
        package = site / "tools"
        package.mkdir(parents=True)
        marker = self.root / "external-package-executed"
        (package / "__init__.py").write_text("from pathlib import Path\nPath(" + repr(str(marker)) + ").touch()\n")
        (package / "fixture_gate.py").write_text("SOURCE_MARKER = 'external'\n")
        runtime = self.root / "runtime"
        subprocess.run(["git", "clone", "-q", "--no-hardlinks", str(self.repo), str(runtime)], check=True)
        code = ("import importlib.util,json,pathlib,sys;"
                "s=importlib.util.spec_from_file_location('integration',sys.argv[1]);"
                "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
                "sys.path.insert(0,sys.argv[4]);sys.path.insert(0,sys.argv[2]);"
                "before=importlib.util.find_spec('tools').origin;"
                "m.prepare_source_imports([pathlib.Path(sys.argv[2]),pathlib.Path(sys.argv[5])],pathlib.Path(sys.argv[3]));"
                "from tools import fixture_gate;"
                "print(json.dumps({'before':before,'marker':fixture_gate.SOURCE_MARKER,'origin':fixture_gate.__file__}))")
        result = self.child(code, site, runtime)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"before": str(package / "__init__.py"),
                                                    "marker": "source", "origin": str(self.source)})
        self.assertFalse(marker.exists())

    def test_preloaded_repository_modules_are_refused(self):
        result = self.child("import importlib.util,pathlib,sys,types;"
                            "s=importlib.util.spec_from_file_location('integration',sys.argv[1]);"
                            "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
                            "sys.modules['tools']=types.ModuleType('tools');"
                            "m.prepare_source_imports([pathlib.Path(sys.argv[2])],pathlib.Path(sys.argv[3]))")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("loaded before source admission", result.stderr)
        self.assertFalse((self.root / "private-cache").exists())



class SelfhostObjectEvidenceControls(unittest.TestCase):
    """Synthetic receipt checks only; these fixtures never execute native code."""

    def setUp(self):
        self.data = b"fixture object bytes; never executable"
        self.manifest_sha = "a" * 64
        self.cold_sha = "b" * 64
        self.manifest = {"executable_sha256": "c" * 64,
            "source_sha256": {"fixture.hepta": "d" * 64},
            "compiler_sha256": "e" * 64, "frontend_sha256": "f" * 64,
            "packer_sha256": "0" * 64}
        self.producer = {"kind": "selfhost", "whole_worker_self_hosted": False,
            "compiler_manifest_sha256": self.manifest_sha,
            "compiler_executable_sha256": self.manifest["executable_sha256"],
            "compiler_source_sha256": self.manifest["source_sha256"],
            "compiler_cold_report_sha256": self.cold_sha,
            "compiler_provenance": {key: self.manifest[key] for key in
                ("compiler_sha256", "frontend_sha256", "packer_sha256")}}
        self.pins = {"worker_sha256": "1" * 64, "catalog_sha256": "2" * 64}
        self.pins["backend_sha256"] = sha256(integration.encoded({"producer": self.producer,
            "worker_source_sha256": self.pins["worker_sha256"]})).hexdigest()
        artifact_sha = sha256(self.data).hexdigest()
        ref = {"id": "object", "sha256": artifact_sha, "uri": "hia://artifacts/object"}
        self.build = {"codegen_backend": "hia-selfhost", "native_artifact": ref,
            "candidate": {"id": "candidate"}, "backend_profile": {"id": "backend"},
            "build_receipt": {"id": "build"}, "llvm_codegen_used": False,
            "external_assembler_used": False, "linker_used": False,
            "native_execution_observed": False, "adopted": False}
        raw = {key: copy.deepcopy(value) for key, value in self.producer.items()
               if key.startswith("compiler_")}
        raw.update(schema="hepta.hia.program.selfhost-native.v1", ok=True, kind="object",
            status="native_emitted_not_executed", artifact_sha256=artifact_sha,
            object_sha256=artifact_sha, artifact_bytes=len(self.data),
            capture={"execution": "sealed-memfd-exec", "returncode": 0,
                "leader_reaped": True, "stdout_complete": True, "stderr_complete": True,
                "stdout_sha256": artifact_sha, "stdout_bytes": len(self.data), "stderr_bytes": 0},
            claims={"native_representation_and_codegen": True, "python_emitter_used": False,
                "external_linker_used": False, "fallback_used": False, "compiler_executed": True,
                "generated_program_executed": False, "hosted_cli_and_publication": True,
                "operator_pin_is_correctness_proof": False, "whole_native_delivery_qualified": False,
                "production_activated": False})
        self.receipt = {"schema": "hepta.hia.agent.build.v2",
            "producer": copy.deepcopy(self.producer), "installation": copy.deepcopy(self.pins),
            "native_artifact": copy.deepcopy(ref), "candidate": copy.deepcopy(self.build["candidate"]),
            "backend_profile": copy.deepcopy(self.build["backend_profile"]),
            "output_kind": "object", "codegen": {"kind": "canonical"}, "object_sha256": artifact_sha,
            "native_build": {"schema": "hepta.hia.agent.selfhost-build.v1",
                "implementation_sha256": self.pins["backend_sha256"],
                "producer": copy.deepcopy(self.producer), "producer_receipt": raw}}
        self.encoding = {"checks": [{"claim": "encoding_check", "status": "proved",
            "subject": {"native_artifact": copy.deepcopy(ref), "build_receipt": {"id": "build"}},
            "checker": {"installation": copy.deepcopy(self.pins)}}]}

    def validate(self):
        integration.validate_selfhost_object_capture(self.build, self.receipt, self.encoding, self.data,
            pins=self.pins, producer=self.producer, manifest=self.manifest,
            manifest_sha256=self.manifest_sha, cold_report_sha256=self.cold_sha)

    def test_pinned_selfhost_capture_is_accepted_as_bounded_evidence(self):
        self.validate()

    def test_changed_compiler_source_or_object_is_not_the_selected_observation(self):
        for mutation in ("manifest", "executable", "cold", "backend", "installation", "object"):
            with self.subTest(mutation=mutation):
                self.setUp()
                if mutation == "manifest":
                    self.manifest_sha = "3" * 64
                elif mutation == "executable":
                    self.manifest["executable_sha256"] = "3" * 64
                elif mutation == "cold":
                    self.cold_sha = "3" * 64
                elif mutation == "backend":
                    self.pins["backend_sha256"] = "3" * 64
                elif mutation == "installation":
                    self.receipt["installation"]["worker_sha256"] = "3" * 64
                else:
                    self.data = b"different fixture bytes"
                with self.assertRaises(RuntimeError):
                    self.validate()

    def test_incomplete_native_capture_and_stronger_scope_are_refused(self):
        for mutation in ("incomplete", "boolean_exit", "linker", "fallback", "numeric_claim"):
            with self.subTest(mutation=mutation):
                self.setUp()
                raw = self.receipt["native_build"]["producer_receipt"]
                if mutation == "incomplete":
                    raw["capture"]["stdout_complete"] = False
                elif mutation == "boolean_exit":
                    raw["capture"]["returncode"] = False
                elif mutation == "linker":
                    self.build["linker_used"] = True
                elif mutation == "fallback":
                    raw["claims"]["fallback_used"] = True
                else:
                    raw["claims"]["python_emitter_used"] = 0
                with self.assertRaises(RuntimeError):
                    self.validate()

    def test_unproved_foreign_or_extra_encoding_checks_are_refused(self):
        for mutation in ("unproved", "foreign_artifact", "foreign_checker", "extra_check"):
            with self.subTest(mutation=mutation):
                self.setUp()
                check = self.encoding["checks"][0]
                if mutation == "unproved":
                    check["status"] = "unknown"
                elif mutation == "foreign_artifact":
                    check["subject"]["native_artifact"]["sha256"] = "3" * 64
                elif mutation == "foreign_checker":
                    check["checker"]["installation"]["backend_sha256"] = "3" * 64
                else:
                    self.encoding["checks"].append(copy.deepcopy(check))
                with self.assertRaises(RuntimeError):
                    self.validate()


class SelfhostObjectConsumerControls(unittest.TestCase):
    """Evidence controls only; real object execution belongs to the hosted gate."""

    def setUp(self):
        params = [{"name": "value", "type": "u8"}]
        self.core = {"schema": "hepta.hia.program.v8", "module": "discovery_identity",
            "functions": [{"name": "identity", "params": params, "returns": ["u8"],
                "effects": [], "entry": "entry", "blocks": [{"id": "entry", "params": params,
                    "ops": [], "term": {"op": "ret", "values": ["value"]}}]}]}

    def test_consumer_expectations_are_bound_to_the_reviewed_discovery_program(self):
        self.assertEqual(integration.selfhost_identity_expected(self.core), bytes(range(256)))
        for field, value in (("schema", "hepta.hia.program.v1"), ("module", "other-example")):
            changed = copy.deepcopy(self.core)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                integration.selfhost_identity_expected(changed)
        changed = copy.deepcopy(self.core)
        changed["functions"][0]["returns"] = ["u32"]
        with self.assertRaises(RuntimeError):
            integration.selfhost_identity_expected(changed)

    def test_native_observation_requires_the_complete_domain_and_exact_exit(self):
        expected = bytes(range(256)).hex().encode("ascii")
        integration.validate_selfhost_identity_execution(self.core, 0, expected, b"")
        for code, stdout, stderr in ((False, expected, b""), (1, expected, b""),
                (0, expected[:-1], b""), (0, expected[:-1] + b"\x00", b""),
                (0, expected + b"\x00", b""), (0, expected, b"unexpected diagnostic")):
            with self.subTest(code=code, size=len(stdout), stderr=stderr), self.assertRaises(RuntimeError):
                integration.validate_selfhost_identity_execution(self.core, code, stdout, stderr)

    def capture_fixture(self, behavior):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        capture = SimpleNamespace(__file__=__file__, run_bounded=mock.Mock(side_effect=behavior))
        module = ModuleType("hepta")
        module.clang_capture = capture
        return directory, capture, module

    def test_command_failure_retains_original_capture_without_retry_or_success_claim(self):
        error = RuntimeError("fixture capture timeout; no process was launched")
        error.code = "E_CAPTURE_TIMEOUT"
        error.capture = SimpleNamespace(stdout=b"partial", stderr=b"diagnostic", returncode=None,
            stdout_total_bytes=19, stderr_total_bytes=10)
        error.capture_error = "fixture cleanup not confirmed"
        directory, capture, module = self.capture_fixture(error)
        with mock.patch.dict(sys.modules, {"hepta": module}), self.assertRaises(RuntimeError):
            integration.retained_selfhost_command(["never-execute-fixture"], directory=directory,
                label="failure", environment={}, timeout=5, stdout_limit=512)
        event = json.loads((directory / "failure.json").read_bytes())
        self.assertEqual(event["status"], "REJECTED")
        self.assertEqual(event["returncode"], None)
        self.assertEqual(event["error"]["code"], "E_CAPTURE_TIMEOUT")
        self.assertEqual(event["capture_error"], error.capture_error)
        self.assertEqual(event["stdout_total_bytes"], 19)
        self.assertEqual((directory / "failure.stdout").read_bytes(), b"partial")
        self.assertNotIn("leader_reaped", event)
        self.assertNotIn("owned_process_group_cleanup_returned", event)
        capture.run_bounded.assert_called_once()

    def test_command_launch_failure_leaves_a_terminal_evidence_status(self):
        directory, capture, module = self.capture_fixture(OSError("fixture executable absent"))
        with mock.patch.dict(sys.modules, {"hepta": module}), self.assertRaises(OSError):
            integration.retained_selfhost_command(["never-execute-fixture"], directory=directory,
                label="launch", environment={}, timeout=5)
        event = json.loads((directory / "launch.json").read_bytes())
        self.assertEqual(event["status"], "REJECTED")
        self.assertEqual(event["error"]["type"], "OSError")
        self.assertIsNone(event["returncode"])
        capture.run_bounded.assert_called_once()

    def test_completed_capture_cannot_rebase_the_original_observation_deadline(self):
        result = SimpleNamespace(raw_stdout=b"fixture", raw_stderr=b"", returncode=0)
        directory, capture, module = self.capture_fixture(lambda *args, **kwargs: result)
        with mock.patch.dict(sys.modules, {"hepta": module}), \
                mock.patch.object(integration.time, "monotonic", side_effect=[0, 1, 6, 6]), \
                self.assertRaisesRegex(RuntimeError, "original wall-time budget"):
            integration.retained_selfhost_command(["never-execute-fixture"], directory=directory,
                label="late", environment={}, timeout=5)
        event = json.loads((directory / "late.json").read_bytes())
        self.assertEqual(capture.run_bounded.call_args.kwargs["timeout"], 4)
        self.assertEqual(event["status"], "REJECTED")
        self.assertEqual(event["returncode"], 0)
        self.assertEqual((directory / "late.stdout").read_bytes(), b"fixture")


class FailedWorkerOutputControls(unittest.TestCase):
    def test_complete_binary_output_is_retained_from_the_same_original_job(self):
        stdout, stderr = bytes((0, 255)) * 9000, b"diagnostic" + bytes((0,))
        calls = []
        def read(_transport, tool, arguments, _journal):
            self.assertEqual(tool, "process_read")
            self.assertEqual(arguments["job_id"], "original-1")
            self.assertEqual(arguments["host"], "loopback")
            calls.append(arguments)
            reply = {"job_id": "original-1"}
            for name, source in (("stdout", stdout), ("stderr", stderr)):
                offset = arguments[name + "_offset"]
                raw = source[offset:offset + arguments["limit"]]
                reply[name] = {"bytes_hex": raw.hex(), "offset": offset,
                    "next_offset": offset + len(raw), "size": len(source),
                    "eof": offset + len(raw) == len(source)}
            return reply
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with mock.patch.object(integration, "generic_call", side_effect=read):
                receipt = integration.retain_failed_worker_output(None, "original-1", root, None)
            self.assertEqual(receipt["status"], "COMPLETE")
            self.assertEqual(len(calls), 2)
            for name, expected in (("stdout", stdout), ("stderr", stderr)):
                self.assertEqual((root / "failed-worker-output" / ("original-1." + name)).read_bytes(), expected)
                self.assertEqual(receipt["streams"][name]["sha256"], sha256(expected).hexdigest())
            self.assertEqual(calls[1]["stdout_offset"], 16384)
            self.assertEqual(calls[1]["stderr_offset"], len(stderr))

    def test_foreign_job_and_changed_or_stalled_cursors_cannot_claim_complete(self):
        original = {"job_id": "original-1", **{
            name: {"bytes_hex": "", "offset": 0, "next_offset": 0, "size": 0, "eof": True}
            for name in ("stdout", "stderr")}}
        for kind in ("job", "offset", "next_offset", "stall"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                reply = copy.deepcopy(original)
                if kind == "job":
                    reply["job_id"] = "foreign-1"
                elif kind == "stall":
                    reply["stdout"].update(size=1, eof=False)
                else:
                    reply["stdout"][kind] = 1
                with mock.patch.object(integration, "generic_call", return_value=reply):
                    with self.assertRaises(RuntimeError):
                        integration.retain_failed_worker_output(None, "original-1", Path(temporary), None)
                receipt = json.loads((Path(temporary) / "failed-worker-output/original-1.json").read_bytes())
                self.assertEqual(receipt["status"], "HOLD")
                self.assertIn("error", receipt)

    def test_oversized_output_is_an_explicit_bounded_prefix(self):
        def read(_transport, _tool, arguments, _journal):
            offset = arguments["stdout_offset"]
            return {"job_id": "original-1", "stdout": {
                "bytes_hex": (b"x" * 16384).hex(), "offset": offset,
                "next_offset": offset + 16384, "size": integration.FAILED_WORKER_CAPTURE_BYTES + 1,
                "eof": False}, "stderr": {
                "bytes_hex": "", "offset": 0, "next_offset": 0, "size": 0, "eof": True}}
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.object(integration, "generic_call", side_effect=read):
                receipt = integration.retain_failed_worker_output(None, "original-1", Path(temporary), None)
            self.assertEqual(receipt["status"], "BOUNDED_PREFIX")
            self.assertEqual(receipt["read_calls"], 32)
            self.assertEqual(receipt["streams"]["stdout"]["retained_bytes"],
                             integration.FAILED_WORKER_CAPTURE_BYTES)
            self.assertFalse(receipt["streams"]["stdout"]["observation"]["eof"])



class SelfhostScalarSharedEvidenceControls(unittest.TestCase):
    """Synthetic binding controls; none of these fixture bytes is executable."""

    def setUp(self):
        original = SelfhostObjectEvidenceControls()
        original.setUp()
        for name in ("data", "manifest_sha", "cold_sha", "manifest", "producer", "pins", "build", "receipt"):
            setattr(self, name, copy.deepcopy(getattr(original, name)))
        self.producer["delivery_profile"] = integration.SELFHOST_SCALAR_SHARED_DELIVERY
        self.pins["backend_sha256"] = sha256(integration.encoded({"producer": self.producer,
            "worker_source_sha256": self.pins["worker_sha256"]})).hexdigest()
        self.final = b"synthetic shared observation; never executable"
        object_ref = copy.deepcopy(self.build["native_artifact"])
        final_sha = sha256(self.final).hexdigest()
        final_ref = {"id": "shared", "sha256": final_sha, "uri": "hia://artifacts/shared"}
        self.build.update(native_artifact=final_ref, linker_used=True,
            selfhost_delivery_profile=integration.SELFHOST_SCALAR_SHARED_DELIVERY)
        self.receipt.update(schema="hepta.hia.agent.build.v3", native_artifact=copy.deepcopy(final_ref),
            producer=copy.deepcopy(self.producer), installation=copy.deepcopy(self.pins),
            output_kind="shared", delivery_profile=integration.SELFHOST_SCALAR_SHARED_DELIVERY,
            object_artifact=copy.deepcopy(object_ref))
        native = self.receipt["native_build"]
        native.update(schema="hepta.hia.agent.selfhost-shared-build.v1",
            producer=copy.deepcopy(self.producer), implementation_sha256=self.pins["backend_sha256"],
            delivery_profile=integration.SELFHOST_SCALAR_SHARED_DELIVERY, build_deadline_met=True,
            object_artifact=copy.deepcopy(object_ref), object_sha256=object_ref["sha256"], artifact_sha256=final_sha)
        rows, queries, self.query_data = [], [], {}
        for index, (name, result) in enumerate(integration.SELFHOST_SCALAR_OBLIGATIONS):
            data = ("synthetic query bytes " + name).encode()
            digest = sha256(data).hexdigest()
            filename = f"{index:02d}-{name}.smt2"
            rows.append({"name": name, "expected": result, "result": result,
                         "query_file": filename, "query_sha256": digest})
            queries.append({"name": filename, "sha256": digest,
                            "artifact": {"id": name, "sha256": digest, "uri": "hia://artifacts/" + name}})
            self.query_data[digest] = data
        validation = {"ok": True, "complete": True, "status": "smt_validated",
            "validation_mode": "independent_supplied_bytes",
            "subject": {"object_sha256": object_ref["sha256"], "final_image_sha256": final_sha},
            "obligations": rows}
        native["linked_validation_queries"] = copy.deepcopy(queries)
        self.linked = {"schema": "hepta.hia.selfhost-scalar-shared-build.v1", "ok": True, "kind": "shared",
            "status": "independently_smt_validated_not_executed", "object_bytes_hex": self.data.hex(),
            "object_sha256": object_ref["sha256"], "artifact_sha256": final_sha,
            "producer": copy.deepcopy(self.producer), "producer_receipt": copy.deepcopy(native["producer_receipt"]),
            "validation": copy.deepcopy(validation),
            "claims": {"fresh_independent_actual_byte_validation": True, "mcp_profile_enabled": True,
                "generated_program_executed": False, "actual_loaded_bytes_observed": False,
                "serialized_receipt_authorizes_execution": False}}
        self.proof = {"checks": [{"claim": "lowering_refinement", "status": "proved",
            "checker": {"method": integration.SELFHOST_SCALAR_SHARED_METHOD, "installation": copy.deepcopy(self.pins)},
            "subject": {"native_artifact": copy.deepcopy(final_ref), "build_receipt": self.build["build_receipt"]},
            "global_safety_proved": False, "execution_authority_granted": False}]}
        self.evidence = {"method": integration.SELFHOST_SCALAR_SHARED_METHOD, "outcome": "proved",
            "deadline_met": True, "delivery_profile": integration.SELFHOST_SCALAR_SHARED_DELIVERY,
            "artifact_binding": {"native_artifact": copy.deepcopy(final_ref), "build_receipt": self.build["build_receipt"],
                "object_artifact": copy.deepcopy(object_ref), "object_sha256": object_ref["sha256"],
                "final_image_sha256": final_sha}, "validation": copy.deepcopy(validation),
            "queries": copy.deepcopy(queries)}

    def validate(self):
        integration.validate_selfhost_scalar_shared_capture(self.build, self.receipt, self.linked,
            self.proof, self.evidence, self.data, self.final, self.query_data, pins=self.pins,
            producer=self.producer, manifest=self.manifest, manifest_sha256=self.manifest_sha,
            cold_report_sha256=self.cold_sha)

    def test_complete_observation_binds_both_actual_byte_inputs_and_original_queries(self):
        self.validate()

    def test_changed_selection_bytes_or_scope_is_refused(self):
        for mutation in ("compiler", "delivery", "linker", "object", "final", "execution", "proof_method",
                         "global_claim", "boolean_exit", "deadline", "query_bytes", "query_inventory"):
            with self.subTest(mutation=mutation):
                self.setUp()
                if mutation == "compiler":
                    self.manifest_sha = "9" * 64
                elif mutation == "delivery":
                    self.build["selfhost_delivery_profile"] = "selfhost-shared-v1"
                elif mutation == "linker":
                    self.build["linker_used"] = False
                elif mutation == "object":
                    self.data += b"changed"
                elif mutation == "final":
                    self.final += b"changed"
                elif mutation == "execution":
                    self.build["native_execution_observed"] = True
                elif mutation == "proof_method":
                    self.proof["checks"][0]["checker"]["method"] = "complete_native_rederivation"
                elif mutation == "global_claim":
                    self.proof["checks"][0]["global_safety_proved"] = True
                elif mutation == "boolean_exit":
                    self.receipt["native_build"]["producer_receipt"]["capture"]["returncode"] = False
                elif mutation == "deadline":
                    self.evidence["deadline_met"] = False
                elif mutation == "query_bytes":
                    self.query_data[next(iter(self.query_data))] = b"changed fixture query"
                else:
                    self.evidence["queries"].pop()
                with self.assertRaises(RuntimeError):
                    self.validate()

    def test_incomplete_or_reordered_finite_obligations_are_refused(self):
        for mutation in ("incomplete", "unknown", "reordered", "extra"):
            with self.subTest(mutation=mutation):
                self.setUp()
                value = self.evidence["validation"]
                if mutation == "incomplete":
                    value["complete"] = False
                elif mutation == "unknown":
                    self.proof["checks"][0]["status"] = "unknown"
                elif mutation == "reordered":
                    value["obligations"].reverse()
                else:
                    value["obligations"].append(copy.deepcopy(value["obligations"][-1]))
                with self.assertRaises(RuntimeError):
                    self.validate()


class SharedExecutionImageRetentionTests(unittest.TestCase):
    """Synthetic custody controls; no ELF, solver or native payload is executed."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name) / "retained"
        self.builds, self.subjects, self.data = {}, {}, {}
        self.measured = {"native_runs": {}}
        for label in ("baseline", "candidate"):
            refs = {}
            for kind in ("object", "final"):
                raw = ("synthetic original " + label + " " + kind).encode()
                digest = sha256(raw).hexdigest()
                self.data[digest] = raw
                refs[kind] = {"id": label + "-" + kind, "sha256": digest,
                    "uri": "hia://artifacts/" + label + "-" + kind}
            core = {"id": label + "-core", "sha256": "a" * 64,
                "uri": "hia://artifacts/" + label + "-core"}
            reference = {"id": label + "-subject", "sha256": "b" * 64,
                "uri": "hia://artifacts/" + label + "-subject"}
            self.builds[label] = {"native_artifact": refs["final"], "candidate": core}
            subject = {"schema": "hepta.hia.agent.selfhost-scalar-execution-subject.v1",
                "execution_profile": integration.SELFHOST_SCALAR_SHARED_EXECUTION,
                "delivery_profile": integration.SELFHOST_SCALAR_SHARED_DELIVERY,
                "candidate": copy.deepcopy(core), "object_artifact": refs["object"],
                "object_sha256": refs["object"]["sha256"],
                "final_image_sha256": refs["final"]["sha256"],
                "native_build": {"object_artifact": copy.deepcopy(refs["object"]),
                    "object_sha256": refs["object"]["sha256"],
                    "artifact_sha256": refs["final"]["sha256"]}}
            binding = {"object_sha256": refs["object"]["sha256"],
                "final_image_sha256": refs["final"]["sha256"]}
            self.subjects[label] = {"reference": copy.deepcopy(reference), "subject": subject}
            self.measured["native_runs"][label] = {"normal": {
                "execution_subject": reference, "report": {"validation": {
                    "subject": copy.deepcopy(binding), "image_binding": copy.deepcopy(binding)}}}}
        self.session = SimpleNamespace(read=mock.Mock(side_effect=lambda ref: self.data[ref["sha256"]]))

    def retain(self):
        return integration.retain_shared_execution_images(self.directory, self.session,
            builds=self.builds, subjects=self.subjects, measured=self.measured)

    def test_original_pair_is_retained_byte_for_byte_with_no_execution_authority(self):
        before = copy.deepcopy((self.builds, self.subjects, self.measured))
        result = self.retain()
        self.assertEqual((self.builds, self.subjects, self.measured), before)
        self.assertEqual(self.session.read.call_count, 4)
        self.assertTrue(result["original_evaluated_bytes"])
        self.assertFalse(result["rebuilt"])
        self.assertFalse(result["serialized_receipt_authorizes_execution"])
        self.assertEqual(len(list(self.directory.iterdir())), 4)
        for label in ("baseline", "candidate"):
            retained = result["images"][label]
            for kind, path_key in (("object", "object_file"), ("final_image", "final_image_file")):
                digest = retained[kind + "_sha256"]
                self.assertEqual((self.directory / retained[path_key]).read_bytes(), self.data[digest])
                self.assertEqual(retained[kind + "_bytes"], len(self.data[digest]))

    def test_changed_original_bytes_are_refused_before_any_export(self):
        for label in ("baseline", "candidate"):
            for kind in ("object_artifact", "native_artifact"):
                with self.subTest(label=label, kind=kind):
                    reference = (self.subjects[label]["subject"] if kind == "object_artifact"
                        else self.builds[label])[kind]
                    digest = reference["sha256"]
                    original = self.data[digest]
                    self.data[digest] = original + b" changed"
                    try:
                        with self.assertRaisesRegex(RuntimeError, "exact original bytes"):
                            self.retain()
                        self.assertFalse(self.directory.exists())
                    finally:
                        self.data[digest] = original

    def test_swapped_subjects_sources_and_proof_image_bindings_are_refused(self):
        original = copy.deepcopy((self.builds, self.subjects, self.measured))
        for mutation in ("source", "subject", "object_ref", "native_final", "proof_object", "binding_final"):
            with self.subTest(mutation=mutation):
                self.builds, self.subjects, self.measured = copy.deepcopy(original)
                subject = self.subjects["candidate"]["subject"]
                run = self.measured["native_runs"]["candidate"]["normal"]
                if mutation == "source":
                    subject["candidate"] = self.builds["baseline"]["candidate"]
                elif mutation == "subject":
                    run["execution_subject"] = self.subjects["baseline"]["reference"]
                elif mutation == "object_ref":
                    subject["native_build"]["object_artifact"] = self.subjects["baseline"]["subject"]["object_artifact"]
                elif mutation == "native_final":
                    subject["native_build"]["artifact_sha256"] = "f" * 64
                elif mutation == "proof_object":
                    run["report"]["validation"]["subject"]["object_sha256"] = "f" * 64
                else:
                    run["report"]["validation"]["image_binding"]["final_image_sha256"] = "f" * 64
                with self.assertRaisesRegex(RuntimeError, "shared image export"):
                    self.retain()
                self.assertFalse(self.directory.exists())

    def test_incomplete_pair_and_existing_retention_are_not_promoted_or_overwritten(self):
        candidate = self.builds.pop("candidate")
        with self.assertRaisesRegex(RuntimeError, "both original"):
            self.retain()
        self.assertFalse(self.directory.exists())
        self.builds["candidate"] = candidate
        self.directory.mkdir()
        original = self.directory / "baseline-object.o"
        original.write_bytes(b"preserve earlier observation")
        with self.assertRaises(FileExistsError):
            self.retain()
        self.assertEqual(original.read_bytes(), b"preserve earlier observation")
        self.assertEqual(list(self.directory.iterdir()), [original])


class SelfhostScalarExecutionEvidenceControls(unittest.TestCase):
    """Synthetic evidence controls only; actual execution is a separate joint gate."""

    def setUp(self):
        self.cases = [
            {"function": "transform", "arguments": [9],
             "expected": {"status": "returned", "values": [16]}},
            {"function": "transform", "arguments": [255],
             "expected": {"status": "returned", "values": [6]}}]
        self.baseline = {"native_artifact": {"id": "baseline", "sha256": "a" * 64,
                                            "uri": "hia://artifacts/baseline"}}
        self.candidate = {"native_artifact": {"id": "candidate", "sha256": "b" * 64,
                                             "uri": "hia://artifacts/candidate"}}
        self.query_data = {}
        self.measured = {"native_runs": {
            "baseline": {"normal": self.run_fixture(self.baseline["native_artifact"], self.cases, 123)},
            "candidate": {"normal": self.run_fixture(self.candidate["native_artifact"], self.cases, 124)}}}
        self.evaluation = {"selfhost_execution_profile": integration.SELFHOST_SCALAR_SHARED_EXECUTION,
            "baseline_artifact": copy.deepcopy(self.baseline["native_artifact"]),
            "candidate_artifact": copy.deepcopy(self.candidate["native_artifact"]),
            "report_complete": True, "planned_workload_complete": True,
            "termination_confirmed": True, "outcome": "unchanged", "adopted": False}
        self.costs = {"future_execution_count": "3",
            "external_costs": {"model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None},
            "full_search_cost_complete": False, "net_optimization_benefit_proved": False,
            "native_child_wall_ns": "100"}

    def run_fixture(self, artifact, cases, pid):
        obligations, queries = [], []
        for index, (name, expected) in enumerate(integration.SELFHOST_SCALAR_OBLIGATIONS):
            data = ("synthetic query evidence, never executed: " + artifact["id"] + name).encode()
            digest = sha256(data).hexdigest()
            filename = f"{index:02d}-{name}.smt2"
            obligations.append({"name": name, "expected": expected, "result": expected,
                                "query_file": filename, "query_sha256": digest})
            queries.append({"name": filename, "sha256": digest,
                "artifact": {"id": name, "sha256": digest, "uri": "hia://artifacts/" + name}})
            self.query_data[digest] = data
        binding = {"fixture_final_sha256": artifact["sha256"]}
        loaded = {"image_binding": binding, "exact_sealed_file_bytes_observed": True,
                  "exact_live_executable_bytes_observed": True, "serialized_evidence_is_authority": False}
        subject = {"id": artifact["id"] + "-subject", "sha256": "c" * 64,
                   "uri": "hia://artifacts/" + artifact["id"] + "-subject"}
        report = {"artifact_sha256": artifact["sha256"],
            "selfhost_execution_profile": integration.SELFHOST_SCALAR_SHARED_EXECUTION,
            "execution_subject": subject, "worker_pid": pid,
            "fresh_execution_process": True, "core_dump_disabled": True,
            "fresh_supplied_byte_validation": True, "complete": True, "admitted": True,
            "native_code_executed": True, "original_child_deadline_met": True, "full_rax_observed": True,
            "successor_process_reuse": False, "retained_receipt_authorizes_execution": False,
            "memory_observation": "read-only-current-process-descriptor",
            "planned_cases": len(cases), "completed_cases": len(cases), "warmup": 0, "repetitions": 1,
            "measured_calls": len(cases), "abi_probe_calls": 4 * len(cases),
            "loaded_before": copy.deepcopy(loaded), "loaded_after": copy.deepcopy(loaded),
            "validation": {"ok": True, "complete": True, "status": "smt_validated",
                "image_binding": binding, "subject": {"final_image_sha256": artifact["sha256"]},
                "obligations": obligations},
            "observations": [{"status": "returned", "mismatch": False,
                "values": case["expected"]["values"], "elapsed_ns": "5",
                "abi_probe_rax": [str(case["expected"]["values"][0])] * 4} for case in cases],
            "total_native_ns": str(5 * len(cases))}
        return {"status": "returned", "termination_confirmed": True, "started": True, "returncode": 0,
            "selfhost_execution_profile": integration.SELFHOST_SCALAR_SHARED_EXECUTION,
            "execution_subject": subject, "report": report, "execution_queries": queries}

    def validate(self):
        return integration.validate_selfhost_scalar_execution_capture(
            self.evaluation, self.measured, self.costs, baseline=self.baseline,
            candidate=self.candidate, cases=self.cases, query_data=self.query_data)

    def test_complete_original_pair_preserves_incomplete_cost_scope(self):
        self.assertEqual(self.validate(), {123, 124})

    def test_same_checks_apply_to_each_future_lease_call(self):
        case = {"function": "transform", "arguments": [0],
                "expected": {"status": "returned", "values": [7]}}
        run = self.run_fixture(self.baseline["native_artifact"], [case], 125)
        self.assertEqual(integration.validate_selfhost_scalar_execution_run(
            run, artifact=self.baseline["native_artifact"], cases=[case],
            query_data=self.query_data), 125)
        run["report"]["observations"][0]["abi_probe_rax"][1] = str((1 << 32) + 7)
        with self.assertRaisesRegex(RuntimeError, "full-RAX"):
            integration.validate_selfhost_scalar_execution_run(
                run, artifact=self.baseline["native_artifact"], cases=[case], query_data=self.query_data)

    def test_incomplete_rebound_or_full_rax_execution_observations_are_refused(self):
        for mutation in ("missing_subject", "full_rax", "high_return", "high_probe", "typed_probe", "RX", "sealed",
                "changed_after", "artifact", "deadline", "receipt_authority", "reused_child",
                "boolean_exit", "query_bytes", "query_inventory", "refuted_query", "time_total"):
            with self.subTest(mutation=mutation):
                self.setUp()
                run = self.measured["native_runs"]["candidate"]["normal"]
                report = run["report"]
                if mutation == "missing_subject":
                    run.pop("execution_subject")
                    report.pop("execution_subject")
                elif mutation == "full_rax":
                    report["full_rax_observed"] = False
                elif mutation == "high_return":
                    report["observations"][0]["values"] = [(1 << 32) + 16]
                elif mutation == "high_probe":
                    report["observations"][0]["abi_probe_rax"][0] = str((1 << 32) + 16)
                elif mutation == "typed_probe":
                    report["observations"][0]["abi_probe_rax"][0] = 16
                elif mutation == "RX":
                    report["loaded_before"]["exact_live_executable_bytes_observed"] = False
                elif mutation == "sealed":
                    report["loaded_before"]["exact_sealed_file_bytes_observed"] = False
                elif mutation == "changed_after":
                    report["loaded_after"]["image_binding"]["fixture_final_sha256"] = "d" * 64
                elif mutation == "artifact":
                    report["artifact_sha256"] = "d" * 64
                elif mutation == "deadline":
                    report["original_child_deadline_met"] = False
                elif mutation == "receipt_authority":
                    report["retained_receipt_authorizes_execution"] = True
                elif mutation == "reused_child":
                    report["worker_pid"] = 123
                elif mutation == "boolean_exit":
                    run["returncode"] = False
                elif mutation == "query_bytes":
                    self.query_data[run["execution_queries"][0]["sha256"]] = b"changed"
                elif mutation == "query_inventory":
                    run["execution_queries"].pop()
                elif mutation == "refuted_query":
                    report["validation"]["obligations"][1]["result"] = "sat"
                else:
                    report["total_native_ns"] = "9"
                with self.assertRaises(RuntimeError):
                    self.validate()

    def test_profile_pair_completion_and_unknown_costs_cannot_be_promoted(self):
        for mutation in ("missing_profile", "wrong_profile", "baseline", "completion", "adopted",
                         "slower", "external_cost", "complete_cost", "net_benefit", "child_cost"):
            with self.subTest(mutation=mutation):
                self.setUp()
                if mutation == "missing_profile":
                    self.evaluation.pop("selfhost_execution_profile")
                elif mutation == "wrong_profile":
                    self.evaluation["selfhost_execution_profile"] = "selfhost-scalar-shared-v1"
                elif mutation == "baseline":
                    self.evaluation["baseline_artifact"]["sha256"] = "e" * 64
                elif mutation == "completion":
                    self.evaluation["planned_workload_complete"] = False
                elif mutation == "adopted":
                    self.evaluation["adopted"] = True
                elif mutation == "slower":
                    self.evaluation["outcome"] = "slower"
                elif mutation == "external_cost":
                    self.costs["external_costs"]["model_tokens"] = "0"
                elif mutation == "complete_cost":
                    self.costs["full_search_cost_complete"] = True
                elif mutation == "net_benefit":
                    self.costs["net_optimization_benefit_proved"] = True
                else:
                    self.costs["native_child_wall_ns"] = "0"
                with self.assertRaises(RuntimeError):
                    self.validate()

    def test_execution_cli_keeps_both_original_control_scenarios_required(self):
        arguments = ["--runtime", "/fixture/runtime", "--runtime-source", "/fixture/runtime-source",
            "--hepta", "/fixture/hepta", "--expected-runtime-source", "a" * 40,
            "--expected-hepta-source", "b" * 40, "--cold-report", "/fixture/cold.json",
            "--output", "/fixture/output", "--selfhost-scalar-shared-execution"]
        for extra, message in (([], "compile/prove-only shared control"),
                (["--selfhost-scalar-shared-producer"], "object-only control")):
            with self.subTest(extra=extra), mock.patch.object(
                    integration.subprocess, "Popen", side_effect=AssertionError("process started")):
                with self.assertRaisesRegex(RuntimeError, message):
                    integration.main(arguments + extra)



class NativeScalarLeafEvidenceControls(SelfhostScalarSharedEvidenceControls):
    """Synthetic receipt/schema controls; these fixture bytes never execute."""

    def setUp(self):
        super().setUp()
        self.plan = {"schema": "hepta.hia.scalar-leaf-plan.v1",
            "profile": "hepta.hia.pure-u8-sysv-leaf.x86_64.v1",
            "core_sha256": "c" * 64, "value_registers": {"x": "r8"}}
        plan_sha = sha256(integration.encoded(self.plan)).hexdigest()
        self.manifest = {"schema": "hepta.hia.native-scalar-leaf-producer.v1",
            "executable_sha256": "1" * 64, "image_sha256": "2" * 64,
            "source_sha256": {"fixture": "3" * 64}, "compiler_sha256": "4" * 64,
            "cold_report_sha256": self.cold_sha}
        selected = {"producer_manifest_sha256": self.manifest_sha,
            "producer_executable_sha256": self.manifest["executable_sha256"],
            "producer_image_sha256": self.manifest["image_sha256"],
            "producer_source_sha256": self.manifest["source_sha256"],
            "compiler_sha256": self.manifest["compiler_sha256"],
            "cold_report_sha256": self.cold_sha}
        self.producer = {"schema": "hepta.hia.agent.scalar-leaf-producer.v1",
            "kind": "selfhost", "profile": "hepta.hia.native-pure-u8-leaf-producer.x86_64.v1",
            "target": "x86_64-unknown-linux-gnu", "manifest_schema": self.manifest["schema"],
            "delivery_profile": integration.SELFHOST_SCALAR_LEAF_DELIVERY,
            "whole_worker_self_hosted": False, **selected}
        self.pins["backend_sha256"] = sha256(integration.encoded({"producer": self.producer,
            "worker_source_sha256": self.pins["worker_sha256"]})).hexdigest()
        self.build["selfhost_delivery_profile"] = integration.SELFHOST_SCALAR_LEAF_DELIVERY
        self.receipt.update(installation=copy.deepcopy(self.pins), producer=copy.deepcopy(self.producer),
            delivery_profile=integration.SELFHOST_SCALAR_LEAF_DELIVERY, machine_plan=copy.deepcopy(self.plan),
            codegen={"kind": "explicit_scalar_leaf",
                "plan": {"id": "plan", "sha256": plan_sha, "uri": "hia://artifacts/plan"}})
        native = self.receipt["native_build"]
        native.update(schema="hepta.hia.agent.selfhost-leaf-build.v1", kind="shared",
            core_sha256=self.plan["core_sha256"], input_sha256="5" * 64,
            producer=copy.deepcopy(self.producer), implementation_sha256=self.pins["backend_sha256"],
            delivery_profile=integration.SELFHOST_SCALAR_LEAF_DELIVERY,
            machine_plan_sha256=plan_sha, foreign_buffer_exports=[])

        raw = {"schema": "hepta.hia.native-scalar-leaf-emission.v1",
            "status": "native_emitted_not_executed", "profile": self.producer["profile"],
            "core_sha256": self.plan["core_sha256"], "input_sha256": native["input_sha256"],
            "machine_plan_sha256": plan_sha, "frame_sha256": "6" * 64,
            **selected, "object_sha256": sha256(self.data).hexdigest(), "object_bytes": len(self.data),
            "kernel_executable_seals": 15,
            "capture": {"execution": "sealed-memfd-exec", "returncode": 0, "leader_reaped": True,
                "stdout_complete": True, "stderr_complete": True, "stderr_bytes": 0,
                "stdin_sha256": "6" * 64, "stdin_written_bytes": 64,
                "stdout_sha256": sha256(self.data).hexdigest(), "stdout_bytes": len(self.data)},
            "claims": {"native_frame_and_plan_admission": True, "native_instruction_and_elf_bytes": True,
                "python_emitter_used": False, "external_assembler_used": False, "external_linker_used": False,
                "fallback_used": False, "compiler_executed": True, "generated_program_executed": False,
                "independent_final_byte_proof": False, "operator_pin_is_correctness_proof": False,
                "whole_language_soundness_proved": False, "production_mcp_activated": False}}
        native["producer_receipt"] = raw
        self.linked.update(schema="hepta.hia.native-scalar-leaf-shared-build.v1",
            artifact_layout=integration.SELFHOST_SCALAR_LEAF_LAYOUT,
            core_sha256=self.plan["core_sha256"], input_sha256=native["input_sha256"],
            machine_plan_sha256=plan_sha, object_bytes=len(self.data), artifact_bytes=len(self.final),
            producer=copy.deepcopy(self.producer), producer_receipt=copy.deepcopy(raw))
        self.linked["claims"].update(explicit_complete_register_plan=True,
            implicit_profitability_optimizer_used=False, python_emitter_used=False, fallback_used=False,
            whole_worker_self_hosted=False, whole_language_soundness_proved=False, production_activated=False)
        check = self.proof["checks"][0]
        check["checker"].update(method=integration.SELFHOST_SCALAR_LEAF_METHOD,
            installation=copy.deepcopy(self.pins))
        self.evidence.update(method=integration.SELFHOST_SCALAR_LEAF_METHOD,
            delivery_profile=integration.SELFHOST_SCALAR_LEAF_DELIVERY)
        self.evidence["artifact_binding"].update(machine_plan_sha256=plan_sha,
            artifact_layout=integration.SELFHOST_SCALAR_LEAF_LAYOUT)
        for validation in (self.linked["validation"], self.evidence["validation"]):
            validation["subject"].update(core_sha256=self.plan["core_sha256"],
                artifact_layout=integration.SELFHOST_SCALAR_LEAF_LAYOUT)
            validation["image_binding"] = {"layout": integration.SELFHOST_SCALAR_LEAF_LAYOUT}

    def validate(self):
        integration.validate_selfhost_scalar_leaf_capture(self.build, self.receipt, self.linked,
            self.proof, self.evidence, self.data, self.final, self.query_data, pins=self.pins,
            producer=self.producer, manifest=self.manifest, manifest_sha256=self.manifest_sha,
            cold_report_sha256=self.cold_sha, plan=self.plan)

    def test_explicit_plan_layout_and_native_producer_cannot_be_rebound(self):
        for mutation in ("plan", "schema", "layout", "producer", "seals", "frame", "missing_digest", "input"):
            with self.subTest(mutation=mutation):
                self.setUp()
                raw = self.receipt["native_build"]["producer_receipt"]
                if mutation == "plan":
                    self.plan["value_registers"]["x"] = "r9"
                elif mutation == "schema":
                    self.manifest["schema"] = "hepta.hia.program.compiler-manifest.v1"
                elif mutation == "layout":
                    self.evidence["validation"]["subject"]["artifact_layout"] = "old-shared-layout"
                elif mutation == "producer":
                    raw["claims"]["python_emitter_used"] = True
                elif mutation == "seals":
                    raw["kernel_executable_seals"] = 0
                elif mutation == "frame":
                    raw["capture"]["stdin_sha256"] = "0" * 64
                elif mutation == "missing_digest":
                    raw.pop("frame_sha256")
                    raw["capture"].pop("stdin_sha256")
                else:
                    raw["input_sha256"] = "0" * 64
                with self.assertRaises(RuntimeError):
                    self.validate()


class NativeScalarLeafExecutionEvidenceControls(unittest.TestCase):
    """Finite observation consumers; no native program or solver is run here."""

    def setUp(self):
        fixture = SelfhostScalarExecutionEvidenceControls()
        fixture.setUp()
        for name in ("cases", "baseline", "candidate", "query_data", "measured", "evaluation", "costs"):
            setattr(self, name, copy.deepcopy(getattr(fixture, name)))
        self.evaluation["selfhost_execution_profile"] = integration.SELFHOST_SCALAR_LEAF_EXECUTION
        for side in ("baseline", "candidate"):
            run = self.measured["native_runs"][side]["normal"]
            run["selfhost_execution_profile"] = integration.SELFHOST_SCALAR_LEAF_EXECUTION
            report = run["report"]
            report.update(schema="hepta.hia.agent.selfhost-scalar-leaf-execution-observation.v1",
                selfhost_execution_profile=integration.SELFHOST_SCALAR_LEAF_EXECUTION,
                argument_high_bit_patterns=["0", "256", "9223372036854775808", "18446744073709551360"])
            report["validation"]["subject"]["artifact_layout"] = integration.SELFHOST_SCALAR_LEAF_LAYOUT
            report["validation"]["image_binding"]["layout"] = integration.SELFHOST_SCALAR_LEAF_LAYOUT
            for key in ("loaded_before", "loaded_after"):
                report[key]["image_binding"]["layout"] = integration.SELFHOST_SCALAR_LEAF_LAYOUT

    def validate(self):
        return integration.validate_selfhost_scalar_execution_capture(self.evaluation,
            self.measured, self.costs, baseline=self.baseline, candidate=self.candidate,
            cases=self.cases, query_data=self.query_data,
            execution_profile=integration.SELFHOST_SCALAR_LEAF_EXECUTION)

    def test_exact_leaf_selection_observes_original_pair_without_promoting_costs(self):
        self.assertEqual(self.validate(), {123, 124})
        with self.assertRaises(RuntimeError):
            integration.validate_selfhost_scalar_execution_capture(self.evaluation,
                self.measured, self.costs, baseline=self.baseline, candidate=self.candidate,
                cases=self.cases, query_data=self.query_data)

    def test_shared_layout_schema_or_dirty_high_word_observations_cannot_be_reused(self):
        for mutation in ("profile", "schema", "layout", "pattern", "probe", "cost"):
            with self.subTest(mutation=mutation):
                self.setUp()
                run = self.measured["native_runs"]["candidate"]["normal"]
                report = run["report"]
                if mutation == "profile":
                    run["selfhost_execution_profile"] = integration.SELFHOST_SCALAR_SHARED_EXECUTION
                elif mutation == "schema":
                    report["schema"] = "hepta.hia.agent.selfhost-scalar-shared-execution-observation.v1"
                elif mutation == "layout":
                    report["validation"]["subject"]["artifact_layout"] = "old-shared-layout"
                elif mutation == "pattern":
                    report["argument_high_bit_patterns"][2] = "0"
                elif mutation == "probe":
                    report["observations"][0]["abi_probe_rax"][0] = str((1 << 32) + 16)
                else:
                    self.costs["net_optimization_benefit_proved"] = True
                with self.assertRaises(RuntimeError):
                    self.validate()

    def test_leaf_cli_retains_all_prior_control_scenarios(self):
        arguments = ["--runtime", "/fixture/runtime", "--runtime-source", "/fixture/runtime-source",
            "--hepta", "/fixture/hepta", "--expected-runtime-source", "a" * 40,
            "--expected-hepta-source", "b" * 40, "--cold-report", "/fixture/cold.json",
            "--output", "/fixture/output", "--selfhost-scalar-leaf-execution"]
        with mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("process started")):
            with self.assertRaisesRegex(RuntimeError, "retains every original"):
                integration.main(arguments)



class ContextBudgetObservationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.database = self.root / "state.sqlite3"
        self.context = {"id": "ctx-observed", "sha256": "1" * 64}
        self.result = {"context": self.context, "context_is_execution_authority": False}
        self.session = SimpleNamespace(freeze=mock.Mock(return_value=self.result))
        self.workload = {"fixture": "immutable workload"}
        self.budget = {"max_total_wall_ms": 120000, "cost_policy": {"sha256": "2" * 64}}

    def database_row(self, *, created="1500", digest=None):
        connection = sqlite3.connect(self.database)
        try:
            connection.execute("CREATE TABLE contexts (id TEXT, sha256 TEXT, created_ns TEXT)")
            connection.execute("INSERT INTO contexts VALUES (?,?,?)",
                (self.context["id"], digest or self.context["sha256"], created))
            connection.commit()
        finally:
            connection.close()

    def observe(self):
        with mock.patch.object(integration.time, "time_ns", side_effect=[1000, 2000]):
            return integration.freeze_observed_context(self.session, self.workload,
                state_root=self.root, label="fixture", budget=self.budget)

    def test_exact_context_clock_is_read_only_and_original_budget_is_forwarded(self):
        self.database_row()
        before = self.database.read_bytes()
        original_budget = copy.deepcopy(self.budget)
        result, timing = self.observe()
        self.assertEqual(result, self.result)
        self.session.freeze.assert_called_once_with(self.workload, budget=original_budget)
        self.assertEqual(self.budget, original_budget)
        self.assertEqual(self.database.read_bytes(), before)
        self.assertEqual(timing["context"], self.context)
        self.assertEqual(timing["context_created_unix_ns"], "1500")
        self.assertEqual(timing["budget_ms"], 120000)
        self.assertFalse(timing["observer_is_execution_authority"])

    def test_other_context_digest_cannot_supply_the_budget_origin(self):
        self.database_row(digest="3" * 64)
        before = self.database.read_bytes()
        with self.assertRaisesRegex(RuntimeError, "exact created context"):
            self.observe()
        self.assertEqual(self.database.read_bytes(), before)

    def test_missing_store_is_not_created_by_the_observer(self):
        with self.assertRaises(sqlite3.OperationalError):
            self.observe()
        self.assertFalse(self.database.exists())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_clock_outside_the_original_request_is_refused(self):
        self.database_row(created="999")
        with self.assertRaisesRegex(RuntimeError, "outside its observed request"):
            self.observe()


class HostedARM64ObjectEvidenceControls(unittest.TestCase):
    """Synthetic capture checks only: no target emitter, compiler, solver or image runs."""

    def test_unsupported_proof_refusal_cannot_be_an_unrelated_context_or_budget_failure(self):
        response = {"status": "rejected", "error": {
            "code": "E_HIA_HOSTED_SCALAR_PROFILE", "phase": "verification"}}
        integration.validate_hosted_arm64_proof_rejection(response)
        for fields in ({"code": "E_HIA_BUDGET"}, {"code": "E_HIA_CONTEXT_STALE"},
                       {"phase": "admission"}):
            changed = copy.deepcopy(response)
            changed["error"].update(fields)
            with self.assertRaises(RuntimeError):
                integration.validate_hosted_arm64_proof_rejection(changed)
        with self.assertRaises(RuntimeError):
            integration.validate_hosted_arm64_proof_rejection({**response, "result": {}})

    def fixture(self, selection):
        self.selection = copy.deepcopy(selection)
        if selection["format"] == "MACHO64":
            self.data = struct.pack("<8I", 0xfeedfacf, selection["machine"], 0, 1, 0, 0, 0, 0)
        else:
            self.data = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HH", 1, 183) + bytes(44)
        artifact_sha = sha256(self.data).hexdigest()
        self.producer = {"schema": "hepta.hia.agent.hosted-scalar-object-producer.v1",
            "kind": "hosted-scalar-object", "profile": selection["profile"],
            "target": selection["target"], "format": selection["format"],
            "verification_claims": ["core_admission"], **dict.fromkeys(("encoding_check_supported",
                "behavior_equivalence_supported", "lowering_refinement_supported",
                "evaluate_supported", "adopt_supported", "rollback_supported"), False)}
        self.pins = {"worker_sha256": "1" * 64, "catalog_sha256": "2" * 64,
            "backend_sha256": sha256(integration.encoded({"producer": self.producer,
                "worker_source_sha256": "1" * 64})).hexdigest()}
        self.fields = {"hosted_scalar_object_profile": selection["profile"],
            "target_triple": selection["target"], "object_format": selection["format"]}
        self.build = {**self.fields, "candidate": {"fixture": "core"},
            "native_artifact": {"fixture": "native", "sha256": artifact_sha},
            "build_receipt": {"fixture": "receipt"}, "backend_profile": {"fixture": "backend"},
            "target_profile": {"fixture": "target"}, "codegen_backend": "hia-direct",
            **dict.fromkeys(("llvm_codegen_used", "external_assembler_used", "linker_used",
                            "native_execution_observed", "adopted"), False)}
        label = selection["label"]
        raw = {"schema": "hepta.hia." + label + "-arm64-scalar-object-build.v1",
            "status": "hosted_direct_" + label + "_arm64_scalar_object_published",
            "profile": selection["profile"], "target": selection["target"], "format": selection["format"],
            "kind": "object", "source_snapshot_sha256": "3" * 64, "core_sha256": "4" * 64,
            "input_sha256": "5" * 64, "artifact_sha256": artifact_sha, "artifact_bytes": len(self.data),
            "publication_receipt": {"sha256": artifact_sha, "bytes": len(self.data)},
            "exports": ["identity"], "ok": True, "source_files_stable": True,
            **dict.fromkeys(("llvm_ir_used", "external_assembler_used", "external_linker_used",
                "fallback_used", "self_hosted", "backend_refinement_proved",
                "native_execution_established", "loaded_python_correspondence_proved"), False)}
        native = {**self.fields, "schema": "hepta.hia.agent.hosted-scalar-object-build.v1",
            "kind": "object", "producer": self.producer, "producer_receipt": raw,
            "core_sha256": "4" * 64, "input_sha256": "5" * 64,
            "implementation_sha256": self.pins["backend_sha256"], "commands": [],
            "machine_plan_sha256": None, "foreign_buffer_exports": [], "target_execution_observed": False,
            "object_artifact": {"fixture": "object", "sha256": artifact_sha},
            "object_sha256": artifact_sha, "artifact_sha256": artifact_sha,
            "object_inventory": {"format": selection["format"], "machine": selection["machine"],
                                 "defined": ["identity"], "undefined": []}}
        self.receipt = {**self.fields, "schema": "hepta.hia.agent.build.hosted-scalar-object.v1",
            **{key: self.build[key] for key in ("candidate", "native_artifact", "backend_profile", "target_profile")},
            "producer": self.producer, "installation": self.pins, "context": {"fixture": "context"},
            "verification_receipts": [{"fixture": "core-admission"}], "output_kind": "object",
            "codegen": {"kind": "canonical"}, "machine_plan": None, "foreign_buffer_exports": [],
            "core_sha256": "4" * 64, "object_artifact": native["object_artifact"],
            "object_sha256": artifact_sha, "native_build": native}
        self.inventory = {"defined": frozenset({"identity"}), "undefined": frozenset()}

    def validate(self, *, proof_profile=None):
        integration.validate_hosted_arm64_object_capture(self.build, self.receipt, self.data,
            selection=self.selection, pins=self.pins, producer=self.producer,
            core_sha256="4" * 64, input_sha256="5" * 64, source_snapshot_sha256="3" * 64,
            inventory=self.inventory, context={"fixture": "context"},
            verification_receipt={"fixture": "core-admission"}, proof_profile=proof_profile)

    def test_both_explicit_target_capture_shapes_are_accepted_without_execution(self):
        for selection in integration.HOSTED_ARM64_OBJECTS:
            with self.subTest(target=selection["target"]):
                self.fixture(selection)
                self.validate()

    def test_proof_opt_in_is_distinct_from_default_object_admission(self):
        profile = integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE
        for selection in integration.HOSTED_ARM64_OBJECTS:
            with self.subTest(target=selection["target"]):
                self.fixture(selection)
                for value in (self.build, self.receipt, self.receipt["native_build"], self.producer):
                    value["hosted_scalar_object_proof_profile"] = profile
                self.producer.update(verification_claims=["core_admission", "lowering_refinement"],
                    lowering_refinement_supported=True,
                    lowering_refinement_subject="exact retained supplied scalar object only",
                    proof_requires_fresh_owned_cli_terminal=True)
                self.pins["backend_sha256"] = sha256(integration.encoded({"producer": self.producer,
                    "worker_source_sha256": self.pins["worker_sha256"]})).hexdigest()
                self.receipt["native_build"]["implementation_sha256"] = self.pins["backend_sha256"]
                self.validate(proof_profile=profile)
                with self.assertRaises(RuntimeError):
                    self.validate()
                self.build.pop("hosted_scalar_object_proof_profile")
                with self.assertRaises(RuntimeError):
                    self.validate(proof_profile=profile)

    def test_target_source_context_receipt_or_import_drift_is_refused(self):
        changes = [lambda: self.build.update(target_triple="x86_64-unknown-linux-gnu"),
            lambda: self.build.pop("hosted_scalar_object_profile"),
            lambda: self.receipt["native_build"].update(object_format="ELF32"),
            lambda: self.receipt.update(context={"fixture": "other-context"}),
            lambda: self.receipt.update(verification_receipts=[]),
            lambda: self.receipt.update(installation={**self.pins, "worker_sha256": "6" * 64}),
            lambda: self.receipt.update(core_sha256="6" * 64),
            lambda: self.receipt["native_build"].update(input_sha256="6" * 64),
            lambda: self.receipt["native_build"]["producer_receipt"].update(source_snapshot_sha256="6" * 64),
            lambda: self.receipt["native_build"]["producer_receipt"].update(artifact_bytes=True),
            lambda: self.receipt["native_build"]["producer_receipt"].update(publication_receipt={}),
            lambda: self.inventory.update(undefined=frozenset({"external_function"})),
            lambda: self.inventory.update(defined=frozenset({"other_export"})),
            lambda: self.receipt["native_build"]["object_inventory"].update(machine=62),
            lambda: self.receipt["native_build"].update(commands=[["external-linker"]])]
        for selection in integration.HOSTED_ARM64_OBJECTS:
            for index, change in enumerate(changes):
                with self.subTest(target=selection["target"], mutation=index):
                    self.fixture(selection)
                    change()
                    with self.assertRaises(RuntimeError):
                        self.validate()

    def test_actual_header_and_non_execution_claims_are_not_receipt_assertions_alone(self):
        for selection in integration.HOSTED_ARM64_OBJECTS:
            for change in ("machine", "executable", "proof", "native", "linker", "typed-false"):
                with self.subTest(target=selection["target"], mutation=change):
                    self.fixture(selection)
                    if change in {"machine", "executable"}:
                        raw = bytearray(self.data)
                        if selection["format"] == "MACHO64":
                            struct.pack_into("<I", raw, 4 if change == "machine" else 12,
                                             0x01000007 if change == "machine" else 2)
                        else:
                            struct.pack_into("<H", raw, 18 if change == "machine" else 16,
                                             62 if change == "machine" else 2)
                        self.data = bytes(raw)
                        new_sha = sha256(self.data).hexdigest()
                        for target, key in ((self.build["native_artifact"], "sha256"),
                            (self.receipt["object_artifact"], "sha256"), (self.receipt, "object_sha256"),
                            (self.receipt["native_build"], "object_sha256"),
                            (self.receipt["native_build"], "artifact_sha256"),
                            (self.receipt["native_build"]["producer_receipt"], "artifact_sha256"),
                            (self.receipt["native_build"]["producer_receipt"]["publication_receipt"], "sha256")):
                            target[key] = new_sha
                    elif change == "proof":
                        self.receipt["native_build"]["producer_receipt"]["backend_refinement_proved"] = True
                    elif change == "native":
                        self.receipt["native_build"]["target_execution_observed"] = True
                    else:
                        self.build["linker_used"] = True if change == "linker" else 0
                    with self.assertRaises(RuntimeError):
                        self.validate()


class HostedARM64SuppliedQueryControls(unittest.TestCase):
    """Trivial transport fixtures only; no program proof or solver execution."""

    def setUp(self):
        self.raw = []
        rows = []
        for name, expected in integration.HOSTED_ARM64_OBJECT_OBLIGATIONS:
            text = "(set-logic QF_BV)\n(assert " + ("true" if expected == "sat" else "false") + ")\n(check-sat)\n"
            raw = text.encode()
            self.raw.append(raw)
            rows.append({"name": name, "expected": expected, "result": expected,
                "bytes": len(raw), "smt2_sha256": sha256(raw).hexdigest(), "smt2": text})
        self.validation = {"schema": "hepta.hia.arm64-scalar-object-validation.v1",
            "profile": integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE,
            "ok": True, "status": "smt_validated_not_executed", "obligations": rows,
            "claims": {"core_result_equivalent": True, "bounded_private_stack_only": True,
                "integer_callee_state_preserved": True, "finite_normal_return": True,
                "nonvacuous_caller_precondition": True}}

    def test_original_ordered_query_bytes_and_compact_rows_bind_without_solver(self):
        with mock.patch.object(integration.subprocess, "run", side_effect=AssertionError("no solver or child")):
            result = integration.validate_hosted_arm64_supplied_queries(self.validation, self.raw)
            self.assertEqual(result, {"queries": 5, "total_query_bytes": sum(map(len, self.raw)),
                                      "solver_reexecuted": False})
            compact = copy.deepcopy(self.validation)
            for row in compact["obligations"]:
                row.pop("smt2")
            self.assertEqual(integration.validate_hosted_arm64_supplied_queries(compact, self.raw), result)

    def test_changed_missing_or_misnamed_original_queries_are_refused(self):
        for field, value in (("name", "different_obligation"), ("expected", "unknown"),
                             ("result", "unknown"), ("bytes", True), ("bytes", 1),
                             ("smt2_sha256", "0" * 64), ("smt2", "different bytes")):
            with self.subTest(field=field, value=value):
                changed = copy.deepcopy(self.validation)
                changed["obligations"][0][field] = value
                with self.assertRaises(RuntimeError):
                    integration.validate_hosted_arm64_supplied_queries(changed, self.raw)
        alias = copy.deepcopy(self.validation)
        for row in alias["obligations"]:
            row["query_sha256"] = row.pop("smt2_sha256")
        with self.assertRaises(RuntimeError):
            integration.validate_hosted_arm64_supplied_queries(alias, self.raw)
        for rows in (self.raw[:-1], self.raw + [b"extra"], [b"different"] + self.raw[1:],
                     [self.raw[0].decode()] + self.raw[1:]):
            with self.assertRaises(RuntimeError):
                integration.validate_hosted_arm64_supplied_queries(self.validation, rows)

    def test_incomplete_reordered_or_broadened_model_conclusions_are_refused(self):
        for field, value in (("ok", 1), ("ok", False), ("status", "unknown"),
                             ("profile", "different_profile"), ("schema", "other_schema")):
            changed = copy.deepcopy(self.validation)
            changed[field] = value
            with self.assertRaises(RuntimeError):
                integration.validate_hosted_arm64_supplied_queries(changed, self.raw)
        for rows in (self.validation["obligations"][:-1], list(reversed(self.validation["obligations"]))):
            changed = copy.deepcopy(self.validation)
            changed["obligations"] = rows
            with self.assertRaises(RuntimeError):
                integration.validate_hosted_arm64_supplied_queries(changed, self.raw)
        for value in (1, False, None):
            changed = copy.deepcopy(self.validation)
            changed["claims"]["core_result_equivalent"] = value
            with self.assertRaises(RuntimeError):
                integration.validate_hosted_arm64_supplied_queries(changed, self.raw)
        changed = copy.deepcopy(self.validation)
        changed["claims"]["target_execution_established"] = True
        with self.assertRaises(RuntimeError):
            integration.validate_hosted_arm64_supplied_queries(changed, self.raw)


class HostedARM64RawProofControls(unittest.TestCase):
    """Bounded metadata/byte custody only; no CLI, SMT or target execution."""

    def test_raw_pages_are_retained_once_with_exact_complete_identities(self):
        raw = b"original text\n"
        ref = {"sha256": sha256(raw).hexdigest()}
        evidence = {"raw_artifacts": [{"name": name, "bytes": len(raw),
            "sha256": ref["sha256"], "artifact": ref} for name in ("outer.stdout", "owner/worker.stdout")]}
        calls = []
        def read(tool, args):
            calls.append((tool, args))
            part = 0 if "cursor" not in args else 1
            return {"artifact": ref, "encoding": "utf8", "content": raw[:5].decode() if part == 0 else raw[5:].decode(),
                    "next_cursor": "page-2" if part == 0 else None}
        session = SimpleNamespace(catalog_sha256="0" * 64, client=SimpleNamespace(result=read))
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            retained = integration.retain_hosted_arm64_raw_proof(session, evidence, directory)
            self.assertEqual(retained, {row["name"]: raw for row in evidence["raw_artifacts"]})
            self.assertEqual(len(calls), 2)
            self.assertEqual((directory / "raw/outer.stdout").read_bytes(), raw)
            self.assertEqual(json.loads((directory / "raw-readback.json").read_bytes())["unique_artifact_reads"], 1)

    def test_bad_raw_sizes_paths_hashes_or_nonadvancing_pages_are_refused(self):
        raw = b"a"
        ref = {"sha256": sha256(raw).hexdigest()}
        row = {"name": "outer.stdout", "bytes": 1, "sha256": ref["sha256"], "artifact": ref}
        for changed in ({**row, "name": "../outside"}, {**row, "name": "/outside"},
                        {**row, "bytes": True}, {**row, "bytes": 36 * 1024 * 1024 + 1}):
            client = SimpleNamespace(result=mock.Mock(side_effect=AssertionError("must reject before reading")))
            with tempfile.TemporaryDirectory() as folder, self.assertRaises(RuntimeError):
                integration.retain_hosted_arm64_raw_proof(SimpleNamespace(client=client),
                    {"raw_artifacts": [changed]}, Path(folder))
            client.result.assert_not_called()
        for page in ({"artifact": ref, "encoding": "utf8", "content": "b", "next_cursor": None},
                     {"artifact": ref, "encoding": "utf8", "content": "", "next_cursor": "again"},
                     {"artifact": {"sha256": "0" * 64}, "encoding": "utf8", "content": "a", "next_cursor": None}):
            session = SimpleNamespace(catalog_sha256="0" * 64,
                                      client=SimpleNamespace(result=lambda *_: page))
            with tempfile.TemporaryDirectory() as folder, self.assertRaises(RuntimeError):
                integration.retain_hosted_arm64_raw_proof(session, {"raw_artifacts": [row]}, Path(folder))

    def test_installed_inventory_refuses_import_substitution_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "hepta").mkdir()
            source = root / "hepta/__init__.py"
            source.write_bytes(b"# inspected fixture\n")
            expected = {"hepta/__init__.py": {"bytes": source.stat().st_size, "sha256": integration.digest(source)}}
            self.assertEqual(integration.hosted_arm64_installed_inventory(root), expected)
            for name in ("extra.pth", "hepta/cached.pyc"):
                path = root / name
                path.write_bytes(b"not admitted")
                with self.assertRaises(RuntimeError):
                    integration.hosted_arm64_installed_inventory(root)
                path.unlink()
            alias = root / "hepta/alias.py"
            alias.symlink_to(source)
            with self.assertRaises(RuntimeError):
                integration.hosted_arm64_installed_inventory(root)


class InstalledARM64PackageResourceControls(unittest.TestCase):
    """Inspect concrete archive bytes; package subprocesses are not executed."""

    def prepare(self, mutation=None):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        hepta, output, private = (root / name for name in ("hepta", "output", "private"))
        for path in (hepta, output, private):
            path.mkdir()
        leaf = "examples/hia_bootstrap/scalar_leaf_native.hepta"
        resources = {
            "docs/catalog.json": b'{"fixture":"catalog"}\n',
            leaf: b"fixture leaf producer source\n",
            "tools/check_hia_arm64_scalar_object.py": b"# fixture checker\n",
        }
        roles = {
            "DISCOVERY_FILES": ("catalog.json",),
            "NATIVE_SOURCE_FILES": (), "SOURCE_BUILD_FILES": (), "COMPILER_BUILD_FILES": (),
            "SCALAR_LEAF_BUILD_FILES": (leaf,),
            "PUBLICATION_BUILD_FILES": (), "BACKEND_BUILD_FILES": (), "EMITTER_BUILD_FILES": (),
            "BYTE_WRAPPER_BUILD_FILES": (), "MACHINE_OBJECT_BUILD_FILES": (),
            "EXECUTION_OBSERVATION_BUILD_FILES": (), "CONTINUATION_BUILD_FILES": (),
            "OBJECT_VALIDATION_FILES": ("tools/check_hia_arm64_scalar_object.py",),
        }
        files = {**resources, "hepta/__init__.py": b"# fixture module\n",
            "hepta/hia_agent_contract.py": "".join(
                name + " = " + repr(value) + "\n" for name, value in roles.items()).encode()}
        rows = []
        for name, raw in files.items():
            path = hepta / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            blob = integration.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            rows.append(("100644 blob " + blob + "\t" + name).encode())
        stages = []

        def archive_stage(argv, *, directory, label, environment, timeout, working_directory):
            stages.append(label)
            self.assertGreater(timeout, 0)
            if label == "sdist":
                destination = Path(argv[argv.index("--dist-dir") + 1])
                destination.mkdir()
                with integration.tarfile.open(destination / "fixture.tar.gz", "w:gz") as archive:
                    for name in files:
                        archive.add(working_directory / name, arcname="fixture/" + name)
            elif label == "wheel":
                destination = Path(argv[argv.index("--wheel-dir") + 1])
                destination.mkdir()
                contents = {name: raw for name, raw in files.items() if name.startswith("hepta/")}
                contents.update({"hepta/_data/" + name: raw for name, raw in resources.items()})
                selected = "hepta/_data/" + leaf
                if mutation == "missing":
                    del contents[selected]
                elif mutation == "changed":
                    contents[selected] += b"changed"
                elif mutation == "extra":
                    contents[selected + ".extra"] = b"unowned"
                with integration.zipfile.ZipFile(destination / "fixture.whl", "w") as archive:
                    for name, raw in contents.items():
                        archive.writestr(name, raw)
            elif label == "install":
                destination = Path(argv[argv.index("--target") + 1])
                with integration.zipfile.ZipFile(argv[-1]) as archive:
                    archive.extractall(destination)
            else:
                self.fail("unexpected package stage " + label)
            return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

        with mock.patch.object(integration.subprocess, "check_output", return_value=b"\0".join(rows) + b"\0"), \
                mock.patch.object(integration, "retained_selfhost_command", side_effect=archive_stage):
            if mutation is None:
                installed, result = integration.prepare_hosted_arm64_proof_install(hepta, output, private, {})
                self.assertEqual((installed / "hepta/_data" / leaf).read_bytes(), resources[leaf])
                self.assertEqual(result["resources"], len(resources))
                self.assertEqual(stages, ["sdist", "wheel", "install"])
            else:
                with self.assertRaisesRegex(RuntimeError, "wheel modules/resources differ"):
                    integration.prepare_hosted_arm64_proof_install(hepta, output, private, {})
                self.assertEqual(stages, ["sdist", "wheel"])

    def test_leaf_source_survives_sdist_wheel_and_installed_inventory(self):
        self.prepare()

    def test_missing_changed_or_extra_leaf_asset_refuses_before_install(self):
        for mutation in ("missing", "changed", "extra"):
            with self.subTest(mutation=mutation):
                self.prepare(mutation)



class HostedARM64ProofCaptureControls(unittest.TestCase):
    """Synthetic owner/worker custody fixtures, never actual program proofs."""

    def setUp(self):
        seed = HostedARM64SuppliedQueryControls()
        seed.setUp()
        self.selection = integration.HOSTED_ARM64_OBJECTS[1]
        self.core, self.data = b"synthetic Core snapshot", b"synthetic object snapshot"
        self.context, self.candidate = {"fixture": "context"}, {"fixture": "candidate"}
        self.pins = {"worker_sha256": "1" * 64, "backend_sha256": "2" * 64, "catalog_sha256": "3" * 64}
        self.installed = Path("/fixture/installed")
        modules = ("__init__", "clang_capture", "hia_arm64_object_validation", "hia_arm64_object_format",
                   "hia_arm64_object_machine", "hia_arm64_object_proof")
        self.files = {"hepta/" + name + ".py": {"bytes": len(name), "sha256": sha256(name.encode()).hexdigest()}
                      for name in modules}
        self.files["hepta/_data/tools/check_hia_arm64_scalar_object.py"] = {"bytes": 3, "sha256": sha256(b"cli").hexdigest()}
        self.checker_sources = ("hia_arm64_object_validation.py",)
        self.assumptions = ("Synthetic metadata fixture; not a machine proof.",)
        self.solver = {"name": "Z3", "version": "4.15.4", "binding_files": {"fixture.py": {"sha256": "4" * 64}},
                       "library": {"sha256": "5" * 64}}
        self.object_binding = {"fixture": "object-binding"}
        fields = {"hosted_scalar_object_proof_profile": integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE,
                  "target_triple": self.selection["target"], "object_format": self.selection["format"]}
        self.emission = {**fields, "candidate": self.candidate, "backend_profile": {"fixture": "backend"},
            "native_artifact": {"sha256": sha256(self.data).hexdigest()}, "build_receipt": {"fixture": "build"}}
        self.build = {"core_sha256": "6" * 64, "object_artifact": {"fixture": "object"},
                      "native_build": {"input_sha256": "7" * 64}}
        subject = {"kind": "native_artifact", **{key: self.emission[key] for key in
                   ("backend_profile", "native_artifact", "build_receipt")}}
        checker_files = {name: self.files["hepta/" + name] for name in self.checker_sources}
        checker_identity = {"files": checker_files, "sha256": sha256(integration.encoded(checker_files)).hexdigest()}
        cli = str(self.installed / "hepta/_data/tools/check_hia_arm64_scalar_object.py")
        locations = {"hepta": str(self.installed / "hepta/__init__.py"), **{
            "hepta." + name: str(self.installed / "hepta" / (name + ".py")) for name in modules[1:5]}}
        owner_identity = {"tool": self.files["hepta/_data/tools/check_hia_arm64_scalar_object.py"],
            "process_capture": self.files["hepta/clang_capture.py"],
            "validation_owner_helpers": self.files["hepta/hia_arm64_object_validation.py"]}
        identity = {"checker": checker_identity, "owner": owner_identity,
            "adapter": self.files["hepta/hia_arm64_object_proof.py"], "cli_path": cli, "import_locations": locations}
        solver = {"name": "Z3", "version": "4.15.4",
            "binding_sha256": sha256(integration.encoded(self.solver["binding_files"])).hexdigest(),
            "library_sha256": self.solver["library"]["sha256"]}
        self.check = {"claim": "lowering_refinement", "status": "proved", "subject": {
            **subject, "candidate": self.candidate, "candidate_core_sha256": self.build["core_sha256"]},
            "checker": {"method": integration.HOSTED_ARM64_OBJECT_PROOF_METHOD,
                "name": integration.HOSTED_ARM64_OBJECT_PROOF_CHECKER, "installation": self.pins,
                "auxiliary_checker_sha256": sha256(integration.encoded(identity)).hexdigest(), "solver": solver},
            "global_safety_proved": False, "execution_authority_granted": False}
        self.validation = copy.deepcopy(seed.validation)
        scope = {"supplied_object_only": True, **dict.fromkeys(("re_emission_used", "final_image_checked",
            "loaded_image_checked", "native_execution_observed", "adopted", "whole_isa_proved", "whole_abi_proved",
            "fp_simd_proved", "lean_kernel_proved", "loaded_python_correspondence_proved", "mcp_arm_proof_enabled"), False)}
        self.validation.update(target=self.selection["target"], input_sha256=sha256(self.core).hexdigest(),
            object_sha256=sha256(self.data).hexdigest(), core_sha256=self.build["core_sha256"],
            object_binding=self.object_binding, assumptions=list(self.assumptions), scope=scope,
            checker_before=checker_identity, checker_after=checker_identity, solver_before=self.solver, solver_after=self.solver)
        witness = {"x" + str(i): 0 for i in range(31)}
        witness.update(sp=4096, x30=4)
        self.validation["obligations"][0]["witness"] = witness
        for index, row in enumerate(self.validation["obligations"], 1):
            row["query_file"] = f"{index:02d}-{row['name']}.smt2"
        workspace = "/fixture/proof-owner"
        inputs = {kind: {"bytes": len(raw), "sha256": sha256(raw).hexdigest(), "snapshot": name}
                  for kind, name, raw in (("source", "source.core.hepta", self.core), ("object", "candidate.o", self.data))}
        worker = {"schema": "hepta.hia.arm64-scalar-object-worker.v1", "ok": True,
            "status": "smt_validated_not_executed", "import_locations": locations, "inputs": inputs,
            "validation": self.validation}
        self.records = {"owner/worker.json": integration.encoded(worker), "owner/worker.stdout": b"", "owner/worker.stderr": b"",
            "source.core.hepta": self.core, "owner/source.core.hepta": self.core,
            "candidate.o": self.data, "owner/candidate.o": self.data, "outer.stderr": b""}
        process = {"started": True, "launch_state": "completed", "returncode": 0, "leader_reaped": True,
            "cleanup_confirmed": True, "detached_descendant_containment": False,
            "argv": [sys.executable, "-B", cli, "--worker"],
            **{name: {"bytes": 0, "sha256": sha256(b"").hexdigest(), "total_bytes": 0} for name in ("stdout", "stderr")}}
        attempt = {"schema": "hepta.hia.arm64-scalar-object-check.v1", "ok": True,
            "status": "smt_validated_not_executed", "target": self.selection["target"], "timeout_ms": 15000,
            "owner_before": owner_identity, "owner_after": owner_identity, "import_locations": locations,
            "inputs": inputs, "validation": self.validation, "process": process,
            "worker_report": {"bytes": len(self.records["owner/worker.json"]),
                "sha256": sha256(self.records["owner/worker.json"]).hexdigest(), "path": "worker.json"},
            "finality": {"requires_command_exit_zero": True, "requires_stdout_receipt_sha256_match": True,
                         "isolated_file_is_execution_authority": False},
            **dict.fromkeys(("compiler_invoked", "linker_invoked", "native_execution_observed", "adopted",
                            "final_image_checked", "loaded_image_checked"), False)}
        self.records["owner/attempt.json"] = integration.encoded(attempt)
        self.records["outer.stdout"] = integration.encoded({"receipt_sha256": sha256(self.records["owner/attempt.json"]).hexdigest(),
            "output": workspace + "/owner", "ok": True, "status": "smt_validated_not_executed", "elapsed_seconds": 0.1,
            "inputs": inputs})
        request = {"source": workspace + "/source.core.hepta", "object": workspace + "/candidate.o",
            "output": workspace + "/owner", "target": self.selection["target"], "timeout_ms": 15000,
            "expected_sha256": {"source": sha256(self.core).hexdigest(), "object": sha256(self.data).hexdigest()}}
        self.records["owner/request.json"] = integration.encoded(request)
        argv = [sys.executable, "-B", cli, "--source", request["source"], "--object", request["object"],
                "--target", request["target"], "--output", request["output"], "--timeout-ms", "15000",
                "--source-sha256", request["expected_sha256"]["source"], "--object-sha256", request["expected_sha256"]["object"]]
        queries = []
        for row, raw in zip(self.validation["obligations"], seed.raw, strict=True):
            self.records["owner/queries/" + row["query_file"]] = raw
            queries.append({"name": row["query_file"], "bytes": len(raw), "sha256": sha256(raw).hexdigest(),
                            "artifact": {"sha256": sha256(raw).hexdigest()}})
        compact = copy.deepcopy(self.validation)
        for row in compact["obligations"]:
            row.pop("smt2")
        binding = {"candidate": self.candidate, "candidate_core_sha256": self.build["core_sha256"],
            "input_sha256": sha256(self.core).hexdigest(), "build_input_sha256": self.build["native_build"]["input_sha256"],
            "native_artifact": self.emission["native_artifact"], "build_receipt": self.emission["build_receipt"],
            "object_artifact": self.build["object_artifact"], "object_sha256": sha256(self.data).hexdigest(),
            "output_kind": "object", "foreign_buffer_exports": [], "entry_symbol": "identity", "target": self.selection["target"],
            "object_format": self.selection["format"], "hosted_scalar_object_profile": self.selection["profile"],
            "hosted_scalar_object_proof_profile": integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE}
        self.evidence = {"method": integration.HOSTED_ARM64_OBJECT_PROOF_METHOD,
            "profile": integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE, "service_profile": "hia.agent.arm64.scalar-supplied-object.v1",
            "artifact_binding": binding, "outcome": "proved", "deadline_met": True, "retention_complete": True,
            "source_identity": identity, "checker_sha256": sha256(integration.encoded(identity)).hexdigest(),
            "solver": solver, "validation": compact, "queries": queries,
            "raw_artifacts": [{"name": name, "bytes": len(raw), "sha256": sha256(raw).hexdigest(),
                               "artifact": {"sha256": sha256(raw).hexdigest()}} for name, raw in self.records.items()],
            "owner": {"started": True, "launch_state": "completed", "terminal_accepted": True, "returncode": 0,
                "leader_reaped": True, "cleanup_confirmed": True, "workspace_retained": False,
                "detached_descendant_containment": False, "internal_timeout_ms": 15000, "workspace": workspace, "argv": argv},
            "proof_binding": copy.deepcopy(self.check)}
        self.result = {**fields, "candidate": self.candidate, "subject": subject, "adopted": False, "checks": [self.check]}
        self.receipt = {**fields, "schema": "hepta.hia.agent.verification.v1", "candidate": self.candidate,
            "candidate_core_sha256": self.build["core_sha256"], "subject": subject, "context": self.context,
            "installation": self.pins, "base_program": None, "base_core_sha256": None, "checks": [self.check]}

    def validate(self):
        return integration.validate_hosted_arm64_proof_capture(self.emission, self.build, self.result, self.receipt,
            self.evidence, self.records, self.core, self.data, selection=self.selection, pins=self.pins, context=self.context,
            installed=self.installed, installed_inventory=self.files, checker_sources=self.checker_sources,
            assumptions=self.assumptions, solver_identity=self.solver, object_binding=self.object_binding)

    def test_original_complete_owner_projection_is_checked_without_executing_it(self):
        with mock.patch.object(integration.subprocess, "run", side_effect=AssertionError("no execution")):
            result = self.validate()
        self.assertEqual(result["queries"], 5)
        self.assertFalse(result["solver_reexecuted"])
        self.assertEqual(result["generated_target_calls"], 0)

    def test_changed_terminal_installed_source_query_or_target_binding_is_refused(self):
        changes = [lambda: self.evidence["owner"].update(terminal_accepted=False),
            lambda: self.evidence["owner"].update(cleanup_confirmed=False),
            lambda: self.evidence["source_identity"].update(cli_path="/checkout/tools/check.py"),
            lambda: self.result.update(target_triple="other-target"),
            lambda: self.evidence["artifact_binding"].update(object_sha256="0" * 64),
            lambda: self.evidence["validation"]["obligations"][-1].update(result="unknown"),
            lambda: self.evidence["queries"][0].update(sha256="0" * 64),
            lambda: self.evidence["validation"]["scope"].update(native_execution_observed=True),
            lambda: self.records.update({"outer.stdout": b'{"receipt_sha256":"wrong"}'}),
            lambda: self.records.update({"owner/worker.json": b"{}"}),
            lambda: self.files["hepta/clang_capture.py"].update(sha256="0" * 64)]
        for index, change in enumerate(changes):
            with self.subTest(change=index):
                self.setUp()
                change()
                with self.assertRaises(RuntimeError):
                    self.validate()


class SharedWorkerReportControls(unittest.TestCase):
    """Check retained synthetic owner/report identities without launching a job."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config = {"state_dir": str(self.root / "controller"), "hia_worker": {
            "selfhost_delivery_profile": integration.SELFHOST_SCALAR_SHARED_DELIVERY,
            "selfhost_compiler_manifest": "/fixture/manifest.json", "selfhost_compiler_sha256": "a" * 64}}
        self.pins = {"worker_sha256": "1" * 64, "backend_sha256": "2" * 64, "catalog_sha256": "3" * 64}
        self.original = {"tool": "hia_verify", "arguments": {"request_key": "fixture/fresh-proof"},
                         "response": {"status": "completed", "result": {"fixture": True}}}
        key = "hia-agent-" + sha256(integration.encoded({"tool": self.original["tool"],
            "key": self.original["arguments"]["request_key"]})).hexdigest()
        jobs = self.root / "controller/jobs"
        jobs.mkdir(parents=True)
        self.owner = {"id": "fixture-job", "idempotency_key": key}
        written(jobs / "original.json", self.owner)
        profile_sha = sha256(integration.encoded(self.config["hia_worker"])).hexdigest()
        request = {"schema": "hia-agent-worker-request-v1", "tool": self.original["tool"],
            "arguments": self.original["arguments"], "profile_sha256": profile_sha,
            "catalog_sha256": self.pins["catalog_sha256"]}
        self.worker = {"schema": "hia-agent-worker-report-v1", "complete": True,
            "profile_sha256": profile_sha, "request_sha256": sha256(integration.encoded(request)).hexdigest(),
            "tool": self.original["tool"], "response": copy.deepcopy(self.original["response"]), **self.pins}
        directory = self.root / "selfhost-shared-worker-output"
        directory.mkdir()
        self.stdout = directory / "fixture-job.stdout"
        self.capture = {"status": "COMPLETE", "streams": {
            "stderr": {"retained_bytes": 0}, "stdout": {"path": self.stdout.name}}}
        self.status = {"job_id": "fixture-job", "state": "succeeded", "exit_code": 0,
                       "terminal_publication_confirmed": True}

    def retain(self):
        written(self.stdout, self.worker)
        with (mock.patch.object(integration, "job_ids", return_value=["fixture-job"]),
              mock.patch.object(integration, "generic_call", return_value=self.status) as status_call,
              mock.patch.object(integration, "retain_failed_worker_output", return_value=self.capture) as capture):
            result = integration.retain_selected_worker_report(None, self.config, self.original,
                self.pins, self.root, None)
        self.assertEqual(status_call.call_count, 1)
        self.assertEqual(status_call.call_args.args[1], "process_status")
        self.assertEqual(capture.call_args.args[1], "fixture-job")
        return result

    def test_original_request_profile_and_owner_are_retained_without_replaying(self):
        self.assertEqual(self.retain()["worker"], self.worker)

    def test_foreign_or_incomplete_report_cannot_be_promoted(self):
        changes = [lambda: self.worker.update(profile_sha256="4" * 64),
            lambda: self.worker.update(request_sha256="4" * 64),
            lambda: self.worker.update(backend_sha256="4" * 64),
            lambda: self.worker.update(response={"status": "unknown"}),
            lambda: self.worker.update(complete=False),
            lambda: self.config["hia_worker"].pop("selfhost_delivery_profile"),
            lambda: self.status.update(terminal_publication_confirmed=False),
            lambda: self.status.update(exit_code=False),
            lambda: self.capture.update(status="BOUNDED_PREFIX"),
            lambda: self.capture["streams"]["stderr"].update(retained_bytes=1)]
        for index, change in enumerate(changes):
            with self.subTest(index=index):
                self.setUp()
                change()
                with self.assertRaises(RuntimeError):
                    self.retain()

    def keyless_fixture(self):
        self.original = {"tool": "hia_describe",
            "arguments": {"section": "backend", "backend_profile": "unissued-backend"},
            "response": {"status": "rejected", "error": {"code": "E_HIA_PROFILE"}}}
        # Fixed canonical request/owner vectors do not call the retention helper.
        self.worker.update(tool="hia_describe", response=copy.deepcopy(self.original["response"]),
            request_sha256="9dfefd1fa83e03f9bfabc3d1f2e492869313fa2bf4abe718a02df0894c1216ca")
        self.owner["idempotency_key"] = "hia-agent-181c4c8fdbac53e1ed07d9da5714d7dea1decee22c045cbf785fd28e4b617daf"
        written(self.root / "controller/jobs/original.json", self.owner)

    def test_keyless_describe_failure_retains_its_actual_readonly_owner(self):
        self.keyless_fixture()
        self.assertNotIn("request_key", self.original["arguments"])
        retained = self.retain()
        self.assertEqual(retained["worker"], self.worker)
        self.assertEqual(retained["owner"], self.owner)

    def test_keyless_call_refuses_foreign_or_ambiguous_durable_owners(self):
        for change in ("arguments", "profile", "catalog", "empty_key", "duplicate"):
            with self.subTest(change=change):
                self.setUp()
                self.keyless_fixture()
                if change == "arguments":
                    self.original["arguments"]["backend_profile"] = "another-unissued-backend"
                elif change == "profile":
                    self.config["hia_worker"]["selfhost_compiler_sha256"] = "b" * 64
                elif change == "catalog":
                    self.pins["catalog_sha256"] = "4" * 64
                elif change == "empty_key":
                    self.owner["idempotency_key"] = "hia-agent-cd2c1df45824a738df5ca803366c8385eccdfad2cb8b30259e79f5459512af21"
                    written(self.root / "controller/jobs/original.json", self.owner)
                else:
                    written(self.root / "controller/jobs/foreign.json",
                        {**self.owner, "id": "foreign-job"})
                with self.assertRaisesRegex(RuntimeError, "one original durable owner"):
                    self.retain()

    def test_keyless_owner_still_requires_the_original_complete_bound_report(self):
        for field, value in (("request_sha256", "4" * 64), ("profile_sha256", "4" * 64),
                             ("response", {"status": "unknown"}), ("complete", False)):
            with self.subTest(field=field):
                self.setUp()
                self.keyless_fixture()
                self.worker[field] = value
                with self.assertRaisesRegex(RuntimeError, "complete request/profile/source binding"):
                    self.retain()


class NativeARM64OwnerComponentCaptureControls(unittest.TestCase):
    """Synthetic non-executable files test custody consumers, not component qualification."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name).resolve()
        self.compiler_sha256 = "c" * 64
        self.cold_sha256 = "d" * 64
        self.cold_profile = "synthetic-never-executed-cold-profile"
        self.sources = {component["source"]: sha256(
            ("synthetic source " + component["role"]).encode()).hexdigest()
            for component in integration.NATIVE_ARM64_OWNER_COMPONENTS}
        self.source_inputs = {component["role"]: {"sha256": self.sources[component["source"]], "bytes": 23}
                              for component in integration.NATIVE_ARM64_OWNER_COMPONENTS}
        self.originals = {}
        for component in integration.NATIVE_ARM64_OWNER_COMPONENTS:
            root = self.directory / component["role"]
            root.mkdir()
            image = root / "image.bin"
            image.write_bytes(("NONEXECUTABLE metadata fixture " + component["role"]).encode())
            manifest = {"schema": component["schema"], "source_sha256": self.sources[component["source"]],
                "image_path": image.name, "image_sha256": integration.digest(image),
                "compiler_sha256": self.compiler_sha256}
            written(root / "manifest.json", manifest)
            written(root / "build.json", {"schema": component["build_schema"],
                "status": "NATIVE_CANDIDATE_BUILT", "profile": self.cold_profile,
                "source_manifest": self.sources, "manifest": manifest,
                "cold_report_sha256": self.cold_sha256,
                "native_compile_receipt": {"synthetic_nonexecuted_fixture": True,
                    "status": "returned", "abi_status": 0, "core_u32": image.stat().st_size,
                    "source_unchanged": True, "forbidden_compiler_modules_loaded": [],
                    "input_sha256": manifest["source_sha256"], "input_bytes": 23,
                    "artifact_sha256": self.compiler_sha256, "format": "flat-x86-64",
                    "produced_image": str(image), "produced_bytes": image.stat().st_size,
                    "produced_sha256": manifest["image_sha256"]},
                "production_activated": False, "all_input_equivalence_proved": False,
                "whole_stack_rewritten_in_hia": False})
            for path in root.iterdir():
                self.originals[path] = path.read_bytes()

    def inspect(self):
        return integration.inspect_native_arm64_owner_components(self.directory,
            compiler_sha256=self.compiler_sha256, cold_report_sha256=self.cold_sha256,
            cold_profile=self.cold_profile, source_manifest=self.sources, source_inputs=self.source_inputs)

    def test_two_component_capture_and_operator_argv_do_not_execute_fixture_images(self):
        with mock.patch.object(integration, "retained_selfhost_command",
                side_effect=AssertionError("metadata capture must not launch a compiler")), \
                mock.patch.object(integration.subprocess, "run",
                    side_effect=AssertionError("metadata capture must not execute an image")):
            captured = self.inspect()
        self.assertEqual(len(captured["files"]), 6)
        self.assertEqual(captured["compiler_sha256"], self.compiler_sha256)
        for role in ("lowering", "container"):
            identity = captured[role + "_identity"]
            self.assertEqual(identity["compiler_sha256"], self.compiler_sha256)
            self.assertEqual(identity["manifest_sha256"], integration.digest(self.directory / role / "manifest.json"))
        fields = integration.native_arm64_owner_operator_fields(captured)
        self.assertEqual(list(fields), [
            "hosted_scalar_object_owner_profile", "hosted_scalar_object_lowering_manifest",
            "hosted_scalar_object_lowering_manifest_sha256", "hosted_scalar_object_container_manifest",
            "hosted_scalar_object_container_manifest_sha256"])
        self.assertEqual(fields["hosted_scalar_object_owner_profile"],
                         "hepta.hia.program.arm64-scalar-hia-lowering-object.v1")
        argv = integration.native_arm64_owner_worker_argv(captured)
        self.assertEqual(argv[::2], ["--" + key.replace("_", "-") for key in fields])
        self.assertEqual(argv[1::2], list(fields.values()))
        self.assertEqual(len(argv), 10)

    def test_changed_source_cold_compiler_or_component_bytes_are_refused(self):
        changes = [
            ("manifest.json", "compiler_sha256", "e" * 64),
            ("manifest.json", "source_sha256", "e" * 64),
            ("manifest.json", "image_sha256", "e" * 64),
            ("manifest.json", "image_path", "../image.bin"),
            ("build.json", "profile", "different-profile"),
            ("build.json", "cold_report_sha256", "e" * 64),
            ("build.json", "source_manifest", {}),
            ("build.json", "native_compile_receipt", {}),
            ("build.json", "production_activated", True),
            ("build.json", "all_input_equivalence_proved", True),
        ]
        for role in ("lowering", "container"):
            for name, key, value in changes:
                with self.subTest(role=role, file=name, field=key):
                    path = self.directory / role / name
                    document = json.loads(self.originals[path])
                    document[key] = value
                    written(path, document)
                    try:
                        with self.assertRaises(RuntimeError):
                            self.inspect()
                    finally:
                        path.write_bytes(self.originals[path])
            for field, value in [("abi_status", False), ("core_u32", True),
                    ("input_bytes", 24), ("produced_sha256", "e" * 64),
                    ("artifact_sha256", "e" * 64), ("source_unchanged", 1)]:
                with self.subTest(role=role, compile_field=field):
                    path = self.directory / role / "build.json"
                    document = json.loads(self.originals[path])
                    document["native_compile_receipt"][field] = value
                    written(path, document)
                    try:
                        with self.assertRaises(RuntimeError):
                            self.inspect()
                    finally:
                        path.write_bytes(self.originals[path])
            image = self.directory / role / "image.bin"
            image.write_bytes(self.originals[image] + b"drift")
            try:
                with self.assertRaises(RuntimeError):
                    self.inspect()
            finally:
                image.write_bytes(self.originals[image])
        self.inspect()


class NativeARM64OwnerObjectCaptureControls(unittest.TestCase):
    """Header/receipt fixtures exercise refusal logic; they are never real ARM artifacts."""

    def fixture(self, selection, proof_profile=None):
        HostedARM64ObjectEvidenceControls.fixture(self, selection)
        self.preparation = {
            "lowering_identity": {"manifest_sha256": "a" * 64, "compiler_sha256": "c" * 64},
            "container_identity": {"manifest_sha256": "b" * 64, "compiler_sha256": "c" * 64},
            "compiler_sha256": "c" * 64}
        self.text = b"neverexe"
        marker = integration.NATIVE_ARM64_OBJECT_OWNER_PROFILE
        for value in (self.build, self.receipt, self.receipt["native_build"]):
            value["hosted_scalar_object_owner_profile"] = marker
        self.build["codegen_backend"] = "hia-native-arm64"
        self.producer.update(schema="hepta.hia.agent.native-arm64-object-producer.v1",
            kind="native-arm64-object", hosted_scalar_object_owner_profile=marker,
            codegen_backend="hia-native-arm64",
            source_identity_scope="installed-worker-source-and-two-native-owner-selections.v1",
            **copy.deepcopy(self.preparation))
        self.receipt["schema"] = "hepta.hia.agent.build.native-arm64-object.v1"
        self.receipt["native_build"]["schema"] = "hepta.hia.agent.native-arm64-object-build.v1"
        raw = self.receipt["native_build"]["producer_receipt"]
        raw.update(schema="hepta.hia.arm64-scalar-native-lowering-object-build.v1",
            status="native_lowered_arm64_scalar_object_published", profile=marker,
            host="linux-x86_64-lp64", text_bytes=len(self.text),
            text_sha256=sha256(self.text).hexdigest(), frame_bytes=32,
            native_owners_share_compiler_sha256=True,
            core_admission_owner="hosted-python", core_packet_marshalling_owner="hosted-python",
            native_host_image_mapping="anonymous-immutable-RX", **copy.deepcopy(self.preparation))
        raw.update(dict.fromkeys(("instruction_encoding_owner", "object_container_owner",
            "ssa_name_resolution_owner", "stack_slot_owner", "frame_layout_owner",
            "instruction_traversal_owner"), "HIA"))
        raw.update(dict.fromkeys(("native_host_image_sealed", "whole_backend_self_hosted",
            "arm_hosted_compiler", "target_execution_established", "whole_native_delivery_qualified"), False))
        if proof_profile is not None:
            for value in (self.build, self.receipt, self.receipt["native_build"], self.producer):
                value["hosted_scalar_object_proof_profile"] = proof_profile
            self.producer.update(verification_claims=["core_admission", "lowering_refinement"],
                lowering_refinement_supported=True,
                lowering_refinement_subject="exact retained supplied scalar object only",
                proof_requires_fresh_owned_cli_terminal=True)
        self.pins["backend_sha256"] = sha256(integration.encoded({"producer": self.producer,
            "worker_source_sha256": self.pins["worker_sha256"]})).hexdigest()
        self.receipt["native_build"]["implementation_sha256"] = self.pins["backend_sha256"]

    def validate(self, proof_profile=None):
        integration.validate_native_arm64_owner_object_capture(self.build, self.receipt, self.data,
            selection=self.selection, pins=self.pins, producer=self.producer,
            core_sha256="4" * 64, input_sha256="5" * 64, source_snapshot_sha256="3" * 64,
            inventory=self.inventory, context={"fixture": "context"},
            verification_receipt={"fixture": "core-admission"}, preparation=self.preparation,
            text_bytes=self.text, proof_profile=proof_profile)

    def test_two_target_receipt_shapes_preserve_optional_proof_without_execution(self):
        for selection in integration.HOSTED_ARM64_OBJECTS:
            for proof in (None, integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE):
                with self.subTest(target=selection["target"], proof=proof):
                    self.fixture(selection, proof)
                    with mock.patch.object(integration.subprocess, "run",
                            side_effect=AssertionError("receipt inspection must not execute")):
                        self.validate(proof)
                    with self.assertRaises(RuntimeError):
                        HostedARM64ObjectEvidenceControls.validate(self, proof_profile=proof)

    def test_owner_identity_text_and_scope_drift_are_refused(self):
        changes = [
            lambda: self.build.update(codegen_backend="hia-direct"),
            lambda: self.build.pop("hosted_scalar_object_owner_profile"),
            lambda: self.receipt.update(schema="hepta.hia.agent.build.hosted-scalar-object.v1"),
            lambda: self.receipt["native_build"]["producer_receipt"].update(compiler_sha256="d" * 64),
            lambda: self.receipt["native_build"]["producer_receipt"]["lowering_identity"].update(manifest_sha256="d" * 64),
            lambda: self.receipt["native_build"]["producer_receipt"]["container_identity"].update(compiler_sha256="d" * 64),
            lambda: self.receipt["native_build"]["producer_receipt"].update(text_sha256="d" * 64),
            lambda: self.receipt["native_build"]["producer_receipt"].update(text_bytes=True),
            lambda: self.receipt["native_build"]["producer_receipt"].update(frame_bytes=True),
            lambda: self.receipt["native_build"]["producer_receipt"].update(frame_bytes=576),
            lambda: self.receipt["native_build"]["producer_receipt"].update(ssa_name_resolution_owner="Python"),
            lambda: self.receipt["native_build"]["producer_receipt"].update(native_host_image_sealed=True),
            lambda: self.receipt["native_build"]["producer_receipt"].update(target_execution_established=True),
            lambda: self.receipt["native_build"].update(target_execution_observed=True),
            lambda: self.build.update(linker_used=0),
            lambda: self.inventory.update(undefined=frozenset({"imported"})),
        ]
        for selection in integration.HOSTED_ARM64_OBJECTS:
            for index, change in enumerate(changes):
                with self.subTest(target=selection["target"], mutation=index):
                    self.fixture(selection)
                    change()
                    with self.assertRaises(RuntimeError):
                        self.validate()

    def test_core_only_owner_cannot_introduce_or_drop_the_independent_proof_selection(self):
        for selection in integration.HOSTED_ARM64_OBJECTS:
            self.fixture(selection)
            self.validate()
            self.build["hosted_scalar_object_proof_profile"] = integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE
            with self.assertRaises(RuntimeError):
                self.validate()
            self.fixture(selection, integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE)
            with self.assertRaises(RuntimeError):
                self.validate()
            self.build.pop("hosted_scalar_object_proof_profile")
            with self.assertRaises(RuntimeError):
                self.validate(integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE)


class NativeARM64OwnerProofCaptureControls(unittest.TestCase):
    """Synthetic owned-proof records test additional selection binding, not SMT truth."""

    def setUp(self):
        HostedARM64ProofCaptureControls.setUp(self)
        self.native_owner = {
            "lowering_identity": {"manifest_sha256": "a" * 64, "compiler_sha256": "c" * 64},
            "container_identity": {"manifest_sha256": "b" * 64, "compiler_sha256": "c" * 64},
            "compiler_sha256": "c" * 64}
        for value in (self.emission, self.result, self.receipt):
            value["hosted_scalar_object_owner_profile"] = integration.NATIVE_ARM64_OBJECT_OWNER_PROFILE
        self.emission["codegen_backend"] = "hia-native-arm64"
        self.evidence["artifact_binding"].update(
            hosted_scalar_object_owner_profile=integration.NATIVE_ARM64_OBJECT_OWNER_PROFILE,
            **copy.deepcopy(self.native_owner))

    def validate(self):
        return integration.validate_hosted_arm64_proof_capture(
            self.emission, self.build, self.result, self.receipt, self.evidence, self.records,
            self.core, self.data, selection=self.selection, pins=self.pins, context=self.context,
            installed=self.installed, installed_inventory=self.files, checker_sources=self.checker_sources,
            assumptions=self.assumptions, solver_identity=self.solver, object_binding=self.object_binding,
            native_owner=self.native_owner)

    def test_native_owner_binding_retains_original_five_queries_without_reexecuting(self):
        with mock.patch.object(integration.subprocess, "run", side_effect=AssertionError("no solver or target execution")):
            captured = self.validate()
        self.assertEqual(captured["queries"], 5)
        self.assertFalse(captured["solver_reexecuted"])
        self.assertEqual(captured["generated_target_calls"], 0)
        with self.assertRaises(RuntimeError):
            HostedARM64ProofCaptureControls.validate(self)

    def test_proof_owner_marker_cannot_substitute_another_component_or_compiler(self):
        changes = [
            lambda: self.result.pop("hosted_scalar_object_owner_profile"),
            lambda: self.receipt.update(hosted_scalar_object_owner_profile="different-owner"),
            lambda: self.emission.update(codegen_backend="hia-direct"),
            lambda: self.evidence["artifact_binding"].pop("hosted_scalar_object_owner_profile"),
            lambda: self.evidence["artifact_binding"]["lowering_identity"].update(manifest_sha256="d" * 64),
            lambda: self.evidence["artifact_binding"]["container_identity"].update(compiler_sha256="d" * 64),
            lambda: self.evidence["artifact_binding"].update(compiler_sha256="d" * 64),
            lambda: self.evidence["owner"].update(terminal_accepted=False),
            lambda: self.evidence["queries"][0].update(sha256="d" * 64),
        ]
        for index, change in enumerate(changes):
            with self.subTest(mutation=index):
                self.setUp()
                change()
                with self.assertRaises(RuntimeError):
                    self.validate()


def synthetic_core_arm64_preparation():
    """Metadata only; no image exists or executes for these source controls."""
    return {
        "core_admission_identity": {"manifest_sha256": "a" * 64, "compiler_sha256": "c" * 64},
        "lowering_identity": {"manifest_sha256": "b" * 64, "compiler_sha256": "c" * 64},
        "container_identity": {"manifest_sha256": "d" * 64, "compiler_sha256": "c" * 64},
        "compiler_sha256": "c" * 64,
    }


def synthetic_core_arm64_observation(canonical, preparation):
    return {"schema": "hepta.hia.core-admission-observation.v1",
        "observation_scope": "1" * 32, "invocation": 7,
        "canonical_core_sha256": sha256(canonical).hexdigest(), "canonical_bytes": len(canonical),
        "native_entry_completed": True, "return_status": 0,
        "owner_binding": {key: copy.deepcopy(preparation[key]) for key in
            ("core_admission_identity", "lowering_identity", "container_identity", "compiler_sha256")}}


class NativeCoreARM64OwnerComponentControls(unittest.TestCase):
    """Non-executable component metadata exercises the third owner's custody checks."""

    def setUp(self):
        NativeARM64OwnerComponentCaptureControls.setUp(self)
        self.core_directory = self.directory / "core-owner"
        root = self.core_directory / "core_admission"
        root.mkdir(parents=True)
        component = integration.CORE_NATIVE_ARM64_COMPONENT
        self.sources[component["source"]] = sha256(b"synthetic Core owner source").hexdigest()
        self.source_inputs["core_admission"] = {"sha256": self.sources[component["source"]], "bytes": 27}
        for role in ("lowering", "container"):
            path = self.directory / role / "build.json"
            build = json.loads(path.read_bytes())
            build["source_manifest"] = self.sources
            written(path, build)
        image = root / "image.bin"
        image.write_bytes(b"NONEXECUTABLE Core component metadata fixture")
        manifest = {"schema": component["schema"], "source_sha256": self.sources[component["source"]],
            "image_path": image.name, "image_sha256": integration.digest(image),
            "compiler_sha256": self.compiler_sha256}
        written(root / "manifest.json", manifest)
        written(root / "build.json", {"schema": component["build_schema"],
            "status": "NATIVE_CANDIDATE_BUILT", "profile": self.cold_profile,
            "source_manifest": self.sources, "manifest": manifest, "cold_report_sha256": self.cold_sha256,
            "native_compile_receipt": {"synthetic_nonexecuted_fixture": True,
                "status": "returned", "abi_status": 0, "core_u32": image.stat().st_size,
                "source_unchanged": True, "forbidden_compiler_modules_loaded": [],
                "input_sha256": manifest["source_sha256"], "input_bytes": 27,
                "artifact_sha256": self.compiler_sha256, "format": "flat-x86-64",
                "produced_image": str(image), "produced_bytes": image.stat().st_size,
                "produced_sha256": manifest["image_sha256"]},
            "production_activated": False, "all_input_equivalence_proved": False,
            "whole_stack_rewritten_in_hia": False})
        self.originals = {path: path.read_bytes() for path in self.directory.rglob("*") if path.is_file()}

    def inspect(self):
        return integration.inspect_native_core_arm64_owner_components(self.core_directory,
            base_directory=self.directory, compiler_sha256=self.compiler_sha256,
            cold_report_sha256=self.cold_sha256, cold_profile=self.cold_profile,
            source_manifest=self.sources, source_inputs=self.source_inputs)

    def test_three_component_capture_and_seven_operator_fields_remain_nonexecuting(self):
        with mock.patch.object(integration, "retained_selfhost_command",
                side_effect=AssertionError("capture must not compile")), \
                mock.patch.object(integration.subprocess, "run", side_effect=AssertionError("capture must not execute")):
            captured = self.inspect()
        self.assertEqual(len(captured["files"]), 9)
        fields = integration.native_core_arm64_owner_operator_fields(captured)
        self.assertEqual(len(fields), 7)
        self.assertEqual(fields["hosted_scalar_object_owner_profile"],
                         integration.NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE)
        self.assertEqual(fields["hosted_scalar_object_core_admission_manifest"],
                         str(self.core_directory / "core_admission/manifest.json"))
        argv = integration.native_core_arm64_owner_worker_argv(captured)
        self.assertEqual(argv[::2], ["--" + key.replace("_", "-") for key in fields])
        self.assertEqual(argv[1::2], list(fields.values()))
        self.assertEqual(len(argv), 14)
        self.assertEqual(len(integration.native_arm64_owner_operator_fields(captured)), 5)

    def test_core_component_cannot_change_source_compiler_or_original_compile_receipt(self):
        root = self.core_directory / "core_admission"
        changes = [
            ("manifest.json", "schema", "hepta.hia.core-admission-native.v2"),
            ("manifest.json", "compiler_sha256", "e" * 64),
            ("manifest.json", "source_sha256", "e" * 64),
            ("manifest.json", "image_path", "../image.bin"),
            ("build.json", "cold_report_sha256", "e" * 64),
            ("build.json", "source_manifest", {}),
            ("build.json", "native_compile_receipt", {}),
        ]
        for name, key, value in changes:
            with self.subTest(file=name, field=key):
                path = root / name
                record = json.loads(self.originals[path])
                record[key] = value
                written(path, record)
                try:
                    with self.assertRaises(RuntimeError):
                        self.inspect()
                finally:
                    path.write_bytes(self.originals[path])
        image = root / "image.bin"
        image.write_bytes(self.originals[image] + b"changed")
        with self.assertRaises(RuntimeError):
            self.inspect()
        image.write_bytes(self.originals[image])
        self.inspect()


class NativeCoreARM64AdmissionObservationControls(unittest.TestCase):
    """Original-observation fixtures are not evidence that a native entry ran."""

    def setUp(self):
        self.canonical = b"synthetic canonical Core; never executed"
        self.preparation = synthetic_core_arm64_preparation()
        self.observation = synthetic_core_arm64_observation(self.canonical, self.preparation)

    def validate(self):
        return integration.validate_native_core_arm64_admission_observation(
            self.observation, self.canonical, self.preparation)

    def test_retained_observation_is_read_without_claiming_a_new_entry(self):
        before = copy.deepcopy(self.observation)
        with mock.patch.object(integration.subprocess, "run", side_effect=AssertionError("no entry")):
            result = self.validate()
        self.assertFalse(result["capture_invoked_owner"])
        self.assertEqual(self.observation, before)
        historical = copy.deepcopy(self.observation)
        self.observation.update(observation_scope="2" * 32, invocation=19)
        self.validate()
        self.assertEqual(historical, before)

    def test_wrong_input_partial_owners_failed_entry_or_noninteger_ordinal_is_rejected(self):
        changes = [
            lambda: self.observation.update(invocation=True),
            lambda: self.observation.update(invocation=0),
            lambda: self.observation.update(invocation=1 << 64),
            lambda: self.observation.update(return_status=False),
            lambda: self.observation.update(return_status=1),
            lambda: self.observation.update(native_entry_completed=False),
            lambda: self.observation.update(canonical_core_sha256="0" * 64),
            lambda: self.observation.update(canonical_bytes=True),
            lambda: self.observation.update(observation_scope="1" * 31),
            lambda: self.observation.update(extra="not part of the observation"),
            lambda: self.observation["owner_binding"].pop("core_admission_identity"),
            lambda: self.observation["owner_binding"]["core_admission_identity"].update(manifest_sha256="0" * 64),
            lambda: self.preparation["core_admission_identity"].update(compiler_sha256="e" * 64),
        ]
        for index, change in enumerate(changes):
            with self.subTest(mutation=index):
                self.setUp()
                change()
                with self.assertRaises(RuntimeError):
                    self.validate()


class NativeCoreARM64AdmissionCaptureControls(unittest.TestCase):
    """Typed Core-only envelope fixtures, separate from object proof or execution."""

    def fixture(self, selection, proof=None):
        self.selection, self.proof = selection, proof
        self.canonical = b"synthetic canonical Core evidence"
        self.core_sha, self.input_sha = sha256(self.canonical).hexdigest(), "5" * 64
        self.candidate, self.context, self.profile = ({"fixture": name} for name in ("candidate", "context", "validation"))
        self.pins = {"worker_sha256": "1" * 64, "backend_sha256": "2" * 64, "catalog_sha256": "3" * 64}
        self.preparation = synthetic_core_arm64_preparation()
        marker = {"hosted_scalar_object_owner_profile": integration.NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE,
            "target_triple": selection["target"], "object_format": selection["format"]}
        if proof is not None:
            marker["hosted_scalar_object_proof_profile"] = proof
        self.check = {"claim": "core_admission", "status": "proved",
            "property": {"id": "core_admission"}, "profile": self.profile, "validator": self.profile,
            "checker": {"method": "core_admission", "installation": self.pins},
            "subject": {"kind": "core", "candidate": self.candidate,
                "candidate_core_sha256": self.core_sha, "context": self.context},
            "global_safety_proved": False, "execution_authority_granted": False,
            "evidence_artifact": {"fixture": "evidence"}, "assumptions_artifact": {"fixture": "assumptions"}}
        self.evidence = {"checker": "hepta.hia_program.verify_program",
            "core_sha256": self.core_sha, "input_sha256": self.input_sha,
            "canonical_bytes": str(len(self.canonical)), "core_admission_owner": "HIA",
            "core_admission_observation": synthetic_core_arm64_observation(self.canonical, self.preparation),
            "proof_binding": {key: copy.deepcopy(value) for key, value in self.check.items()
                if key not in {"evidence_artifact", "assumptions_artifact"}}}
        self.result = {**marker, "candidate": self.candidate, "subject": {"kind": "core"},
            "checks": [self.check], "adopted": False}
        self.receipt = {**marker, "schema": "hepta.hia.agent.verification.v1",
            "candidate": self.candidate, "candidate_core_sha256": self.core_sha,
            "context": self.context, "installation": self.pins, "subject": {"kind": "core"},
            "base_program": None, "base_core_sha256": None, "validation_profile": self.profile,
            "checks": [self.check]}

    def validate(self):
        return integration.validate_native_core_arm64_admission_capture(self.result, self.receipt, self.evidence,
            selection=self.selection, pins=self.pins, context=self.context, candidate=self.candidate,
            validation_profile=self.profile, core_sha256=self.core_sha, input_sha256=self.input_sha,
            canonical_core_bytes=self.canonical, preparation=self.preparation, proof_profile=self.proof)

    def test_both_targets_retain_core_only_evidence_with_independent_optional_proof_selection(self):
        for selection in integration.HOSTED_ARM64_OBJECTS:
            for proof in (None, integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE):
                self.fixture(selection, proof)
                with mock.patch.object(integration.subprocess, "run", side_effect=AssertionError("no native proof")):
                    result = self.validate()
                self.assertFalse(result["capture_invoked_owner"])
                self.assertEqual(result["canonical_core_sha256"], self.core_sha)

    def test_core_evidence_cannot_switch_version_input_or_machine_claim(self):
        changes = [
            lambda: self.result.update(hosted_scalar_object_owner_profile=integration.NATIVE_ARM64_OBJECT_OWNER_PROFILE),
            lambda: self.result.update(subject={"kind": "native_artifact"}),
            lambda: self.receipt.update(candidate_core_sha256="0" * 64),
            lambda: self.check.update(claim="lowering_refinement"),
            lambda: self.check["checker"].update(method=integration.HOSTED_ARM64_OBJECT_PROOF_METHOD),
            lambda: self.check.update(execution_authority_granted=True),
            lambda: self.evidence.update(core_admission_owner="hosted-python"),
            lambda: self.evidence.update(input_sha256="0" * 64),
            lambda: self.evidence["core_admission_observation"].update(native_entry_completed=False),
            lambda: self.result.update(hosted_scalar_object_proof_profile=integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE),
        ]
        for index, change in enumerate(changes):
            with self.subTest(mutation=index):
                self.fixture(integration.HOSTED_ARM64_OBJECTS[1])
                change()
                with self.assertRaises(RuntimeError):
                    self.validate()


class NativeCoreARM64ObjectCaptureControls(unittest.TestCase):
    """Synthetic target headers test v2 receipts; these are never executable objects."""

    def fixture(self, selection, proof=None):
        NativeARM64OwnerObjectCaptureControls.fixture(self, selection, proof)
        self.proof = proof
        self.canonical = b"nonexecuted canonical Core object fixture"
        self.core_sha = sha256(self.canonical).hexdigest()
        self.preparation["core_admission_identity"] = {
            "manifest_sha256": "e" * 64, "compiler_sha256": self.preparation["compiler_sha256"]}
        marker = integration.NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE
        for value in (self.build, self.receipt, self.receipt["native_build"]):
            value["hosted_scalar_object_owner_profile"] = marker
        self.receipt["schema"] = "hepta.hia.agent.build.native-arm64-object.v2"
        self.receipt["native_build"]["schema"] = "hepta.hia.agent.native-arm64-object-build.v2"
        self.producer.update(schema="hepta.hia.agent.native-arm64-object-producer.v2",
            hosted_scalar_object_owner_profile=marker,
            source_identity_scope="installed-worker-source-and-three-native-owner-selections.v2",
            core_admission_identity=copy.deepcopy(self.preparation["core_admission_identity"]))
        raw = self.receipt["native_build"]["producer_receipt"]
        raw.update(schema="hepta.hia.arm64-scalar-native-lowering-object-build.v2",
            status="native_core_lowered_arm64_scalar_object_published", profile=marker,
            core_admission_owner="HIA", core_json_decoding_owner="hosted-python",
            core_detached_snapshot_owner="hosted-python", core_target_domain_owner="hosted-python",
            core_admission_selection="explicit-pinned-worker-composition", native_owner_count=3,
            selection_implies_admission_execution=False, core_admission_is_machine_refinement=False,
            core_admission_identity=copy.deepcopy(self.preparation["core_admission_identity"]),
            core_admission_observation=synthetic_core_arm64_observation(self.canonical, self.preparation))
        for value in (self.receipt, self.receipt["native_build"], raw):
            value["core_sha256"] = self.core_sha
        self.pins["backend_sha256"] = sha256(integration.encoded({"producer": self.producer,
            "worker_source_sha256": self.pins["worker_sha256"]})).hexdigest()
        self.receipt["native_build"]["implementation_sha256"] = self.pins["backend_sha256"]

    def validate(self):
        return integration.validate_native_core_arm64_owner_object_capture(self.build, self.receipt, self.data,
            selection=self.selection, pins=self.pins, producer=self.producer,
            core_sha256=self.core_sha, input_sha256="5" * 64, source_snapshot_sha256="3" * 64,
            inventory=self.inventory, context={"fixture": "context"},
            verification_receipt={"fixture": "core-admission"}, preparation=self.preparation,
            text_bytes=self.text, canonical_core_bytes=self.canonical, proof_profile=self.proof)

    def test_three_owner_object_receipt_retains_the_original_admission_without_execution(self):
        for selection in integration.HOSTED_ARM64_OBJECTS:
            for proof in (None, integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE):
                self.fixture(selection, proof)
                with mock.patch.object(integration.subprocess, "run", side_effect=AssertionError("no target entry")):
                    self.validate()
                with self.assertRaises(RuntimeError):
                    NativeARM64OwnerObjectCaptureControls.validate(self, proof_profile=proof)

    def test_old_admission_other_core_identity_or_broadened_scope_is_rejected(self):
        for field, value in [("canonical_core_sha256", "0" * 64), ("invocation", True),
                            ("native_entry_completed", False)]:
            self.fixture(integration.HOSTED_ARM64_OBJECTS[0])
            self.receipt["native_build"]["producer_receipt"]["core_admission_observation"][field] = value
            with self.assertRaises(RuntimeError):
                self.validate()
        for field, value in [("core_admission_owner", "hosted-python"),
                            ("selection_implies_admission_execution", True),
                            ("core_admission_is_machine_refinement", True), ("native_owner_count", True)]:
            self.fixture(integration.HOSTED_ARM64_OBJECTS[1])
            self.receipt["native_build"]["producer_receipt"][field] = value
            with self.assertRaises(RuntimeError):
                self.validate()
        self.fixture(integration.HOSTED_ARM64_OBJECTS[1])
        self.receipt["native_build"]["producer_receipt"]["core_admission_identity"]["manifest_sha256"] = "0" * 64
        with self.assertRaises(RuntimeError):
            self.validate()


class NativeCoreARM64ProofCaptureControls(unittest.TestCase):
    """Synthetic raw proof metadata checks composition bindings, never solver truth."""

    def setUp(self):
        NativeARM64OwnerProofCaptureControls.setUp(self)
        self.core_owner = copy.deepcopy(self.native_owner)
        self.core_owner["core_admission_identity"] = {"manifest_sha256": "e" * 64, "compiler_sha256": "c" * 64}
        self.canonical = b"synthetic canonical Core proof fixture"
        core_sha = sha256(self.canonical).hexdigest()
        marker = integration.NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE
        for value in (self.emission, self.result, self.receipt):
            value["hosted_scalar_object_owner_profile"] = marker
        self.build.update(schema="hepta.hia.agent.build.native-arm64-object.v2", core_sha256=core_sha)
        observation = synthetic_core_arm64_observation(self.canonical, self.core_owner)
        self.build["native_build"]["producer_receipt"] = {
            "schema": "hepta.hia.arm64-scalar-native-lowering-object-build.v2",
            "core_admission_identity": copy.deepcopy(self.core_owner["core_admission_identity"]),
            "core_admission_observation": observation}
        self.check["subject"]["candidate_core_sha256"] = core_sha
        self.receipt["candidate_core_sha256"] = core_sha
        self.evidence["artifact_binding"].update(hosted_scalar_object_owner_profile=marker,
            candidate_core_sha256=core_sha,
            core_admission_identity=copy.deepcopy(self.core_owner["core_admission_identity"]),
            original_core_admission_observation=copy.deepcopy(observation))
        self.evidence["validation"]["core_sha256"] = core_sha
        self.validation["core_sha256"] = core_sha
        self.evidence["proof_binding"] = copy.deepcopy(self.check)
        worker = json.loads(self.records["owner/worker.json"])
        worker["validation"]["core_sha256"] = core_sha
        self.records["owner/worker.json"] = integration.encoded(worker)
        attempt = json.loads(self.records["owner/attempt.json"])
        attempt["validation"]["core_sha256"] = core_sha
        attempt["worker_report"].update(bytes=len(self.records["owner/worker.json"]),
            sha256=sha256(self.records["owner/worker.json"]).hexdigest())
        self.records["owner/attempt.json"] = integration.encoded(attempt)
        stdout = json.loads(self.records["outer.stdout"])
        stdout["receipt_sha256"] = sha256(self.records["owner/attempt.json"]).hexdigest()
        self.records["outer.stdout"] = integration.encoded(stdout)
        self.evidence["raw_artifacts"] = [{"name": name, "bytes": len(raw), "sha256": sha256(raw).hexdigest(),
            "artifact": {"sha256": sha256(raw).hexdigest()}} for name, raw in self.records.items()]

    def validate(self):
        return integration.validate_hosted_arm64_proof_capture(self.emission, self.build, self.result,
            self.receipt, self.evidence, self.records, self.core, self.data,
            selection=self.selection, pins=self.pins, context=self.context, installed=self.installed,
            installed_inventory=self.files, checker_sources=self.checker_sources, assumptions=self.assumptions,
            solver_identity=self.solver, object_binding=self.object_binding,
            native_core_owner=self.core_owner, canonical_core_bytes=self.canonical)

    def test_five_original_query_records_bind_three_owners_and_the_original_core_observation(self):
        with mock.patch.object(integration.subprocess, "run", side_effect=AssertionError("no solver")):
            result = self.validate()
        self.assertEqual(result["queries"], 5)
        self.assertFalse(result["solver_reexecuted"])
        self.assertEqual(result["generated_target_calls"], 0)
        with self.assertRaises(RuntimeError):
            NativeARM64OwnerProofCaptureControls.validate(self)

    def test_proof_cannot_relabel_core_observation_or_drop_original_query_finality(self):
        changes = [
            lambda: self.evidence["artifact_binding"].pop("core_admission_identity"),
            lambda: self.evidence["artifact_binding"]["original_core_admission_observation"].update(observation_scope="2" * 32),
            lambda: self.evidence["artifact_binding"]["original_core_admission_observation"].update(invocation=8),
            lambda: self.build["native_build"]["producer_receipt"].update(core_admission_identity={}),
            lambda: self.evidence["owner"].update(terminal_accepted=False),
            lambda: self.evidence["queries"][0].update(sha256="0" * 64),
        ]
        for index, change in enumerate(changes):
            with self.subTest(mutation=index):
                self.setUp()
                change()
                with self.assertRaises(RuntimeError):
                    self.validate()


def synthetic_json_core_arm64_preparation():
    """Wire metadata only; these identities never designate executable images."""
    result = synthetic_core_arm64_preparation()
    for index, role in enumerate(("json_decode", "json_canonical", "packet"), 5):
        result[role + "_identity"] = {"manifest_sha256": str(index) * 64, "compiler_sha256": "c" * 64}
    return result


def synthetic_json_core_admission(canonical, preparation):
    result = synthetic_core_arm64_observation(canonical, preparation)
    result["owner_binding"] = {key: copy.deepcopy(preparation[key]) for key in
        (*integration.JSON_CORE_NATIVE_ARM64_IDENTITY_ROLES, "compiler_sha256")}
    return result


def synthetic_json_core_intake(raw, canonical, reference, preparation, caller="agent_program"):
    """A declared fixture of retained fields, never a claim of parser execution."""
    names = ("edit_decode", "core_submitted_decode", "core_canonicalize",
             "core_detached_decode", "primitive_core_admission")
    roles = ("json_decode_identity", "json_decode_identity", "json_canonical_identity",
             "json_decode_identity", "core_admission_identity")
    stages = []
    for index, (name, role) in enumerate(zip(names, roles)):
        value = raw if index < 3 else canonical
        stages.append({"stage": name, "owner_role": role, "input_sha256": sha256(value).hexdigest(),
            "input_bytes": len(value), "max_nodes": 262144 if index < 4 else None,
            "max_depth": (128 if index == 0 else 64) if index < 4 else None, "api_completed": True,
            "output_sha256": sha256(canonical).hexdigest() if index == 2 else None,
            "output_bytes": len(canonical) if index == 2 else None})
    return {"schema": "hepta.hia.core-json-intake-observation.v1",
        "owner_profile": integration.NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE,
        "observation_scope": "1" * 32, "invocation": 9, "caller_kind": caller,
        "original_artifact_reference": copy.deepcopy(reference),
        "raw_input_sha256": sha256(raw).hexdigest(), "raw_input_bytes": len(raw),
        "canonical_core_sha256": sha256(canonical).hexdigest(), "canonical_bytes": len(canonical),
        "stages": stages, "completed_owner_calls_by_role": {"json_decode_identity": 3,
            "json_canonical_identity": 1, "core_admission_identity": 1,
            "packet_identity": 0, "lowering_identity": 0, "container_identity": 0},
        "core_admission_observation": synthetic_json_core_admission(canonical, preparation),
        "owner_binding": {key: copy.deepcopy(preparation[key]) for key in
            (*integration.JSON_CORE_NATIVE_ARM64_IDENTITY_ROLES, "compiler_sha256")}}


class NativeJsonCoreARM64ComponentControls(unittest.TestCase):
    """Six non-executable fixture files cover custody; no compiler is invoked."""

    def setUp(self):
        NativeCoreARM64OwnerComponentControls.setUp(self)
        self.json_directory = self.directory / "json-core-owner"
        self.json_directory.mkdir()
        for component in integration.JSON_CORE_NATIVE_ARM64_COMPONENTS:
            role = component["role"]
            source_bytes = ("synthetic six-owner source " + role).encode()
            self.sources[component["source"]] = sha256(source_bytes).hexdigest()
            self.source_inputs[role] = {"sha256": self.sources[component["source"]], "bytes": len(source_bytes)}
            root = self.json_directory / role
            root.mkdir()
            image = root / "image.bin"
            image.write_bytes(("NONEXECUTABLE six-owner fixture " + role).encode())
            manifest = {"schema": component["schema"], "source_sha256": self.sources[component["source"]],
                "image_path": image.name, "image_sha256": integration.digest(image),
                "compiler_sha256": self.compiler_sha256}
            written(root / "manifest.json", manifest)
            written(root / "build.json", {"schema": component["build_schema"],
                "status": "NATIVE_CANDIDATE_BUILT", "profile": self.cold_profile,
                "source_manifest": self.sources, "manifest": manifest, "cold_report_sha256": self.cold_sha256,
                "native_compile_receipt": {"synthetic_nonexecuted_fixture": True,
                    "status": "returned", "abi_status": 0, "core_u32": image.stat().st_size,
                    "source_unchanged": True, "forbidden_compiler_modules_loaded": [],
                    "input_sha256": manifest["source_sha256"], "input_bytes": len(source_bytes),
                    "artifact_sha256": self.compiler_sha256, "format": "flat-x86-64",
                    "produced_image": str(image), "produced_bytes": image.stat().st_size,
                    "produced_sha256": manifest["image_sha256"]},
                "production_activated": False, "all_input_equivalence_proved": False,
                "whole_stack_rewritten_in_hia": False})
        for path in self.directory.rglob("build.json"):
            value = json.loads(path.read_bytes())
            value["source_manifest"] = copy.deepcopy(self.sources)
            written(path, value)
        self.originals = {path: path.read_bytes() for path in self.directory.rglob("*") if path.is_file()}

    def inspect(self):
        return integration.inspect_native_json_core_arm64_owner_components(self.json_directory,
            core_directory=self.core_directory, base_directory=self.directory,
            compiler_sha256=self.compiler_sha256, cold_report_sha256=self.cold_sha256,
            cold_profile=self.cold_profile, source_manifest=self.sources, source_inputs=self.source_inputs)

    def test_six_original_components_bind_thirteen_fixed_fields_without_execution(self):
        with mock.patch.object(integration, "retained_selfhost_command",
                side_effect=AssertionError("metadata must not compile")), \
                mock.patch.object(integration.subprocess, "run", side_effect=AssertionError("no entry")):
            result = self.inspect()
        self.assertEqual(len(result["files"]), 18)
        fields = integration.native_json_core_arm64_owner_operator_fields(result)
        self.assertEqual(len(fields), 13)
        self.assertEqual(fields["hosted_scalar_object_owner_profile"],
                         integration.NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE)
        self.assertEqual(len(integration.native_core_arm64_owner_operator_fields(result)), 7)
        self.assertEqual(len(integration.native_arm64_owner_operator_fields(result)), 5)
        argv = integration.native_json_core_arm64_owner_worker_argv(result)
        self.assertEqual(argv[::2], ["--" + key.replace("_", "-") for key in fields])
        self.assertEqual(argv[1::2], list(fields.values()))
        self.assertEqual(len(argv), 26)

    def test_each_added_component_retains_real_source_image_build_and_compile_binding(self):
        mutations = [
            ("manifest.json", lambda row: row.update(compiler_sha256="0" * 64)),
            ("manifest.json", lambda row: row.update(source_sha256="0" * 64)),
            ("manifest.json", lambda row: row.update(image_path="../image.bin")),
            ("build.json", lambda row: row.update(cold_report_sha256="0" * 64)),
            ("build.json", lambda row: row.update(source_manifest={})),
            ("build.json", lambda row: row["native_compile_receipt"].update(input_bytes=0)),
            ("build.json", lambda row: row["native_compile_receipt"].update(produced_sha256="0" * 64)),
            ("build.json", lambda row: row["native_compile_receipt"].update(produced_image="different")),
        ]
        for component in integration.JSON_CORE_NATIVE_ARM64_COMPONENTS:
            root = self.json_directory / component["role"]
            for name, mutate in mutations:
                with self.subTest(role=component["role"], file=name):
                    path = root / name
                    value = json.loads(self.originals[path])
                    mutate(value)
                    written(path, value)
                    try:
                        with self.assertRaises(RuntimeError):
                            self.inspect()
                    finally:
                        path.write_bytes(self.originals[path])
            image = root / "image.bin"
            image.write_bytes(self.originals[image] + b"changed")
            try:
                with self.assertRaises(RuntimeError):
                    self.inspect()
            finally:
                image.write_bytes(self.originals[image])
        self.inspect()


class NativeJsonCoreARM64IntakeControls(unittest.TestCase):
    """Synthetic raw/canonical observations do not stand in for live MCP calls."""

    def setUp(self):
        self.raw = b' { "fixture" : "raw bytes only" } '
        self.canonical = b'{"fixture":"raw bytes only"}'
        self.reference = {"id": "fixture-raw", "sha256": sha256(self.raw).hexdigest(),
                          "uri": "fixture://raw-nonexecuted"}
        self.preparation = synthetic_json_core_arm64_preparation()
        self.observation = synthetic_json_core_intake(
            self.raw, self.canonical, self.reference, self.preparation)

    def validate(self):
        return integration.validate_native_json_core_intake_observation(
            self.observation, self.raw, self.canonical, self.reference, self.preparation, caller="agent_program")

    def test_both_raw_callers_bind_actual_bytes_and_zero_packet_lowering_container(self):
        for caller in ("agent_program", "agent_candidate_import"):
            observation = synthetic_json_core_intake(
                self.raw, self.canonical, self.reference, self.preparation, caller)
            before = copy.deepcopy(observation)
            with mock.patch.object(integration.subprocess, "run", side_effect=AssertionError("no parser")):
                result = integration.validate_native_json_core_intake_observation(
                    observation, self.raw, self.canonical, self.reference, self.preparation, caller=caller)
            self.assertEqual(observation, before)
            self.assertFalse(result["capture_invoked_owner"])
            self.assertFalse(result["parser_refinement_proved"])
            self.assertEqual(result["completed_owner_calls_by_role"],
                {"json_decode_identity": 3, "json_canonical_identity": 1, "core_admission_identity": 1,
                 "packet_identity": 0, "lowering_identity": 0, "container_identity": 0})
        candidate = {"id": "fixture-candidate", "uri": "fixture://canonical",
                     "sha256": sha256(self.canonical).hexdigest()}
        call = {"tool": "hia_candidate",
            "arguments": {"context": {"fixture": "context"}, "change":
                {"kind": "import", "format": "core-json", "source": self.reference}},
            "response": {"status": "completed",
                "result": {"candidate": candidate, "base_program": None, "core_admitted": True}}}
        diagnostics = {"schema": "hepta.hia.agent.candidate-diagnostics.v1", "whole_program_checked": True,
            "core_sha256": sha256(self.canonical).hexdigest(), "input_sha256": sha256(self.raw).hexdigest(),
            "raw_core_intake_observation": synthetic_json_core_intake(
                self.raw, self.canonical, self.reference, self.preparation, "agent_candidate_import")}
        integration.validate_native_json_core_import_capture(call, diagnostics, self.raw, self.canonical,
            self.preparation, candidate=candidate, context={"fixture": "context"})
        call["arguments"]["change"]["format"] = "hia-asm.v1"
        with self.assertRaises(RuntimeError):
            integration.validate_native_json_core_import_capture(call, diagnostics, self.raw, self.canonical,
                self.preparation, candidate=candidate, context={"fixture": "context"})

    def test_raw_chain_rejects_stale_bytes_wrong_budgets_stages_versions_and_old_success(self):
        mutations = [
            lambda: self.observation.update(owner_profile=integration.NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE),
            lambda: self.observation.update(raw_input_sha256="0" * 64),
            lambda: self.observation.update(canonical_core_sha256="0" * 64),
            lambda: self.observation.update(caller_kind="public-dict"),
            lambda: self.observation.update(invocation=True),
            lambda: self.observation["stages"][0].update(max_depth=64),
            lambda: self.observation["stages"][1].update(max_depth=128),
            lambda: self.observation["stages"][2].update(output_sha256="0" * 64),
            lambda: self.observation["stages"][3].update(input_sha256=sha256(self.raw).hexdigest()),
            lambda: self.observation["stages"][4].update(api_completed=False),
            lambda: self.observation["stages"].reverse(),
            lambda: self.observation["completed_owner_calls_by_role"].update(packet_identity=1),
            lambda: self.observation["completed_owner_calls_by_role"].update(lowering_identity=True),
            lambda: self.observation["owner_binding"].pop("json_decode_identity"),
            lambda: self.observation["core_admission_observation"].update(native_entry_completed=False),
            lambda: self.observation["core_admission_observation"].update(observation_scope="2" * 32),
        ]
        for index, mutate in enumerate(mutations):
            self.setUp()
            with self.subTest(mutation=index):
                mutate()
                original = copy.deepcopy(self.observation)
                with self.assertRaises(RuntimeError):
                    self.validate()
                self.assertEqual(self.observation, original)
        self.setUp()
        with self.assertRaises(RuntimeError):
            integration.validate_native_json_core_intake_observation(
                self.observation, {"already": "hosted-dict"}, self.canonical,
                self.reference, self.preparation, caller="agent_program")


class NativeJsonCoreARM64AdmissionCaptureControls(unittest.TestCase):
    """Six-owner Core evidence fixtures never authorize object generation or proof."""

    def fixture(self, selection, proof=None):
        NativeCoreARM64AdmissionCaptureControls.fixture(self, selection, proof)
        self.preparation = synthetic_json_core_arm64_preparation()
        self.raw = self.canonical
        self.input_sha = sha256(self.raw).hexdigest()
        self.candidate = {"id": "fixture-Core", "uri": "fixture://Core", "sha256": self.input_sha}
        marker = integration.NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE
        for value in (self.result, self.receipt):
            value.update(hosted_scalar_object_owner_profile=marker, candidate=self.candidate)
        self.check["subject"]["candidate"] = self.candidate
        self.evidence.update(input_sha256=self.input_sha,
            core_admission_observation=synthetic_json_core_admission(self.canonical, self.preparation),
            raw_core_intake_observation=synthetic_json_core_intake(
                self.raw, self.canonical, self.candidate, self.preparation),
            proof_binding={key: copy.deepcopy(value) for key, value in self.check.items()
                if key not in {"evidence_artifact", "assumptions_artifact"}})

    def validate(self):
        return integration.validate_native_json_core_arm64_admission_capture(
            self.result, self.receipt, self.evidence, selection=self.selection, pins=self.pins,
            context=self.context, candidate=self.candidate, validation_profile=self.profile,
            core_sha256=self.core_sha, input_sha256=self.input_sha, canonical_core_bytes=self.canonical,
            preparation=self.preparation, raw_core_bytes=self.raw, proof_profile=self.proof)

    def test_core_only_six_owner_capture_preserves_raw_chain_and_rejects_machine_claims(self):
        for selection in integration.HOSTED_ARM64_OBJECTS:
            for proof in (None, integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE):
                self.fixture(selection, proof)
                with mock.patch.object(integration.subprocess, "run", side_effect=AssertionError("no native entry")):
                    result = self.validate()
                self.assertFalse(result["whole_request_native_entry_count_claimed"])
                self.assertEqual(result["raw_intake"]["completed_owner_calls_by_role"]["packet_identity"], 0)
        mutations = [
            lambda: self.result.update(hosted_scalar_object_owner_profile=integration.NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE),
            lambda: self.evidence.pop("raw_core_intake_observation"),
            lambda: self.evidence["raw_core_intake_observation"]["completed_owner_calls_by_role"].update(packet_identity=1),
            lambda: self.check.update(claim="lowering_refinement"),
            lambda: self.check.update(execution_authority_granted=True),
            lambda: self.evidence["core_admission_observation"]["owner_binding"].pop("packet_identity"),
        ]
        for index, mutate in enumerate(mutations):
            self.fixture(integration.HOSTED_ARM64_OBJECTS[0])
            with self.subTest(mutation=index):
                mutate()
                with self.assertRaises(RuntimeError):
                    self.validate()


class NativeJsonCoreARM64ObjectCaptureControls(unittest.TestCase):
    """Synthetic headers exercise provenance; no packet, object or target is produced."""

    def fixture(self, selection, proof=None):
        NativeCoreARM64ObjectCaptureControls.fixture(self, selection, proof)
        extra = synthetic_json_core_arm64_preparation()
        for role in ("json_decode_identity", "json_canonical_identity", "packet_identity"):
            self.preparation[role] = extra[role]
        marker = integration.NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE
        candidate = {"id": "fixture-core", "uri": "fixture://core", "sha256": self.core_sha}
        for value in (self.build, self.receipt, self.receipt["native_build"]):
            value["hosted_scalar_object_owner_profile"] = marker
        self.build["candidate"] = candidate
        self.receipt.update(schema="hepta.hia.agent.build.native-arm64-object.v3", candidate=candidate,
            raw_core_intake_observation=synthetic_json_core_intake(
                self.canonical, self.canonical, candidate, self.preparation))
        self.receipt["native_build"]["schema"] = "hepta.hia.agent.native-arm64-object-build.v3"
        self.producer.update(schema="hepta.hia.agent.native-arm64-object-producer.v3",
            hosted_scalar_object_owner_profile=marker,
            source_identity_scope="installed-worker-source-and-six-native-owner-selections.v3",
            **copy.deepcopy(self.preparation))
        raw = self.receipt["native_build"]["producer_receipt"]
        raw.update(schema="hepta.hia.arm64-scalar-native-lowering-object-build.v3",
            status="native_core_json_selected_arm64_scalar_object_published", profile=marker,
            core_packet_marshalling_owner="HIA",
            scalar_packet_owner="HIA-original-fields-from-admitted-canonical-Core",
            host_ffi_buffer_marshalling=True, core_json_decoding_owner="HIA-only-in-raw-artifact-scope",
            core_canonicalization_owner="HIA-only-in-raw-artifact-scope",
            core_detached_snapshot_owner="HIA-decode-with-host-value-materialization-in-raw-scope",
            core_target_domain_owner="hosted-python", public_dict_snapshot_owner="hosted-python",
            raw_core_intake_selection="explicit-service-artifact-scope",
            public_object_api_implies_raw_intake=False, owner_selection_implies_execution_or_proof=False,
            native_owner_count=6, **copy.deepcopy(self.preparation))
        raw.update(core_admission_observation=synthetic_json_core_admission(self.canonical, self.preparation),
            packet_input_core_sha256=self.core_sha, packet_input_bytes=len(self.canonical),
            packet_sha256="9" * 64, packet_bytes=192 + 432)
        self.pins["backend_sha256"] = sha256(integration.encoded({"producer": self.producer,
            "worker_source_sha256": self.pins["worker_sha256"]})).hexdigest()
        self.receipt["native_build"]["implementation_sha256"] = self.pins["backend_sha256"]

    def validate(self):
        return integration.validate_native_json_core_arm64_owner_object_capture(
            self.build, self.receipt, self.data, selection=self.selection, pins=self.pins,
            producer=self.producer, core_sha256=self.core_sha, input_sha256="5" * 64,
            source_snapshot_sha256="3" * 64, inventory=self.inventory, context={"fixture": "context"},
            verification_receipt={"fixture": "core-admission"}, preparation=self.preparation,
            text_bytes=self.text, canonical_core_bytes=self.canonical, raw_core_bytes=self.canonical,
            proof_profile=self.proof)

    def test_object_captures_original_packet_digest_without_claiming_packet_reconstruction(self):
        for selection in integration.HOSTED_ARM64_OBJECTS:
            for proof in (None, integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE):
                self.fixture(selection, proof)
                with mock.patch.object(integration.subprocess, "run", side_effect=AssertionError("no producer")):
                    result = self.validate()
                self.assertFalse(result["packet_bytes_independently_recovered"])
                self.assertFalse(result["packet_refinement_proved"])
                self.assertEqual(result["original_packet_sha256"], "9" * 64)
        for field, value in [
                ("packet_input_core_sha256", "0" * 64), ("packet_input_bytes", True),
                ("packet_sha256", "missing-original-digest"), ("packet_bytes", 30433),
                ("core_packet_marshalling_owner", "hosted-python"),
                ("public_object_api_implies_raw_intake", True), ("native_owner_count", 3)]:
            self.fixture(integration.HOSTED_ARM64_OBJECTS[1])
            with self.subTest(field=field):
                self.receipt["native_build"]["producer_receipt"][field] = value
                with self.assertRaises(RuntimeError):
                    self.validate()
        self.fixture(integration.HOSTED_ARM64_OBJECTS[0])
        self.receipt["raw_core_intake_observation"]["owner_binding"].pop("json_canonical_identity")
        with self.assertRaises(RuntimeError):
            self.validate()


class NativeJsonCoreARM64ProofCaptureControls(unittest.TestCase):
    """Five-query transport fixtures are not live solver or MCP qualification."""

    def setUp(self):
        NativeCoreARM64ProofCaptureControls.setUp(self)
        self.json_core_owner = copy.deepcopy(self.core_owner)
        extra = synthetic_json_core_arm64_preparation()
        for role in ("json_decode_identity", "json_canonical_identity", "packet_identity"):
            self.json_core_owner[role] = extra[role]
        marker = integration.NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE
        candidate = {"id": "fixture-proof-core", "uri": "fixture://proof-core",
                     "sha256": sha256(self.core).hexdigest()}
        for value in (self.emission, self.result, self.receipt):
            value.update(hosted_scalar_object_owner_profile=marker, candidate=candidate)
        self.check["subject"]["candidate"] = candidate
        self.build.update(schema="hepta.hia.agent.build.native-arm64-object.v3",
            raw_core_intake_observation=synthetic_json_core_intake(
                self.core, self.canonical, candidate, self.json_core_owner))
        raw = self.build["native_build"]["producer_receipt"]
        raw.update(schema="hepta.hia.arm64-scalar-native-lowering-object-build.v3",
            **copy.deepcopy(self.json_core_owner))
        raw.update(core_admission_observation=synthetic_json_core_admission(
                self.canonical, self.json_core_owner),
            packet_input_core_sha256=sha256(self.canonical).hexdigest(),
            packet_input_bytes=len(self.canonical), packet_sha256="8" * 64, packet_bytes=624)
        self.evidence["artifact_binding"].update(
            candidate=candidate, hosted_scalar_object_owner_profile=marker,
            **copy.deepcopy(self.json_core_owner))
        self.evidence["artifact_binding"].update(
            original_core_admission_observation=copy.deepcopy(raw["core_admission_observation"]),
            original_packet_sha256=raw["packet_sha256"], original_packet_bytes=raw["packet_bytes"],
            original_raw_core_intake_observation=copy.deepcopy(self.build["raw_core_intake_observation"]))
        self.evidence["proof_binding"] = copy.deepcopy(self.check)

    def validate(self):
        return integration.validate_hosted_arm64_proof_capture(
            self.emission, self.build, self.result, self.receipt, self.evidence, self.records,
            self.core, self.data, selection=self.selection, pins=self.pins, context=self.context,
            installed=self.installed, installed_inventory=self.files, checker_sources=self.checker_sources,
            assumptions=self.assumptions, solver_identity=self.solver, object_binding=self.object_binding,
            native_json_core_owner=self.json_core_owner, canonical_core_bytes=self.canonical)

    def test_six_owner_proof_retains_original_queries_raw_input_packet_history_and_finality(self):
        with mock.patch.object(integration.subprocess, "run", side_effect=AssertionError("no solver")):
            result = self.validate()
        self.assertEqual(result["queries"], 5)
        self.assertFalse(result["solver_reexecuted"])
        self.assertEqual(result["generated_target_calls"], 0)
        mutations = [
            lambda: self.evidence["artifact_binding"].pop("packet_identity"),
            lambda: self.evidence["artifact_binding"].update(original_packet_sha256="0" * 64),
            lambda: self.evidence["artifact_binding"]["original_raw_core_intake_observation"].update(invocation=8),
            lambda: self.build["raw_core_intake_observation"].update(raw_input_sha256="0" * 64),
            lambda: self.build["native_build"]["producer_receipt"].update(packet_input_bytes=True),
            lambda: self.evidence["owner"].update(terminal_accepted=False),
            lambda: self.evidence["queries"][0].update(sha256="0" * 64),
        ]
        for index, mutate in enumerate(mutations):
            self.setUp()
            with self.subTest(mutation=index):
                mutate()
                with self.assertRaises(RuntimeError):
                    self.validate()


class NativeJsonCoreARM64SceneSelectionControls(unittest.TestCase):
    def test_six_owner_flag_cannot_skip_old_target_or_owner_scenarios(self):
        arguments = ["--runtime", "/fixture/runtime", "--runtime-source", "/fixture/runtime-source",
            "--hepta", "/fixture/hepta", "--expected-runtime-source", "1" * 40,
            "--expected-hepta-source", "2" * 40, "--cold-report", "/fixture/cold.json",
            "--output", "/fixture/output", "--hosted-arm64-native-json-core-owners"]
        with mock.patch.object(integration.subprocess, "run", side_effect=AssertionError("no native")):
            with self.assertRaisesRegex(RuntimeError, "retains every original v2"):
                integration.main(arguments)
        source = Path(integration.__file__).read_text()
        self.assertNotIn('["resources"]["native_core_arm64_owner_guide"]', source)
        self.assertIn('["resources"]["native_arm64_owner_guide"]', source)



class NativeJsonCoreARM64BudgetOrderControls(unittest.TestCase):
    """Execute the real scene's request prefix with recording protocol doubles."""

    class ObservationReached(Exception):
        pass

    def scene_body(self):
        tree = ast.parse(Path(integration.__file__).read_text())
        bodies = [node.body for node in ast.walk(tree) if isinstance(node, ast.For)
                  and any(isinstance(statement, ast.Assign)
                          and isinstance(statement.value, ast.Call)
                          and isinstance(statement.value.func, ast.Name)
                          and statement.value.func.id == "validate_native_json_core_import_capture"
                          for statement in node.body)]
        self.assertEqual(len(bodies), 1)
        body = bodies[0]
        start = next(i for i, statement in enumerate(body)
                     if isinstance(statement, ast.Assign)
                     and isinstance(statement.value, ast.Call)
                     and ((isinstance(statement.value.func, ast.Name)
                           and statement.value.func.id == "freeze_observed_context")
                          or (isinstance(statement.value.func, ast.Attribute)
                              and statement.value.func.attr == "freeze")))
        stop = next(i for i, statement in enumerate(body[start:], start)
                    if isinstance(statement, ast.Expr)
                    and isinstance(statement.value, ast.Call)
                    and isinstance(statement.value.func, ast.Name)
                    and statement.value.func.id == "check_import_sources")
        return ast.Module(body=body[start:stop], type_ignores=[])

    def run_requests(self, *, proof, selection, refusal_code="E_HIA_HOSTED_SCALAR_PROFILE"):
        events, workers, responses, records = [], set(), {}, []
        context = {"id": "ctx-one", "sha256": "1" * 64}
        candidate = {"id": "candidate", "sha256": "2" * 64}
        profile = integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE if proof else None
        sequence = 0

        def observe(*args, **kwargs):
            events.append("observe")
            raise self.ObservationReached()

        def request(tool, arguments, response=None, *, expected_status="completed"):
            key = arguments["request_key"]
            if key in responses:
                self.assertIsNone(response)
                response = responses[key]
                events.append(tool + ":replay")
            else:
                if response is None:
                    claim = arguments["claims"][0]
                    if claim == "encoding_check" or not proof:
                        response = {"status": "rejected", "error": {
                            "code": refusal_code, "phase": "verification"}}
                    else:
                        response = {"status": "completed", "result": {
                            "checks": [{"claim": claim, "status": "proved"}],
                            "verification_receipt": {"id": "proof-receipt"}}}
                    events.append("hia_verify:" + claim)
                else:
                    events.append(tool)
                responses[key] = copy.deepcopy(response)
                workers.add("worker-" + key)
            if expected_status is not None:
                self.assertEqual(response["status"], expected_status)
            records.append({"tool": tool, "arguments": copy.deepcopy(arguments),
                            "response": copy.deepcopy(response)})
            return copy.deepcopy(response)

        def arguments(**fields):
            nonlocal sequence
            sequence += 1
            return {"request_key": "fixture/" + str(sequence),
                    "context": context, **fields}

        def freeze(workload, **fields):
            events.append("freeze")
            self.assertEqual(fields["budget"], {"max_total_wall_ms": 60000})
            self.assertEqual(fields["objective"], {"required_claims": ["core_admission"]})
            return {"context": context}

        def freeze_observed(session, workload, *, state_root, label, **fields):
            return session.freeze(workload, **fields), {
                "context_created_unix_ns": "1", "budget_ms": fields["budget"]["max_total_wall_ms"]}

        def import_program(core):
            request("hia_candidate", arguments(change={"source": {"id": "raw"}}),
                    {"status": "completed", "result": {"candidate": candidate}})
            return candidate

        def verify(selected):
            self.assertEqual(selected, candidate)
            result = {"hosted_scalar_object_owner_profile":
                          integration.NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE,
                      "target_triple": selection["target"], "object_format": selection["format"],
                      "checks": [{"claim": "core_admission", "status": "proved"}],
                      "verification_receipt": {"id": "core-" + str(sequence)}}
            if proof:
                result["hosted_scalar_object_proof_profile"] = profile
            request("hia_verify", arguments(subject={"kind": "core"}, claims=["core_admission"]),
                    {"status": "completed", "result": result})
            return result

        def emit(selected, *, receipts, kind):
            self.assertEqual(selected, candidate)
            self.assertEqual(kind, "object")
            self.assertEqual(receipts, [records[2]["response"]["result"]["verification_receipt"]])
            result = {"native_artifact": {"id": "object"}, "build_receipt": {"id": "build"}}
            request("hia_emit", arguments(receipts=receipts, kind=kind),
                    {"status": "completed", "result": result})
            return result

        session = SimpleNamespace(freeze=freeze, import_program=import_program,
            verify=verify, emit=emit, arguments=arguments, read=observe, read_json=observe,
            profiles={"validation": {"id": "validation"}}, backend={"id": "backend"})
        client = SimpleNamespace(records=records, call=request)
        namespace = dict(integration.__dict__)
        namespace.update(owner_session=session, owner_client=client,
            owner_config={"hia_worker": {"state_root": "/fixture/state"}},
            owner_pins={}, scene={}, example={"core": {}, "workload": {},
                "objective": {"required_claims": ["core_admission"]}},
            label="recording-six-owner", selection=selection, proof_profile=profile,
            transport=None, journal=None, output=None, directory=None,
            job_ids=lambda *unused: sorted(workers), freeze_observed_context=freeze_observed,
            retain_selected_worker_report=observe, save=observe)
        code = compile(self.scene_body(), integration.__file__, "exec")
        try:
            exec(code, namespace)
        except self.ObservationReached:
            return events, namespace
        except RuntimeError:
            if refusal_code == "E_HIA_HOSTED_SCALAR_PROFILE":
                raise
            return events, namespace
        self.fail("scene performed neither complete observation nor exact failure refusal")

    def test_original_requests_and_replays_finish_before_client_evidence_exports(self):
        for selection in integration.HOSTED_ARM64_OBJECTS:
            for proof in (False, True):
                with self.subTest(target=selection["target"], proof=proof):
                    events, values = self.run_requests(proof=proof, selection=selection)
                    expected = ["freeze", "hia_candidate", "hia_candidate:replay",
                                "hia_verify", "hia_verify:replay", "hia_verify",
                                "hia_emit", "hia_emit:replay", "hia_verify:encoding_check",
                                "hia_verify:lowering_refinement"]
                    if proof:
                        expected.append("hia_verify:replay")
                    self.assertEqual(events, expected + ["observe"])
                    self.assertEqual(len(values["core_stage_calls"]), 3)
                    self.assertEqual(values["budget_observation"]["budget_ms"], 60000)
                    self.assertIn("requests_complete_unix_ns", values["budget_observation"])
                    self.assertEqual(values["core_jobs_before"], values["core_jobs_after"])
                    self.assertEqual(values["emission_jobs_before"], values["emission_jobs_after"])

    def test_wrong_budget_refusal_still_stops_the_original_context_without_replacement(self):
        events, values = self.run_requests(proof=False, selection=integration.HOSTED_ARM64_OBJECTS[0],
                                          refusal_code="E_HIA_BUDGET")
        self.assertEqual(events[-1], "hia_verify:encoding_check")
        self.assertEqual(events.count("freeze"), 1)
        self.assertNotIn("hia_verify:lowering_refinement", events)
        self.assertNotIn("requests_complete_unix_ns", values["budget_observation"])



class TypedWorkspaceMcpSourceControls(unittest.TestCase):
    """Pure data/binding controls; synthetic bytes do not qualify any native image."""

    def setUp(self):
        self.root = Path(__file__).resolve().parent / "typed-source-only"
        self.values = {"typed_scalar_workspace_profile": integration.TYPED_WORKSPACE_PROFILE}
        self.snapshots, images = {}, []
        for index, (role, schema) in enumerate(zip(
                integration.TYPED_WORKSPACE_ROLES, integration.TYPED_WORKSPACE_IMAGE_SCHEMAS)):
            path = (self.root / (role + ".json")).as_posix()
            pin = str(index + 1) * 64
            self.values["typed_scalar_workspace_" + role + "_manifest"] = path
            self.values["typed_scalar_workspace_" + role + "_manifest_sha256"] = pin
            manifest = {"schema": schema, "source_sha256": "a" * 64,
                "image_path": role + ".bin", "image_sha256": str(index + 4) * 64,
                "compiler_sha256": "b" * 64}
            self.snapshots[role] = {"path": path, "manifest": manifest}
            images.append({"role": role, "schema": schema, "host": "linux-x86_64-lp64",
                "manifest_path": path, "manifest_sha256": pin,
                "image_path": str(self.root / (role + ".bin")),
                **{key: manifest[key] for key in ("source_sha256", "image_sha256", "compiler_sha256")}})
        producer = {"schema": "hepta.hia.agent.typed-scalar-workspace-producer.v1",
            "profile": integration.TYPED_WORKSPACE_PROFILE, "kind": "typed-scalar-workspace-elf",
            "codegen_backend": "hia-native-typed-modules",
            "source_scope": "installed-worker-and-three-typed-module-owners.v1",
            "module_object_profile": "hia.scalar-module-slots.v1-linux-x86_64",
            "compiler_sha256": "b" * 64, "verification_claims": ["core_admission"],
            "native_images": images}
        for field in ("encoding_check_supported", "behavior_equivalence_supported",
                "lowering_refinement_supported", "evaluate_supported", "adopt_supported",
                "rollback_supported", "slot_invocation_supported", "generated_program_executed",
                "whole_worker_native", "selection_implies_native_entry", "selection_is_correctness_proof"):
            producer[field] = False
        self.backend = {"profile": integration.TYPED_WORKSPACE_PROFILE,
            "candidate_import_format": "core-workspace-json.v1", "workspace_schema": "hepta.hia.core-workspace.v1",
            "workload_schema": "hepta.hia.agent.compile-only-workload.v1",
            "target": "x86_64-unknown-linux-gnu", "object_format": "elf",
            "output_kinds": ["executable"], "codegen_kinds": ["canonical"], "runtime_imports": [],
            "producer": producer, "compiler_sha256": "b" * 64, "native_images": images}
        for field in ("foreign_buffer_exports", "machine_plans", "external_assembler_used",
                "evaluate_supported", "adopt_supported", "rollback_supported",
                "slot_invocation_supported", "selection_implies_native_entry",
                "whole_worker_self_hosted", "whole_native_delivery_qualified",
                "universal_backend_refinement_proved"):
            self.backend[field] = False
        self.pins = {"worker_sha256": "c" * 64, "catalog_sha256": "d" * 64}
        self.repin_backend()

    def repin_backend(self):
        self.pins["backend_sha256"] = sha256(integration.encoded({
            "producer": self.backend["producer"],
            "worker_source_sha256": self.pins["worker_sha256"]})).hexdigest()

    def discover(self):
        return integration.validate_typed_workspace_discovery(self.backend,
            selection=self.values, snapshots=self.snapshots, pins=self.pins, compiler_sha256="b" * 64)

    def test_absent_selection_preserves_default_and_full_selection_keeps_exact_values(self):
        self.assertIsNone(integration.typed_workspace_selection(SimpleNamespace()))
        self.assertEqual(integration.typed_workspace_selection(SimpleNamespace(**self.values)), self.values)
        self.assertEqual(tuple(self.values), integration.TYPED_WORKSPACE_FIELDS)
        self.assertEqual(self.discover()["native_images"], self.backend["native_images"])

    def test_all_partial_selections_are_refused_without_opening_files_or_processes(self):
        with mock.patch.object(integration.os, "open", side_effect=AssertionError("file opened")) as opened, \
                mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("process started")) as started:
            fields = integration.TYPED_WORKSPACE_FIELDS
            for mask in range(1, 127):
                args = SimpleNamespace(**{field: self.values[field] if mask & (1 << index) else None
                                          for index, field in enumerate(fields)})
                with self.subTest(mask=mask), self.assertRaisesRegex(RuntimeError, "all seven"):
                    integration.typed_workspace_selection(args)
            opened.assert_not_called()
            started.assert_not_called()

    def test_paths_pins_and_borrowed_profile_cannot_be_coerced_into_typed_selection(self):
        field = "typed_scalar_workspace_graph_manifest"
        path = self.values[field]
        samples = (Path(path), path.encode(), "relative.json", path + "\0", path + "\n",
                   (self.root / ".." / "manifest.json").as_posix())
        for value in samples:
            with self.subTest(path=repr(value)), self.assertRaises(RuntimeError):
                integration.typed_workspace_selection(SimpleNamespace(**{**self.values, field: value}))
        for value in ("A" * 64, "a" * 63, b"a" * 64):
            with self.subTest(pin=repr(value)), self.assertRaises(RuntimeError):
                integration.typed_workspace_selection(SimpleNamespace(**{
                    **self.values, field + "_sha256": value}))
        with self.assertRaisesRegex(RuntimeError, "exact three-owner"):
            integration.typed_workspace_selection(SimpleNamespace(**{
                **self.values, "typed_scalar_workspace_profile": "hia.borrowed-resource-module.v1"}))

    def test_optional_cli_still_requires_the_original_real_hosted_guard(self):
        arguments = ["--runtime", "unused", "--runtime-source", "unused", "--hepta", "unused",
            "--expected-runtime-source", "a" * 40, "--expected-hepta-source", "b" * 40,
            "--cold-report", "unused", "--output", "unused", "--allow-disposable-sshd"]
        for field in integration.TYPED_WORKSPACE_FIELDS:
            arguments.extend(["--" + field.replace("_", "-"), self.values[field]])
        real_flags = integration.sys.flags

        class IsolatedFlags:
            isolated = 1

            def __getattr__(self, name):
                return getattr(real_flags, name)

        with mock.patch.object(integration.sys, "flags", IsolatedFlags()), \
                mock.patch.object(integration.sys, "dont_write_bytecode", True), \
                mock.patch.dict(integration.os.environ,
                    {"GITHUB_ACTIONS": "false", "RUNNER_ENVIRONMENT": "self-hosted"}, clear=True), \
                mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("process started")) as started:
            for flags in ([], ["--selfhost-object-producer", "--selfhost-scalar-shared-producer",
                               "--selfhost-scalar-shared-execution", "--selfhost-scalar-leaf-execution"]):
                with self.subTest(flags=flags), self.assertRaisesRegex(
                        RuntimeError, "explicitly authorized disposable GitHub-hosted"):
                    integration.main(arguments + flags)
            started.assert_not_called()

    def test_discovery_cannot_rebind_roles_cold_source_installation_or_execution(self):
        for mutation in ("role", "pin", "compiler", "image", "extra_owner", "shared", "execute", "proof"):
            with self.subTest(mutation=mutation):
                self.setUp()
                if mutation == "role":
                    self.backend["native_images"][0]["role"] = "helper-object"
                elif mutation == "pin":
                    self.backend["native_images"][1]["manifest_sha256"] = "e" * 64
                elif mutation == "compiler":
                    self.backend["producer"]["compiler_sha256"] = "e" * 64
                    self.backend["compiler_sha256"] = "e" * 64
                elif mutation == "image":
                    self.backend["native_images"][2]["image_path"] = str(self.root / "other.bin")
                elif mutation == "extra_owner":
                    self.backend["native_images"].append(copy.deepcopy(self.backend["native_images"][0]))
                elif mutation == "shared":
                    self.backend["output_kinds"] = ["shared"]
                elif mutation == "execute":
                    self.backend["evaluate_supported"] = True
                else:
                    self.backend["producer"]["lowering_refinement_supported"] = True
                self.repin_backend()
                with self.assertRaises(RuntimeError):
                    self.discover()

    def capture_fixture(self):
        def ref(name, raw):
            return {"id": name, "sha256": sha256(raw).hexdigest(), "uri": "hia://artifacts/" + name}
        workspace_bytes, canonical = b'{"synthetic":"workspace"}', b'{"synthetic":"core"}'
        workspace, candidate = ref("workspace", workspace_bytes), ref("candidate", canonical)
        context, verification, workspace_binding = ({"id": key, "sha256": "f" * 64}
            for key in ("context", "verification", "workspace-binding"))
        modules = [{"core": {"module": "app"}}, {"core": {"module": "lib"}}]
        graph = {"schema": "synthetic-only", "workspace_sha256": workspace["sha256"]}
        binding = self.discover()
        files = {"workspace.json": workspace_bytes, "linked-core.json": canonical,
                 "linked.elf": b"\x7fELFsynthetic-not-executable"}
        rows = []
        for index, module in enumerate(modules):
            prefix = "module-" + str(index)
            for suffix in (".hepta", ".packet.bin", ".o"):
                files[prefix + suffix] = (prefix + suffix).encode()
            rows.append({"module_index": index, "module": module["core"]["module"],
                "object_path": prefix + ".o", "object_bytes": len(files[prefix + ".o"]),
                **{field: sha256(files[prefix + suffix]).hexdigest()
                   for suffix, field in ((".hepta", "source_sha256"), (".packet.bin", "packet_sha256"),
                                         (".o", "object_sha256"))}})
        actual = {"schema": "hepta.hia.typed-scalar-module-installed-build.v1",
            "status": "NATIVE_MODULE_OBJECTS_LINKED_UNEXECUTED",
            "profile": "hia.scalar-module-slots.v1-linux-x86_64",
            "producer_profile": integration.TYPED_WORKSPACE_PROFILE, "installed_binding": binding,
            "native_images": binding["native_images"], "compiler_sha256": binding["compiler_sha256"],
            "workspace_sha256": workspace["sha256"], "core_sha256": candidate["sha256"],
            "executable_sha256": sha256(files["linked.elf"]).hexdigest(), "entry": "entry",
            "ordinary_mcp_producer_selected": True, "native_graph_receipt": graph,
            "native_entries": {"graph": 1, "module_object": 2, "linker": 1}, "modules": rows}
        for field in ("target_executed", "all_input_refinement_proved", "general_module_ABI",
                "fake_import_bodies", "host_instruction_or_relocation_emission",
                "default_MCP_or_compiler_activated"):
            actual[field] = False
        files["build.json"] = integration.encoded(actual)
        inventory = {"schema": "hepta.hia.agent.typed-workspace-build-files.v1",
            "installation": self.pins, "files": {name: {
                "artifact": ref(name, raw), "byte_length": str(len(raw)),
                "sha256": sha256(raw).hexdigest()} for name, raw in files.items()}}
        build = {"candidate": candidate, "native_artifact": ref("native", files["linked.elf"]),
            "backend_profile": {"id": "backend", "sha256": "e" * 64},
            "codegen_backend": "hia-native-typed-modules",
            "typed_scalar_workspace_profile": integration.TYPED_WORKSPACE_PROFILE,
            "target_triple": "x86_64-unknown-linux-gnu", "object_format": "elf", "linker_used": True}
        for field in ("llvm_codegen_used", "external_assembler_used", "native_execution_observed", "adopted"):
            build[field] = False
        receipt = {**build, "schema": "hepta.hia.agent.build.typed-workspace-elf.v1",
            "installation": self.pins, "context": context, "workspace": workspace,
            "entry": "entry", "workspace_binding": workspace_binding, "core_sha256": candidate["sha256"],
            "output_kind": "executable", "codegen": {"kind": "canonical"},
            "verification_receipts": [verification], "producer_receipt": actual,
            "producer_receipt_artifact": inventory["files"]["build.json"]["artifact"],
            "machine_refinement_proved": False}
        keywords = dict(pins=self.pins, binding=binding, context=context, candidate=candidate,
            workspace=workspace, workspace_bytes=workspace_bytes, canonical=canonical,
            verification=verification, entry="entry", modules=modules, graph=graph,
            workspace_binding=workspace_binding)
        return build, receipt, inventory, files, keywords

    def test_capture_binds_every_raw_member_and_rejects_execution_or_proof_upgrades(self):
        data = self.capture_fixture()
        integration.validate_typed_workspace_capture(*data[:4], **data[4])
        for mutation in ("workspace", "core", "object", "ELF", "missing", "extra", "executed", "proof", "pin", "graph", "bool_count"):
            with self.subTest(mutation=mutation):
                build, receipt, inventory, files, keywords = self.capture_fixture()
                if mutation in {"workspace", "core", "object", "ELF"}:
                    name = {"workspace": "workspace.json", "core": "linked-core.json",
                            "object": "module-0.o", "ELF": "linked.elf"}[mutation]
                    files[name] += b"changed"
                elif mutation == "missing":
                    files.pop("module-1.packet.bin")
                elif mutation == "extra":
                    files["other.o"] = b"extra"
                elif mutation == "executed":
                    build["native_execution_observed"] = True
                elif mutation == "proof":
                    receipt["machine_refinement_proved"] = True
                elif mutation == "pin":
                    keywords["binding"] = copy.deepcopy(keywords["binding"])
                    keywords["binding"]["installation"]["backend_sha256"] = "0" * 64
                elif mutation == "graph":
                    keywords["graph"] = {"schema": "other"}
                else:
                    raw = copy.deepcopy(receipt["producer_receipt"])
                    raw["native_entries"]["graph"] = True
                    files["build.json"] = integration.encoded(raw)
                    receipt["producer_receipt"] = raw
                    row = inventory["files"]["build.json"]
                    row["sha256"] = row["artifact"]["sha256"] = sha256(files["build.json"]).hexdigest()
                    row["byte_length"] = str(len(files["build.json"]))
                with self.assertRaises(RuntimeError):
                    integration.validate_typed_workspace_capture(build, receipt, inventory, files, **keywords)

    @staticmethod
    def module_documents():
        signature = {"params": ["u32"], "results": ["u32"], "effects": [], "return_loans": [None]}
        app = {"schema": "hepta.hia.program.v8", "module": "app"}
        library = {"schema": "hepta.hia.program.v8", "module": "lib"}
        outer = {"schema": "hepta.hia.module-workspace.v1", "target": "x86_64-unknown-linux-gnu",
            "entry": "app", "modules": [
                {"core": app, "interface": {"schema": "hepta.hia.module-interface.v1", "namespace": "app",
                    "core_schema": "hepta.hia.program.v8", "targets": ["x86_64-unknown-linux-gnu"],
                    "imports": [{"alias": "use", "namespace": "lib", "symbol": "plus", **signature}],
                    "exports": [{"symbol": "entry", **{**signature, "params": []}}]}},
                {"core": library, "interface": {"schema": "hepta.hia.module-interface.v1", "namespace": "lib",
                    "core_schema": "hepta.hia.program.v8", "targets": ["x86_64-unknown-linux-gnu"],
                    "imports": [], "exports": [{"symbol": "plus", **signature}]}}]}
        legacy = {"schema": "hepta.hia.core-workspace.v1", "entry": "app", "modules": [
            {"core": app, "imports": [{"alias": "use", "module": "lib", "symbol": "plus"}], "exports": ["entry"]},
            {"core": library, "imports": [], "exports": ["plus"]}]}
        return copy.deepcopy(outer), copy.deepcopy(legacy)

    def module_interface_receipt(self, canonical, image_sha256):
        outer, legacy = self.module_documents()
        projection = integration.encoded(legacy)
        interfaces = [item["interface"] for item in outer["modules"]]
        graph = {"schema": "hepta.hia.core-workspace-link.v1", "status": "VERIFIED_UNPUBLISHED",
            "workspace_sha256": sha256(projection).hexdigest(),
            "linked_core_sha256": sha256(canonical).hexdigest(), "native_image_sha256": image_sha256}
        return {"schema": "hepta.hia.module-interface-link.v1", "status": "VERIFIED_UNPUBLISHED",
            "target": "x86_64-unknown-linux-gnu", "workspace_schema": "hepta.hia.module-workspace.v1",
            "workspace_input_sha256": sha256(integration.encoded(outer)).hexdigest(),
            "legacy_workspace_sha256": graph["workspace_sha256"],
            "linked_core_sha256": graph["linked_core_sha256"], "interfaces": interfaces,
            "interface_sha256": sha256(integration.encoded(interfaces)).hexdigest(),
            "graph": graph, "imports": [{"namespace": "app", "alias": "use", "provider_namespace": "lib",
                "symbol": "plus", "native_function_index": 1, "linked_name": "lib.plus"}],
            "claims": {"native_graph_resolution_used": True, "whole_core_admission_checked": True,
                "declared_module_contracts_checked": True, "target_contracts_checked": True,
                "returned_loan_parameter_positions_checked": True, "old_workspace_wire_changed": False,
                "fallback_used": False, "backend_refinement_proved": False,
                "execution_authority_granted": False, "MCP_available": False, "whole_language_self_hosted": False}}

    @staticmethod
    def rebind_module_capture(data):
        """Rebind every changed raw member so semantic negatives do not fail on hashes."""
        _build, receipt, inventory, files, keywords = data
        graph = keywords["graph"]
        files["module-interface.json"] = integration.encoded(graph)
        actual = receipt["producer_receipt"]
        actual["module_interface_receipt"] = copy.deepcopy(graph)
        actual["module_interface_receipt_sha256"] = sha256(files["module-interface.json"]).hexdigest()
        actual["native_graph_receipt"] = copy.deepcopy(graph["graph"])
        files["build.json"] = integration.encoded(actual)
        inventory["files"] = {name: {"artifact": {"id": name, "sha256": sha256(raw).hexdigest(),
            "uri": "hia://artifacts/" + name}, "byte_length": str(len(raw)), "sha256": sha256(raw).hexdigest()}
            for name, raw in files.items()}
        receipt["producer_receipt_artifact"] = inventory["files"]["build.json"]["artifact"]

    def module_capture_fixture(self):
        build, receipt, inventory, files, keywords = self.capture_fixture()
        outer, legacy = self.module_documents()
        raw = integration.encoded(outer)
        projection = integration.encoded(legacy)
        workspace = {"id": "outer-workspace", "sha256": sha256(raw).hexdigest(),
                     "uri": "hia://artifacts/outer-workspace"}
        interface = self.module_interface_receipt(keywords["canonical"],
            keywords["binding"]["native_images"][0]["image_sha256"])
        keywords.update(workspace=workspace, workspace_bytes=raw, modules=outer["modules"],
            graph=interface, input_format=integration.TYPED_MODULE_INPUT_FORMAT)
        files.update({"workspace.json": projection, "module-workspace.json": raw})
        receipt.update(schema="hepta.hia.agent.build.typed-workspace-elf.v2", workspace=workspace,
            input_format=integration.TYPED_MODULE_INPUT_FORMAT)
        receipt["producer_receipt"].update(schema="hepta.hia.typed-scalar-module-installed-build.v2",
            input_format=integration.TYPED_MODULE_INPUT_FORMAT, module_workspace_sha256=workspace["sha256"],
            workspace_sha256=sha256(projection).hexdigest())
        data = build, receipt, inventory, files, keywords
        self.rebind_module_capture(data)
        return data

    def test_module_projection_preserves_outer_and_declarations_without_invoking_owners(self):
        outer, legacy = self.module_documents()
        with mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("process started")):
            raw = integration.encoded(outer)
            projection, interfaces = integration.typed_module_workspace_projection(raw)
        self.assertEqual(projection, integration.encoded(legacy))
        self.assertNotEqual(projection, raw)
        self.assertEqual(interfaces, [item["interface"] for item in outer["modules"]])
        unicode_outer, unicode_legacy = self.module_documents()
        # Synthetic retained Core metadata exercises the serializer, not Core admission.
        unicode_outer["modules"][0]["core"]["synthetic_note"] = "模块"
        unicode_legacy["modules"][0]["core"]["synthetic_note"] = "模块"
        unicode_projection, _ = integration.typed_module_workspace_projection(integration.encoded(unicode_outer))
        self.assertEqual(unicode_projection, json.dumps(unicode_legacy, sort_keys=True,
            separators=(",", ":"), ensure_ascii=True).encode())
        self.assertNotEqual(unicode_projection, integration.encoded(unicode_legacy))
        for mutation in ("target", "namespace", "signature", "extra", "boolean_loan"):
            changed = copy.deepcopy(outer)
            if mutation == "target":
                changed["target"] = "linux-x86_64-lp64"
            elif mutation == "namespace":
                changed["modules"][0]["interface"]["namespace"] = "other"
            elif mutation == "signature":
                changed["modules"][0]["interface"]["imports"][0]["params"] = "u32"
            elif mutation == "extra":
                changed["modules"][0]["imports"] = []
            else:
                changed["modules"][0]["interface"]["exports"][0]["return_loans"] = [True]
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                integration.typed_module_workspace_projection(integration.encoded(changed))

    def test_module_v2_capture_rejects_self_consistent_projection_contract_owner_and_claim_changes(self):
        data = self.module_capture_fixture()
        integration.validate_typed_workspace_capture(*data[:4], **data[4])
        for mutation in ("projection", "interface", "graph_owner", "graph_count", "boolean_count",
                         "wrapper_bytes", "v1_receipt", "v1_build", "format", "execution", "proof"):
            data = self.module_capture_fixture()
            _build, receipt, inventory, files, keywords = data
            actual, graph = receipt["producer_receipt"], keywords["graph"]
            if mutation == "projection":
                wrong = json.loads(files["workspace.json"])
                wrong["entry"] = "lib"
                files["workspace.json"] = integration.encoded(wrong)
                changed_sha = sha256(files["workspace.json"]).hexdigest()
                actual["workspace_sha256"] = graph["legacy_workspace_sha256"] = graph["graph"]["workspace_sha256"] = changed_sha
            elif mutation == "interface":
                graph["interfaces"][0]["imports"][0]["results"] = ["i32"]
                graph["interface_sha256"] = sha256(integration.encoded(graph["interfaces"])).hexdigest()
            elif mutation == "graph_owner":
                graph["graph"]["native_image_sha256"] = "e" * 64
            elif mutation in ("graph_count", "boolean_count"):
                actual["native_entries"]["graph"] = 2 if mutation == "graph_count" else True
            elif mutation == "wrapper_bytes":
                files["module-workspace.json"] += b"\n"
            elif mutation == "v1_receipt":
                receipt["schema"] = "hepta.hia.agent.build.typed-workspace-elf.v1"
            elif mutation == "v1_build":
                actual["schema"] = "hepta.hia.typed-scalar-module-installed-build.v1"
            elif mutation == "format":
                actual["input_format"] = receipt["input_format"] = "core-workspace-json.v1"
            else:
                graph["claims"]["execution_authority_granted" if mutation == "execution" else "backend_refinement_proved"] = True
            self.rebind_module_capture(data)
            # These negatives retain valid member bytes/lengths/digests and original producer linkage.
            for name, raw in files.items():
                self.assertEqual(inventory["files"][name]["sha256"], sha256(raw).hexdigest())
                self.assertEqual(inventory["files"][name]["byte_length"], str(len(raw)))
            self.assertEqual(json.loads(files["build.json"]), receipt["producer_receipt"])
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                integration.validate_typed_workspace_capture(*data[:4], **keywords)

    def test_worker_report_is_bound_to_all_seven_values_original_request_and_response(self):
        profile = {**self.values, **self.pins}
        args = {"catalog_sha256": self.pins["catalog_sha256"], "request_key": "original"}
        response = {"status": "completed", "result": {"native_execution_observed": False}}
        profile_sha = sha256(integration.encoded(profile)).hexdigest()
        body = {"schema": "hia-agent-worker-request-v1", "tool": "hia_emit", "arguments": args,
            "profile_sha256": profile_sha, "catalog_sha256": self.pins["catalog_sha256"]}
        original = {"schema": "hia-agent-worker-report-v1", "complete": True, "tool": "hia_emit",
            "profile_sha256": profile_sha, "request_sha256": sha256(integration.encoded(body)).hexdigest(),
            "response": response, **self.pins}
        integration.validate_typed_worker_report(original, profile=profile, tool="hia_emit",
            arguments=args, response=response, pins=self.pins)
        for field in integration.TYPED_WORKSPACE_FIELDS:
            changed = dict(profile)
            changed[field] += "changed"
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                integration.validate_typed_worker_report(original, profile=changed, tool="hia_emit",
                    arguments=args, response=response, pins=self.pins)
        for mutation in ("complete", "request_sha256", "backend_sha256", "response"):
            changed = copy.deepcopy(original)
            changed[mutation] = False if mutation == "complete" else "different"
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                integration.validate_typed_worker_report(changed, profile=profile, tool="hia_emit",
                    arguments=args, response=response, pins=self.pins)

    def _typed_refusal_schedule_probe(self, *, rejection_code="E_HIA_TYPED_WORKSPACE_PROFILE",
                                     rejection_result=False, module_input=False,
                                     selected_formats=None, selected_wrapper=True):
        """Synthetic protocol data only; stop before reading any emitted build body."""
        artifacts, events, frozen_budgets = {}, [], []

        class OriginalReadbackReached(Exception):
            pass

        def add(name, value):
            raw = value if isinstance(value, bytes) else integration.encoded(value)
            artifacts[name] = raw
            return {"id": name, "sha256": sha256(raw).hexdigest(), "uri": "hia://artifacts/" + name}

        catalog = add("catalog", {"tools": [{} for _ in range(12)]})
        self.pins["catalog_sha256"] = catalog["sha256"]
        input_format = integration.TYPED_MODULE_INPUT_FORMAT if module_input else "core-workspace-json.v1"
        for body in (self.backend, self.backend["producer"]):
            body["candidate_import_formats"] = ["core-workspace-json.v1", integration.TYPED_MODULE_INPUT_FORMAT]
        self.repin_backend()
        if module_input:
            for body in (self.backend, self.backend["producer"]):
                body["candidate_import_formats"] = ["core-workspace-json.v1", input_format]
                body["workspace_schemas"] = ["hepta.hia.core-workspace.v1", "hepta.hia.module-workspace.v1"]
            self.backend["declared_module_interfaces"] = {"format": input_format,
                "schema": "hepta.hia.module-workspace.v1", "import_selects_owner": False,
                "adds_execution_authority": False}
            self.repin_backend()
        binding = self.discover()
        backend = add("backend", self.backend)
        guide = add("guide", b"core-workspace-json.v1 module-workspace-json.v1 synthetic source control")
        legacy_document = {"schema": "hepta.hia.core-workspace.v1",
                           "modules": [{"core": {"module": "app"}}, {"core": {"module": "lib"}}]}
        workspace_document = legacy_document
        if module_input:
            workspace_document, legacy_document = self.module_documents()
        workspace = add("workspace", workspace_document)
        candidate = add("candidate", {"schema": "hepta.hia.program.v8", "synthetic_source_control": True})
        context = {"id": "synthetic-context", "sha256": "e" * 64}
        graph_value = {"schema": "hepta.hia.core-workspace-link.v1", "status": "VERIFIED_UNPUBLISHED",
            "workspace_sha256": workspace["sha256"], "linked_core_sha256": candidate["sha256"],
            "native_image_sha256": binding["native_images"][0]["image_sha256"]}
        if module_input:
            graph_value = self.module_interface_receipt(artifacts["candidate"],
                binding["native_images"][0]["image_sha256"])
        graph = add("graph", graph_value)
        issued = add("binding", {"schema": "hepta.hia.agent.typed-workspace-binding." + ("v2" if module_input else "v1"),
            **({"input_format": input_format} if module_input else {}),
            "context": context, "entry": "entry", "installation": self.pins,
            "producer_profile": integration.TYPED_WORKSPACE_PROFILE, "workspace": workspace,
            "workspace_sha256": workspace["sha256"], "canonical_core_sha256": candidate["sha256"],
            "installed_binding": binding, "target_executed": False,
            "independent_refinement_proved": False, "graph_receipt": graph})
        diagnostic = add("diagnostic", {"object_or_linker_called": False, "typed_workspace_binding": issued})
        costs = add("cost-policy", {"external_costs_complete": False, "expected_invocations": "0",
            "external_costs": {"model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None}})
        context_manifest = add("context-manifest", {"installation": self.pins,
            "typed_scalar_workspace_profile": integration.TYPED_WORKSPACE_PROFILE,
            "typed_workspace_entry": "entry", "compile_only": True, "execution_workload": False,
            "baseline_program": None, "foreign_buffer_exports": [], "budget": {"cost_policy": costs}})
        examples = add("examples", {"schema": "hepta.hia.agent.typed-workspace-examples.v1",
            "workload": {"schema": "hepta.hia.agent.compile-only-workload.v1", "entry": "entry"},
            "change_format": "core-workspace-json.v1", "output_kind": "executable",
            "codegen_kind": "canonical", "examples_admitted_or_executed": False,
            "workspace": legacy_document,
            **({"module_workspace": workspace_document, "module_change_format": input_format} if module_input else {}),
            "objective": {"required_claims": ["core_admission"], "require_net_benefit": False}})
        if selected_formats is None:
            selected_formats = ["core-workspace-json.v1", integration.TYPED_MODULE_INPUT_FORMAT]
        manifest_value = {"installation": self.pins, "profile_manifests": {"backend": backend},
            "selected_capabilities": {"frontend": {"source_formats": selected_formats,
                "module_interface_wrapper_available": selected_wrapper}},
            "resources": {"tool_catalog": catalog, "typed_workspace_elf_guide": guide, "examples": examples}}
        manifest = add("manifest", manifest_value)
        evidence = add("evidence", {"typed_workspace_admission": {"workspace": workspace,
            "installed_binding": binding, "original_graph_receipt": graph, "completed_graph_receipt": graph_value}})
        checks = [{"claim": "core_admission", "status": "proved", "subject": {"kind": "core"},
            "checker": {"method": "core_admission", "installation": self.pins}, "evidence_artifact": evidence}]
        verification = add("verification", {"schema": "hepta.hia.agent.verification.v1",
            "installation": self.pins, "candidate": candidate, "context": context,
            "subject": {"kind": "core"}, "checks": checks,
            "candidate_core_sha256": candidate["sha256"], "base_program": None})
        build_receipt = {"id": "unread-build-receipt", "sha256": "0" * 64, "uri": "hia://artifacts/unread-build"}
        native_artifact = {"id": "unread-native", "sha256": "1" * 64, "uri": "hia://artifacts/unread-native"}
        session = SimpleNamespace(context=context, manifest=manifest_value,
            discovery={"manifest": manifest}, backend={"id": "backend", "sha256": "2" * 64},
            profiles={name: {"id": name, "sha256": "3" * 64} for name in ("validation", "lowering")})
        counter = [0]

        def arguments(**fields):
            counter[0] += 1
            with_context = fields.pop("context", True)
            result = {"catalog_sha256": self.pins["catalog_sha256"],
                      "request_key": "synthetic/" + str(counter[0]), **fields}
            if with_context:
                result["context"] = context
            return result

        def read(ref, *, max_bytes):
            self.assertEqual(max_bytes, 16384)
            if ref == build_receipt:
                events.append("original-build-readback")
                raise OriginalReadbackReached()
            raw = artifacts[ref["id"]]
            self.assertEqual(sha256(raw).hexdigest(), ref["sha256"])
            return raw

        def freeze(workload, *, objective, budget):
            frozen_budgets.append(copy.deepcopy(budget))
            self.assertEqual(workload, {"schema": "hepta.hia.agent.compile-only-workload.v1", "entry": "entry"})
            return {"context": context, "manifest": context_manifest, "context_is_execution_authority": False}

        def artifact(content):
            self.assertEqual(content.encode("utf-8"), artifacts["workspace"])
            return workspace

        def result(tool, args):
            self.assertEqual(tool, "hia_candidate")
            self.assertEqual(args["change"], {"kind": "import", "format": input_format,
                                              "source": workspace})
            return {"core_admitted": True, "behavior_equivalence_proved": False, "adopted": False,
                    "candidate": candidate, "diagnostics": diagnostic}

        def verify(actual, *, subject, claims):
            self.assertEqual((actual, subject, claims), (candidate, {"kind": "core"}, ["core_admission"]))
            return {"checks": checks, "verification_receipt": verification,
                    "typed_scalar_workspace_profile": integration.TYPED_WORKSPACE_PROFILE}

        def call(tool, args, *, expected_status="completed"):
            if tool == "hia_slot_status":
                self.assertEqual(set(args), {"catalog_sha256", "request_key", "target_slot"})
            else:
                self.assertEqual(args["context"], context)
            if tool == "hia_emit":
                self.assertEqual(expected_status, "completed")
                self.assertEqual(args["output_kind"], "executable")
                self.assertEqual(args["verification_receipts"], [verification])
                events.append("emit-completed")
                return {"status": "completed", "result": {"build_receipt": build_receipt,
                                                          "native_artifact": native_artifact}}
            self.assertIn(tool, ("hia_verify", "hia_evaluate", "hia_adopt", "hia_rollback", "hia_slot_status"))
            self.assertEqual(expected_status, "rejected")
            events.append(tool)
            response = {"status": "rejected", "error": {"code": rejection_code}}
            if rejection_result:
                response["result"] = {}
            return response

        session.arguments, session.read, session.freeze = arguments, read, freeze
        session.artifact, session.verify = artifact, verify
        session.client = SimpleNamespace(result=result, call=call)
        return session, events, frozen_budgets, OriginalReadbackReached

    def test_context_refusals_precede_immutable_build_readback_with_original_budget(self):
        session, events, budgets, reached = self._typed_refusal_schedule_probe()
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("process started")) as started:
            with self.assertRaises(reached):
                integration.typed_workspace_mcp_scene(session, selection=self.values, snapshots=self.snapshots,
                    pins=self.pins, compiler_sha256="b" * 64, directory=Path(temporary),
                    target_slot="synthetic-typed-disabled")
            started.assert_not_called()
        self.assertEqual(events, ["emit-completed", "hia_verify", "hia_evaluate", "hia_adopt", "hia_rollback",
                                  "hia_slot_status", "original-build-readback"])
        self.assertEqual(budgets, [{"max_candidates": 16, "max_model_tokens": 0,
            "max_total_wall_ms": 60000, "max_native_wall_ms": 10000, "max_memory_bytes": str(256 << 20)}])

    def test_context_budget_or_result_cannot_substitute_for_exact_profile_refusal(self):
        for code, result_present in (("E_HIA_BUDGET", False), ("E_HIA_TYPED_WORKSPACE_PROFILE", True)):
            with self.subTest(code=code, result_present=result_present):
                session, events, budgets, _ = self._typed_refusal_schedule_probe(
                    rejection_code=code, rejection_result=result_present)
                with tempfile.TemporaryDirectory() as temporary, \
                        mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("process started")) as started:
                    with self.assertRaisesRegex(RuntimeError, "Typed profile refusal differs") as caught:
                        integration.typed_workspace_mcp_scene(session, selection=self.values, snapshots=self.snapshots,
                            pins=self.pins, compiler_sha256="b" * 64, directory=Path(temporary),
                            target_slot="synthetic-typed-disabled")
                    started.assert_not_called()
                diagnostic = str(caught.exception)
                self.assertIn('"actual_status": "rejected"', diagnostic)
                self.assertIn('"actual_code": "' + code + '"', diagnostic)
                self.assertIn('"expected_code": "E_HIA_TYPED_WORKSPACE_PROFILE"', diagnostic)
                self.assertIn('"result_present": ' + str(result_present).lower(), diagnostic)
                self.assertEqual(events, ["emit-completed", "hia_verify"])
                self.assertEqual(budgets[0]["max_total_wall_ms"], 60000)


    def test_module_context_keeps_original_budget_and_refusals_before_original_readback(self):
        session, events, budgets, reached = self._typed_refusal_schedule_probe(module_input=True)
        ledger = {"bytes": 0}
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("process started")):
            with self.assertRaises(reached):
                integration.typed_workspace_mcp_scene(session, selection=self.values, snapshots=self.snapshots,
                    pins=self.pins, compiler_sha256="b" * 64, directory=Path(temporary),
                    target_slot="synthetic-module-disabled", input_format=integration.TYPED_MODULE_INPUT_FORMAT,
                    retained_budget=ledger)
        self.assertEqual(events, ["emit-completed", "hia_verify", "hia_evaluate", "hia_adopt", "hia_rollback",
                                  "hia_slot_status", "original-build-readback"])
        self.assertEqual(budgets, [{"max_candidates": 16, "max_model_tokens": 0,
            "max_total_wall_ms": 60000, "max_native_wall_ms": 10000, "max_memory_bytes": str(256 << 20)}])
        self.assertGreater(ledger["bytes"], 0)

    def test_module_budget_or_partial_result_cannot_replace_exact_profile_refusal(self):
        for code, present in (("E_HIA_BUDGET", False), ("E_HIA_TYPED_WORKSPACE_PROFILE", True)):
            session, events, budgets, _ = self._typed_refusal_schedule_probe(module_input=True,
                rejection_code=code, rejection_result=present)
            with tempfile.TemporaryDirectory() as temporary, self.subTest(code=code, present=present):
                with self.assertRaisesRegex(RuntimeError, "Typed profile refusal differs"):
                    integration.typed_workspace_mcp_scene(session, selection=self.values, snapshots=self.snapshots,
                        pins=self.pins, compiler_sha256="b" * 64, directory=Path(temporary),
                        target_slot="synthetic-module-disabled", input_format=integration.TYPED_MODULE_INPUT_FORMAT)
            self.assertEqual(events, ["emit-completed", "hia_verify"])
            self.assertEqual(budgets[0]["max_total_wall_ms"], 60000)

    def test_two_formats_share_original_retained_ceiling_and_keep_individual_artifact_limit(self):
        for module_input in (False, True):
            for overflow in ("shared_total", "individual"):
                session, _events, budgets, _ = self._typed_refusal_schedule_probe(module_input=module_input)
                ledger = {"bytes": 64 << 20 if overflow == "shared_total" else 0}
                if overflow == "individual":
                    session.read = lambda *_args, **_kw: b"x" * ((8 << 20) + 1)
                message = "declared bound" if overflow == "shared_total" else "existing read bound"
                with tempfile.TemporaryDirectory() as temporary, self.subTest(module_input=module_input, overflow=overflow):
                    with self.assertRaisesRegex(RuntimeError, message):
                        integration.typed_workspace_mcp_scene(session, selection=self.values, snapshots=self.snapshots,
                            pins=self.pins, compiler_sha256="b" * 64, directory=Path(temporary),
                            target_slot="synthetic-disabled", retained_budget=ledger,
                            input_format=integration.TYPED_MODULE_INPUT_FORMAT if module_input else "core-workspace-json.v1")
                self.assertEqual(budgets, [])

    def typed_original_owner_probe(self, directory, *, mutation=None, package_roundtrip=False):
        """Execute the real driver loop with original durable-owner protocol doubles."""
        failure_index = 3 if package_roundtrip else 2
        tree = ast.parse(Path(integration.__file__).read_text())
        loops = [node for node in ast.walk(tree) if isinstance(node, ast.For)
                 and ast.unparse(node.target) == "(input_format, scene_label)"]
        self.assertEqual(len(loops), 1)
        program = ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(loops[0])], type_ignores=[]))
        jobs, responses, reports, formats, replayed, ledgers = {}, {}, {}, [], [], []
        controller = directory / "controller"
        (controller / "jobs").mkdir(parents=True)
        output = directory / "retained"
        output.mkdir()
        profile = {**self.values, **self.pins}
        shared_budget = {"bytes": 0}

        def scene(session, **kwargs):
            input_format = kwargs["input_format"]
            formats.append(input_format)
            ledgers.append(kwargs["retained_budget"])
            kwargs["retained_budget"]["bytes"] += 128
            self.assertEqual(kwargs["target_slot"], "slot-typed-disabled" if len(formats) == 1 else
                "slot-typed-package-disabled" if len(formats) == 3 else "slot-typed-module-disabled")
            self.assertEqual(kwargs["package_options"], {} if len(formats) == 3 else None)
            arguments = {"catalog_sha256": self.pins["catalog_sha256"],
                         "request_key": session.prefix + "/emit", "context": {"id": input_format}}
            response = {"status": "completed", "result": {"native_execution_observed": False,
                                                           "original_format": input_format}}
            identity = "owner-" + str(len(formats))
            key = "hia-agent-" + sha256(integration.encoded({"tool": "hia_emit", "key": arguments["request_key"]})).hexdigest()
            owner = {"id": identity, "idempotency_key": key}
            jobs[identity] = owner
            (controller / "jobs" / (identity + ".json")).write_bytes(integration.encoded(owner))
            profile_sha = sha256(integration.encoded(profile)).hexdigest()
            body = {"schema": "hia-agent-worker-request-v1", "tool": "hia_emit", "arguments": arguments,
                    "profile_sha256": profile_sha, "catalog_sha256": self.pins["catalog_sha256"]}
            reports[identity] = {"schema": "hia-agent-worker-report-v1", "complete": True,
                "tool": "hia_emit", "profile_sha256": profile_sha,
                "request_sha256": sha256(integration.encoded(body)).hexdigest(), "response": response, **self.pins}
            if mutation == "foreign_report" and len(formats) == failure_index:
                reports[identity]["request_sha256"] = reports["owner-1"]["request_sha256"]
            responses[arguments["request_key"]] = response
            return {"emission_arguments": arguments, "emission_response": response}

        def generic(_transport, tool, args, _journal):
            identity = args["job_id"]
            self.assertIn(identity, jobs)
            if tool == "process_status":
                return {"job_id": identity, "state": "succeeded", "exit_code": 0,
                    "terminal_publication_confirmed": not (mutation == "terminal" and identity == "owner-" + str(failure_index))}
            self.assertEqual(tool, "process_read")
            self.assertEqual(args["limit"], 16384)
            raw = integration.encoded(reports[identity])
            return {"job_id": identity, **{name: {"bytes_hex": value.hex(), "offset": 0,
                "eof": not (mutation == "incomplete" and identity == "owner-" + str(failure_index)),
                "size": len(value), "next_offset": len(value)} for name, value in (("stdout", raw), ("stderr", b""))}}

        def replay(tool, arguments):
            self.assertEqual(tool, "hia_emit")
            replayed.append(arguments["request_key"])
            if len(formats) == failure_index and mutation == "extra_owner":
                jobs["unwanted-replay-owner"] = {"id": "unwanted-replay-owner"}
            response = copy.deepcopy(responses[arguments["request_key"]])
            if len(formats) == failure_index and mutation == "changed_result":
                response["result"]["native_execution_observed"] = True
            return response

        namespace = {**vars(integration), "typed": {"status": "STARTED"}, "typed_output": output,
            "typed_package_options": {} if package_roundtrip else None,
            "typed_read_budget": shared_budget, "typed_before": self.snapshots,
            "typed_selection": self.values, "typed_pins": self.pins, "typed_listing": {"tools": []},
            "typed_controller": controller, "typed_config": {"hia_worker": profile},
            "typed_config_path": directory / "config.json", "transport": object(), "journal": None,
            "report": {"cold_source_binding": {"compiler_sha256": "b" * 64}, "checks": {}},
            "campaign": {"request_prefix": "two-format-probe", "target_slot": "slot"},
            "Session": lambda _client, *, prefix: SimpleNamespace(prefix=prefix),
            "typed_workspace_client": SimpleNamespace(call=replay), "typed_workspace_mcp_scene": scene,
            "generic_call": generic, "job_ids": lambda *_args: sorted(jobs),
            "close_transport": lambda: None, "open_transport": lambda _path: object(),
            "typed_workspace_manifest_snapshot": lambda _selection: copy.deepcopy(self.snapshots),
            "check_import_sources": lambda: None, "save": lambda: None}
        return lambda: exec(compile(program, "actual-typed-driver-loop", "exec"), namespace), namespace, formats, replayed, ledgers


    def test_package_keeps_both_original_scenes_and_replays_its_third_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            run, namespace, formats, replayed, ledgers = self.typed_original_owner_probe(
                Path(temporary), package_roundtrip=True)
            with mock.patch.object(integration.subprocess, "Popen",
                    side_effect=AssertionError("process started")):
                run()
            self.assertEqual(formats, ["core-workspace-json.v1",
                integration.TYPED_MODULE_INPUT_FORMAT, integration.TYPED_MODULE_INPUT_FORMAT])
            self.assertEqual(len(set(replayed)), 3)
            self.assertEqual(len(replayed), 3)
            self.assertTrue(all(item is ledgers[0] for item in ledgers))
            self.assertEqual(namespace["typed_read_budget"], {"bytes": 384})
            typed = namespace["typed"]
            self.assertEqual(typed["original_owner"]["id"], "owner-1")
            self.assertEqual(typed["module_workspace"]["original_owner"]["id"], "owner-2")
            self.assertEqual(typed["module_package"]["original_owner"]["id"], "owner-3")
            self.assertEqual(len(namespace["report"]["checks"]), 12)
            self.assertTrue(all(namespace["report"]["checks"].values()))

    def test_package_replay_cannot_borrow_an_earlier_owner_or_hide_its_failure(self):
        for mutation in ("foreign_report", "terminal", "incomplete", "extra_owner", "changed_result"):
            with tempfile.TemporaryDirectory() as temporary, self.subTest(mutation=mutation):
                run, namespace, formats, _replayed, _ledgers = self.typed_original_owner_probe(
                    Path(temporary), mutation=mutation, package_roundtrip=True)
                with self.assertRaises(RuntimeError):
                    run()
                self.assertEqual(len(formats), 3)
                for prefix in ("typed_workspace", "typed_module_workspace"):
                    self.assertTrue(namespace["report"]["checks"][
                        prefix + "_restart_replay_keeps_original_owner"])
                self.assertNotIn("typed_module_package_restart_replay_keeps_original_owner",
                                 namespace["report"]["checks"])

    def test_both_formats_replay_their_own_original_terminal_report_without_new_jobs(self):
        with tempfile.TemporaryDirectory() as temporary:
            run, namespace, formats, replayed, ledgers = self.typed_original_owner_probe(Path(temporary))
            with mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("process started")):
                run()
            self.assertEqual(formats, ["core-workspace-json.v1", integration.TYPED_MODULE_INPUT_FORMAT])
            self.assertEqual(len(replayed), 2)
            self.assertEqual(len(set(replayed)), 2)
            self.assertIs(ledgers[0], ledgers[1])
            self.assertEqual(namespace["typed_read_budget"], {"bytes": 256})
            typed = namespace["typed"]
            self.assertEqual(typed["original_owner"]["id"], "owner-1")
            self.assertEqual(typed["module_workspace"]["original_owner"]["id"], "owner-2")
            self.assertEqual(len(namespace["report"]["checks"]), 8)
            self.assertTrue(all(namespace["report"]["checks"].values()))

    def test_module_replay_cannot_borrow_legacy_report_or_invent_terminal_or_owner(self):
        for mutation in ("foreign_report", "terminal", "incomplete", "extra_owner", "changed_result"):
            with tempfile.TemporaryDirectory() as temporary, self.subTest(mutation=mutation):
                run, namespace, formats, _replayed, _ledgers = self.typed_original_owner_probe(
                    Path(temporary), mutation=mutation)
                with self.assertRaises(RuntimeError):
                    run()
                self.assertEqual(formats, ["core-workspace-json.v1", integration.TYPED_MODULE_INPUT_FORMAT])
                self.assertTrue(namespace["report"]["checks"]["typed_workspace_restart_replay_keeps_original_owner"])
                self.assertNotIn("typed_module_workspace_restart_replay_keeps_original_owner", namespace["report"]["checks"])

    def test_selected_frontend_rejects_observed_module_format_omission(self):
        session, events, _budgets, _readback = self._typed_refusal_schedule_probe(
            module_input=True, selected_formats=["core-workspace-json.v1"])
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(RuntimeError, "selected frontend"):
                integration.typed_workspace_mcp_scene(
                    session, selection=self.values, snapshots=self.snapshots,
                    pins=self.pins, compiler_sha256="b" * 64, directory=Path(temporary),
                    target_slot="typed-disabled", input_format=integration.TYPED_MODULE_INPUT_FORMAT)
        self.assertEqual(events, [])

    def test_selected_frontend_rejects_format_or_module_scope_drift(self):
        cases = [
            ([], True),
            ("core-workspace-json.v1", True),
            (["core-workspace-json.v1", integration.TYPED_MODULE_INPUT_FORMAT,
              integration.TYPED_MODULE_INPUT_FORMAT], True),
            (["core-workspace-json.v1", integration.TYPED_MODULE_INPUT_FORMAT, "unreviewed"], True),
            (["core-workspace-json.v1", integration.TYPED_MODULE_INPUT_FORMAT], False),
        ]
        for formats, wrapper in cases:
            with self.subTest(formats=formats, wrapper=wrapper), tempfile.TemporaryDirectory() as temporary:
                self.setUp()
                session, events, _budgets, _readback = self._typed_refusal_schedule_probe(
                    module_input=True, selected_formats=formats, selected_wrapper=wrapper)
                with self.assertRaisesRegex(RuntimeError, "selected frontend"):
                    integration.typed_workspace_mcp_scene(
                        session, selection=self.values, snapshots=self.snapshots,
                        pins=self.pins, compiler_sha256="b" * 64, directory=Path(temporary),
                        target_slot="typed-disabled", input_format=integration.TYPED_MODULE_INPUT_FORMAT)
                self.assertEqual(events, [])



class NativeCoreARM64BudgetOrderControls(unittest.TestCase):
    """Execute the actual three-owner request statements with protocol doubles.

    The database observer reads a real temporary context clock. These controls
    exercise driver scheduling and refusal preservation, never solver truth.
    """

    class ObservationReached(Exception):
        pass

    def scene_body(self):
        tree = ast.parse(Path(integration.__file__).read_text())
        gates = [node for node in ast.walk(tree) if isinstance(node, ast.If)
                 and ast.unparse(node.test) == "args.hosted_arm64_native_core_owners"]
        self.assertEqual(len(gates), 1)
        loops = [node for node in ast.walk(gates[0]) if isinstance(node, ast.For)
                 and ast.unparse(node.target) == "selection"]
        self.assertEqual(len(loops), 1)
        body = loops[0].body
        start = next(i for i, statement in enumerate(body)
                     if isinstance(statement, ast.Assign)
                     and isinstance(statement.value, ast.Call)
                     and ((isinstance(statement.value.func, ast.Name)
                           and statement.value.func.id == "freeze_observed_context")
                          or (isinstance(statement.value.func, ast.Attribute)
                              and statement.value.func.attr == "freeze")))
        stop = next(i for i, statement in enumerate(body[start:], start)
                    if isinstance(statement, ast.Expr)
                    and isinstance(statement.value, ast.Call)
                    and isinstance(statement.value.func, ast.Name)
                    and statement.value.func.id == "check_import_sources")
        return ast.Module(body=body[start:stop], type_ignores=[])

    def run_requests(self, *, proof, selection, refusal_code="E_HIA_HOSTED_SCALAR_PROFILE",
                     proof_status="proved", replace_replay=False):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        events, workers, responses, records = [], set(), {}, []
        context = {"id": "ctx-one", "sha256": "1" * 64}
        candidate = {"id": "candidate", "sha256": "2" * 64}
        profile = integration.HOSTED_ARM64_OBJECT_PROOF_PROFILE if proof else None
        sequence = 0
        incomplete = {"outcome": "unknown", "reason": "synthetic original deadline refusal",
                      "queries": [], "raw_artifacts": [], "owner": {"started": False}}

        def observe(reference, *args, **kwargs):
            if proof_status != "proved" and reference == {"id": "proof-evidence"}:
                events.append("read-original-incomplete")
                return copy.deepcopy(incomplete)
            events.append("observe")
            raise self.ObservationReached()

        def arguments(**fields):
            nonlocal sequence
            sequence += 1
            return {"request_key": "fixture/" + str(sequence), "context": context, **fields}

        def request(tool, arguments, response=None, *, expected_status="completed"):
            self.assertEqual(arguments["context"], context)
            key = arguments["request_key"]
            if key in responses:
                self.assertIsNone(response)
                response = copy.deepcopy(responses[key])
                events.append(tool + ":replay")
                if replace_replay:
                    workers.add("replacement-" + key)
            else:
                if response is None:
                    claim = arguments["claims"][0]
                    self.assertEqual(arguments["subject"], {"kind": "native_artifact",
                        "backend_profile": {"id": "backend"}, "native_artifact": {"id": "object"},
                        "build_receipt": {"id": "build"}})
                    if claim == "encoding_check" or not proof:
                        response = {"status": "rejected", "error": {
                            "code": refusal_code, "phase": "verification"}}
                    else:
                        response = {"status": "completed", "result": {
                            "checks": [{"claim": claim, "status": proof_status,
                                        "evidence_artifact": {"id": "proof-evidence"}}],
                            "verification_receipt": {"id": "proof-receipt"}}}
                    events.append("hia_verify:" + claim)
                else:
                    events.append(tool)
                responses[key] = copy.deepcopy(response)
                workers.add("worker-" + key)
            if expected_status is not None:
                self.assertEqual(response["status"], expected_status)
            records.append({"tool": tool, "arguments": copy.deepcopy(arguments),
                            "response": copy.deepcopy(response)})
            return copy.deepcopy(response)

        def freeze(workload, **fields):
            events.append("freeze")
            self.assertEqual(fields["budget"], {"max_total_wall_ms": 60000})
            self.assertEqual(fields["objective"], {"required_claims": ["core_admission"]})
            with sqlite3.connect(root / "state.sqlite3") as database:
                database.execute("CREATE TABLE contexts (id TEXT, sha256 TEXT, created_ns TEXT)")
                database.execute("INSERT INTO contexts VALUES (?, ?, ?)",
                    (context["id"], context["sha256"], str(integration.time.time_ns())))
            return {"context": context}

        def import_program(core):
            request("hia_candidate", arguments(change={"source": {"id": "raw"}}),
                    {"status": "completed", "result": {"candidate": candidate}})
            return candidate

        def verify(selected):
            self.assertEqual(selected, candidate)
            result = {"hosted_scalar_object_owner_profile": integration.NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE,
                      "target_triple": selection["target"], "object_format": selection["format"],
                      "checks": [{"claim": "core_admission", "status": "proved",
                                  "evidence_artifact": {"id": "core-evidence-" + str(sequence)}}],
                      "verification_receipt": {"id": "core-" + str(sequence)}}
            if proof:
                result["hosted_scalar_object_proof_profile"] = profile
            request("hia_verify", arguments(subject={"kind": "core"}, claims=["core_admission"]),
                    {"status": "completed", "result": result})
            return result

        def emit(selected, *, receipts, kind):
            self.assertEqual(selected, candidate)
            self.assertEqual(kind, "object")
            self.assertEqual(receipts, [records[1]["response"]["result"]["verification_receipt"]])
            result = {"native_artifact": {"id": "object"}, "build_receipt": {"id": "build"}}
            request("hia_emit", arguments(receipts=receipts, kind=kind),
                    {"status": "completed", "result": result})
            return result

        session = SimpleNamespace(freeze=freeze, import_program=import_program, verify=verify,
            emit=emit, arguments=arguments, read=observe, read_json=observe,
            profiles={"validation": {"id": "validation"}}, backend={"id": "backend"})
        client = SimpleNamespace(records=records, call=request)
        namespace = dict(integration.__dict__)
        namespace.update(owner_session=session, owner_client=client,
            owner_config={"hia_worker": {"state_root": str(root)}}, owner_pins={}, scene={},
            example={"core": {}, "workload": {}, "objective": {"required_claims": ["core_admission"]}},
            label="recording-three-owner", selection=selection, proof_profile=profile,
            transport=None, journal=None, output=root, directory=root,
            job_ids=lambda *unused: sorted(workers), save=lambda: None,
            verify_program=lambda unused: SimpleNamespace(canonical_bytes=b"synthetic Core"))
        code = compile(self.scene_body(), integration.__file__, "exec")
        try:
            exec(code, namespace)
        except self.ObservationReached:
            return events, namespace
        except RuntimeError as error:
            if refusal_code == "E_HIA_HOSTED_SCALAR_PROFILE" and proof_status == "proved":
                raise
            namespace["original_failure"] = str(error)
            return events, namespace
        self.fail("scene performed neither complete observation nor exact failure refusal")

    def test_original_dependent_requests_precede_readback_and_owner_replay(self):
        for selection in integration.HOSTED_ARM64_OBJECTS:
            for proof in (False, True):
                with self.subTest(target=selection["target"], proof=proof):
                    events, values = self.run_requests(proof=proof, selection=selection)
                    self.assertEqual(events, ["freeze", "hia_candidate", "hia_verify", "hia_verify",
                        "hia_emit", "hia_verify:encoding_check", "hia_verify:lowering_refinement", "observe"])
                    self.assertEqual(len(values["core_stage_calls"]), 2)
                    self.assertNotEqual(values["admission_call"]["arguments"]["request_key"],
                                        values["fresh_admission_call"]["arguments"]["request_key"])
                    observation = values["budget_observation"]
                    self.assertEqual(observation["budget_ms"], 60000)
                    self.assertEqual(observation["context"], values["frozen"]["context"])
                    clocks = [int(observation[name]) for name in (
                        "context_dispatch_unix_ns", "context_created_unix_ns", "context_observed_unix_ns",
                        "emission_observed_unix_ns", "refinement_requested_unix_ns", "requests_complete_unix_ns")]
                    self.assertEqual(clocks, sorted(clocks))
                    self.assertEqual(int(observation["requests_elapsed_from_context_ns"]), clocks[-1] - clocks[1])
                    if proof:
                        self.assertGreaterEqual(int(observation["refinement_observed_unix_ns"]), clocks[-2])

    def replay_statements(self):
        tree = self.scene_body()
        blocks = []
        for scope in [tree.body, *[node.body for node in ast.walk(tree)
                                  if isinstance(node, ast.If) and ast.unparse(node.test) == "proof_profile is not None"]]:
            for index, statement in enumerate(scope):
                if (isinstance(statement, ast.Assign) and len(statement.targets) == 1
                        and isinstance(statement.targets[0], ast.Name)
                        and statement.targets[0].id in ("core_jobs_before", "emission_jobs_before", "jobs_before")):
                    blocks.extend(scope[index:index + 4])
        self.assertEqual(len(blocks), 12)
        return ast.Module(body=blocks, type_ignores=[])

    def test_deferred_replays_keep_same_keys_responses_and_owner_inventories(self):
        events, values = self.run_requests(proof=True, selection=integration.HOSTED_ARM64_OBJECTS[0])
        keys = [row["arguments"]["request_key"] for row in values["owner_client"].records]
        exec(compile(self.replay_statements(), integration.__file__, "exec"), values)
        self.assertEqual(events[-3:], ["hia_verify:replay", "hia_emit:replay", "hia_verify:replay"])
        self.assertEqual([row["arguments"]["request_key"] for row in values["owner_client"].records][-3:],
                         [keys[1], keys[3], keys[-1]])
        for prefix in ("core_", "emission_", ""):
            self.assertEqual(values[prefix + "jobs_before"], values[prefix + "jobs_after"])

    def test_deferred_replay_still_rejects_a_replacement_worker(self):
        events, values = self.run_requests(proof=True, selection=integration.HOSTED_ARM64_OBJECTS[0],
                                           replace_replay=True)
        with self.assertRaisesRegex(RuntimeError, "same Runtime Core request changed"):
            exec(compile(self.replay_statements(), integration.__file__, "exec"), values)
        self.assertEqual(events[-1], "hia_verify:replay")

    def test_wrong_budget_refusal_does_not_create_a_replacement_context(self):
        events, values = self.run_requests(proof=True, selection=integration.HOSTED_ARM64_OBJECTS[0],
                                           refusal_code="E_HIA_BUDGET")
        self.assertEqual(events[-1], "hia_verify:encoding_check")
        self.assertEqual(events.count("freeze"), 1)
        self.assertNotIn("hia_verify:lowering_refinement", events)
        self.assertNotIn("requests_complete_unix_ns", values["budget_observation"])

    def test_unknown_original_proof_retains_evidence_and_is_not_retried(self):
        events, values = self.run_requests(proof=True, selection=integration.HOSTED_ARM64_OBJECTS[0],
                                           proof_status="unknown")
        self.assertIn("original native-owner ARM model did not prove refinement", values["original_failure"])
        self.assertEqual(events.count("hia_verify:lowering_refinement"), 1)
        self.assertEqual(events.count("freeze"), 1)
        self.assertEqual(events[-1], "read-original-incomplete")
        self.assertNotIn("requests_complete_unix_ns", values["budget_observation"])
        retained = json.loads((values["directory"] / "original-incomplete-evidence.json").read_bytes())
        self.assertEqual(retained["queries"], [])
        self.assertEqual(retained["owner"], {"started": False})
        self.assertEqual(values["scene"]["fresh_refinement_response"]["result"]["checks"][0]["status"], "unknown")



class TypedModulePackageExportControls(unittest.TestCase):
    """Original public CLI bytes and protocol failures; no native qualification."""

    def setUp(self):
        path = Path(__file__).parent / "fixtures/hia_package_graph_68198_exports.json"
        raw = path.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(),
                         "fa81ba6d6cff2ba387f91466c0d01f85e1fa71bb66386cd214093ed9d2a8f4bd")
        fixture = json.loads(raw)
        self.assertEqual(fixture["source_head"], "68198e84c8dfec5bec15123ad6aee27749758799")
        self.assertEqual(fixture["cli_sha256"],
                         "dbf234042a20902c7dbfcec52a49f449ffea8fcadaf5ddc316ab5524fbeec4e1")
        self.issued = bytes.fromhex(fixture["issued_workspace_hex"])
        self.workspace = json.loads(self.issued)
        self.inputs = {name: bytes.fromhex(value) for name, value in fixture["inputs"].items()}
        self.exports = {command: {name: bytes.fromhex(value) for name, value in files.items()}
                        for command, files in fixture["exports"].items()}
        self.workspace_bytes = self.exports["resolve"]["module-workspace.json"]

    def validate(self, files, *, locked=True, inputs=None):
        return integration.validate_typed_package_exports(files,
            inputs=self.inputs if inputs is None else inputs, workspace_bytes=self.workspace_bytes,
            locked=locked, original_lock=self.exports["lock"]["package-lock.json"] if locked else None)

    def test_actual_public_cli_exports_retain_the_issued_modules_and_exact_lock(self):
        before = copy.deepcopy(self.workspace)
        sources, workspace = integration.typed_package_sources(self.workspace)
        self.assertEqual(sources, self.inputs)
        self.assertEqual(workspace, self.workspace_bytes)
        self.assertEqual(self.workspace, before)
        for command in ("lock", "resolve"):
            record = self.validate(self.exports[command], locked=command == "resolve")
            self.assertEqual(record["status"], "RESOLVED_UNADMITTED")
            self.assertIs(record["execution_authority_granted"], False)
            self.assertEqual(record["native_graph_invocations"], 0)

    def test_historical_package_exports_cannot_stand_in_for_the_current_graph_profile(self):
        path = Path(__file__).parent / "fixtures/hia_module_package_eef_exports.json"
        raw = path.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(),
                         "533d1f6eb1d1da9309b0f69b3a7f2d691e9bbbebba72f1f5ccfc08e35e6d628d")
        historical = json.loads(raw)
        old_inputs = {name: bytes.fromhex(value) for name, value in historical["inputs"].items()}
        old_exports = {name: bytes.fromhex(value)
                       for name, value in historical["exports"]["resolve"].items()}
        self.assertEqual(historical["issued_workspace_hex"], self.issued.hex())
        self.assertEqual(old_exports["module-workspace.json"], self.workspace_bytes)
        with self.assertRaisesRegex(RuntimeError, "original input bytes differ"):
            integration.validate_typed_package_exports(old_exports, inputs=old_inputs,
                workspace_bytes=self.workspace_bytes, locked=True,
                original_lock=bytes.fromhex(historical["exports"]["lock"]["package-lock.json"]))

    def test_each_obsolete_export_schema_is_refused_independently(self):
        schemas = {"package-inputs.json": "hepta.hia.module-package-inputs.v1",
                   "package-lock.json": "hepta.hia.module-package-lock.v1",
                   "package-resolution.json": "hepta.hia.module-package-resolution.v1"}
        for name, obsolete in schemas.items():
            with self.subTest(name=name):
                files = dict(self.exports["resolve"])
                value = json.loads(files[name])
                value["schema"] = obsolete
                files[name] = integration.encoded(value) + (b"\n" if name == "package-inputs.json" else b"")
                original_lock = self.exports["lock"]["package-lock.json"]
                messages = {"package-inputs.json": "original input bytes differ",
                            "package-lock.json": "lock lost its exact source",
                            "package-resolution.json": "resolution changed its original source"}
                if name == "package-lock.json":
                    # Keep the lock and every dependent digest self-consistent.
                    # Only the obsolete schema must trigger this refusal.
                    original_lock = files[name]
                    files["supplied-lock.json"] = original_lock
                    resolution = json.loads(files["package-resolution.json"])
                    resolution["lock_sha256"] = sha256(original_lock).hexdigest()
                    resolution["supplied_lock_sha256"] = sha256(original_lock).hexdigest()
                    files["package-resolution.json"] = integration.encoded(resolution)
                with self.assertRaisesRegex(RuntimeError, messages[name]):
                    integration.validate_typed_package_exports(files, inputs=self.inputs,
                        workspace_bytes=self.workspace_bytes, locked=True, original_lock=original_lock)

    def test_captured_cli_bytes_cannot_gain_admission_or_replace_source_and_lock(self):
        for mutation in ("missing_inventory", "original_input", "workspace_bytes", "supplied_lock",
                         "boolean_calls", "core_claim", "missing_recheck", "wrong_version"):
            with self.subTest(mutation=mutation):
                files, inputs = dict(self.exports["resolve"]), dict(self.inputs)
                if mutation == "missing_inventory":
                    del files["package-inputs.json"]
                elif mutation == "original_input":
                    inputs["src/app.core.json"] += b" "
                elif mutation == "workspace_bytes":
                    files["module-workspace.json"] += b" "
                elif mutation == "supplied_lock":
                    files["supplied-lock.json"] += b" "
                elif mutation == "wrong_version":
                    lock = json.loads(files["package-lock.json"])
                    lock["packages"][0]["version"] = "2.0.0"
                    files["package-lock.json"] = integration.encoded(lock)
                else:
                    record = json.loads(files["package-resolution.json"])
                    if mutation == "boolean_calls":
                        record["native_graph_invocations"] = False
                    elif mutation == "core_claim":
                        record["whole_core_admission_checked"] = True
                    else:
                        del record["source_files_rechecked"]
                    files["package-resolution.json"] = integration.encoded(record)
                with self.assertRaises(RuntimeError):
                    self.validate(files, inputs=inputs)

    def test_export_capture_keeps_bytes_and_refuses_symlinks_and_hardlinks(self):
        for mutation in (None, "symlink", "hardlink"):
            with tempfile.TemporaryDirectory() as temporary, self.subTest(mutation=mutation):
                root = Path(temporary)
                directory = root / "export"
                directory.mkdir()
                files = self.exports["lock"]
                for name, raw in files.items():
                    (directory / name).write_bytes(raw)
                if mutation is not None:
                    victim = directory / "package-lock.json"
                    original = root / "original-lock.json"
                    victim.rename(original)
                    if mutation == "symlink":
                        victim.symlink_to(original)
                    else:
                        integration.os.link(original, victim)
                    with self.assertRaises((OSError, RuntimeError)):
                        integration.read_typed_package_exports(directory, set(files))
                else:
                    captured, records = integration.read_typed_package_exports(directory, set(files))
                    self.assertEqual(captured, files)
                    self.assertEqual({name: row["sha256"] for name, row in records.items()},
                                     {name: sha256(raw).hexdigest() for name, raw in files.items()})

    def test_export_name_replacement_after_fd_read_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "export"
            directory.mkdir()
            files = self.exports["lock"]
            for name, raw in files.items():
                (directory / name).write_bytes(raw)
            victim = directory / "package-lock.json"
            original_identity = (victim.stat().st_dev, victim.stat().st_ino)
            replacement = root / "replacement"
            replacement.write_bytes(files["package-lock.json"])
            original_fstat = integration.os.fstat
            seen = [0]

            def changed_name(fd):
                observed = original_fstat(fd)
                if (observed.st_dev, observed.st_ino) == original_identity:
                    seen[0] += 1
                    if seen[0] == 2:
                        victim.rename(root / "original")
                        replacement.replace(victim)
                return observed

            with mock.patch.object(integration.os, "fstat", side_effect=changed_name):
                with self.assertRaisesRegex(RuntimeError, "changed"):
                    integration.read_typed_package_exports(directory, set(files))
            self.assertEqual(seen[0], 2)

    def test_failed_or_timed_out_original_cli_is_retained_and_never_resolved(self):
        for timed_out in (False, True):
            with tempfile.TemporaryDirectory() as temporary, self.subTest(timed_out=timed_out):
                root = Path(temporary)
                hepta = root / "hepta"
                hepta.mkdir()
                stdout, stderr = b"original partial CLI stdout\n", b"original CLI failure\n"
                failure = subprocess.TimeoutExpired("original-cli", 30, output=stdout, stderr=stderr)
                completed = SimpleNamespace(returncode=1, stdout=stdout, stderr=stderr)
                with mock.patch.object(integration, "source_identity", return_value={"head": "a" * 40}), \
                        mock.patch.object(integration, "digest", return_value="b" * 64), \
                        mock.patch.object(integration.subprocess, "run",
                            side_effect=failure if timed_out else None,
                            return_value=completed) as run, \
                        mock.patch.object(integration.subprocess, "Popen",
                            side_effect=AssertionError("MCP or child started")) as started:
                    with self.assertRaisesRegex(RuntimeError, "original invocation"):
                        integration.prepare_typed_package_export(self.workspace,
                            options={"hepta": hepta, "environment": {},
                                     "expected_hepta_source": "a" * 40},
                            directory=root, retained_budget={"bytes": 0})
                self.assertEqual(run.call_count, 1)
                self.assertEqual(run.call_args.args[0][4], "lock")
                self.assertEqual(run.call_args.kwargs["timeout"], 30)
                started.assert_not_called()
                output = root / "package-export"
                report = json.loads((output / "preparation.json").read_bytes())
                self.assertEqual(report["status"], "HOLD")
                self.assertEqual(len(report["steps"]), 1)
                self.assertIs(report["steps"][0]["timed_out"], timed_out)
                self.assertEqual((output / "lock.stdout").read_bytes(), stdout)
                self.assertEqual((output / "lock.stderr").read_bytes(), stderr)
                self.assertFalse((output / "resolve-export").exists())
                self.assertIs(report["target_executed"], False)
                self.assertIs(report["core_admitted"], False)

    def test_package_input_cannot_reset_the_shared_retained_byte_ceiling(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with mock.patch.object(integration, "source_identity", return_value={"head": "a" * 40}), \
                    mock.patch.object(integration, "digest", return_value="b" * 64), \
                    mock.patch.object(integration.subprocess, "run") as run:
                with self.assertRaisesRegex(RuntimeError, "shared retained-byte ceiling"):
                    integration.prepare_typed_package_export(self.workspace,
                        options={"hepta": root, "environment": {}, "expected_hepta_source": "a" * 40},
                        directory=root, retained_budget={"bytes": 64 << 20})
                run.assert_not_called()
            report = json.loads((root / "package-export/preparation.json").read_bytes())
            self.assertEqual(report["status"], "HOLD")
            self.assertEqual(report["steps"], [])

    def test_package_flag_requires_the_original_complete_typed_selection(self):
        argv = ["--runtime", "unused", "--runtime-source", "unused", "--hepta", "unused",
                "--expected-runtime-source", "a" * 40, "--expected-hepta-source", "b" * 40,
                "--cold-report", "unused", "--output", "unused", "--typed-module-package-roundtrip"]
        with mock.patch.object(integration, "environment_workspace",
                side_effect=AssertionError("host selection reached")) as environment, \
                mock.patch.object(integration.subprocess, "Popen",
                    side_effect=AssertionError("process started")) as started:
            with self.assertRaisesRegex(RuntimeError, "complete seven-field Typed selection"):
                integration.main(argv)
            environment.assert_not_called()
            started.assert_not_called()




class NativeScalarLeafImmediatesEvidenceControls(NativeScalarLeafEvidenceControls):
    """Versioned synthetic binding controls; never executable native evidence."""

    def _bind_fixture(self):
        self.manifest_sha = sha256(integration.encoded(self.manifest)).hexdigest()
        self.producer["producer_manifest_sha256"] = self.manifest_sha
        self.pins["backend_sha256"] = sha256(integration.encoded({
            "producer": self.producer,
            "worker_source_sha256": self.pins["worker_sha256"]})).hexdigest()
        self.receipt["installation"] = copy.deepcopy(self.pins)
        self.receipt["producer"] = copy.deepcopy(self.producer)
        native = self.receipt["native_build"]
        native["producer"] = copy.deepcopy(self.producer)
        native["implementation_sha256"] = self.pins["backend_sha256"]
        raw = native["producer_receipt"]
        raw["producer_manifest_sha256"] = self.manifest_sha
        raw["profile"] = self.producer["profile"]
        plan_sha = sha256(integration.encoded(self.plan)).hexdigest()
        self.receipt["machine_plan"] = copy.deepcopy(self.plan)
        self.receipt["codegen"]["plan"]["sha256"] = plan_sha
        native["machine_plan_sha256"] = raw["machine_plan_sha256"] = plan_sha
        self.linked["machine_plan_sha256"] = plan_sha
        self.linked["producer"] = copy.deepcopy(self.producer)
        self.linked["producer_receipt"] = copy.deepcopy(raw)
        self.proof["checks"][0]["checker"]["installation"] = copy.deepcopy(self.pins)
        self.evidence["artifact_binding"]["machine_plan_sha256"] = plan_sha

    def setUp(self):
        super().setUp()
        protocol = integration.scalar_leaf_protocol(integration.SELFHOST_SCALAR_LEAF_IMMEDIATES_DELIVERY)
        self.plan.update(schema=protocol["plan_schema"], profile=protocol["plan_profile"],
                         constant_forms={}, operation_forms={})
        self.manifest["schema"] = protocol["manifest_schema"]
        self.producer.update(schema=protocol["producer_schema"],
            profile=protocol["producer_profile"], manifest_schema=protocol["manifest_schema"],
            delivery_profile=protocol["delivery"],
            scalar_instruction_profile=protocol["instruction_profile"])
        self.build["selfhost_delivery_profile"] = protocol["delivery"]
        self.receipt["delivery_profile"] = protocol["delivery"]
        native = self.receipt["native_build"]
        native.update(schema=protocol["native_build_schema"], delivery_profile=protocol["delivery"],
                      scalar_instruction_profile=protocol["instruction_profile"])
        native["producer_receipt"].update(schema=protocol["emission_schema"],
            scalar_instruction_profile=protocol["instruction_profile"])
        self.linked.update(schema=protocol["linked_schema"],
                           scalar_instruction_profile=protocol["instruction_profile"])
        self.proof["checks"][0]["checker"]["method"] = protocol["method"]
        self.evidence.update(method=protocol["method"], delivery_profile=protocol["delivery"])
        self.evidence["artifact_binding"]["scalar_instruction_profile"] = protocol["instruction_profile"]
        for validation in (self.linked["validation"], self.evidence["validation"]):
            validation["subject"]["scalar_instruction_profile"] = protocol["instruction_profile"]
        self._bind_fixture()

    def validate(self):
        integration.validate_selfhost_scalar_leaf_capture(
            self.build, self.receipt, self.linked, self.proof, self.evidence,
            self.data, self.final, self.query_data, pins=self.pins, producer=self.producer,
            manifest=self.manifest, manifest_sha256=self.manifest_sha,
            cold_report_sha256=self.cold_sha, plan=self.plan,
            delivery_profile=integration.SELFHOST_SCALAR_LEAF_IMMEDIATES_DELIVERY)

    def test_old_v1_schemas_remain_refused_after_consistent_digest_rebinding(self):
        old = integration.scalar_leaf_protocol(integration.SELFHOST_SCALAR_LEAF_DELIVERY)
        for field in ("manifest", "producer", "producer_profile", "native_build", "emission",
                      "linked", "plan_schema", "plan_profile", "proof_method"):
            with self.subTest(field=field):
                self.setUp()
                native = self.receipt["native_build"]
                if field == "manifest":
                    self.manifest["schema"] = self.producer["manifest_schema"] = old["manifest_schema"]
                elif field == "producer":
                    self.producer["schema"] = old["producer_schema"]
                elif field == "producer_profile":
                    self.producer["profile"] = old["producer_profile"]
                elif field == "native_build":
                    native["schema"] = old["native_build_schema"]
                elif field == "emission":
                    native["producer_receipt"]["schema"] = old["emission_schema"]
                elif field == "linked":
                    self.linked["schema"] = old["linked_schema"]
                elif field == "plan_schema":
                    self.plan["schema"] = old["plan_schema"]
                elif field == "plan_profile":
                    self.plan["profile"] = old["plan_profile"]
                else:
                    self.proof["checks"][0]["checker"]["method"] = old["method"]
                    self.evidence["method"] = old["method"]
                self._bind_fixture()
                with self.assertRaises(RuntimeError):
                    self.validate()

    def test_instruction_bindings_and_complete_plan_form_inventory_are_required(self):
        for field in ("producer", "native", "raw", "linked", "evidence",
                      "linked_validation", "proof_validation", "constant_forms", "operation_forms"):
            with self.subTest(field=field):
                self.setUp()
                native = self.receipt["native_build"]
                targets = {"producer": self.producer, "native": native,
                    "raw": native["producer_receipt"], "linked": self.linked,
                    "evidence": self.evidence["artifact_binding"],
                    "linked_validation": self.linked["validation"]["subject"],
                    "proof_validation": self.evidence["validation"]["subject"]}
                if field in targets:
                    targets[field].pop("scalar_instruction_profile")
                else:
                    self.plan.pop(field)
                self._bind_fixture()
                with self.assertRaisesRegex(RuntimeError, "instruction profile|form inventory"):
                    self.validate()

    def test_v2_capture_cannot_be_consumed_under_original_v1_selection(self):
        with self.assertRaises(RuntimeError):
            integration.validate_selfhost_scalar_leaf_capture(
                self.build, self.receipt, self.linked, self.proof, self.evidence,
                self.data, self.final, self.query_data, pins=self.pins, producer=self.producer,
                manifest=self.manifest, manifest_sha256=self.manifest_sha,
                cold_report_sha256=self.cold_sha, plan=self.plan)



class NativeScalarLeafImmediatesExecutionEvidenceControls(NativeScalarLeafExecutionEvidenceControls):
    """The new pair still consumes complete RX, RAX and five original queries."""

    def setUp(self):
        super().setUp()
        self.evaluation["selfhost_execution_profile"] = integration.SELFHOST_SCALAR_LEAF_IMMEDIATES_EXECUTION
        for side in ("baseline", "candidate"):
            run = self.measured["native_runs"][side]["normal"]
            run["selfhost_execution_profile"] = integration.SELFHOST_SCALAR_LEAF_IMMEDIATES_EXECUTION
            report = run["report"]
            report.update(
                schema="hepta.hia.agent.selfhost-scalar-leaf-immediates-execution-observation.v1",
                selfhost_execution_profile=integration.SELFHOST_SCALAR_LEAF_IMMEDIATES_EXECUTION)
            report["validation"]["subject"]["scalar_instruction_profile"] = (
                integration.SELFHOST_SCALAR_LEAF_IMMEDIATES_INSTRUCTIONS)

    def validate(self):
        return integration.validate_selfhost_scalar_execution_capture(
            self.evaluation, self.measured, self.costs, baseline=self.baseline,
            candidate=self.candidate, cases=self.cases, query_data=self.query_data,
            execution_profile=integration.SELFHOST_SCALAR_LEAF_IMMEDIATES_EXECUTION)

    def test_original_leaf_observation_and_missing_instruction_domain_are_rejected(self):
        for field in ("schema", "instruction", "profile", "queries", "loaded_bytes"):
            with self.subTest(field=field):
                self.setUp()
                run = self.measured["native_runs"]["candidate"]["normal"]
                if field == "schema":
                    run["report"]["schema"] = "hepta.hia.agent.selfhost-scalar-leaf-execution-observation.v1"
                elif field == "instruction":
                    run["report"]["validation"]["subject"].pop("scalar_instruction_profile")
                elif field == "profile":
                    run["selfhost_execution_profile"] = integration.SELFHOST_SCALAR_LEAF_EXECUTION
                elif field == "queries":
                    run["execution_queries"].pop()
                else:
                    run["report"]["loaded_after"]["exact_live_executable_bytes_observed"] = False
                with self.assertRaises(RuntimeError):
                    self.validate()

    def test_immediate_execution_does_not_grant_original_leaf_execution_authority(self):
        with self.assertRaises(RuntimeError):
            integration.validate_selfhost_scalar_execution_capture(
                self.evaluation, self.measured, self.costs, baseline=self.baseline,
                candidate=self.candidate, cases=self.cases, query_data=self.query_data,
                execution_profile=integration.SELFHOST_SCALAR_LEAF_EXECUTION)


class ScalarLeafVersionSelectionControls(unittest.TestCase):
    def test_original_control_runs_before_explicit_new_version(self):
        old, new = integration.SELFHOST_SCALAR_LEAF_DELIVERY, integration.SELFHOST_SCALAR_LEAF_IMMEDIATES_DELIVERY
        self.assertEqual(integration.scalar_leaf_qualification_sequence(), ())
        self.assertEqual(integration.scalar_leaf_qualification_sequence(leaf=True), (old,))
        self.assertEqual(integration.scalar_leaf_qualification_sequence(leaf=True, immediates=True), (old, new))
        for arguments in ({"immediates": True}, {"leaf": 1}, {"leaf": True, "immediates": "true"}):
            with self.subTest(arguments=arguments):
                with self.assertRaises(RuntimeError):
                    integration.scalar_leaf_qualification_sequence(**arguments)

    def test_each_consumer_selects_one_complete_version_pair(self):
        expected = {
            (False, False, False): None,
            (True, False, False): (integration.SELFHOST_SCALAR_SHARED_DELIVERY,
                                   integration.SELFHOST_SCALAR_SHARED_EXECUTION),
            (False, True, False): (integration.SELFHOST_SCALAR_LEAF_DELIVERY,
                                   integration.SELFHOST_SCALAR_LEAF_EXECUTION),
            (False, False, True): (integration.SELFHOST_SCALAR_LEAF_IMMEDIATES_DELIVERY,
                                   integration.SELFHOST_SCALAR_LEAF_IMMEDIATES_EXECUTION)}
        for shared in (False, True):
            for leaf in (False, True):
                for immediates in (False, True):
                    key = shared, leaf, immediates
                    if key in expected:
                        self.assertEqual(integration.scalar_execution_consumer_selection(
                            shared=shared, leaf=leaf, immediates=immediates), expected[key])
                    else:
                        with self.assertRaises(RuntimeError):
                            integration.scalar_execution_consumer_selection(
                                shared=shared, leaf=leaf, immediates=immediates)
        with self.assertRaises(RuntimeError):
            integration.scalar_execution_consumer_selection(immediates=1)
        for unknown in ("selfhost-scalar-leaf-v2", "", None):
            with self.assertRaises(RuntimeError):
                integration.scalar_leaf_protocol(unknown)

    def test_explicit_fixture_forms_and_original_register_only_plan(self):
        operations = [
            {"op": "const", "out": [{"name": "increment"}], "attrs": {"value": 7}},
            {"op": "add", "args": ["x", "increment"], "out": [{"name": "answer"}]}]
        program = {"functions": [{"blocks": [{"ops": operations}]}]}
        registers = {"x": "r8", "increment": "r9", "answer": "rdx"}
        old = integration.scalar_leaf_fixture_plan(program, registers, "c" * 64,
            delivery_profile=integration.SELFHOST_SCALAR_LEAF_DELIVERY)
        self.assertEqual(old, {"schema": "hepta.hia.scalar-leaf-plan.v1",
            "profile": "hepta.hia.pure-u8-sysv-leaf.x86_64.v1",
            "core_sha256": "c" * 64, "value_registers": registers})
        new = integration.scalar_leaf_fixture_plan(program, registers, "c" * 64,
            delivery_profile=integration.SELFHOST_SCALAR_LEAF_IMMEDIATES_DELIVERY)
        self.assertEqual(new["constant_forms"], {"increment": "embedded_only"})
        self.assertEqual(new["operation_forms"], {"answer": "rhs_simm8"})
        program["functions"][0]["blocks"][0]["ops"][0]["attrs"]["value"] = 128
        new = integration.scalar_leaf_fixture_plan(program, registers, "c" * 64,
            delivery_profile=integration.SELFHOST_SCALAR_LEAF_IMMEDIATES_DELIVERY)
        self.assertEqual(new["operation_forms"], {"answer": "rhs_simm32"})
        for wrong in (True, -1, 256):
            program["functions"][0]["blocks"][0]["ops"][0]["attrs"]["value"] = wrong
            with self.assertRaises(RuntimeError):
                integration.scalar_leaf_fixture_plan(program, registers, "c" * 64,
                    delivery_profile=integration.SELFHOST_SCALAR_LEAF_IMMEDIATES_DELIVERY)

    def test_new_cli_retains_object_shared_execution_and_v1_before_any_process(self):
        base = ["--runtime", "/fixture/runtime", "--runtime-source", "/fixture/runtime-source",
            "--hepta", "/fixture/hepta", "--expected-runtime-source", "a" * 40,
            "--expected-hepta-source", "b" * 40, "--cold-report", "/fixture/cold.json",
            "--output", "/fixture/output"]
        chain = ["--selfhost-object-producer", "--selfhost-scalar-shared-producer",
            "--selfhost-scalar-shared-execution", "--selfhost-scalar-leaf-execution",
            "--selfhost-scalar-leaf-immediates-execution"]
        with mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("process started")):
            for missing in chain[:-1]:
                with self.subTest(missing=missing):
                    with self.assertRaisesRegex(RuntimeError, "retains"):
                        integration.main(base + [flag for flag in chain if flag != missing])
            class EnvironmentReached(Exception):
                pass
            with mock.patch.object(integration, "environment_workspace", side_effect=EnvironmentReached):
                with self.assertRaises(EnvironmentReached):
                    integration.main(base + chain)



class ScalarLeafSlotObservationControls(unittest.TestCase):
    def setUp(self):
        self.arguments = {"catalog_sha256": "c" * 64, "request_key": "immediates-slot-held",
                          "target_slot": "qualified-immediate-leaf"}
        self.snapshot = {"target_slot": self.arguments["target_slot"],
            "current": {"generation": "1", "epoch": "1"},
            "active_artifact": {"id": "leaf", "sha256": "a" * 64, "uri": "hia://artifacts/leaf"},
            "context": {"id": "context", "sha256": "b" * 64},
            "in_flight_leases": 1,
            "snapshot_is_adoption_authority": False}
        self.response = {"status": "completed", "result": {
            **copy.deepcopy(self.snapshot), **self.arguments, "present": True,
            "native_observation": {"observation_scope": "original_request",
                "execution_authority_granted": False, "is_formal_proof": False}}}

    def validate(self):
        integration.validate_scalar_leaf_slot_observation(self.response, arguments=self.arguments,
                                                         expected_snapshot=self.snapshot)

    def test_snapshot_tracks_held_rollback_and_released_state_without_authorizing_it(self):
        self.validate()
        for current, leases in (({"generation": "0", "epoch": "2"}, self.snapshot["in_flight_leases"]),
                                ({"generation": "0", "epoch": "2"}, 0)):
            self.snapshot.update(current=current, in_flight_leases=leases)
            self.response["result"].update(copy.deepcopy(self.snapshot))
            self.validate()

    def test_key_generation_artifact_context_lease_or_authority_cannot_drift(self):
        for field in ("key", "catalog", "target", "generation", "artifact", "context",
                      "lease", "present", "adoption_authority", "scope", "execution", "proof", "incomplete"):
            with self.subTest(field=field):
                self.setUp()
                result = self.response["result"]
                if field in {"key", "catalog", "target"}:
                    result[{"key": "request_key", "catalog": "catalog_sha256",
                            "target": "target_slot"}[field]] = "different"
                elif field == "generation":
                    result["current"]["generation"] = "2"
                elif field == "artifact":
                    result["active_artifact"]["sha256"] = "d" * 64
                elif field == "context":
                    result["context"]["sha256"] = "e" * 64
                elif field == "lease":
                    result["in_flight_leases"] = 0
                elif field == "present":
                    result["present"] = False
                elif field == "adoption_authority":
                    result["snapshot_is_adoption_authority"] = True
                elif field == "scope":
                    result["native_observation"]["observation_scope"] = "future_authority"
                elif field == "execution":
                    result["native_observation"]["execution_authority_granted"] = True
                elif field == "proof":
                    result["native_observation"]["is_formal_proof"] = True
                else:
                    self.response["status"] = "unknown"
                with self.assertRaises(RuntimeError):
                    self.validate()

    def test_self_consistent_invalid_lease_count_is_not_a_valid_snapshot(self):
        for count in (True, -1, 1 << 64, [], "1"):
            with self.subTest(count=count):
                self.setUp()
                self.snapshot["in_flight_leases"] = copy.deepcopy(count)
                self.response["result"]["in_flight_leases"] = copy.deepcopy(count)
                with self.assertRaisesRegex(RuntimeError, "lease count"):
                    self.validate()

if __name__ == "__main__":
    unittest.main()
