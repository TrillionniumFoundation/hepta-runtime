#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-custody controls for joint qualification; no process or native execution."""
from __future__ import annotations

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
        self.root = Path(self.temporary.name)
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
        self.root = Path(self.temporary.name)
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
                                     rejection_result=False):
        """Synthetic protocol data only; stop before reading any emitted build body."""
        artifacts, events, frozen_budgets = {}, [], []

        class OriginalReadbackReached(Exception):
            pass

        def add(name, value):
            raw = value if isinstance(value, bytes) else integration.encoded(value)
            artifacts[name] = raw
            return {"id": name, "sha256": sha256(raw).hexdigest(), "uri": "hia://artifacts/" + name}

        catalog = add("catalog", {"tools": [{} for _ in range(11)]})
        self.pins["catalog_sha256"] = catalog["sha256"]
        binding = self.discover()
        backend = add("backend", self.backend)
        guide = add("guide", b"core-workspace-json.v1 synthetic source control")
        workspace_document = {"schema": "hepta.hia.core-workspace.v1",
                              "modules": [{"core": {"module": "app"}}, {"core": {"module": "lib"}}]}
        workspace = add("workspace", workspace_document)
        candidate = add("candidate", {"schema": "hepta.hia.program.v8", "synthetic_source_control": True})
        context = {"id": "synthetic-context", "sha256": "e" * 64}
        graph_value = {"schema": "hepta.hia.core-workspace-link.v1", "status": "VERIFIED_UNPUBLISHED",
            "workspace_sha256": workspace["sha256"], "linked_core_sha256": candidate["sha256"],
            "native_image_sha256": binding["native_images"][0]["image_sha256"]}
        graph = add("graph", graph_value)
        issued = add("binding", {"schema": "hepta.hia.agent.typed-workspace-binding.v1",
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
            "workspace": workspace_document,
            "objective": {"required_claims": ["core_admission"], "require_net_benefit": False}})
        manifest_value = {"installation": self.pins, "profile_manifests": {"backend": backend},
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
            return {"context": context, "catalog_sha256": self.pins["catalog_sha256"],
                    "request_key": "synthetic/" + str(counter[0]), **fields}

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
            self.assertEqual(args["change"], {"kind": "import", "format": "core-workspace-json.v1",
                                              "source": workspace})
            return {"core_admitted": True, "behavior_equivalence_proved": False, "adopted": False,
                    "candidate": candidate, "diagnostics": diagnostic}

        def verify(actual, *, subject, claims):
            self.assertEqual((actual, subject, claims), (candidate, {"kind": "core"}, ["core_admission"]))
            return {"checks": checks, "verification_receipt": verification,
                    "typed_scalar_workspace_profile": integration.TYPED_WORKSPACE_PROFILE}

        def call(tool, args, *, expected_status="completed"):
            self.assertEqual(args["context"], context)
            if tool == "hia_emit":
                self.assertEqual(expected_status, "completed")
                self.assertEqual(args["output_kind"], "executable")
                self.assertEqual(args["verification_receipts"], [verification])
                events.append("emit-completed")
                return {"status": "completed", "result": {"build_receipt": build_receipt,
                                                          "native_artifact": native_artifact}}
            self.assertIn(tool, ("hia_verify", "hia_evaluate", "hia_adopt", "hia_rollback"))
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
                                  "original-build-readback"])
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


class ResourceWorkspaceMcpSourceControls(unittest.TestCase):
    """Pure data/binding controls; synthetic bytes do not qualify any native image."""

    def setUp(self):
        self.root = Path(__file__).resolve().parent / "typed-source-only"
        self.values = {"resource_workspace_profile": integration.RESOURCE_WORKSPACE_PROFILE}
        self.snapshots, images = {}, []
        for index, (role, image_role, schema) in enumerate(zip(
                integration.RESOURCE_WORKSPACE_ROLES, integration.RESOURCE_WORKSPACE_IMAGE_ROLES,
                integration.RESOURCE_WORKSPACE_IMAGE_SCHEMAS)):
            path = (self.root / (role + ".json")).as_posix()
            pin = str(index + 1) * 64
            self.values["resource_workspace_" + role + "_manifest"] = path
            self.values["resource_workspace_" + role + "_manifest_sha256"] = pin
            manifest = {"schema": schema, "source_sha256": "a" * 64,
                "image_path": role + ".bin", "image_sha256": str(index + 4) * 64,
                "compiler_sha256": "b" * 64}
            self.snapshots[role] = {"path": path, "manifest": manifest}
            images.append({"role": image_role, "schema": schema, "host": "linux-x86_64-lp64",
                "manifest_path": path, "manifest_sha256": pin,
                "image_path": str(self.root / (role + ".bin")),
                **{key: manifest[key] for key in ("source_sha256", "image_sha256", "compiler_sha256")}})
        producer = {"schema": "hepta.hia.agent.resource-workspace-producer.v1",
            "profile": integration.RESOURCE_WORKSPACE_PROFILE, "kind": "resource-workspace-elf",
            "codegen_backend": "hia-native-resource-modules",
            "source_scope": "installed-worker-and-four-resource-module-owners.v1",
            "module_object_profile": "hia.resource-module-kernel.v1-linux-x86_64",
            "compiler_sha256": "b" * 64, "verification_claims": ["core_admission"],
            "native_images": images,
            "build_profile": "hia.resource-module-native.v1-linux-x86_64",
            "kernel_policy": "borrowed-u64-original-cfg-origin-checks.v1",
            "memory_authority_required": integration.RESOURCE_WORKSPACE_MEMORY_REQUIREMENT,
            "os_entry_action": "trap"}
        for field in ("encoding_check_supported", "behavior_equivalence_supported",
                "lowering_refinement_supported", "evaluate_supported", "adopt_supported",
                "rollback_supported", "slot_invocation_supported", "generated_program_executed",
                "whole_worker_native", "selection_implies_native_entry", "selection_is_correctness_proof",
                "resource_execution_supported", "resource_pointer_ownership_established",
                "memory_authority_established_by_build", "live_resource_inputs_accepted"):
            producer[field] = False
        self.backend = {"profile": integration.RESOURCE_WORKSPACE_PROFILE,
            "candidate_import_format": "core-workspace-json.v1", "workspace_schema": "hepta.hia.core-workspace.v1",
            "workload_schema": "hepta.hia.agent.compile-only-workload.v1",
            "target": "x86_64-unknown-linux-gnu", "object_format": "elf",
            "output_kinds": ["executable"], "codegen_kinds": ["canonical"], "runtime_imports": [],
            "producer": producer, "compiler_sha256": "b" * 64, "native_images": images,
            "parameter_types": ["u64", "readbuf", "mutbuf"], "returns": ["u64"],
            "max_modules": 64, "max_parameter_slots": 16,
            "kernel_policy": producer["kernel_policy"],
            "memory_authority_required": integration.RESOURCE_WORKSPACE_MEMORY_REQUIREMENT}
        for field in ("foreign_buffer_exports", "machine_plans", "external_assembler_used",
                "evaluate_supported", "adopt_supported", "rollback_supported",
                "slot_invocation_supported", "selection_implies_native_entry",
                "whole_worker_self_hosted", "whole_native_delivery_qualified",
                "universal_backend_refinement_proved", "object_emission_external_tool",
                "memory_authority_established", "live_resource_inputs_accepted"):
            self.backend[field] = False
        self.pins = {"worker_sha256": "c" * 64, "catalog_sha256": "d" * 64}
        self.repin_backend()

    def repin_backend(self):
        self.pins["backend_sha256"] = sha256(integration.encoded({
            "producer": self.backend["producer"],
            "worker_source_sha256": self.pins["worker_sha256"]})).hexdigest()

    def discover(self):
        return integration.validate_resource_workspace_discovery(self.backend,
            selection=self.values, snapshots=self.snapshots, pins=self.pins, compiler_sha256="b" * 64)

    def test_absent_selection_preserves_default_and_full_selection_keeps_exact_values(self):
        self.assertIsNone(integration.resource_workspace_selection(SimpleNamespace()))
        self.assertEqual(integration.resource_workspace_selection(SimpleNamespace(**self.values)), self.values)
        self.assertEqual(tuple(self.values), integration.RESOURCE_WORKSPACE_FIELDS)
        self.assertEqual(self.discover()["native_images"], self.backend["native_images"])

    def test_all_partial_selections_are_refused_without_opening_files_or_processes(self):
        with mock.patch.object(integration.os, "open", side_effect=AssertionError("file opened")) as opened, \
                mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("process started")) as started:
            fields = integration.RESOURCE_WORKSPACE_FIELDS
            for mask in range(1, 511):
                args = SimpleNamespace(**{field: self.values[field] if mask & (1 << index) else None
                                          for index, field in enumerate(fields)})
                with self.subTest(mask=mask), self.assertRaisesRegex(RuntimeError, "all nine"):
                    integration.resource_workspace_selection(args)
            opened.assert_not_called()
            started.assert_not_called()

    def test_paths_pins_and_borrowed_profile_cannot_be_coerced_into_resource_selection(self):
        field = "resource_workspace_graph_manifest"
        path = self.values[field]
        samples = (Path(path), path.encode(), "relative.json", path + "\0", path + "\n",
                   (self.root / ".." / "manifest.json").as_posix())
        for value in samples:
            with self.subTest(path=repr(value)), self.assertRaises(RuntimeError):
                integration.resource_workspace_selection(SimpleNamespace(**{**self.values, field: value}))
        for value in ("A" * 64, "a" * 63, b"a" * 64):
            with self.subTest(pin=repr(value)), self.assertRaises(RuntimeError):
                integration.resource_workspace_selection(SimpleNamespace(**{
                    **self.values, field + "_sha256": value}))
        with self.assertRaisesRegex(RuntimeError, "exact four-owner"):
            integration.resource_workspace_selection(SimpleNamespace(**{
                **self.values, "resource_workspace_profile": "hia.borrowed-resource-module.v1"}))

    def test_optional_cli_still_requires_the_original_real_hosted_guard(self):
        arguments = ["--runtime", "unused", "--runtime-source", "unused", "--hepta", "unused",
            "--expected-runtime-source", "a" * 40, "--expected-hepta-source", "b" * 40,
            "--cold-report", "unused", "--output", "unused", "--allow-disposable-sshd"]
        for field in integration.RESOURCE_WORKSPACE_FIELDS:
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
        for mutation in ("role", "pin", "compiler", "image", "frontend", "extra_owner", "shared", "execute", "proof", "authority"):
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
                elif mutation == "frontend":
                    self.backend["native_images"][3]["image_path"] = str(self.root / "other-frontend.bin")
                elif mutation == "authority":
                    self.backend["producer"]["resource_pointer_ownership_established"] = True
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

    def test_worker_report_is_bound_to_all_nine_values_original_request_and_response(self):
        profile = {**self.values, **self.pins}
        args = {"catalog_sha256": self.pins["catalog_sha256"], "request_key": "original"}
        response = {"status": "completed", "result": {"native_execution_observed": False}}
        profile_sha = sha256(integration.encoded(profile)).hexdigest()
        body = {"schema": "hia-agent-worker-request-v1", "tool": "hia_emit", "arguments": args,
            "profile_sha256": profile_sha, "catalog_sha256": self.pins["catalog_sha256"]}
        original = {"schema": "hia-agent-worker-report-v1", "complete": True, "tool": "hia_emit",
            "profile_sha256": profile_sha, "request_sha256": sha256(integration.encoded(body)).hexdigest(),
            "response": response, **self.pins}
        integration.validate_resource_worker_report(original, profile=profile, tool="hia_emit",
            arguments=args, response=response, pins=self.pins)
        for field in integration.RESOURCE_WORKSPACE_FIELDS:
            changed = dict(profile)
            changed[field] += "changed"
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                integration.validate_resource_worker_report(original, profile=changed, tool="hia_emit",
                    arguments=args, response=response, pins=self.pins)
        for mutation in ("complete", "request_sha256", "backend_sha256", "response"):
            changed = copy.deepcopy(original)
            changed[mutation] = False if mutation == "complete" else "different"
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                integration.validate_resource_worker_report(changed, profile=profile, tool="hia_emit",
                    arguments=args, response=response, pins=self.pins)

    def _resource_refusal_schedule_probe(self, *, rejection_code="E_HIA_RESOURCE_WORKSPACE_PROFILE",
                                     rejection_result=False):
        """Synthetic protocol data only; stop before reading any emitted build body."""
        artifacts, events, frozen_budgets = {}, [], []

        class OriginalReadbackReached(Exception):
            pass

        def add(name, value):
            raw = value if isinstance(value, bytes) else integration.encoded(value)
            artifacts[name] = raw
            return {"id": name, "sha256": sha256(raw).hexdigest(), "uri": "hia://artifacts/" + name}

        catalog = add("catalog", {"tools": [{} for _ in range(11)]})
        self.pins["catalog_sha256"] = catalog["sha256"]
        binding = self.discover()
        backend = add("backend", self.backend)
        guide = add("guide", b"core-workspace-json.v1 synthetic source control")
        workspace_document = {"schema": "hepta.hia.core-workspace.v1",
                              "modules": [{"core": {"module": "app"}}, {"core": {"module": "lib"}}]}
        workspace = add("workspace", workspace_document)
        candidate = add("candidate", {"schema": "hepta.hia.program.v8", "synthetic_source_control": True})
        context = {"id": "synthetic-context", "sha256": "e" * 64}
        graph_value = {"schema": "hepta.hia.borrowed-workspace-internal-core.v1", "status": "VERIFIED_INTERNAL_UNPUBLISHED",
            "workspace_sha256": workspace["sha256"], "linked_core_sha256": candidate["sha256"],
            "native_image_sha256": binding["native_images"][0]["image_sha256"],
            "core_scalar_exports": [], "core_scalar_export_eligibility_claimed": False,
            "external_borrowed_ABI_issued": False, "original_logical_entry_names_preserved": True,
            "whole_native_workspace_qualified": False, "production_activated": False}
        graph = add("graph", graph_value)
        issued = add("binding", {"schema": "hepta.hia.agent.resource-workspace-binding.v1",
            "context": context, "entry": "entry", "installation": self.pins,
            "producer_profile": integration.RESOURCE_WORKSPACE_PROFILE, "workspace": workspace,
            "workspace_sha256": workspace["sha256"], "canonical_core_sha256": candidate["sha256"],
            "installed_binding": binding, "target_executed": False,
            "independent_refinement_proved": False, "graph_receipt": graph})
        diagnostic = add("diagnostic", {"frontend_object_or_linker_called": False, "resource_workspace_binding": issued})
        costs = add("cost-policy", {"external_costs_complete": False, "expected_invocations": "0",
            "external_costs": {"model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None}})
        context_manifest = add("context-manifest", {"installation": self.pins,
            "resource_workspace_profile": integration.RESOURCE_WORKSPACE_PROFILE,
            "resource_workspace_entry": "entry", "compile_only": True, "execution_workload": False,
            "baseline_program": None, "foreign_buffer_exports": [], "budget": {"cost_policy": costs}})
        examples = add("examples", {"schema": "hepta.hia.agent.resource-workspace-examples.v1",
            "workload": {"schema": "hepta.hia.agent.compile-only-workload.v1", "entry": "entry"},
            "change_format": "core-workspace-json.v1", "output_kind": "executable",
            "codegen_kind": "canonical", "examples_admitted_or_executed": False,
            "live_buffers_or_pointers_accepted": False, "memory_authority_established": False,
            "evaluate_adopt_rollback_or_slot_execution_supported": False,
            "workspace": workspace_document,
            "objective": {"required_claims": ["core_admission"], "require_net_benefit": False}})
        manifest_value = {"installation": self.pins, "profile_manifests": {"backend": backend},
            "resources": {"tool_catalog": catalog, "resource_workspace_elf_guide": guide, "examples": examples}}
        manifest = add("manifest", manifest_value)
        evidence = add("evidence", {"resource_workspace_admission": {"workspace": workspace,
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
            return {"context": context, "catalog_sha256": self.pins["catalog_sha256"],
                    "request_key": "synthetic/" + str(counter[0]), **fields}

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
            self.assertEqual(args["change"], {"kind": "import", "format": "core-workspace-json.v1",
                                              "source": workspace})
            return {"core_admitted": True, "behavior_equivalence_proved": False, "adopted": False,
                    "candidate": candidate, "diagnostics": diagnostic}

        def verify(actual, *, subject, claims):
            self.assertEqual((actual, subject, claims), (candidate, {"kind": "core"}, ["core_admission"]))
            return {"checks": checks, "verification_receipt": verification,
                    "resource_workspace_profile": integration.RESOURCE_WORKSPACE_PROFILE}

        def call(tool, args, *, expected_status="completed"):
            self.assertEqual(args["context"], context)
            if tool == "hia_emit":
                self.assertEqual(expected_status, "completed")
                self.assertEqual(args["output_kind"], "executable")
                self.assertEqual(args["verification_receipts"], [verification])
                events.append("emit-completed")
                return {"status": "completed", "result": {"build_receipt": build_receipt,
                                                          "native_artifact": native_artifact}}
            self.assertIn(tool, ("hia_verify", "hia_evaluate", "hia_adopt", "hia_rollback"))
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
        session, events, budgets, reached = self._resource_refusal_schedule_probe()
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("process started")) as started:
            with self.assertRaises(reached):
                integration.resource_workspace_mcp_scene(session, selection=self.values, snapshots=self.snapshots,
                    pins=self.pins, compiler_sha256="b" * 64, directory=Path(temporary),
                    target_slot="synthetic-typed-disabled")
            started.assert_not_called()
        self.assertEqual(events, ["emit-completed", "hia_verify", "hia_evaluate", "hia_adopt", "hia_rollback",
                                  "original-build-readback"])
        self.assertEqual(budgets, [{"max_candidates": 16, "max_model_tokens": 0,
            "max_total_wall_ms": 60000, "max_native_wall_ms": 10000, "max_memory_bytes": str(256 << 20)}])

    def test_context_budget_or_result_cannot_substitute_for_exact_profile_refusal(self):
        for code, result_present in (("E_HIA_BUDGET", False), ("E_HIA_RESOURCE_WORKSPACE_PROFILE", True)):
            with self.subTest(code=code, result_present=result_present):
                session, events, budgets, _ = self._resource_refusal_schedule_probe(
                    rejection_code=code, rejection_result=result_present)
                with tempfile.TemporaryDirectory() as temporary, \
                        mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("process started")) as started:
                    with self.assertRaisesRegex(RuntimeError, "Resource profile refusal differs") as caught:
                        integration.resource_workspace_mcp_scene(session, selection=self.values, snapshots=self.snapshots,
                            pins=self.pins, compiler_sha256="b" * 64, directory=Path(temporary),
                            target_slot="synthetic-typed-disabled")
                    started.assert_not_called()
                diagnostic = str(caught.exception)
                self.assertIn('"actual_status": "rejected"', diagnostic)
                self.assertIn('"actual_code": "' + code + '"', diagnostic)
                self.assertIn('"expected_code": "E_HIA_RESOURCE_WORKSPACE_PROFILE"', diagnostic)
                self.assertIn('"result_present": ' + str(result_present).lower(), diagnostic)
                self.assertEqual(events, ["emit-completed", "hia_verify"])
                self.assertEqual(budgets[0]["max_total_wall_ms"], 60000)


    def test_resource_selection_keeps_typed_separate_and_four_manifest_paths_distinct(self):
        with self.assertRaisesRegex(RuntimeError, "mutually exclusive"):
            integration.resource_workspace_selection(SimpleNamespace(**self.values,
                typed_scalar_workspace_profile=integration.TYPED_WORKSPACE_PROFILE))
        changed = {**self.values, "resource_workspace_frontend_manifest":
                   self.values["resource_workspace_graph_manifest"]}
        with self.assertRaisesRegex(RuntimeError, "four distinct"):
            integration.resource_workspace_selection(SimpleNamespace(**changed))

    def test_raw_member_shape_is_exact_for_each_finite_module_count(self):
        for count in (1, 2, 64):
            with self.subTest(count=count):
                names = integration.resource_workspace_member_names(count)
                self.assertEqual(len(names), 4 * count + 6)
                self.assertTrue({"linked.resource.bin", "entry-abi.bin", "build.json"} <= names)
                self.assertIn("module-%d.packet.json" % (count - 1), names)
                self.assertNotIn("module-%d.o" % count, names)
        for count in (0, 65, True, "2", 2.0):
            with self.subTest(count=count), self.assertRaises(RuntimeError):
                integration.resource_workspace_member_names(count)


    def test_four_original_manifest_snapshots_bind_actual_bytes_without_loading_images(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            selected = {"resource_workspace_profile": integration.RESOURCE_WORKSPACE_PROFILE}
            expected = {}
            for role, schema in zip(integration.RESOURCE_WORKSPACE_ROLES,
                                    integration.RESOURCE_WORKSPACE_IMAGE_SCHEMAS):
                path = root / (role + ".json")
                value = {"schema": schema, "source_sha256": "a" * 64,
                         "image_path": role + ".bin", "image_sha256": "b" * 64,
                         "compiler_sha256": "c" * 64}
                raw = integration.encoded(value)
                path.write_bytes(raw)
                selected["resource_workspace_" + role + "_manifest"] = path.as_posix()
                selected["resource_workspace_" + role + "_manifest_sha256"] = sha256(raw).hexdigest()
                expected[role] = raw
            with mock.patch.object(integration.subprocess, "Popen",
                                   side_effect=AssertionError("process started")) as started:
                observed = integration.resource_workspace_manifest_snapshot(selected)
                self.assertEqual(tuple(observed), integration.RESOURCE_WORKSPACE_ROLES)
                for role, raw in expected.items():
                    self.assertEqual(observed[role]["raw_utf8"].encode(), raw)
                    self.assertEqual(observed[role]["bytes"], len(raw))
                    self.assertEqual(observed[role]["sha256"], sha256(raw).hexdigest())
                (root / "frontend.json").write_bytes(expected["frontend"] + b" ")
                with self.assertRaisesRegex(RuntimeError, "differs from its supplied pin"):
                    integration.resource_workspace_manifest_snapshot(selected)
                started.assert_not_called()


if __name__ == "__main__":
    unittest.main()
