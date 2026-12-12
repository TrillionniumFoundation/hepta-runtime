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


class _IsolatedFlags:
    """Preserve the real interpreter flags while selecting the guard's isolated path."""
    __slots__ = ("_original",)
    isolated = 1

    def __init__(self):
        self._original = integration.sys.flags

    def __getattr__(self, name):
        return getattr(self._original, name)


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


class QualificationModeSelectionTests(unittest.TestCase):
    def test_object_and_shared_modes_cannot_silently_shadow_one_another(self):
        arguments = ["--runtime", "runtime", "--runtime-source", "runtime-source",
            "--hepta", "hepta", "--expected-runtime-source", "1" * 40,
            "--expected-hepta-source", "2" * 40, "--cold-report", "cold.json",
            "--output", "output"]
        for flags in (("--selfhost-object-producer", "--selfhost-shared"),
                      ("--selfhost-shared", "--selfhost-object-producer")):
            with self.subTest(flags=flags), mock.patch("sys.stderr"), \
                    mock.patch.object(integration, "require",
                        side_effect=AssertionError("ambiguous modes reached scenario admission")), \
                    self.assertRaises(SystemExit) as caught:
                integration.main(arguments + list(flags))
            self.assertEqual(caught.exception.code, 2)


class NarrowQualificationModeControls(unittest.TestCase):
    def arguments(self):
        return ["--runtime", "runtime", "--runtime-source", "runtime-source",
            "--hepta", "hepta", "--expected-runtime-source", "1" * 40,
            "--expected-hepta-source", "2" * 40, "--cold-report", "cold.json",
            "--output", "output"]

    def test_narrow_mode_cannot_shadow_either_existing_producer_scenario(self):
        narrow = "--selfhost-narrow-shared"
        for other in ("--selfhost-object-producer", "--selfhost-shared"):
            for flags in ((narrow, other), (other, narrow)):
                with self.subTest(flags=flags), mock.patch("sys.stderr"), \
                        mock.patch.object(integration, "require",
                            side_effect=AssertionError("ambiguous modes reached scenario admission")), \
                        self.assertRaises(SystemExit) as caught:
                    integration.main(self.arguments() + list(flags))
                self.assertEqual(caught.exception.code, 2)

    def test_narrow_mode_keeps_the_real_hosted_runner_guard(self):
        with mock.patch.dict(integration.os.environ, {}, clear=True), \
                mock.patch.object(integration.sys, "flags", _IsolatedFlags()), \
                mock.patch.object(integration.sys, "dont_write_bytecode", True), \
                mock.patch.object(integration.os, "umask",
                    side_effect=AssertionError("unadmitted scenario reached setup")), \
                self.assertRaisesRegex(RuntimeError, "disposable GitHub-hosted runner"):
            integration.main(self.arguments() + ["--selfhost-narrow-shared", "--allow-disposable-sshd"])


class NarrowProofCaptureControls(unittest.TestCase):
    """Synthetic wire-evidence checks only; these fixtures do not prove machine code."""
    def setUp(self):
        self.object_bytes, self.image_bytes = b"inert object fixture", b"inert image fixture"
        self.object_ref = {"sha256": sha256(self.object_bytes).hexdigest(), "id": "object"}
        self.image_ref = {"sha256": sha256(self.image_bytes).hexdigest(), "id": "image"}
        self.candidate = {"sha256": "1" * 64, "id": "candidate"}
        self.subject = {"kind": "native_artifact", "backend_profile": {"id": "narrow"},
            "native_artifact": self.image_ref, "build_receipt": {"sha256": "2" * 64, "id": "build"}}
        self.check = {"status": "proved", "claim": "lowering_refinement",
            "checker": {"name": "hepta.hia_safe_core.validate_safe_core_artifact",
                        "method": integration.NARROW_SELFHOST_METHOD},
            "global_safety_proved": False, "execution_authority_granted": False,
            "assumptions": ["synthetic assumption"], "unproved_obligations": ["synthetic boundary"],
            "subject": {**self.subject, "candidate": self.candidate, "candidate_core_sha256": "3" * 64}}
        binding = {"native_artifact": self.image_ref, "build_receipt": self.subject["build_receipt"],
            "object_artifact": self.object_ref, "object_sha256": self.object_ref["sha256"],
            "final_image_sha256": self.image_ref["sha256"], "candidate_core_sha256": "3" * 64,
            "input_sha256": "4" * 64, "delivery_profile": integration.NARROW_SELFHOST_DELIVERY,
            "artifact_layout": integration.NARROW_ARTIFACT_LAYOUT, "output_kind": "shared",
            "foreign_buffer_exports": [], "entry_symbols": ["transform"]}
        rows, queries = [], []
        self.query_bytes = {}
        for index, (name, result) in enumerate(integration.NARROW_PROOF_OBLIGATIONS):
            filename = f"{index:02d}-{name}.smt2"
            data = ("; inert query fixture " + name + "\n").encode()
            digest = sha256(data).hexdigest()
            self.query_bytes[digest] = data
            rows.append({"name": name, "expected": result, "result": result,
                         "query_file": filename, "query_sha256": digest})
            queries.append({"name": filename, "sha256": digest, "artifact": {"sha256": digest}})
        raw = {"status": "smt_validated", "ok": True, "complete": True,
            "profile": integration.NARROW_ARTIFACT_PROFILE,
            "artifact_input_profile": integration.NARROW_ARTIFACT_PROFILE,
            "validation_mode": "independent_supplied_bytes", "core_schema": "hepta.hia.program.v8",
            "subject": {"core_sha256": "3" * 64, "input_sha256": "4" * 64,
                "object_sha256": self.object_ref["sha256"], "final_image_sha256": self.image_ref["sha256"],
                "entry_symbol": "transform", "foreign_buffer_exports": [],
                "artifact_layout": integration.NARROW_ARTIFACT_LAYOUT},
            "checker": {"producer_reemission_used": False},
            "claims": {"all_input_refinement_in_independent_model": True,
                "full_rax_result_normalized_for_arbitrary_argument_high_bits": True,
                "serialized_receipt_authorizes_execution": False},
            "image_binding": {"object_sha256": self.object_ref["sha256"],
                "final_image_sha256": self.image_ref["sha256"], "entry_symbol": "transform",
                "layout": integration.NARROW_ARTIFACT_LAYOUT, "dynamic_imports": [], "relocations": []},
            "obligations": rows}
        self.evidence = {"method": integration.NARROW_SELFHOST_METHOD,
            "profile": integration.NARROW_ARTIFACT_PROFILE, "service_profile": integration.NARROW_SERVICE_PROFILE,
            "delivery_profile": integration.NARROW_SELFHOST_DELIVERY, "outcome": "proved", "deadline_met": True,
            "artifact_binding": binding, "validation": raw, "queries": queries,
            "source_identity": {"hia_safe_core_selfhost_leaf_elf.py": "5" * 64}}

    def capture(self, check=None, evidence=None, *, object_bytes=None, image_bytes=None):
        return integration.validate_selfhost_narrow_proof_capture(
            self.check if check is None else check, self.evidence if evidence is None else evidence,
            candidate=self.candidate, subject=self.subject, object_artifact=self.object_ref,
            object_bytes=self.object_bytes if object_bytes is None else object_bytes,
            image_bytes=self.image_bytes if image_bytes is None else image_bytes)

    def test_complete_scoped_capture_retains_all_five_query_bytes(self):
        self.capture()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "queries"
            session = SimpleNamespace(read=lambda ref: self.query_bytes[ref["sha256"]])
            integration.retain_narrow_queries(session, self.evidence["validation"],
                                              self.evidence["queries"], directory)
            self.assertEqual(sorted(path.name for path in directory.iterdir()),
                             [row["name"] for row in self.evidence["queries"]])
            for row in self.evidence["queries"]:
                self.assertEqual((directory / row["name"]).read_bytes(), self.query_bytes[row["sha256"]])

    def test_foreign_method_profiles_and_non_proved_authority_are_refused(self):
        for path, value in (
                (("checker", "method"), "independent_selfhost_scalar_machine_validation"),
                (("checker", "name"), "producer-replay"), (("status",), "unknown"),
                (("global_safety_proved",), True), (("execution_authority_granted",), True),
                (("assumptions",), []), (("unproved_obligations",), [])):
            changed = copy.deepcopy(self.check)
            parent = changed if len(path) == 1 else changed[path[0]]
            parent[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                self.capture(check=changed)
        for field in ("method", "profile", "service_profile", "delivery_profile", "outcome", "deadline_met"):
            changed = copy.deepcopy(self.evidence)
            changed[field] = False if field == "deadline_met" else "foreign"
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.capture(evidence=changed)

    def test_object_final_core_entry_and_layout_binding_cannot_be_substituted(self):
        for field, value in (("candidate_core_sha256", "f" * 64), ("input_sha256", "f" * 64),
                ("object_sha256", "f" * 64), ("final_image_sha256", "f" * 64),
                ("artifact_layout", "foreign"), ("entry_symbols", ["other"]),
                ("foreign_buffer_exports", [["other", "read"]]), ("output_kind", "object")):
            changed = copy.deepcopy(self.evidence)
            changed["artifact_binding"][field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.capture(evidence=changed)
        for field in ("object_bytes", "image_bytes"):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.capture(**{field: b"different inert bytes"})

    def test_incomplete_or_reemitted_validation_cannot_pass_the_capture_check(self):
        for field, value in (("complete", False), ("ok", False), ("core_schema", "hepta.hia.program.v6"),
                ("validation_mode", "complete_native_rederivation"), ("status", "unknown")):
            changed = copy.deepcopy(self.evidence)
            changed["validation"][field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.capture(evidence=changed)
        for field in ("dynamic_imports", "relocations"):
            changed = copy.deepcopy(self.evidence)
            changed["validation"]["image_binding"][field] = ["foreign"]
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.capture(evidence=changed)
        changed = copy.deepcopy(self.evidence)
        changed["validation"]["checker"]["producer_reemission_used"] = True
        with self.assertRaises(RuntimeError):
            self.capture(evidence=changed)

    def test_query_omission_reordering_result_and_identity_changes_are_refused(self):
        for mutation in ("missing", "order", "result", "expected", "filename", "digest", "artifact"):
            changed = copy.deepcopy(self.evidence)
            if mutation == "missing":
                changed["queries"].pop()
            elif mutation == "order":
                changed["validation"]["obligations"].reverse()
            elif mutation in {"result", "expected"}:
                changed["validation"]["obligations"][0][mutation] = "unknown"
            elif mutation == "filename":
                changed["queries"][0]["name"] = "../foreign.smt2"
            elif mutation == "digest":
                changed["queries"][0]["sha256"] = "0" * 64
            else:
                changed["queries"][0]["artifact"]["sha256"] = "0" * 64
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                self.capture(evidence=changed)

    def test_query_readback_requires_the_actual_bytes_from_the_issued_reference(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "queries"
            session = SimpleNamespace(read=lambda _ref: b"different inert query")
            with self.assertRaisesRegex(RuntimeError, "query bytes read through MCP"):
                integration.retain_narrow_queries(session, self.evidence["validation"],
                                                  self.evidence["queries"], directory)
            self.assertEqual(list(directory.iterdir()), [])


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


class PairedNarrowSelectorControls(unittest.TestCase):
    def test_main_paired_narrow_selector_keeps_its_object_prerequisite_and_hosted_guard(self):
        arguments = NarrowQualificationModeControls().arguments()
        paired = "--selfhost-scalar-shared-producer"
        for extra in ([], ["--selfhost-shared"], ["--selfhost-narrow-shared"]):
            with self.subTest(extra=extra), \
                    mock.patch.object(integration.os, "umask",
                        side_effect=AssertionError("unadmitted selector reached setup")), \
                    self.assertRaisesRegex(RuntimeError, "retains the original object-only control scenario"):
                integration.main(arguments + [paired] + extra)
        with mock.patch.dict(integration.os.environ, {}, clear=True), \
                mock.patch.object(integration.sys, "flags", _IsolatedFlags()), \
                mock.patch.object(integration.sys, "dont_write_bytecode", True), \
                mock.patch.object(integration.os, "umask",
                    side_effect=AssertionError("unadmitted selector reached setup")), \
                self.assertRaisesRegex(RuntimeError, "disposable GitHub-hosted runner"):
            integration.main(arguments + ["--selfhost-object-producer", paired, "--allow-disposable-sshd"])


if __name__ == "__main__":
    unittest.main()
