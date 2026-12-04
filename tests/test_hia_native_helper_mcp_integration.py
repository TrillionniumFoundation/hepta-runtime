#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-custody controls for joint qualification; no process or native execution."""
from __future__ import annotations

import ast
import base64
import copy
from contextlib import contextmanager
from hashlib import sha1, sha256
import importlib.util
import inspect
import json
import os
from pathlib import Path
import py_compile
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from types import SimpleNamespace
from unittest import mock


SPEC = importlib.util.spec_from_file_location(
    "hia_native_helper_mcp_integration", Path(__file__).with_name("hia_native_helper_mcp_integration.py"))
integration = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(integration)


def written(path, value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    path.write_bytes(raw)
    return sha256(raw).hexdigest()


RELEASE_READER_FIXTURE = b'''"""Non-executable custody fixture, never a native collection decoder."""
COLLECTION_LIMIT = 1073872896
COLLECTION_VOLUME_LIMIT = 268435456
COLLECTION_MANIFEST_LIMIT = 131072
buffer_marker = "admitted"
def package_members(raw):
    raise AssertionError("fixture has no native package decoder")
def collection_members(raw, expected_sha256):
    raise AssertionError("fixture has no native collection decoder")
'''


def release_source_fixture(hepta, release_format="package"):
    plan = hepta / integration.NATIVE_RELEASE_PLAN
    plan.parent.mkdir(parents=True, exist_ok=True)
    written(plan, {"release_format": release_format})
    reader = hepta / integration.NATIVE_RELEASE_READER
    reader.parent.mkdir(parents=True, exist_ok=True)
    reader.write_bytes(RELEASE_READER_FIXTURE)
    return plan


class ColdSourceBindingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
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


class NativeColdReadbackTests(unittest.TestCase):
    """Non-executable custody fixtures; no fixture claims native gate execution."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.hepta = self.root / "source"
        (self.hepta / "docs").mkdir(parents=True)
        (self.hepta / "examples").mkdir()
        self.source = self.hepta / "examples/fixture.hepta"
        self.source.write_bytes(b"non-executable fixture source\n")
        self.contract_path = self.hepta / "docs/HIA_SELFHOST_CORE_SUPPORT.json"
        checks = ["export_manifest_matches_qualification", "native_hia_toolchain_only",
                  "nested_full_qualification_pass", "nested_process_exit_zero", "no_ancestor_git_identity",
                  "no_bytecode_cache_created", "fresh_home_and_tmp", "no_inherited_target_or_successor_images",
                  "origin_hashes_preserved", "owned_process_tree_cleanup_confirmed", "source_export_hashes_preserved",
                  "all_independent_references_before_B0", "lossless_phase_archives_verified",
                  "all_19_families_both_compilers"]
        self.frozen_tools = ("cold-inputs.receipt", "hia-release", "hia-release-build",
                             "hia-release-owner", "hia-release-set", "hia-source-bootstrap",
                             "hia-source-build", "hia-source-capture", "hia-subprocess")
        recipe_files = self.write_frozen_recipe()
        self.contract = {"schema": "hepta.hia.selfhost-core-support.v1", "profile": "native-reader-fixture",
                         "source_identity": {"files": {
                             name: integration.digest(self.hepta / name) for name in recipe_files}},
                         "native_cold_qualification": {"schema": "hepta.hia.selfhost-cold-replay.v2",
                                                       "checks": checks}}
        self.sources = {**self.contract["source_identity"]["files"],
                        "docs/HIA_SELFHOST_CORE_SUPPORT.json": written(self.contract_path, self.contract)}
        self.git("init", "-q", "--template=", "--initial-branch=fixture")
        self.git("add", ".")
        self.git("-c", "user.name=HIA test fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "native reader fixture")
        self.cold = self.root / "cold"
        (self.cold / "qualification/base").mkdir(parents=True)
        self.compiler = self.cold / "qualification/base/B3.flat"
        self.compiler.write_bytes(b"non-executable fixture compiler")
        self.compiler_sha = integration.digest(self.compiler)
        self.report = {"schema": "hepta.hia.selfhost-cold-replay.v2", "status": "NATIVE_COLD_SELFHOST_REPLAY_PASS",
                       "profile": self.contract["profile"], "returncode": 0,
                       "source_manifest": dict(self.sources), "generation_sha256": [self.compiler_sha] * 3,
                       "qualification_wall_limit_seconds": 180, "cleanup_wall_limit_seconds": 3,
                       "checks": dict.fromkeys(checks, True)}
        self.report_path = self.cold / "final-cold.json"
        written(self.report_path, self.report)
        self.bootstrap = self.root / "post-cold"
        self.bootstrap.mkdir()
        self.tools = {name: b"never executable: " + name.encode()
                      for name in self.frozen_tools if name != "cold-inputs.receipt"}
        self.tools["cold-inputs.receipt"] = (b"HIASBIN1" + bytes.fromhex(self.compiler_sha)
            + bytes.fromhex(integration.digest(self.report_path)) + b"HIAADC01"
            + bytes.fromhex(self.compiler_sha) + struct.pack("<Q", len(self.sources)))
        self.source_manifest = self.manifest({name: (self.hepta / name).read_bytes() for name in self.sources})
        self.save_bootstrap()

    def write_frozen_recipe(self):
        """Freeze a non-executable nine-output recipe before any output fixture."""
        self.recipe_name = "examples/hia_bootstrap/cold_source_bootstrap_recipe.hiadat"
        authority_name = "examples/hia_bootstrap/cold_build_sources.hiadat"
        plan_name = "examples/hia_bootstrap/cold_source_bootstrap_plans/00-reader-fixture.hiacases"
        names = sorted(["docs/HIA_SELFHOST_CORE_SUPPORT.json", "examples/fixture.hepta",
                        self.recipe_name, authority_name, plan_name])
        for name in names:
            (self.hepta / name).parent.mkdir(parents=True, exist_ok=True)
        authority = b"HIATBS01" + struct.pack("<3Q", 1, len(names), 0)
        authority += b"".join(struct.pack("<Q", len(name)) + name.encode("ascii")
                              + bytes((-len(name)) % 8) for name in names)
        (self.hepta / authority_name).write_bytes(authority)
        (self.hepta / plan_name).write_bytes(
            b"HIAQPL01" + struct.pack("<3Q", 3, 0, 0) + b"non-executable custody fixture")
        publications = []
        for name in self.frozen_tools:
            mode, maximum = (0o400, 120) if name == "cold-inputs.receipt" else (0o500, 64 * 1024 * 1024)
            publications.append(struct.pack("<8Q", len(name), len(name), mode, 1, maximum, 0, 0, 0)
                                + name.encode().ljust(64, b"\0") + name.encode().ljust(192, b"\0"))
        count = len(publications)
        raw = b"HIATBR01" + struct.pack("<15Q", 1, 1, 2, count, len(names),
                                        128, 192, 448, 448 + count * 320, 0, 0, 0, 0, 0, 0)
        raw += struct.pack("<8Q", 0, names.index(plan_name), 0, 2, 0, count, 0, 0)
        raw += bytes(256) + b"".join(publications)
        (self.hepta / self.recipe_name).write_bytes(raw)
        return [name for name in names if name != "docs/HIA_SELFHOST_CORE_SUPPORT.json"]

    def write_tool(self, name, value):
        path = self.bootstrap / name
        if path.exists():
            path.chmod(0o600)
        path.write_bytes(value)
        path.chmod(0o400 if name == "cold-inputs.receipt" else 0o500)

    def git(self, *arguments):
        return subprocess.check_output(["git", "-C", str(self.hepta), *arguments], text=True).strip()

    @staticmethod
    def manifest(files):
        raw = b"HIASXM01" + struct.pack("<3Q", len(files), 1, 0)
        for name, value in sorted(files.items()):
            encoded_name = name.encode("ascii")
            raw += struct.pack("<2Q", len(encoded_name), len(value)) + sha256(value).digest() + encoded_name
        return raw

    def save_bootstrap(self):
        for name, value in self.tools.items():
            self.write_tool(name, value)
        tools = self.manifest(self.tools)
        (self.bootstrap / "source.manifest.hiasxm").write_bytes(self.source_manifest)
        (self.bootstrap / "toolchain.manifest.hiasxm").write_bytes(tools)
        (self.bootstrap / "build.receipt").write_bytes(b"HIASBOK1" + struct.pack(
            "<7Q", 1, 1, len(self.sources), len(self.tools), len(self.source_manifest), len(tools), 0)
            + sha256(self.source_manifest).digest() + sha256(tools).digest())

    def admit(self):
        return integration.admit_native_cold_compiler(self.hepta, self.report_path, self.bootstrap)

    def test_native_reader_binds_exact_source_cold_B3_and_installer(self):
        compiler, raw, binding = self.admit()
        self.assertEqual(compiler, self.compiler)
        self.assertEqual(raw, self.report_path.read_bytes())
        self.assertEqual(binding["admission_domain"], "native-v2-post-cold-HIAADC01")
        self.assertEqual(binding["compiler_sha256"], self.compiler_sha)
        self.assertEqual(binding["native_installer_sha256"], integration.digest(self.bootstrap / "hia-release"))
        self.assertEqual(binding["post_cold_inputs_receipt_sha256"],
                         integration.digest(self.bootstrap / "cold-inputs.receipt"))

    def test_source_recipe_admits_the_additional_release_set_role(self):
        _, _, binding = self.admit()
        self.assertEqual(set(self.tools), set(self.frozen_tools))
        self.assertEqual(len(self.tools), 9)
        self.assertIn("hia-release-set", self.tools)
        self.assertEqual(binding["post_cold_tool_manifest_sha256"],
                         integration.digest(self.bootstrap / "toolchain.manifest.hiasxm"))
        self.assertEqual(binding["native_release_profile"]["format"], "package")
        self.assertIsNone(binding["native_release_profile"]["reader"])

    def test_legacy_recipe_needs_neither_a_new_source_plan_nor_a_collection_reader(self):
        for name in (integration.NATIVE_RELEASE_PLAN, integration.NATIVE_RELEASE_READER):
            self.assertFalse((self.hepta / name).exists())
            self.assertEqual(self.git("ls-tree", "HEAD", "--", name), "")
        with mock.patch.object(integration, "native_release_source_file",
                               side_effect=AssertionError("legacy must not open new source files")):
            _, _, binding = self.admit()
        self.assertEqual(binding["native_release_profile"], {
            "format": "package", "plan": None, "reader": None,
            "installer_name": "hia-release", "maximum_package_bytes": 256 * 1024 * 1024})
        self.assertEqual(binding["native_installer_sha256"], integration.digest(self.bootstrap / "hia-release"))

    def test_package_source_plan_keeps_older_or_absent_reader_apis(self):
        plan = self.hepta / integration.NATIVE_RELEASE_PLAN
        written(plan, {"release_format": "package"})
        self.git("add", "--", integration.NATIVE_RELEASE_PLAN)
        self.git("-c", "user.name=HIA test fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "package without reader")
        for with_older_reader in (False, True):
            with self.subTest(with_older_reader=with_older_reader):
                if with_older_reader:
                    reader = self.hepta / integration.NATIVE_RELEASE_READER
                    reader.parent.mkdir(exist_ok=True)
                    reader.write_bytes(b'def package_members(raw):\n    raise RuntimeError("never imported")\n')
                    self.git("add", "--", integration.NATIVE_RELEASE_READER)
                    self.git("-c", "user.name=HIA test fixture", "-c", "user.email=fixture@example.invalid",
                             "-c", "commit.gpgsign=false", "commit", "-qm", "older package-only reader")
                _, _, binding = self.admit()
                self.assertEqual(binding["native_release_profile"]["format"], "package")
                self.assertIsNone(binding["native_release_profile"]["reader"])

    def test_missing_tracked_collection_plan_cannot_fall_back_to_legacy(self):
        plan = release_source_fixture(self.hepta, "collection")
        self.git("add", "--", integration.NATIVE_RELEASE_PLAN, integration.NATIVE_RELEASE_READER)
        self.git("-c", "user.name=HIA test fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "tracked collection plan")
        plan.unlink()
        with self.assertRaises(FileNotFoundError):
            self.admit()

    def test_collection_source_plan_selects_and_binds_the_release_set_installer(self):
        self.release_plan = release_source_fixture(self.hepta, "collection")
        self.git("add", "--", integration.NATIVE_RELEASE_PLAN, integration.NATIVE_RELEASE_READER)
        self.git("-c", "user.name=HIA test fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "collection reader fixture")
        _, _, binding = self.admit()
        self.assertEqual(binding["native_release_profile"]["format"], "collection")
        self.assertEqual(binding["native_release_profile"]["installer_name"], "hia-release-set")
        self.assertEqual(binding["native_installer_sha256"], integration.digest(self.bootstrap / "hia-release-set"))
        self.assertEqual(binding["native_installer_bytes"], len(self.tools["hia-release-set"]))
        self.assertEqual(binding["native_release_profile"]["maximum_package_bytes"], 1073872896)

    def test_source_plan_cannot_hide_protocol_drift_with_assume_unchanged(self):
        self.release_plan = release_source_fixture(self.hepta)
        self.git("add", "--", integration.NATIVE_RELEASE_PLAN, integration.NATIVE_RELEASE_READER)
        self.git("-c", "user.name=HIA test fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "package source plan fixture")
        self.git("update-index", "--assume-unchanged", integration.NATIVE_RELEASE_PLAN)
        written(self.release_plan, {"release_format": "collection"})
        self.assertEqual(self.git("status", "--porcelain", "--untracked-files=no"), "")
        with self.assertRaisesRegex(RuntimeError, "source differs from its selected Git blob"):
            self.admit()

    def test_self_consistent_manifest_cannot_omit_a_source_published_role(self):
        del self.tools["hia-release-set"]
        self.save_bootstrap()
        with self.assertRaisesRegex(RuntimeError, "inventory differs from its frozen source recipe"):
            self.admit()

    def test_same_count_substituted_role_cannot_select_its_own_inventory(self):
        self.tools["foreign-release-set"] = self.tools.pop("hia-release-set")
        self.save_bootstrap()
        with self.assertRaisesRegex(RuntimeError, "inventory differs from its frozen source recipe"):
            self.admit()

    def test_post_cold_stage_count_must_match_the_source_recipe(self):
        path = self.bootstrap / "build.receipt"
        raw = bytearray(path.read_bytes())
        struct.pack_into("<Q", raw, 16, 2)
        path.write_bytes(raw)
        with self.assertRaisesRegex(RuntimeError, "stage count differs"):
            self.admit()

    def test_same_bytes_with_a_changed_source_published_mode_are_refused(self):
        (self.bootstrap / "hia-release-set").chmod(0o700)
        with self.assertRaisesRegex(RuntimeError, "tool mode differs"):
            self.admit()

    def test_recipe_cannot_change_after_source_contract_admission(self):
        path = self.hepta / self.recipe_name
        raw = path.read_bytes()
        path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        with self.assertRaisesRegex(RuntimeError, "file differs from its source contract"):
            self.admit()

    def test_packed_tool_can_exceed_one_flat_image_within_native_capture_bound(self):
        self.tools["hia-source-build"] = b"x" * (1024 * 1024 + 1)
        self.save_bootstrap()
        compiler, _, binding = self.admit()
        self.assertEqual(compiler, self.compiler)
        self.assertEqual(binding["post_cold_tool_manifest_sha256"],
                         integration.digest(self.bootstrap / "toolchain.manifest.hiasxm"))

    def test_packed_tool_beyond_native_64_MiB_capture_bound_is_refused(self):
        # A sparse extent exercises the pre-read bound without allocating a
        # 64 MiB buffer or treating the non-executable fixture as a native tool.
        (self.bootstrap / "hia-source-build").chmod(0o700)
        with (self.bootstrap / "hia-source-build").open("r+b") as stream:
            stream.truncate(64 * 1024 * 1024 + 1)
        (self.bootstrap / "hia-source-build").chmod(0o500)
        with self.assertRaisesRegex(RuntimeError, "file type or extent differs"):
            self.admit()

    def test_native_and_hosted_domains_cannot_substitute_for_each_other(self):
        with self.assertRaisesRegex(RuntimeError, "cold qualification is incomplete"):
            integration.admit_cold_compiler(self.hepta, self.report_path)
        for field, value in (("schema", "hepta.hia.selfhost-cold-replay.v1"),
                             ("status", "COLD_SELFHOST_REPLAY_PASS"), ("returncode", False),
                             ("qualification_wall_limit_seconds", 181), ("cleanup_wall_limit_seconds", 4),
                             ("checks", {})):
            with self.subTest(field=field):
                changed = {**self.report, field: value}
                written(self.report_path, changed)
                with self.assertRaisesRegex(RuntimeError, "native cold qualification is incomplete"):
                    self.admit()
        written(self.report_path, self.report)
        for magic in (b"HIATBOK1", b"HIASBIK1"):
            receipt = self.bootstrap / "build.receipt"
            receipt.write_bytes(magic + receipt.read_bytes()[8:])
            with self.assertRaisesRegex(RuntimeError, "public receipt is absent or belongs to another domain"):
                self.admit()

    def test_foreign_source_or_compiler_fails_before_native_tools_can_be_used(self):
        self.source.write_bytes(b"foreign source")
        with self.assertRaisesRegex(RuntimeError, "file differs from its source contract"):
            self.admit()
        self.source.write_bytes(b"non-executable fixture source\n")
        self.compiler.write_bytes(b"foreign compiler")
        with self.assertRaisesRegex(RuntimeError, "compiler differs from the retained cold fixed-point"):
            self.admit()

    def test_unchanged_cold_and_source_cannot_hide_a_substituted_installer(self):
        self.write_tool("hia-release", b"substituted installer")
        with self.assertRaisesRegex(RuntimeError, "installed tool differs from its receipt: hia-release"):
            self.admit()

    def test_forged_tool_manifest_still_must_bind_original_cold_inputs(self):
        original = self.tools["cold-inputs.receipt"]
        for offset in (0, 8, 40, 72, 80, 112):
            with self.subTest(offset=offset):
                changed = bytearray(original)
                changed[offset] ^= 1
                self.tools["cold-inputs.receipt"] = bytes(changed)
                self.save_bootstrap()
                with self.assertRaisesRegex(RuntimeError, "does not bind this report, B3 and source count"):
                    self.admit()

    def test_forged_public_receipt_does_not_accept_another_source_inventory(self):
        self.source_manifest = self.manifest({**{name: (self.hepta / name).read_bytes()
                                                 for name in self.sources},
                                              "foreign.hepta": b"unrelated"})
        self.save_bootstrap()
        with self.assertRaisesRegex(RuntimeError, "source manifest differs from the selected Git source"):
            self.admit()

    def test_manifest_binding_and_exact_tool_inventory_are_required(self):
        path = self.bootstrap / "toolchain.manifest.hiasxm"
        path.write_bytes(path.read_bytes() + b"trailing")
        with self.assertRaisesRegex(RuntimeError, "does not bind its retained manifests"):
            self.admit()
        self.tools["foreign-tool"] = b"unadmitted"
        self.save_bootstrap()
        with self.assertRaisesRegex(RuntimeError, "installed tool inventory differs"):
            self.admit()

    def test_receipts_and_tools_cannot_be_rebound_through_links(self):
        path = self.bootstrap / "hia-release"
        outside = self.root / "same-installer"
        outside.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(outside)
        with self.assertRaisesRegex(RuntimeError, "symbolic links"):
            self.admit()
        path.unlink()
        path.hardlink_to(outside)
        with self.assertRaisesRegex(RuntimeError, "file type or extent"):
            self.admit()

    def test_manifest_refuses_truncation_duplicates_unsafe_paths_and_trailing_data(self):
        single = self.manifest({"source.hepta": b"fixture"})
        row = single[32:]
        duplicate = b"HIASXM01" + struct.pack("<3Q", 2, 1, 0) + row + row
        cases = [single[:-1], single + b"x", duplicate, self.manifest({"../source": b"x"}),
                 self.manifest({"/source": b"x"}), self.manifest({"a/.git/source": b"x"})]
        for raw in cases:
            with self.subTest(raw=raw[:32]):
                with self.assertRaisesRegex(RuntimeError, "native file manifest"):
                    integration.native_file_manifest(raw)


class HistoricalNativeReleaseSourceTests(unittest.TestCase):
    """Real historical source prerequisites, without claiming a cold execution."""

    def test_frozen_5622_contract_and_recipe_select_legacy_without_new_files(self):
        fixture = json.loads((Path(__file__).parent / "fixtures/hia_native_release_legacy_5622.json").read_bytes())
        self.assertEqual(fixture["upstream_commit"], "5622dafbcfa10ad0c6f99214994ee7dcf71523e0")
        self.assertEqual(fixture["upstream_tree"], "3987d656b5baf0138abe2ad8500f798a72bd45f5")
        expected_blobs = {
            "docs/HIA_SELFHOST_CORE_SUPPORT.json": "bc3baef34fd29f0ed5d35e495f7669d744dde41d",
            "examples/hia_bootstrap/cold_build_sources.hiadat": "3b7f419db4e7bb61b4582d455b730f600287f0c2",
            "examples/hia_bootstrap/cold_source_bootstrap_recipe.hiadat": "0df9bd13a4517c58e456ac6403484b5df2826c45"}
        self.assertEqual(set(fixture["files"]), set(expected_blobs))
        with tempfile.TemporaryDirectory() as directory:
            hepta = Path(directory)
            for name, row in fixture["files"].items():
                self.assertEqual(row["encoding"], "base64+zlib")
                raw = zlib.decompress(base64.b64decode(row["content"], validate=True))
                self.assertEqual(len(raw), row["bytes"])
                self.assertEqual(sha256(raw).hexdigest(), row["sha256"])
                self.assertEqual(sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                                 expected_blobs[name])
                self.assertEqual(row["git_blob"], expected_blobs[name])
                path = hepta / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
            contract_name = "docs/HIA_SELFHOST_CORE_SUPPORT.json"
            contract = json.loads((hepta / contract_name).read_bytes())
            self.assertEqual(contract["schema"], "hepta.hia.selfhost-core-support.v1")
            native = contract["native_cold_qualification"]
            self.assertEqual(native["schema"], "hepta.hia.selfhost-cold-replay.v2")
            self.assertEqual(len(native["checks"]), 14)
            self.assertEqual((native["qualification_wall_limit_seconds"], native["cleanup_wall_limit_seconds"]),
                             (180, 3))
            sources = {**contract["source_identity"]["files"], contract_name: integration.digest(hepta / contract_name)}
            self.assertEqual(len(sources), 1278)
            # Only these exact historical source blobs are materialized. The
            # remaining 1275 files and any native outputs are not invented.
            stages, tools = integration.native_execution_chain().recipe_layout(
                hepta, "examples/hia_bootstrap/cold_source_bootstrap_recipe.hiadat", sources)
            self.assertEqual(len(stages), 1)
            self.assertEqual(set(tools), {"cold-inputs.receipt", "hia-source-build", "hia-release-owner",
                "hia-subprocess", "hia-source-capture", "hia-release-build", "hia-source-bootstrap", "hia-release"})
            self.assertEqual(tools["hia-release"], {"mode": 0o500, "maximum": 64 * 1024 * 1024})
            def git(*args):
                return subprocess.check_output(["git", "-C", str(hepta), *args])
            git("init", "-q", "--template=", "--initial-branch=historical-source-subset-fixture")
            git("add", ".")
            git("-c", "user.name=HIA test fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", "exact historical source subset; no native products")
            self.assertEqual(fixture["absent_at_upstream_commit"],
                             [integration.NATIVE_RELEASE_PLAN, integration.NATIVE_RELEASE_READER])
            for name in fixture["absent_at_upstream_commit"]:
                self.assertNotIn(name, sources)
                self.assertFalse((hepta / name).exists())
                self.assertEqual(git("ls-tree", "HEAD", "--", name), b"")
            self.assertEqual(integration.native_release_profile(hepta, tools), {
                "format": "package", "plan": None, "reader": None,
                "installer_name": "hia-release", "maximum_package_bytes": 256 * 1024 * 1024})

    def test_complete_legacy_readback_source_is_retained_verbatim(self):
        source = inspect.getsource(integration.native_legacy_release_identity).rstrip("\n")
        source = source.replace("def native_legacy_release_identity(", "def native_release_identity(", 1)
        self.assertEqual(len(source.encode()), 4240)
        self.assertEqual(sha256(source.encode()).hexdigest(),
                         "df3efa0a94f595d560daf75888ef3fd24d81a1cfc33c473f91ce1f0f01111a19")
        self.assertIsInstance(ast.parse(source).body[0], ast.FunctionDef)


class NativeReleaseReadbackTests(unittest.TestCase):
    """Mocked native command responses test orchestration, never qualification."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.hepta = self.root / "source"
        source = self.hepta / "examples/hia_bootstrap/agent_identity.hepta"
        source.parent.mkdir(parents=True)
        source.write_bytes(b"non-executable identity source fixture")
        self.bootstrap = self.root / "bootstrap"
        self.bootstrap.mkdir()
        (self.bootstrap / "hia-release").write_bytes(b"never-executable installer fixture")
        self.binding = {"native_installer_sha256": integration.digest(self.bootstrap / "hia-release"),
                        "compiler_sha256": sha256(b"fixture B3").hexdigest()}
        self.package = self.root / "store.hiapack"
        self.package.write_bytes(b"non-executable package fixture; no native build claimed")
        self.package_sha = integration.digest(self.package)
        self.finalize = {"schema": "hepta.hia.release-finalize.v1", "sha256": self.package_sha,
                         "bytes": self.package.stat().st_size, "files": 2,
                         "published": True, "source_attested": True}
        self.finalize_path = self.root / "finalize.json"
        written(self.finalize_path, self.finalize)
        self.output = self.root / "evidence"
        self.output.mkdir()
        self.image = b"non-executable helper fixture"
        self.manifest = {"schema": "hepta.hia.agent-identity-native.v1",
                         "image_path": "agent-identity.image.bin", "image_sha256": sha256(self.image).hexdigest(),
                         "compiler_sha256": self.binding["compiler_sha256"], "source_sha256": integration.digest(source)}

    def native_response_fixture(self, argv, **kwargs):
        self.assertEqual(argv, [str(self.bootstrap / "hia-release"), argv[1],
                               str(self.output / "installed-release"), self.package_sha])
        self.assertEqual(kwargs["env"]["PATH"], "")
        self.assertEqual(kwargs["input"], self.package.read_bytes())
        self.assertEqual(kwargs["timeout"], 180)
        if argv[1] == "install":
            release = self.output / "installed-release" / self.package_sha
            release.mkdir()
            (release / "agent-identity.image.bin").write_bytes(self.image)
            written(release / "agent-identity-manifest.json", self.manifest)
        value = {"schema": "hepta.hia.release-install.v1", "sha256": self.package_sha,
                 "files": 2, "bytes": self.package.stat().st_size, "published": argv[1] == "install"}
        return subprocess.CompletedProcess(argv, 0, integration.encoded(value), b"")

    def readback(self):
        return integration.native_release_identity(self.hepta, self.bootstrap, self.package,
                                                   self.finalize_path, self.output, self.binding)

    def test_formal_package_is_installed_then_verified_with_empty_PATH(self):
        # Three links are the documented native finalizer output, not a source
        # input defect. All bytes still have to match the publication receipt.
        for name in ("work-package", "authority-package"):
            (self.root / name).hardlink_to(self.package)
        with mock.patch.object(integration.subprocess, "run", side_effect=self.native_response_fixture) as run:
            manifest, record = self.readback()
        self.assertEqual([call.args[0][1] for call in run.call_args_list], ["install", "verify"])
        self.assertEqual(manifest.name, "agent-identity-manifest.json")
        self.assertEqual(record["package_sha256"], self.package_sha)
        self.assertEqual(record["manifest"], self.manifest)
        self.assertIs(record["whole_stack_rewritten_in_hia"], False)
        self.assertIs(record["production_activated"], False)

    def test_package_and_source_attestation_receipt_are_checked_before_execution(self):
        for field, value in (("sha256", "f" * 64), ("bytes", self.finalize["bytes"] + 1),
                             ("files", 0), ("files", True), ("published", False),
                             ("source_attested", False), ("schema", "hepta.hia.release-install.v1")):
            with self.subTest(field=field, value=value):
                written(self.finalize_path, {**self.finalize, field: value})
                with mock.patch.object(integration.subprocess, "run") as run:
                    with self.assertRaisesRegex(RuntimeError, "source-attested publication receipt"):
                        self.readback()
                run.assert_not_called()
                self.assertFalse((self.output / "installed-release").exists())

    def test_installer_drift_after_cold_admission_prevents_execution(self):
        (self.bootstrap / "hia-release").write_bytes(b"different fixture")
        with mock.patch.object(integration.subprocess, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "installer changed after post-cold admission"):
                self.readback()
        run.assert_not_called()

    def test_packed_installer_uses_the_native_capture_bound_during_readback(self):
        (self.bootstrap / "hia-release").write_bytes(b"x" * (1024 * 1024 + 1))
        self.binding["native_installer_sha256"] = integration.digest(self.bootstrap / "hia-release")
        with mock.patch.object(integration.subprocess, "run", side_effect=self.native_response_fixture) as run:
            _, record = self.readback()
        self.assertEqual(run.call_count, 2)
        self.assertEqual(record["native_installer_sha256"], self.binding["native_installer_sha256"])

    def test_failed_install_is_retained_and_never_retried_or_verified(self):
        failed = subprocess.CompletedProcess([], 14, b"partial original receipt", b"original refusal")
        with mock.patch.object(integration.subprocess, "run", return_value=failed) as run:
            with self.assertRaisesRegex(RuntimeError, "native release install did not complete"):
                self.readback()
        self.assertEqual(run.call_count, 1)
        self.assertEqual((self.output / "release-install.stdout.json").read_bytes(), failed.stdout)
        self.assertEqual((self.output / "release-install.stderr.log").read_bytes(), failed.stderr)

    def test_foreign_helper_compiler_is_refused_after_installation_readback(self):
        self.manifest["compiler_sha256"] = "a" * 64
        with mock.patch.object(integration.subprocess, "run", side_effect=self.native_response_fixture) as run:
            with self.assertRaisesRegex(RuntimeError, "helper differs from the selected source or admitted B3"):
                self.readback()
        self.assertEqual(run.call_count, 2)

    def test_verify_must_return_its_exact_original_package_and_false_publication(self):
        def changed(argv, **kwargs):
            result = self.native_response_fixture(argv, **kwargs)
            if argv[1] == "verify":
                value = json.loads(result.stdout)
                value["published"] = True
                result.stdout = integration.encoded(value)
            return result
        with mock.patch.object(integration.subprocess, "run", side_effect=changed):
            with self.assertRaisesRegex(RuntimeError, "native release verify receipt differs"):
                self.readback()

    def test_receipt_json_rejects_duplicate_keys_and_non_JSON_numbers(self):
        for raw in (b'{"published":false,"published":true}', b'{"bytes":NaN}', b'{"bytes":Infinity}'):
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(RuntimeError, "native JSON receipt"):
                    integration.native_json(raw)


class NativeCollectionReleaseReadbackTests(unittest.TestCase):
    """Mocked native command responses test orchestration, never qualification."""

    release_format = "collection"

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.hepta = self.root / "source"
        source = self.hepta / "examples/hia_bootstrap/agent_identity.hepta"
        source.parent.mkdir(parents=True)
        source.write_bytes(b"non-executable identity source fixture")
        self.bootstrap = self.root / "bootstrap"
        self.bootstrap.mkdir()
        self.installer_name = "hia-release-set" if self.release_format == "collection" else "hia-release"
        self.installer_body = b"never-executable installer fixture"
        self.installer = self.bootstrap / self.installer_name
        self.installer.write_bytes(self.installer_body)
        self.installer.chmod(0o500)
        self.release_plan = release_source_fixture(self.hepta, self.release_format)
        self.git("init", "-q", "--template=", "--initial-branch=fixture")
        self.git("add", ".")
        self.commit("release custody fixture")
        self.binding = {"native_installer_sha256": integration.digest(self.installer),
                        "native_installer_bytes": len(self.installer_body),
                        "native_release_profile": integration.native_release_profile(self.hepta),
                        "compiler_sha256": sha256(b"fixture B3").hexdigest()}
        self.package = self.root / "store.hiapack"
        self.finalize_path = self.root / "finalize.json"
        self.output = self.root / "evidence"
        self.output.mkdir()
        self.image = b"non-executable helper fixture"
        self.manifest = {"schema": "hepta.hia.agent-identity-native.v1",
                         "image_path": "agent-identity.image.bin", "image_sha256": sha256(self.image).hexdigest(),
                         "compiler_sha256": self.binding["compiler_sha256"], "source_sha256": integration.digest(source)}
        self.extra_members = {"empty-data": b"", "payload-data": b"unrelated complete member fixture"}
        self.save_package()
        # Only the reader API and subprocess are mocked. The source plan/reader
        # Git bindings and complete installed-file custody checks are real.
        self.reader = SimpleNamespace(package_members=self.read_member_fixture,
                                      collection_members=self.read_collection_fixture)
        self.reader_patch = mock.patch.object(integration, "native_release_readers", return_value=self.reader)
        self.reader_patch.start()
        self.addCleanup(self.reader_patch.stop)

    def git(self, *arguments):
        return subprocess.check_output(["git", "-C", str(self.hepta), *arguments], text=True).strip()

    def commit(self, message):
        self.git("-c", "user.name=HIA test fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", message)

    def save_package(self):
        self.member_bytes = {"agent-identity-manifest.json": integration.encoded(self.manifest),
                             "agent-identity.image.bin": self.image,
                             self.installer_name: self.installer_body, **self.extra_members}
        raw, self.members = bytearray(b"non-executable member-custody fixture; not a native wire\n"), {}
        for name, body in sorted(self.member_bytes.items()):
            self.members[name] = {"offset": len(raw), "bytes": len(body), "sha256": sha256(body).hexdigest(),
                                  "mode": 0o500 if name == self.installer_name else 0o400}
            raw.extend(body)
        if self.package.exists():
            self.package.chmod(0o600)
        self.package.write_bytes(raw)
        self.package.chmod(0o400)
        self.package_sha = integration.digest(self.package)
        self.finalize = {"schema": ("hepta.hia.release-set-finalize.v1" if self.release_format == "collection"
                                    else "hepta.hia.release-finalize.v1"), "sha256": self.package_sha,
                         "bytes": len(raw), "files": len(self.members),
                         "published": True, "source_attested": True}
        if self.release_format == "collection":
            self.finalize["volumes"] = 2
        written(self.finalize_path, self.finalize)

    def read_member_fixture(self, raw):
        self.assertEqual(raw, self.package.read_bytes())
        return copy.deepcopy(self.members)

    def read_collection_fixture(self, raw, expected):
        self.assertEqual(expected, self.package_sha)
        return self.read_member_fixture(raw), {"volumes": 2, "members": len(self.members)}

    @contextmanager
    def native_commands(self, *, side_effect=None, return_value=mock.DEFAULT):
        """Keep real immutable Git reads outside the mocked native command calls."""
        original_run = subprocess.run
        native = mock.Mock(side_effect=side_effect, return_value=return_value)

        def dispatch(argv, *args, **kwargs):
            if argv and argv[0] == "git":
                return original_run(argv, *args, **kwargs)
            return native(argv, *args, **kwargs)

        with mock.patch.object(integration.subprocess, "run", side_effect=dispatch):
            yield native

    def native_response_fixture(self, argv, **kwargs):
        release = self.output / "installed-release" / self.package_sha
        entry = self.installer if argv[1] == "install" else release / self.installer_name
        self.assertEqual(argv, [str(entry), argv[1],
                               str(self.output / "installed-release"), self.package_sha])
        self.assertEqual(kwargs["env"]["PATH"], "")
        self.assertEqual(kwargs["input"], self.package.read_bytes())
        self.assertEqual(kwargs["timeout"], 180)
        if argv[1] == "install":
            release.mkdir()
            for name, body in self.member_bytes.items():
                path = release / name
                path.write_bytes(body)
                path.chmod(self.members[name]["mode"])
            release.chmod(0o500)
        value = {"schema": ("hepta.hia.release-set-install.v1" if self.release_format == "collection"
                             else "hepta.hia.release-install.v1"), "sha256": self.package_sha,
                 "files": len(self.members), "bytes": self.package.stat().st_size,
                 "published": argv[1] == "install"}
        if self.release_format == "collection":
            value["volumes"] = 2
        return subprocess.CompletedProcess(argv, 0, integration.encoded(value), b"")

    def readback(self):
        return integration.native_release_identity(self.hepta, self.bootstrap, self.package,
                                                   self.finalize_path, self.output, self.binding)

    def test_formal_package_is_installed_then_verified_with_empty_PATH(self):
        # Three links are the documented native finalizer output, not a source
        # input defect. All bytes still have to match the publication receipt.
        for name in ("work-package", "authority-package"):
            (self.root / name).hardlink_to(self.package)
        with self.native_commands(side_effect=self.native_response_fixture) as run:
            manifest, record = self.readback()
        self.assertEqual([call.args[0][1] for call in run.call_args_list], ["install", "verify"])
        self.assertEqual(manifest.name, "agent-identity-manifest.json")
        self.assertEqual(record["package_sha256"], self.package_sha)
        self.assertEqual(record["manifest"], self.manifest)
        self.assertIs(record["whole_stack_rewritten_in_hia"], False)
        self.assertIs(record["production_activated"], False)
        self.assertIs(record["all_member_bytes_modes_owners_and_single_links_verified"], True)
        self.assertEqual(set(record["members"]), set(self.member_bytes))
        self.assertEqual(record["release_profile"]["format"], self.release_format)
        self.assertEqual(run.call_args_list[1].args[0][0],
                         str(self.output / "installed-release" / self.package_sha / self.installer_name))

    def test_package_and_source_attestation_receipt_are_checked_before_execution(self):
        for field, value in (("sha256", "f" * 64), ("bytes", self.finalize["bytes"] + 1),
                             ("files", 0), ("files", True), ("published", False),
                             ("source_attested", False), ("schema", "hepta.hia.release-install.v1")):
            with self.subTest(field=field, value=value):
                written(self.finalize_path, {**self.finalize, field: value})
                with self.native_commands() as run:
                    with self.assertRaisesRegex(RuntimeError, "source-attested publication receipt"):
                        self.readback()
                run.assert_not_called()
                self.assertFalse((self.output / "installed-release").exists())

    def test_installer_drift_after_cold_admission_prevents_execution(self):
        self.installer.chmod(0o600)
        self.installer.write_bytes(b"different fixture")
        self.installer.chmod(0o500)
        with self.native_commands() as run:
            with self.assertRaisesRegex(RuntimeError, "installer changed after post-cold admission"):
                self.readback()
        run.assert_not_called()

    def test_packed_installer_uses_the_native_capture_bound_during_readback(self):
        self.installer.chmod(0o600)
        self.installer.write_bytes(b"x" * (1024 * 1024 + 1))
        self.installer.chmod(0o500)
        self.binding["native_installer_sha256"] = integration.digest(self.installer)
        self.binding["native_installer_bytes"] = self.installer.stat().st_size
        with self.native_commands(side_effect=self.native_response_fixture) as run:
            _, record = self.readback()
        self.assertEqual(run.call_count, 2)
        self.assertEqual(record["native_installer_sha256"], self.binding["native_installer_sha256"])

    def test_failed_install_is_retained_and_never_retried_or_verified(self):
        failed = subprocess.CompletedProcess([], 14, b"partial original receipt", b"original refusal")
        with self.native_commands(return_value=failed) as run:
            with self.assertRaisesRegex(RuntimeError, "native release install did not complete"):
                self.readback()
        self.assertEqual(run.call_count, 1)
        self.assertEqual((self.output / "release-install.stdout.json").read_bytes(), failed.stdout)
        self.assertEqual((self.output / "release-install.stderr.log").read_bytes(), failed.stderr)

    def test_foreign_helper_compiler_is_refused_after_installation_readback(self):
        self.manifest["compiler_sha256"] = "a" * 64
        self.save_package()
        with self.native_commands(side_effect=self.native_response_fixture) as run:
            with self.assertRaisesRegex(RuntimeError, "helper differs from the selected source or admitted B3"):
                self.readback()
        self.assertEqual(run.call_count, 2)

    def test_verify_must_return_its_exact_original_package_and_false_publication(self):
        def changed(argv, **kwargs):
            result = self.native_response_fixture(argv, **kwargs)
            if argv[1] == "verify":
                value = json.loads(result.stdout)
                value["published"] = True
                result.stdout = integration.encoded(value)
            return result
        with self.native_commands(side_effect=changed):
            with self.assertRaisesRegex(RuntimeError, "native release verify receipt differs"):
                self.readback()

    def test_receipt_json_rejects_duplicate_keys_and_non_JSON_numbers(self):
        for raw in (b'{"published":false,"published":true}', b'{"bytes":NaN}', b'{"bytes":Infinity}'):
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(RuntimeError, "native JSON receipt"):
                    integration.native_json(raw)


    def test_committed_profile_change_after_admission_cannot_choose_another_installer(self):
        written(self.release_plan, {"release_format": "collection" if self.release_format == "package" else "package"})
        self.git("add", "--", integration.NATIVE_RELEASE_PLAN)
        self.commit("changed source profile")
        with self.native_commands() as run:
            with self.assertRaisesRegex(RuntimeError, "profile changed after post-cold admission"):
                self.readback()
        run.assert_not_called()

    def test_receipt_cannot_override_the_source_protocol(self):
        changed = dict(self.finalize)
        if self.release_format == "package":
            changed.update(schema="hepta.hia.release-set-finalize.v1", volumes=2)
        else:
            changed["schema"] = "hepta.hia.release-finalize.v1"
            changed.pop("volumes")
        written(self.finalize_path, changed)
        with self.native_commands() as run:
            with self.assertRaisesRegex(RuntimeError, "source-attested publication receipt"):
                self.readback()
        run.assert_not_called()

    def test_profile_extent_is_enforced_before_capture_or_execution(self):
        self.package.chmod(0o600)
        with self.package.open("r+b") as stream:
            stream.truncate(self.binding["native_release_profile"]["maximum_package_bytes"] + 1)
        self.package.chmod(0o400)
        with self.native_commands() as run:
            with self.assertRaisesRegex(RuntimeError, "file type or extent"):
                self.readback()
        run.assert_not_called()
        self.assertEqual(self.binding["native_release_profile"]["maximum_package_bytes"],
                         1073872896 if self.release_format == "collection" else 268435456)

    def test_installer_mode_and_link_identity_are_required_before_execution(self):
        self.installer.chmod(0o700)
        with self.native_commands() as run:
            with self.assertRaisesRegex(RuntimeError, "file owner or mode differs"):
                self.readback()
        run.assert_not_called()
        self.installer.chmod(0o500)
        (self.root / "linked-installer").hardlink_to(self.installer)
        with self.native_commands() as run:
            with self.assertRaisesRegex(RuntimeError, "file type or extent"):
                self.readback()
        run.assert_not_called()

    def test_every_installed_member_is_checked_before_verify(self):
        for mutation in ("bytes", "mode", "missing", "extra", "symlink", "hardlink", "directory-mode"):
            with self.subTest(mutation=mutation):
                self.output = self.root / ("evidence-" + mutation)
                self.output.mkdir()

                def changed(argv, **kwargs):
                    result = self.native_response_fixture(argv, **kwargs)
                    self.assertEqual(argv[1], "install")
                    release = self.output / "installed-release" / self.package_sha
                    release.chmod(0o700)
                    target = release / "payload-data"
                    if mutation == "bytes":
                        target.chmod(0o600)
                        target.write_bytes(b"different retained member")
                        target.chmod(0o400)
                    elif mutation == "mode":
                        target.chmod(0o500)
                    elif mutation == "missing":
                        target.unlink()
                    elif mutation == "extra":
                        (release / "unpublished").write_bytes(b"extra")
                    elif mutation in {"symlink", "hardlink"}:
                        outside = self.root / ("outside-" + mutation)
                        outside.write_bytes(target.read_bytes())
                        outside.chmod(0o400)
                        target.unlink()
                        if mutation == "symlink":
                            target.symlink_to(outside)
                        else:
                            target.hardlink_to(outside)
                    release.chmod(0o700 if mutation == "directory-mode" else 0o500)
                    return result

                with self.native_commands(side_effect=changed) as run:
                    with self.assertRaises(RuntimeError):
                        self.readback()
                self.assertEqual(run.call_count, 1)

    def test_installed_owner_must_be_this_caller_before_verify(self):
        actual_uid = os.geteuid()
        owner = mock.patch.object(integration.os, "geteuid", return_value=actual_uid + 1)

        def changed(argv, **kwargs):
            result = self.native_response_fixture(argv, **kwargs)
            owner.start()
            return result

        try:
            with self.native_commands(side_effect=changed) as run:
                with self.assertRaisesRegex(RuntimeError, "installed directory"):
                    self.readback()
            self.assertEqual(run.call_count, 1)
        finally:
            owner.stop()

    def test_verify_cannot_change_an_unrelated_installed_member(self):
        def changed(argv, **kwargs):
            result = self.native_response_fixture(argv, **kwargs)
            if argv[1] == "verify":
                target = self.output / "installed-release" / self.package_sha / "payload-data"
                target.chmod(0o600)
                target.write_bytes(b"changed during native verification")
                target.chmod(0o400)
            return result

        with self.native_commands(side_effect=changed) as run:
            with self.assertRaises(RuntimeError):
                self.readback()
        self.assertEqual(run.call_count, 2)

    def test_complete_384_member_inventory_is_checked(self):
        self.extra_members = {"payload-%03d" % index: b"member" + bytes([index % 256])
                              for index in range(381)}
        self.save_package()
        with self.native_commands(side_effect=self.native_response_fixture):
            _, record = self.readback()
        self.assertEqual(len(record["members"]), 384)
        self.assertEqual(record["installation"]["verify"]["files"], 384)

    def test_unbounded_or_foreign_member_table_is_refused_before_installation(self):
        for mutation in ("count", "unsafe-name", "payload-pin", "offset"):
            with self.subTest(mutation=mutation):
                original = copy.deepcopy(self.members)
                if mutation == "count":
                    self.members.pop("payload-data")
                elif mutation == "unsafe-name":
                    self.members = {"../escape": row for row in self.members.values()}
                    self.finalize["files"] = 1
                    written(self.finalize_path, self.finalize)
                elif mutation == "payload-pin":
                    self.members["payload-data"]["sha256"] = "f" * 64
                else:
                    self.members["payload-data"]["offset"] = len(self.package.read_bytes()) + 1
                with self.native_commands() as run:
                    with self.assertRaises(RuntimeError):
                        self.readback()
                run.assert_not_called()
                self.members = original
                self.finalize["files"] = len(original)
                written(self.finalize_path, self.finalize)

    def test_reader_cache_and_replaced_disk_source_cannot_replace_the_admitted_buffer(self):
        self.reader_patch.stop()
        reader = self.hepta / integration.NATIVE_RELEASE_READER
        original = reader.read_bytes()
        before = reader.stat()
        poison = b'raise RuntimeError("unadmitted bytecode executed")\n'
        reader.write_bytes(poison.ljust(len(original), b" "))
        os.utime(reader, ns=(before.st_atime_ns, before.st_mtime_ns))
        py_compile.compile(str(reader), doraise=True)
        reader.write_bytes(original)
        os.utime(reader, ns=(before.st_atime_ns, before.st_mtime_ns))
        source_file = integration.native_release_source_file

        def replaced(*args, **kwargs):
            result = source_file(*args, **kwargs)
            reader.write_bytes(b'raise RuntimeError("source reopened after admission")\n')
            return result

        with mock.patch.object(integration, "native_release_source_file", side_effect=replaced):
            module = integration.native_release_readers(self.hepta, self.binding["native_release_profile"]["reader"])
        self.assertEqual(module.buffer_marker, "admitted")

    def test_collection_volume_receipts_must_match_complete_layout(self):
        for value in (True, 0, 5, 1):
            with self.subTest(volumes=value):
                written(self.finalize_path, {**self.finalize, "volumes": value})
                with self.native_commands() as run:
                    with self.assertRaises(RuntimeError):
                        self.readback()
                run.assert_not_called()

    def test_native_installer_cannot_return_another_collection_volume_count(self):
        def changed(argv, **kwargs):
            result = self.native_response_fixture(argv, **kwargs)
            receipt = json.loads(result.stdout)
            receipt["volumes"] = True
            result.stdout = integration.encoded(receipt)
            return result

        with self.native_commands(side_effect=changed) as run:
            with self.assertRaisesRegex(RuntimeError, "install receipt differs"):
                self.readback()
        self.assertEqual(run.call_count, 1)


class SourceImportBindingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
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


if __name__ == "__main__":
    unittest.main()
