#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original-byte and real Git-source controls; no native or service calls."""
from __future__ import annotations
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CACHE = tempfile.TemporaryDirectory(prefix="hia-module-registry-test-import-")
sys.pycache_prefix = CACHE.name
sys.path.insert(0, str(ROOT / "scripts"))
import sync_hia_module_sources as author


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


# Independent expected values for the reviewed current ordinary build route.
CURRENT_BUILD_DECLARATION = {
    "ordinary_build_core_profiles": True,
    "ordinary_build_backend": "current-module",
    "ordinary_build_profile_option": "module_profile",
    "ordinary_cli_profile_option": "--module-profile",
    "ordinary_cli_owner": "hosted-python",
    "native_cli_supported": False,
}

class ModuleRegistryControls(unittest.TestCase):
    def setUp(self):
        self.raw = (ROOT / author.RUNTIME_REGISTRY).read_bytes()
        self.registry = author.value(self.raw)
        self.pair = author.value((ROOT / author.PAIR).read_bytes())
        self.release = author.value((ROOT / author.RELEASE_PAIR).read_bytes())
        self.provider = (ROOT / author.PROVIDER).read_bytes()
        self.profiles = author.runtime_profiles(self.provider)

    def validate(self, registry=None, pair=None, release=None, rebind=False):
        raw = self.raw if registry is None else encoded(registry)
        selected = copy.deepcopy(self.pair if pair is None else pair)
        if rebind:
            selected["language_registry_sha256"] = hashlib.sha256(raw).hexdigest()
        return author.validate_registry(raw, selected, self.release if release is None else release,
                                        self.profiles)

    def test_original_complete_registry_and_runtime_domain(self):
        rows = self.validate()
        actual = self.registry["module_build_profiles"]["profiles"]
        self.assertEqual([row["profile"] for row in rows], self.profiles)
        self.assertEqual([row["profile"] for row in actual], self.profiles)
        for projected, original in zip(rows, actual):
            self.assertEqual(projected["available_in_current_source_pair"],
                             original["available_in_current_source"])
            self.assertIs(projected["installed_identity_verified"], False)
            self.assertIs(projected["target_probe_performed"], False)
        self.assertEqual(author.check_projection(ROOT)["registry_sha256"],
                         self.pair["language_registry_sha256"])

    def test_foreign_pair_and_production_claim_refused(self):
        for field, value in (("hepta_source_sha", "0" * 40),
                             ("hepta_repository", "foreign/Core"),
                             ("language_registry_sha256", "0" * 64),
                             ("production_activated", True)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                pair = copy.deepcopy(self.pair); pair[field] = value
                self.validate(pair=pair)
        release = copy.deepcopy(self.release); release["core"]["tree"] = "invalid"
        with self.assertRaises(ValueError):
            self.validate(release=release)

    def test_missing_duplicate_reordered_unknown_and_extra_profile_refused(self):
        for mutation in ("missing", "duplicate", "reordered", "unknown", "extra"):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                registry = copy.deepcopy(self.registry)
                rows = registry["module_build_profiles"]["profiles"]
                if mutation == "missing": rows.pop()
                elif mutation == "duplicate": rows[1] = copy.deepcopy(rows[0])
                elif mutation == "reordered": rows[0], rows[1] = rows[1], rows[0]
                elif mutation == "unknown": rows[0]["profile"] = "arbitrary-profile"
                else: rows.append(copy.deepcopy(rows[0]))
                self.validate(registry, rebind=True)

    def test_scope_flags_and_integer_substitutes_refused(self):
        for index in range(len(self.profiles)):
            for field in author.FALSE_ROWS:
                for value in (True, 0):
                    with self.subTest(index=index, field=field, value=value), self.assertRaises(ValueError):
                        registry = copy.deepcopy(self.registry)
                        registry["module_build_profiles"]["profiles"][index][field] = value
                        self.validate(registry, rebind=True)
        for field in ("ordinary_build_core_profiles", "registry_grants_admission",
                      "registry_grants_execution", "source_support_implies_installation_or_qualification"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                registry = copy.deepcopy(self.registry)
                registry["module_build_profiles"][field] = not registry["module_build_profiles"][field]
                self.validate(registry, rebind=True)

    def test_dispatch_target_manifest_and_producer_domains_refused(self):
        mutations = (("worker_dispatch", "shell-command"), ("target", "aarch64-linux-android"),
                     ("kinds", ["object", "executable"]), ("requires_operator_manifest", False),
                     ("producer_module", "../foreign"), ("scope_function", "operator.run"))
        for field, value in mutations:
            with self.subTest(field=field), self.assertRaises(ValueError):
                registry = copy.deepcopy(self.registry)
                registry["module_build_profiles"]["profiles"][0][field] = value
                self.validate(registry, rebind=True)
        for field in ("producer_module", "producer_class", "scope_function"):
            with self.subTest(duplicate=field), self.assertRaises(ValueError):
                registry = copy.deepcopy(self.registry)
                rows = registry["module_build_profiles"]["profiles"]
                rows[1][field] = rows[0][field]
                self.validate(registry, rebind=True)

    def test_duplicate_json_member_refused_even_when_rebound(self):
        raw = self.raw.replace(b'"requires_operator_manifest": true',
            b'"requires_operator_manifest": true, "requires_operator_manifest": true', 1)
        self.assertNotEqual(raw, self.raw)
        pair = copy.deepcopy(self.pair)
        pair["language_registry_sha256"] = hashlib.sha256(raw).hexdigest()
        with self.assertRaises(ValueError):
            author.validate_registry(raw, pair, self.release, self.profiles)

    def test_source_availability_is_projected_from_each_row(self):
        for index in range(len(self.profiles)):
            registry = copy.deepcopy(self.registry)
            registry["module_build_profiles"]["profiles"][index]["available_in_current_source"] = False
            rows = self.validate(registry, rebind=True)
            self.assertIs(rows[index]["available_in_current_source_pair"], False)
            for row in rows:
                self.assertIs(row["installed_identity_verified"], False)
                self.assertIs(row["target_probe_performed"], False)

    def test_runtime_enum_and_all_must_be_the_same_finite_domain(self):
        actual = len(self.profiles)
        changed = self.provider.replace(("const ALL: [Self; " + str(actual) + "]").encode(),
                                        ("const ALL: [Self; " + str(actual - 1) + "]").encode(), 1)
        self.assertNotEqual(changed, self.provider)
        with self.assertRaises(ValueError):
            author.runtime_profiles(changed)

    def git_fixture(self):
        temp = tempfile.TemporaryDirectory(prefix="hia-module-source-git-")
        self.addCleanup(temp.cleanup)
        base = Path(temp.name); core = base / "Core"; runtime = base / "Runtime"
        (core / "docs").mkdir(parents=True)
        (core / author.SOURCE_REGISTRY).write_bytes(self.raw)
        (core / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").write_bytes(b"{}\n")
        (core / "DECLARED_SOURCE.txt").write_text("inert source fixture; no Core code executed\n")
        env = {"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
               "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        def git(*args):
            return subprocess.run(["git", "-c", "user.name=Source Control",
                "-c", "user.email=source-control@example.invalid", *args], cwd=core,
                env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20).stdout.strip().decode()
        git("init", "-q"); git("add", "."); git("commit", "-qm", "inert exact source fixture")
        commit, tree = git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
        pair, release = copy.deepcopy(self.pair), copy.deepcopy(self.release)
        pair["hepta_source_sha"] = commit; release["core"]["commit"] = commit
        release["core"]["tree"] = tree
        for name, raw in ((author.PAIR, encoded(pair)), (author.RELEASE_PAIR, encoded(release)),
                          (author.PROVIDER, self.provider)):
            path = runtime / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw)
        return core, runtime, commit

    def test_actual_git_author_copies_full_original_bytes_and_rechecks(self):
        core, runtime, commit = self.git_fixture()
        result = author.synchronize(runtime, hepta_root=core, expected_hepta_sha=commit, write=True)
        self.assertEqual((runtime / author.RUNTIME_REGISTRY).read_bytes(), self.raw)
        self.assertTrue(result["source_bytes_checked"])
        self.assertFalse(result["native_or_mcp_qualified"])
        checked = author.synchronize(runtime, hepta_root=core, expected_hepta_sha=commit)
        self.assertEqual(checked["changed"], [])

    def test_dirty_core_and_wrong_revision_cannot_materialize_support(self):
        core, runtime, commit = self.git_fixture()
        with self.assertRaises(ValueError):
            author.synchronize(runtime, hepta_root=core, expected_hepta_sha="0" * 40, write=True)
        self.assertFalse((runtime / author.RUNTIME_REGISTRY).exists())
        path = core / author.SOURCE_REGISTRY
        path.write_bytes(self.raw + b" ")
        with self.assertRaises(ValueError):
            author.synchronize(runtime, hepta_root=core, expected_hepta_sha=commit, write=True)
        self.assertFalse((runtime / author.RUNTIME_REGISTRY).exists())

    def test_wrong_release_tree_and_aliased_source_cannot_materialize_support(self):
        core, runtime, commit = self.git_fixture()
        path = runtime / author.RELEASE_PAIR
        release = author.value(path.read_bytes()); release["core"]["tree"] = "0" * 40
        path.write_bytes(encoded(release))
        with self.assertRaises(ValueError):
            author.synchronize(runtime, hepta_root=core, expected_hepta_sha=commit, write=True)
        self.assertFalse((runtime / author.RUNTIME_REGISTRY).exists())
        original = core / author.SOURCE_REGISTRY
        original.unlink(); original.symlink_to(core / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
        with self.assertRaises(ValueError):
            author.synchronize(runtime, hepta_root=core, expected_hepta_sha=commit, write=True)

    def test_byte_change_in_runtime_projection_is_refused(self):
        core, runtime, commit = self.git_fixture()
        author.synchronize(runtime, hepta_root=core, expected_hepta_sha=commit, write=True)
        path = runtime / author.RUNTIME_REGISTRY
        path.write_bytes(self.raw + b" ")
        with self.assertRaises(ValueError):
            author.check_projection(runtime, expected_registry=self.raw)


    def test_source_count_declarations_are_exactly_scoped_and_required(self):
        rows = self.registry["module_build_profiles"]["profiles"]
        index = self.profiles.index(author.COUNT_PROFILE)
        fields = tuple(sorted(author.COUNT_ROW_KEYS))
        for field in fields:
            for mutation in ("missing", "null"):
                registry = copy.deepcopy(self.registry)
                row = registry["module_build_profiles"]["profiles"][index]
                if mutation == "missing":
                    del row[field]
                else:
                    row[field] = None
                with self.subTest(field=field, mutation=mutation), self.assertRaises(ValueError):
                    self.validate(registry, rebind=True)
            for other in range(len(self.profiles)):
                if other == index:
                    continue
                registry = copy.deepcopy(self.registry)
                registry["module_build_profiles"]["profiles"][other][field] = copy.deepcopy(rows[index][field])
                with self.subTest(field=field, other=other), self.assertRaises(ValueError):
                    self.validate(registry, rebind=True)

    def test_source_count_versions_limits_and_authority_cannot_be_rebound(self):
        index = self.profiles.index(author.COUNT_PROFILE)
        mutations = (
            (0, "schema", "hepta.audit.native-core-source-count.v2"),
            (1, "schema", "hepta.audit.native-core-source-count.v1"),
            (0, "cold_maximum_files", 2049),
            (0, "cold_maximum_files", True),
            (1, "cold_maximum_files", 2048),
            (1, "module_maximum_files", 2049),
            (1, "module_maximum_files", 2048.0),
            (1, "maximum_source_map_bytes", 1048577),
            (1, "maximum_manifest_bytes", 65537),
            (1, "maximum_source_file_bytes", 4194305),
            (1, "complete_cold_capture_required", False),
            (1, "complete_cold_capture_required", 1),
            (1, "source_declaration_is_qualification", True),
            (1, "generated_contract_files", True),
            (1, "generated_contract_outside_cold_member_set", None),
            (1, "module_and_cold_overlap", "unchecked"),
            (1, "unknown_bound", 2048),
        )
        for version, field, wrong in mutations:
            registry = copy.deepcopy(self.registry)
            contract = registry["module_build_profiles"]["profiles"][index]["native_core_source_count_contracts"][version]
            self.assertFalse(author.exact_json(contract.get(field), wrong))
            contract[field] = wrong
            with self.subTest(version=version, field=field), self.assertRaises(ValueError):
                self.validate(registry, rebind=True)
        for mutation in ("reordered", "missing", "current-v1", "arguments-v1", "extra-argument"):
            registry = copy.deepcopy(self.registry)
            row = registry["module_build_profiles"]["profiles"][index]
            if mutation == "reordered":
                row["native_core_source_count_contracts"].reverse()
            elif mutation == "missing":
                row["native_core_source_count_contracts"].pop()
            elif mutation == "current-v1":
                row["current_native_core_build_source_count_contract"] = "cold-source-members-v1"
            elif mutation == "arguments-v1":
                row["current_native_core_build_arguments"][1] = "cold-source-members-v1"
            else:
                row["current_native_core_build_arguments"].append("--unchecked")
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.validate(registry, rebind=True)

    def test_duplicate_source_count_member_is_refused_inside_the_original_row(self):
        index = self.profiles.index(author.COUNT_PROFILE)
        row = self.registry["module_build_profiles"]["profiles"][index]
        original = json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
        changed = original.replace(b'"cold_maximum_files":2048',
                                   b'"cold_maximum_files":2048,"cold_maximum_files":2048', 1)
        self.assertNotEqual(changed, original)
        raw = self.replace_reviewed_module_row(original, changed)
        pair = copy.deepcopy(self.pair)
        pair["language_registry_sha256"] = hashlib.sha256(raw).hexdigest()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            author.validate_registry(raw, pair, self.release, self.profiles)




    def test_v3_complete_capture_includes_unique_support_without_changing_retained_contracts(self):
        index = self.profiles.index(author.COUNT_PROFILE)
        row = self.registry["module_build_profiles"]["profiles"][index]
        contracts = row["native_core_source_count_contracts"]
        self.assertEqual(len(contracts), 3)
        self.assertEqual([item["schema"] for item in contracts],
                         ["hepta.audit.native-core-source-count.v1",
                          "hepta.audit.native-core-source-count.v2",
                          "hepta.audit.native-core-source-count.v3"])
        self.assertEqual(contracts[0]["cold_maximum_files"], 2048)
        self.assertEqual(contracts[1]["cold_bound"], "complete_single_source_map_bytes")
        self.assertEqual(contracts[2]["complete_capture_maximum_files"], 4096)
        self.assertIs(contracts[2]["generated_contract_included_in_complete_capture_count"], True)
        self.assertEqual(contracts[2]["module_maximum_files"], 2048)
        self.assertIs(contracts[2]["source_declaration_is_qualification"], False)
        self.assertEqual(row["current_native_core_build_arguments"],
                         ["--source-count-contract", "module-and-cold-source-domains-v3"])
        self.validate()

    def test_v3_complete_capture_limits_types_and_required_fields_are_exact(self):
        index = self.profiles.index(author.COUNT_PROFILE)
        mutations = (
            ("complete_capture_maximum_files", 4095),
            ("complete_capture_maximum_files", 4097),
            ("complete_capture_maximum_files", 4096.0),
            ("complete_capture_maximum_files", True),
            ("complete_capture_maximum_files", None),
            ("generated_contract_included_in_complete_capture_count", False),
            ("generated_contract_included_in_complete_capture_count", 1),
            ("generated_contract_included_in_complete_capture_count", None),
            ("cold_bound", "complete_single_source_map_bytes"),
            ("cold_maximum_files", 4096),
            ("generated_contract_outside_cold_member_count", True),
            ("module_maximum_files", 4096),
            ("schema", "hepta.audit.native-core-source-count.v2"),
            ("selection", "module-and-cold-source-domains-v2"),
            ("generated_contract_files", 2),
            ("generated_contract_path", "other/SUPPORT.json"),
            ("source_declaration_is_qualification", True),
        )
        for field, wrong in mutations:
            registry = copy.deepcopy(self.registry)
            registry["module_build_profiles"]["profiles"][index]["native_core_source_count_contracts"][2][field] = wrong
            with self.subTest(field=field, wrong=wrong), self.assertRaises(ValueError):
                self.validate(registry, rebind=True)
        for field in ("complete_capture_maximum_files", "generated_contract_included_in_complete_capture_count"):
            registry = copy.deepcopy(self.registry)
            del registry["module_build_profiles"]["profiles"][index]["native_core_source_count_contracts"][2][field]
            with self.subTest(missing=field), self.assertRaises(ValueError):
                self.validate(registry, rebind=True)

    def test_retained_v1_v2_refuse_all_v3_count_field_spellings(self):
        index = self.profiles.index(author.COUNT_PROFILE)
        for retained in (0, 1):
            for field, value in (("complete_capture_maximum_files", 4096),
                                 ("complete_capture_maximum_files", None),
                                 ("generated_contract_included_in_complete_capture_count", True),
                                 ("generated_contract_included_in_complete_capture_count", False),
                                 ("generated_contract_included_in_complete_capture_count", None)):
                registry = copy.deepcopy(self.registry)
                registry["module_build_profiles"]["profiles"][index]["native_core_source_count_contracts"][retained][field] = value
                with self.subTest(retained=retained, field=field, value=value), self.assertRaises(ValueError):
                    self.validate(registry, rebind=True)

    def test_current_v3_refuses_complete_v2_downgrade_and_contract_duplication(self):
        index = self.profiles.index(author.COUNT_PROFILE)
        for mutation in ("current-v2", "arguments-v2", "complete-v2", "duplicate-v3", "swap-v2-v3"):
            registry = copy.deepcopy(self.registry)
            row = registry["module_build_profiles"]["profiles"][index]
            if mutation == "current-v2":
                row["current_native_core_build_source_count_contract"] = "module-and-cold-source-domains-v2"
            elif mutation == "arguments-v2":
                row["current_native_core_build_arguments"][1] = "module-and-cold-source-domains-v2"
            elif mutation == "complete-v2":
                row["native_core_source_count_contracts"] = row["native_core_source_count_contracts"][:2]
                row["current_native_core_build_source_count_contract"] = "module-and-cold-source-domains-v2"
                row["current_native_core_build_arguments"][1] = "module-and-cold-source-domains-v2"
            elif mutation == "duplicate-v3":
                row["native_core_source_count_contracts"].append(copy.deepcopy(row["native_core_source_count_contracts"][2]))
            else:
                values = row["native_core_source_count_contracts"]
                values[1], values[2] = values[2], values[1]
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.validate(registry, rebind=True)

    def test_duplicate_v3_members_refused_after_independent_pair_rebinding(self):
        index = self.profiles.index(author.COUNT_PROFILE)
        row = self.registry["module_build_profiles"]["profiles"][index]
        original = json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
        for member in (b'"complete_capture_maximum_files":4096',
                       b'"generated_contract_included_in_complete_capture_count":true'):
            self.assertEqual(original.count(member), 1)
            changed = original.replace(member, member + b"," + member, 1)
            raw = self.replace_reviewed_module_row(original, changed)
            pair = copy.deepcopy(self.pair)
            pair["language_registry_sha256"] = hashlib.sha256(raw).hexdigest()
            with self.subTest(member=member), self.assertRaisesRegex(ValueError, "duplicate"):
                author.validate_registry(raw, pair, self.release, self.profiles)


    def replace_reviewed_module_row(self, original, changed):
        self.assertNotEqual(original, changed)
        table = json.dumps(self.registry["module_build_profiles"],
                           sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(table.count(original), 1)
        prefix = b'"module_build_profiles":'
        member = prefix + table
        updated = prefix + table.replace(original, changed, 1)
        raw = json.dumps(self.registry, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(raw.count(member), 1)
        result = raw.replace(member, updated, 1)
        self.assertEqual(result.count(updated), 1)
        self.assertEqual(result.replace(updated, member, 1), raw)
        return result

    def ordinary_registry(self, current):
        registry = copy.deepcopy(self.registry)
        table = registry["module_build_profiles"]
        for name in CURRENT_BUILD_DECLARATION:
            if name != "ordinary_build_core_profiles":
                table.pop(name, None)
        table["ordinary_build_core_profiles"] = False
        if current:
            table.update(copy.deepcopy(CURRENT_BUILD_DECLARATION))
        return registry

    def test_ordinary_build_declarations_are_two_complete_source_only_domains(self):
        original_rows = self.validate()
        original_profiles = self.registry["module_build_profiles"]["profiles"]
        for current in (False, True):
            with self.subTest(current=current):
                registry = self.ordinary_registry(current)
                table = registry["module_build_profiles"]
                expected_keys = author.TABLE_KEYS | (
                    frozenset(CURRENT_BUILD_DECLARATION) if current else frozenset())
                self.assertEqual(set(table), expected_keys)
                self.assertEqual(table["profiles"], original_profiles)
                if current:
                    self.assertTrue(author.exact_json(
                        {name: table[name] for name in CURRENT_BUILD_DECLARATION},
                        CURRENT_BUILD_DECLARATION))
                else:
                    self.assertIs(table["ordinary_build_core_profiles"], False)
                rows = self.validate(registry, rebind=True)
                self.assertEqual(rows, original_rows)
                for row in rows:
                    self.assertIs(row["installed_identity_verified"], False)
                    self.assertIs(row["target_probe_performed"], False)
                self.assertEqual(
                    {name: value for name, value in registry.items()
                     if name != "module_build_profiles"},
                    {name: value for name, value in self.registry.items()
                     if name != "module_build_profiles"})

    def test_ordinary_build_extension_requires_all_keys_and_no_unknown_keys(self):
        for name in CURRENT_BUILD_DECLARATION:
            registry = self.ordinary_registry(True)
            del registry["module_build_profiles"][name]
            with self.subTest(missing=name), self.assertRaises(ValueError):
                self.validate(registry, rebind=True)
        for current in (False, True):
            registry = self.ordinary_registry(current)
            registry["module_build_profiles"]["unreviewed_build_option"] = "module_profile"
            with self.subTest(extra=current), self.assertRaises(ValueError):
                self.validate(registry, rebind=True)
        for name, value in CURRENT_BUILD_DECLARATION.items():
            if name == "ordinary_build_core_profiles":
                continue
            registry = self.ordinary_registry(False)
            registry["module_build_profiles"][name] = value
            with self.subTest(partial=name), self.assertRaises(ValueError):
                self.validate(registry, rebind=True)
        registry = self.ordinary_registry(True)
        registry["module_build_profiles"]["ordinary_build_core_profiles"] = False
        with self.assertRaises(ValueError):
            self.validate(registry, rebind=True)

    def test_ordinary_build_six_values_are_exact_and_type_sensitive(self):
        for name, expected in CURRENT_BUILD_DECLARATION.items():
            wrong_values = ((False, 0, 1, 1.0, "true", None)
                            if expected is True else
                            (True, 1, 0, 0.0, "false", None)
                            if expected is False else
                            ("", expected + "-unreviewed", True, False, 0, 1, None, [], {}))
            for wrong in wrong_values:
                registry = self.ordinary_registry(True)
                self.assertFalse(author.exact_json(expected, wrong))
                registry["module_build_profiles"][name] = wrong
                with self.subTest(name=name, wrong=wrong), self.assertRaises(ValueError):
                    self.validate(registry, rebind=True)

    def test_ordinary_build_never_grants_registry_or_worker_authority(self):
        for current in (False, True):
            for field in ("registry_grants_admission", "registry_grants_execution",
                          "source_support_implies_installation_or_qualification"):
                for wrong in (True, 0):
                    registry = self.ordinary_registry(current)
                    registry["module_build_profiles"][field] = wrong
                    with self.subTest(current=current, field=field, wrong=wrong), self.assertRaises(ValueError):
                        self.validate(registry, rebind=True)
            for field in sorted(author.FALSE_ROWS):
                registry = self.ordinary_registry(current)
                registry["module_build_profiles"]["profiles"][0][field] = True
                with self.subTest(current=current, worker_claim=field), self.assertRaises(ValueError):
                    self.validate(registry, rebind=True)

    def test_ordinary_build_duplicate_members_refused_after_pair_rebinding(self):
        registry = self.ordinary_registry(True)
        table = registry["module_build_profiles"]
        table_raw = json.dumps(table, sort_keys=True, separators=(",", ":")).encode()
        raw = json.dumps(registry, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(raw.count(table_raw), 1)
        for name, value in CURRENT_BUILD_DECLARATION.items():
            member = (json.dumps(name) + ":" + json.dumps(value, separators=(",", ":"))).encode()
            self.assertEqual(table_raw.count(member), 1)
            repeated = table_raw.replace(member, member + b"," + member, 1)
            changed = raw.replace(table_raw, repeated, 1)
            self.assertNotEqual(raw, changed)
            pair = copy.deepcopy(self.pair)
            pair["language_registry_sha256"] = hashlib.sha256(changed).hexdigest()
            with self.subTest(member=name), self.assertRaisesRegex(ValueError, "duplicate"):
                author.validate_registry(changed, pair, self.release, self.profiles)

    def test_retained_ordinary_build_flag_refuses_integer_and_incomplete_upgrade(self):
        for wrong in (0, 0.0, True, 1, 1.0, None, "false", [], {}):
            registry = self.ordinary_registry(False)
            self.assertFalse(author.exact_json(False, wrong))
            registry["module_build_profiles"]["ordinary_build_core_profiles"] = wrong
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                self.validate(registry, rebind=True)

    def test_actual_git_author_preserves_both_complete_build_declarations(self):
        saved_raw, saved_pair = self.raw, self.pair
        try:
            for current in (False, True):
                with self.subTest(current=current):
                    self.raw = encoded(self.ordinary_registry(current))
                    self.pair = copy.deepcopy(saved_pair)
                    self.pair["language_registry_sha256"] = hashlib.sha256(self.raw).hexdigest()
                    core, runtime, commit = self.git_fixture()
                    result = author.synchronize(
                        runtime, hepta_root=core, expected_hepta_sha=commit, write=True)
                    self.assertEqual((runtime / author.RUNTIME_REGISTRY).read_bytes(), self.raw)
                    self.assertEqual((core / author.SOURCE_REGISTRY).read_bytes(), self.raw)
                    self.assertIs(result["source_support_only"], True)
                    self.assertIs(result["native_or_mcp_qualified"], False)
                    self.assertIs(result["production_activated"], False)
                    checked = author.synchronize(
                        runtime, hepta_root=core, expected_hepta_sha=commit)
                    self.assertEqual(checked["changed"], [])
        finally:
            self.raw, self.pair = saved_raw, saved_pair

    def test_actual_git_partial_build_extension_cannot_materialize_support(self):
        registry = self.ordinary_registry(True)
        registry["module_build_profiles"]["ordinary_build_core_profiles"] = False
        self.raw = encoded(registry)
        self.pair["language_registry_sha256"] = hashlib.sha256(self.raw).hexdigest()
        core, runtime, commit = self.git_fixture()
        with self.assertRaisesRegex(ValueError, "module declaration schema or authority differs"):
            author.synchronize(runtime, hepta_root=core, expected_hepta_sha=commit, write=True)
        self.assertEqual((core / author.SOURCE_REGISTRY).read_bytes(), self.raw)
        self.assertFalse((runtime / author.RUNTIME_REGISTRY).exists())

if __name__ == "__main__":
    unittest.main()
