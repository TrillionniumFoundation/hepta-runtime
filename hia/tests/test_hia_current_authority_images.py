# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Current authority source admission and dispatch refusal controls.

The compiler stub below exercises source/profile admission only. It cannot
execute or qualify native images; the separately recorded full native gates and
the normal complete graph build remain required for those claims.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import public_current_authority_images as images
import public_current_member_compiler as current
import public_nine_build as public
import hia_native_runtime_mcp_build as entry


class CurrentAuthorityControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.profile = json.loads((ROOT / images.PROFILE).read_bytes())
        for name in (*self.profile["source_inputs"], images.PROFILE):
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
            target.chmod(0o644)
        self.report = json.loads((self.root / images.EVIDENCE).read_bytes())
        self.owner = object.__new__(current.CurrentPublicCompiler)
        self.owner.runtime = self.root
        self.owner.expected_hepta = dict(images.HEPTA)
        self.owner._core = types.SimpleNamespace(compiler=self.root / "unit-compiler.stub")
        self.owner._core.compiler.write_bytes(b"unit-only compiler identity stub")
        self.owner.binding = {"sources": {**self.profile["source_inputs"],
            images.PROFILE: current.pin((self.root / images.PROFILE).read_bytes())}}
        self.owner._recheck = mock.Mock()
        self.owner.manifests = {}

    def compiler_stub_pin(self, raw):
        return images.COMPILER if raw == b"unit-only compiler identity stub" else current.pin(raw)

    def load(self):
        with mock.patch.object(images, "pin", side_effect=self.compiler_stub_pin):
            return images.load_profile(self.root, self.owner, images.PROFILE)

    def test_complete_actual_profile_is_reproduced_from_fixed_evidence(self):
        self.assertEqual(images.qualified_profile(self.root), self.profile)
        self.assertEqual(len(self.profile["members"]), 9)
        self.assertEqual(images.pin((self.root / images.EVIDENCE).read_bytes()), images.EVIDENCE_PIN)
        self.assertFalse(self.profile["scope"]["public_route_qualified"])

    def test_complete_source_relation_restores_both_builders_and_observation_reader(self):
        relation = json.loads((ROOT / images.HERE / "graph_composition.json").read_bytes())
        self.assertEqual(set(relation["files"]), {
            "scripts/public_nine_build.py", "scripts/hia_native_runtime_mcp_build.py",
            "authoring/public_observation_composition/read_composition.py"})
        for name, row in relation["files"].items():
            raw = (ROOT / name).read_bytes()
            self.assertEqual(images.pin(raw), row["current"])
            text = raw.decode()
            for change in reversed(row["changes"]):
                self.assertEqual(text.count(change["after"]), 1)
                text = text.replace(change["after"], change["before"], 1)
            self.assertEqual(images.pin(text.encode()), row["prior"])
        self.assertTrue(relation["original_default_authority_guard_retained"])

    def test_original_profile_is_unchanged(self):
        self.assertEqual(images.pin((ROOT / images.ORIGINAL).read_bytes()), images.ORIGINAL_PIN)
        original = json.loads((ROOT / images.ORIGINAL).read_bytes())
        for old, new in zip(original["members"], self.profile["members"], strict=True):
            fields = set(old) - {"image_bytes", "image_sha256"}
            self.assertEqual({k: old[k] for k in fields}, {k: new[k] for k in fields})

    def test_default_cli_keeps_historical_authority_selection(self):
        parser = argparse.ArgumentParser()
        public.add_current_compiler_arguments(parser)
        args = parser.parse_args([])
        self.assertIsNone(args.authority_image_profile)
        self.assertIsNone(public.current_compiler_from_arguments(args, self.root, self.root / "unused"))
        self.assertFalse((self.root / "unused").exists())

    def test_explicit_profile_requires_explicit_current_compiler(self):
        parser = argparse.ArgumentParser()
        public.add_current_compiler_arguments(parser)
        args = parser.parse_args(["--authority-image-profile", images.PROFILE])
        with self.assertRaisesRegex(ValueError, "requires --current-public-compiler"):
            public.current_compiler_from_arguments(args, self.root, self.root / "unused")
        self.assertFalse((self.root / "unused").exists())

    def test_frozen_fixture_cannot_accept_current_authority_profile(self):
        with mock.patch.object(public, "source_check", return_value={}):
            with self.assertRaisesRegex(ValueError, "retained fixtures require"):
                public.build_runtime_mcp(self.root, self.root, source_root=self.root,
                    private_fixture=True, bellman_port_build=self.root, bellman_port_package=self.root,
                    bellman_worker_build=self.root, authority_image_profile=images.PROFILE)

    def test_legacy_public_graph_cannot_accept_current_authority_profile(self):
        with mock.patch.object(public, "source_check", return_value={}):
            with self.assertRaisesRegex(ValueError, "requires the current public compiler"):
                public.build_runtime_mcp(self.root, self.root, source_root=self.root,
                    bellman_port_build=self.root, bellman_port_package=self.root,
                    bellman_worker_build=self.root, authority_image_profile=images.PROFILE)

    def test_all_bound_inputs_are_required_even_after_profile_hash_is_known(self):
        profile, identity = self.load()
        self.assertEqual(profile, self.profile)
        self.assertEqual(identity, {"path": images.PROFILE, **current.pin((self.root / images.PROFILE).read_bytes())})
        for name in tuple(self.owner.binding["sources"]):
            with self.subTest(name=name):
                old = self.owner.binding["sources"].pop(name)
                try:
                    with self.assertRaisesRegex(ValueError, "not in the current source binding"):
                        self.load()
                finally:
                    self.owner.binding["sources"][name] = old

    def test_changed_profile_cannot_be_admitted_by_rebinding_its_hash(self):
        for key, value in (("public_route_qualified", True), ("qualified_images", 8),
                           ("whole_public_graph_current", True)):
            with self.subTest(key=key):
                changed = copy.deepcopy(self.profile)
                changed["scope"][key] = value
                raw = current.encode(changed)
                (self.root / images.PROFILE).write_bytes(raw)
                self.owner.binding["sources"][images.PROFILE] = current.pin(raw)
                with self.assertRaisesRegex(ValueError, "complete qualified authority image profile differs"):
                    self.load()

    def test_changed_qualification_cannot_be_admitted_by_rebinding_its_hash(self):
        path = self.root / images.EVIDENCE
        raw = path.read_bytes() + b"\n"
        path.write_bytes(raw)
        self.owner.binding["sources"][images.EVIDENCE] = current.pin(raw)
        with self.assertRaisesRegex(ValueError, "fixed complete authority input changed"):
            self.load()

    def test_partial_native_rust_clear_and_registry_domains_are_rejected(self):
        for section, key, value in (("native", "native_calls", 492), ("native", "complete_buffer_bytes", 1),
                                   ("original", "rows", 242), ("current_clear", "pairs", 34)):
            with self.subTest(section=section, key=key):
                row = copy.deepcopy(self.report)
                row["original_final_qualification"]["evidence"][section][key] = value
                with self.assertRaises(ValueError):
                    images.qualifications(row)
        row = copy.deepcopy(self.report)
        row["original_final_qualification"]["evidence"]["original"]["registry"]["packages"] = 131
        with self.assertRaises(ValueError):
            images.qualifications(row)

    def test_missing_physical_controls_or_false_broader_claim_is_rejected(self):
        for key, value in (("original_16_physical_mutations_executed", False),
                           ("original_two_independent_11_probe_guards_executed", False),
                           ("original_semantic_reader_bodies_executed", False),
                           ("source_and_products_unchanged", False), ("public_route_qualified", True)):
            with self.subTest(key=key):
                row = copy.deepcopy(self.report)
                row[key] = value
                with self.assertRaisesRegex(ValueError, "qualification author or scope differs"):
                    images.qualifications(row)

    def test_original_process_budgets_and_ownership_cannot_be_weakened(self):
        for key, value in (("timeout_seconds", 181), ("returncode", 1), ("timed_out", True),
                           ("start_new_session", False), ("pgid", 1), ("elapsed_ns", 181_000_000_000)):
            with self.subTest(key=key):
                row = copy.deepcopy(self.report)
                row["processes"][0][key] = value
                with self.assertRaisesRegex(ValueError, "process domain or budget differs"):
                    images.qualifications(row)

    def test_actual_compiler_type_and_source_identity_are_required(self):
        with self.assertRaisesRegex(ValueError, "actual current authority compiler required"):
            images.load_profile(self.root, types.SimpleNamespace(runtime=self.root), images.PROFILE)
        self.owner.expected_hepta["tree"] = "f" * 40
        with self.assertRaisesRegex(ValueError, "compiler source or image differs"):
            self.load()

    def test_actual_compiler_image_is_checked_before_profile_admission(self):
        self.owner._core.compiler.write_bytes(b"changed compiler stub")
        with self.assertRaisesRegex(ValueError, "compiler source or image differs"):
            self.load()

    def test_profile_paths_and_physical_aliases_are_rejected(self):
        for name in ("../native/current_authority_d5e29598.json", str(ROOT / images.PROFILE),
                     "native/caller_owner_export_profile.json", None):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "explicit named current authority profile"):
                images.load_profile(self.root, self.owner, name)
        path = self.root / images.PROFILE
        raw = path.read_bytes()
        path.unlink()
        original = self.root / "profile-alias-target"
        original.write_bytes(raw)
        path.symlink_to(original)
        with self.assertRaisesRegex(ValueError, "canonical ordinary input"):
            self.load()

    def test_public_member_requires_unique_identity_and_actual_compile_registry(self):
        members = [{"name": name, "source": row["source"], "source_sha256": row["source_sha256"],
                    "image_sha256": row["image_sha256"], "image_bytes": row["image_bytes"],
                    "buffer_profile": "standard", "manifest": str(self.root / (name + ".json"))}
                   for name, row in zip(images.NAMES, self.profile["members"], strict=True)]
        with mock.patch.object(images, "load_profile", return_value=(self.profile, {})):
            with self.assertRaisesRegex(ValueError, "missing or duplicated"):
                images.admit_members(self.root, self.owner, images.PROFILE, [], {})
            with self.assertRaisesRegex(ValueError, "missing or duplicated"):
                images.admit_members(self.root, self.owner, images.PROFILE, members + [members[0]], {})
            with self.assertRaisesRegex(ValueError, "lacks an actual current compilation"):
                images.admit_members(self.root, self.owner, images.PROFILE, members, {})


class CurrentPublicGraphPreflightControls(unittest.TestCase):
    def test_normal_preflight_accepts_the_complete_selected_observation_graph(self):
        self.assertIsNone(entry.check_fixed_public_graph())
        relation = json.loads((ROOT / images.HERE / "graph_composition.json").read_bytes())
        self.assertEqual(relation["normal_entry_observation_preflight"]["new_bindings"],
                         ["observation_gateway", None])
        self.assertTrue(relation["normal_entry_observation_preflight"]
                        ["all_previous_descriptor_checks_retained"])

    def test_normal_preflight_refuses_missing_members_slots_and_duplicate_owners(self):
        original_members, original_slots = list(entry.MEMBERS), list(entry.EXTRA)
        for members, slots in ((original_members[:-1], original_slots),
                               (original_members, original_slots[:-2]),
                               (original_members[:-1] + [original_members[0]], original_slots)):
            with self.subTest(members=len(members), slots=len(slots)), \
                    mock.patch.object(entry, "MEMBERS", members), mock.patch.object(entry, "EXTRA", slots), \
                    self.assertRaisesRegex(ValueError, "Fixed combined graph count changed"):
                entry.check_fixed_public_graph()

    def test_normal_preflight_refuses_same_size_descriptor_and_direct_source_substitutions(self):
        slots = list(entry.EXTRA)
        slots[142], slots[143] = slots[143], slots[142]
        with mock.patch.object(entry, "EXTRA", slots), self.assertRaisesRegex(ValueError, "descriptor bindings"):
            entry.check_fixed_public_graph()
        for selected in ("mcp", "validation", "observation_gateway"):
            for field in (1, 2):
                members = list(entry.MEMBERS)
                index = next(i for i, row in enumerate(members) if row[0] == selected)
                changed = list(members[index])
                changed[field] = "wrong-owner" if field == 1 else "standard"
                members[index] = tuple(changed)
                with self.subTest(owner=selected, field=field), mock.patch.object(entry, "MEMBERS", members), \
                        self.assertRaisesRegex(ValueError, "Fixed observation direct source bindings changed"):
                    entry.check_fixed_public_graph()


if __name__ == "__main__":
    unittest.main()
