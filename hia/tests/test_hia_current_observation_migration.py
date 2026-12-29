# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exact current registration admission with unchanged production obligations."""
from pathlib import Path
import json
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / ".github/scripts/hia_native_prepare.py"
prepare = types.ModuleType("current_observation_migration_prepare")
prepare.__file__ = str(PATH)
exec(compile(PATH.read_bytes(), str(PATH), "exec", dont_inherit=True), prepare.__dict__)


class CurrentObservationMigrationControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-current-observation-migration-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        for name in prepare.MIGRATION_PRIOR_PINS:
            for selected in (name, prepare.MIGRATION_REFERENCE_ROOT + name):
                path = self.root / selected
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ROOT / selected).read_bytes())
                path.chmod(0o644)

    def document(self):
        return json.loads((self.root / "native/migration.json").read_bytes())

    def put(self, value):
        (self.root / "native/migration.json").write_bytes(
            (json.dumps(value, indent=2, sort_keys=True) + "\n").encode())

    def test_current_pair_preserves_every_original_production_obligation(self):
        restored, relation = prepare.historical_migration_target(self.root)
        self.assertEqual(relation["source_profile"], "public-compact-dispatch-current-v1")
        original = json.loads(restored["native/migration.json"])
        current = self.document()
        self.assertEqual(current["current_source_registration"], prepare.COMPACT_DISPATCH_SOURCE_REGISTRATION)
        self.assertEqual([current["current_source_registration"][key] for key in
                          ("declaration_count", "source_registered_route_count", "source_unregistered_route_count")],
                         [136, 39, 97])
        self.assertEqual(len(current["legacy_tool_handlers"]), 125)
        for before, after in zip(original["legacy_tool_handlers"], current["legacy_tool_handlers"], strict=True):
            self.assertEqual({key: after[key] for key in before}, before)
            self.assertEqual(after["status"], "not_ported")
            self.assertIsNone(after["native_owner"])
        rows = {row["name"]: row for row in current["legacy_tool_handlers"]}
        for name, selector in (("process_read", 42), ("process_status", 43)):
            row = rows[name]["source_registration"]
            self.assertEqual((row["tool_selector"], row["child_selector"], row["owner_slot"]),
                             (selector, selector, 142))
            self.assertFalse(row["public_qualified"])
        for name, raw in restored.items():
            self.assertEqual(prepare.pin(raw), prepare.MIGRATION_PRIOR_PINS[name])
        self.assertTrue(relation["historical_admission_only"])
        for flag in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[flag])

    def test_all_four_preceding_exact_pairs_remain_distinct_and_accepted(self):
        migration = "native/migration.json"
        target = "native/migration_target.json"
        original = (self.root / (prepare.MIGRATION_REFERENCE_ROOT + migration)).read_bytes()
        predecessor = json.loads(original)
        predecessor["migration_target"]["sha256"] = prepare.MIGRATION_CURRENT_PINS[target]["sha256"]
        predecessor = (json.dumps(predecessor, indent=2, sort_keys=True) + "\n").encode()
        pairs = (
            ("retained-d3d75c3", original, prepare.MIGRATION_PRIOR_PINS),
            ("main-0d64964", predecessor, prepare.MIGRATION_CURRENT_PINS),
            ("runtime-closure-1bd43bd", (ROOT / "authoring/host_processes_public/retained_admission" / migration).read_bytes(), prepare.MIGRATION_CLOSURE_PINS),
            ("public-host-processes-v1", (ROOT / "authoring/current_compiler_master/retained" / migration).read_bytes(), prepare.MIGRATION_HOST_PROCESSES_PINS),
        )
        for profile, raw, pins in pairs:
            with self.subTest(profile=profile):
                self.assertEqual(prepare.pin(raw), pins[migration])
                (self.root / migration).write_bytes(raw)
                selected = prepare.MIGRATION_REFERENCE_ROOT + target if profile == "retained-d3d75c3" else target
                (self.root / target).write_bytes((ROOT / selected).read_bytes())
                restored, relation = prepare.historical_migration_target(self.root)
                self.assertEqual(relation["source_profile"], profile)
                self.assertEqual(restored[migration], original)

    def test_mixed_target_pair_and_missing_member_are_refused(self):
        target = self.root / "native/migration_target.json"
        target.write_bytes((self.root / (prepare.MIGRATION_REFERENCE_ROOT + "native/migration_target.json")).read_bytes())
        with self.assertRaisesRegex(ValueError, "migration source tuple"):
            prepare.historical_migration_target(self.root)
        target.unlink()
        with self.assertRaisesRegex(ValueError, "pair is incomplete"):
            prepare.historical_migration_target(self.root)

    def test_byte_and_mode_changes_cannot_enter_the_current_profile(self):
        path = self.root / "native/migration.json"
        raw = path.read_bytes()
        count = self.document()["current_source_registration"]["source_registered_route_count"]
        original_count = f'"source_registered_route_count": {count}'.encode()
        self.assertEqual(raw.count(original_count), 1)
        for changed in (raw + b"\n", raw.replace(original_count, b'"source_registered_route_count": 136', 1)):
            self.assertNotEqual(changed, raw)
            path.write_bytes(changed)
            with self.assertRaisesRegex(ValueError, "migration source tuple"):
                prepare.historical_migration_target(self.root)
        path.write_bytes(raw)
        path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "migration source tuple"):
            prepare.historical_migration_target(self.root)

    def test_registration_never_promotes_public_or_production_qualification(self):
        original = self.document()
        for flag in ("production_activated", "whole_runtime_replaced", "old_stack_removal_qualified"):
            value = json.loads(json.dumps(original))
            value[flag] = True
            self.put(value)
            with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, "migration source tuple"):
                prepare.historical_migration_target(self.root)
        value = json.loads(json.dumps(original))
        next(row for row in value["legacy_tool_handlers"] if row["name"] == "process_read")["source_registration"]["public_qualified"] = True
        self.put(value)
        with self.assertRaisesRegex(ValueError, "migration source tuple"):
            prepare.historical_migration_target(self.root)

    def test_original_fixture_drift_is_rejected_before_current_annotation(self):
        path = self.root / (prepare.MIGRATION_REFERENCE_ROOT + "native/migration.json")
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "complete original migration fixture"):
            prepare.historical_migration_target(self.root)


if __name__ == "__main__":
    unittest.main()
