#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete source retention controls for the normal host/observation composition."""
from pathlib import Path
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "authoring/public_observation_composition/read_composition.py"
reader = types.ModuleType("public_observation_composition_reader")
reader.__file__ = str(PATH)
exec(compile(PATH.read_bytes(), str(PATH), "exec", dont_inherit=True), reader.__dict__)


class ObservationSourceComposition(unittest.TestCase):
    def test_complete_normal_entry_source_inverses(self):
        relation, restored = reader.entries(ROOT)
        self.assertEqual(len(restored), 5)
        self.assertFalse(relation["historical_pass_relabelled"])

    def test_original_five_pack_argument_asts_are_unchanged(self):
        _, restored = reader.entries(ROOT)
        before = reader.pack_arguments(restored["scripts/public_nine_build.py"])
        after = reader.pack_arguments(reader.read(ROOT, "scripts/public_nine_build.py"))
        self.assertEqual(set(before), {"create_images", "body_images", "authority_images", "batch_images", "extract_images"})
        self.assertEqual(before, {key: after[key] for key in before})
        self.assertEqual(set(after) - set(before), {"observation_build"})

    def test_all_99_unrelated_functions_and_original_capacity_are_retained(self):
        proof = reader.frontend(ROOT)
        self.assertEqual((proof["functions"], proof["blocks"], proof["operations"]), (103, 1530, 7355))

    def test_exact_two_observation_routes_preserve_all_original_routes(self):
        result = reader.registration(ROOT)
        self.assertEqual(result["source_registered_route_count"], 38)
        self.assertIn("process_start", result["unregistered_tools"])

    def test_full_current_catalog_and_original_operator_inverses_commute(self):
        module = reader.module(ROOT, "authoring/public_observation_composition/author_configuration.py")
        _, proof = module.verify_selected(ROOT)
        self.assertTrue(proof["whole_current_validator_inverse_exact"])
        self.assertTrue(proof["whole_original_observation_validator_inverse_exact"])
        self.assertTrue(proof["catalog_and_operator_composition_commute"])

    def test_full_original_process_table_preserves_distinct_child_abis(self):
        build = reader.module(ROOT, "scripts/public_observation_build.py")
        modules, groups, slots, interfaces = build.process_table(ROOT)
        self.assertEqual((len(modules), len(groups), len(slots), len(interfaces)), (49, 11, 57, 11))
        self.assertEqual((slots[3], slots[29], slots[44], slots[13], slots[23]),
                         ("sha256", "sha256", "binary_codec", "errno", "serde_error"))

    def test_complete_assembly_inverse_preserves_every_prior_field(self):
        proof = reader.assembly(ROOT)
        self.assertTrue(proof["all_existing_host_audit_process_offsets_preserved"])
        self.assertEqual(proof["integration"]["global_slots"], [142, 143])
        self.assertFalse(proof["native_executed"])

    def test_every_actual_process_source_and_interface_is_present_and_exact(self):
        proof = reader.dependencies(ROOT)
        self.assertEqual(len(proof["complete_runtime_process_inputs"]), 59)
        self.assertEqual(len(proof["files"]), 31)
        self.assertFalse(proof["native_executed"])


if __name__ == "__main__":
    unittest.main()
