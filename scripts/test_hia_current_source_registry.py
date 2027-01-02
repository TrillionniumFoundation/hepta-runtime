# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Apply the retained registry controls to the actual current source selection.

Frozen pre-compact tests and their fixture sources remain byte-identical. Their
negative controls run with the current compact registry and process-wait input.
Positive count and complete-author assertions follow the explicit successor.
"""
from pathlib import Path
import importlib.util
import json
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
HIA = ROOT / "hia"

def source_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

legacy = source_module("retained_hia_registration_controls",
                       HIA / "scripts/test_hia_native_route_registry.py")
registry = source_module("current_hia_compact_registry",
                         HIA / "scripts/hia_native_compact_dispatch_registry.py")
legacy.registry = registry
legacy.ROOT = HIA

class CurrentSourceRegistrationTests(legacy.CurrentSourceRegistrationTests):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.files.add(registry.WAIT_INTEGRATION)

    def test_actual_hia_selection_covers_complete_declaration_domain(self):
        result = registry.verify_registry_documents(self.root)
        self.assertEqual(result["source_registered_route_count"], 39)
        self.assertEqual(result["source_unregistered_route_count"], 97)
        self.assertEqual(result["declaration_count"], 136)
        self.assertIn("process_list", result["registered_tools"])
        self.assertIn("process_wait", result["registered_tools"])
        self.assertIn("process_start", result["unregistered_tools"])
        self.assertIn("shell", result["unregistered_tools"])
        self.assertEqual(result["direct_hia_members"], 166)
        self.assertEqual(result["descriptor_slots"], 144)
        self.assertTrue(all(result[flag] is False for flag in registry.FALSE_FLAGS))
        self.assertTrue(all(row["public_qualified"] is False for row in result["routes"]))

    def test_readme_and_migration_drift_are_rejected_independently(self):
        path = self.root / registry.README
        original = path.read_bytes()
        self.replace(registry.README, "39 source-registered routes", "22 source-registered routes")
        with self.assertRaisesRegex(ValueError, "README registration differs"):
            registry.verify_registry_documents(self.root)
        path.write_bytes(original)
        document = self.json(registry.MIGRATION)
        row = next(row for row in document["legacy_tool_handlers"] if row["name"] == "hia_adopt")
        row["source_registered"] = False
        self.put_json(registry.MIGRATION, document)
        with self.assertRaisesRegex(ValueError, "migration registration differs"):
            registry.verify_registry_documents(self.root)

    def test_original_source_author_replays_the_complete_current_binding(self):
        paths = (registry.BINDING, legacy.public_source.MAP, legacy.public_source.SELF,
                 ".github/scripts/hia_native_prepare.py")
        original = {name: (HIA / name).read_bytes() for name in paths}
        author = source_module("current_registry_source_author",
                               HIA / "authoring/current_registry_source_v2/integrate_source.py")
        result = author.generate(HIA)
        self.assertEqual(result["status"], "SOURCE_SUCCESSOR_REPLAY_PASS")
        self.assertEqual(result["predecessor_source_count"], 3321)
        # The current domain includes the separately bound product-witness controls.
        self.assertEqual(result["current_source_count"], 3860)
        self.assertEqual(result["reviewed_source_inputs"], 527)
        self.assertTrue(result["whole_predecessor_binding_inverse_exact"])
        self.assertTrue(result["whole_predecessor_map_inverse_exact"])
        self.assertTrue(result["original_registration_unchanged"])
        self.assertTrue(all(result[flag] is False for flag in author.FALSE_FLAGS))
        self.assertEqual({name: (HIA / name).read_bytes() for name in paths}, original)

    def test_current_process_wait_has_a_distinct_continuation(self):
        rows = {row["name"]: row for row in registry.source_registry(self.root)["routes"]}
        self.assertEqual(tuple(rows["process_wait"][key] for key in
                               ("tool_selector", "child_selector", "owner_slot")), (45, 45, 142))
        self.assertEqual(rows["process_wait"]["owner_source"], "native/public_process_wait_gateway_v1.hepta")
        self.assertEqual(rows["process_wait"]["owner_source"], rows["process_status"]["owner_source"])
        self.assertNotEqual(rows["process_wait"]["child_selector"], rows["process_status"]["child_selector"])

    def test_compact_selection_rejects_predecessor_composition(self):
        predecessor = HIA / "native/public_process_observation_host_frontend_composition.json"
        (self.root / registry.FRONTEND_COMPOSITION).write_bytes(predecessor.read_bytes())
        with self.assertRaisesRegex(ValueError, "selected frontend identity differs"):
            registry.source_registry(self.root)

    def test_current_rust_declarations_remain_distinct_from_frozen_catalog(self):
        source = (ROOT / "src/mcp/server.rs").read_text()
        markers = list(re.finditer(r"(?m)^[ \t]*#\[tool(?:\(|\])", source))
        names = []
        for index, marker in enumerate(markers):
            end = markers[index + 1].start() if index + 1 < len(markers) else len(source)
            body = source[marker.end():end]
            method = re.search(r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?async[ \t]+fn[ \t]+([A-Za-z_]\w*)[ \t]*(?:<|\()", body)
            self.assertIsNotNone(method, "tool annotation lacks its method")
            names.append(method.group(1))
        frozen_rows = json.loads((HIA / registry.DECLARATION).read_bytes())
        frozen = {row["name"] for row in frozen_rows}
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(len(names), 145)
        self.assertEqual(len(frozen_rows), len(frozen))
        self.assertEqual(len(frozen), 136)
        self.assertEqual(frozen - set(names), set())
        # Current Rust platform handlers remain outside the frozen HIA dispatch domain.
        current_only = {
            "hia_slot_status", "process_retire_unobserved", "process_observe_hia",
            "hia_scalar_slot", "process_android_scalar_call", "process_android_scalar_observe",
            "hia_owned_slot", "hia_owned_observe", "direct_ssh_owner_status",
        }
        self.assertEqual(set(names) - frozen, current_only)
        self.assertNotIn("direct_ssh_owner_status", frozen)
        registered = set(self.expected["registered_tools"])
        self.assertTrue(registered <= frozen)
        self.assertTrue(registered.isdisjoint(current_only))

    def test_runtime_ci_uses_current_source_guard_in_each_lane(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        checker = "/usr/bin/python3 -I -B hia/" + legacy.public_source.REGISTRY_CHECK + " --source hia"
        suite = "/usr/bin/python3 -I -B scripts/test_hia_current_source_registry.py -v"
        controls = "/usr/bin/python3 -I -B hia/authoring/current_registry_source_v2/source_controls.py"
        for lane in ("runtime-head-ci", "runtime-merge-ci"):
            match = re.search(rf"^  {lane}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
                              workflow, re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(match, lane)
            source = match.group(1)
            self.assertIn(checker, source)
            self.assertIn(suite, source)
            self.assertIn(controls, source)
            self.assertLess(source.index(checker), source.index("- name: Format"))
            self.assertNotIn("continue-on-error: true", source)


    def test_both_native_pending_profiles_keep_the_current_complete_source_guard(self):
        for profile, filename in (("native-pending-v1", "hia-pending-native.yml"),
                                  ("native-pending-v2", "hia-pending-native-v2.yml")):
            workflow = (ROOT / ".github/workflows" / filename).read_text()
            self.assertIn("HEPTA_HIA_PENDING_VIEW_PROFILE: " + profile, workflow)
            for command in (
                "/usr/bin/python3 -I -B hia/scripts/hia_native_compact_dispatch_registry.py --source hia",
                "/usr/bin/python3 -I -B scripts/test_hia_current_source_registry.py -v",
                "/usr/bin/python3 -I -B hia/authoring/current_registry_source_v2/source_controls.py",
            ):
                self.assertEqual(workflow.count(command), 1)
                self.assertLess(workflow.index(command), workflow.index("- name: Format"))
            self.assertNotIn("continue-on-error:", workflow)

if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CurrentSourceRegistrationTests)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    complete = expected == 20 and result.testsRun == expected
    raise SystemExit(0 if complete and result.wasSuccessful()
                     and not result.skipped and not result.expectedFailures
                     and not result.unexpectedSuccesses else 1)
