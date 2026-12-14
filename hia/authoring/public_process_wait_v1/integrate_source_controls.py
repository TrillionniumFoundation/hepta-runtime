#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Controls for actual wait dispatch and the explicit source predecessor.

Source admission does not replace native component, complete build, original
campaign, or installation gates.
"""
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[2]
HERE = "authoring/public_process_wait_v1/"


def load(name, raw=None):
    path = ROOT / name
    result = types.ModuleType("wait_controls_" + path.stem)
    result.__file__ = str(path)
    exec(compile(path.read_bytes() if raw is None else raw, str(path), "exec", dont_inherit=True), result.__dict__)
    return result


class WaitSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = load(HERE + "integrate_source.py")
        cls.registry = load(cls.source.REGISTRY)
        cls.registration = cls.registry.source_registry(ROOT)
        cls.old = cls.source.retained(ROOT)
        cls.temporary = tempfile.TemporaryDirectory(prefix="hia-wait-route-controls-")
        cls.fixture = Path(cls.temporary.name)
        names = {cls.registry.BUILDER, cls.registry.DECLARATION, cls.registry.CATALOG_COMPOSITION,
                 cls.registry.FRONTEND_COMPOSITION, cls.registry.ENGINE,
                 *cls.registry.INTEGRATIONS, cls.registry.OBSERVATION_INTEGRATION,
                 cls.registry.WAIT_INTEGRATION, cls.registration["frontend"],
                 "native/bellman_port_component.json"}
        names.update(row["owner_source"] for row in cls.registration["routes"] if row["owner_source"])
        for name in names:
            path = cls.fixture / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, path)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def change(self, name, body):
        path = self.fixture / name
        before = path.read_bytes()
        self.addCleanup(path.write_bytes, before)
        path.write_bytes(body)

    def test_actual_complete_catalog_selects_wait_owned_pair(self):
        value = self.registry.source_registry(self.fixture)
        self.assertEqual((value["declaration_count"], value["source_registered_route_count"],
                          value["source_unregistered_route_count"]), (136, 39, 97))
        routes = {row["name"]: row for row in value["routes"]}
        for name, selector, slot in (("process_read", 42, 142), ("process_status", 43, 142),
                                     ("host_processes", 44, 126), ("process_wait", 45, 142)):
            self.assertEqual([routes[name][key] for key in ("tool_selector", "child_selector", "owner_slot")],
                             [selector, selector, slot])
        self.assertTrue(all(value[key] is False for key in self.registry.FALSE_FLAGS))

    def test_removed_wait_selector_is_refused_even_after_composition_rebind(self):
        name = self.registration["frontend"]
        raw = (self.fixture / name).read_bytes()
        header, order, functions = self.source.function_parts(raw)
        proof_name = self.registry.FRONTEND_COMPOSITION
        proof = json.loads((self.fixture / proof_name).read_bytes())
        selected = proof["aliases"]["tool_kind"]
        body = functions[selected]
        matches = re.findall(r'^  v\d+:u64 = const\(\) \{"value":45\}$', body, re.M)
        self.assertEqual(len(matches), 1)
        functions[selected] = body.replace(matches[0], matches[0].replace('"value":45', '"value":0'), 1)
        changed = (header + "".join(functions[item] for item in order)).encode()
        proof["source"] = self.source.pin(changed)
        self.change(name, changed)
        self.change(proof_name, self.source.encoded(proof))
        with self.assertRaisesRegex(ValueError, "actual HIA selectors differ"):
            self.registry.source_registry(self.fixture)

    def test_wait_cannot_target_reserved_owned_body_directly(self):
        name = self.registry.WAIT_INTEGRATION
        raw = (self.fixture / name).read_bytes()
        old = b".byte 142 /* process_wait45 shares the owned observation pair */"
        self.assertEqual(raw.count(old), 1)
        self.change(name, raw.replace(old, old.replace(b"142", b"143", 1), 1))
        with self.assertRaisesRegex(ValueError, "owner slot is reserved"):
            self.registry.source_registry(self.fixture)

    def test_wait_selector_limit_must_match_complete_target_table(self):
        name = self.registry.WAIT_INTEGRATION
        raw = (self.fixture / name).read_bytes()
        self.assertEqual(raw.count(b"cmp rsi, 45"), 1)
        self.change(name, raw.replace(b"cmp rsi, 45", b"cmp rsi, 46", 1))
        with self.assertRaisesRegex(ValueError, "selector extent differs"):
            self.registry.source_registry(self.fixture)

    def test_unselected_frontend_function_cannot_be_relabelled_as_successor(self):
        name = HERE + "generated-components/public_process_wait_frontend_v1.hepta"
        raw = (ROOT / name).read_bytes()
        proof = json.loads((ROOT / (name[:-6] + "_composition.json")).read_bytes())
        header, order, functions = self.source.function_parts(raw)
        selected = next(item for item in order if item not in self.source.GENERATED["frontend"]
                        and 'const() {"value":0}' in functions[item])
        functions[selected] = functions[selected].replace('const() {"value":0}', 'const() {"value":1}', 1)
        changed = (header + "".join(functions[item] for item in order)).encode()
        proof["source"] = self.source.pin(changed)
        with self.assertRaisesRegex(ValueError, "unselected complete HIA function changed"):
            self.source.component_inverse("frontend", (ROOT / proof["baseline"]).read_bytes(), changed, proof)

    def test_gateway_original_admission_requires_the_exact_wait_anchor(self):
        name = HERE + "generated-components/public_process_wait_gateway_v1.hepta"
        raw = (ROOT / name).read_bytes()
        proof = json.loads((ROOT / (name[:-6] + "_composition.json")).read_bytes())
        anchor = b'v57:bool = call(v55) {"function":"f37"}'
        self.assertEqual(raw.count(anchor), 1)
        changed = raw.replace(anchor, b'v57:bool = call(v55) {"function":"f36"}', 1)
        proof["source"] = self.source.pin(changed)
        with self.assertRaisesRegex(ValueError, "gateway wait admission anchor differs"):
            self.source.component_inverse("gateway", (ROOT / proof["baseline"]).read_bytes(), changed, proof)

    def test_selected_successor_retains_all_process_interface_slots(self):
        build = load(self.source.BUILD)
        modules, groups, slots, interfaces = build.process_table(ROOT)
        selected, proof = self.source.selected_sources(ROOT, lambda path: self.source.read(
            ROOT, path.relative_to(ROOT).as_posix()), modules)
        self.assertEqual((len(modules), len(selected), len(slots)), (49, 50, 57))
        self.assertEqual((slots[3], slots[29], slots[44], slots[13], slots[23]),
                         ("sha256", "sha256", "binary_codec", "errno", "serde_error"))
        self.assertEqual((proof["shared_gateway"], proof["owned_body"]), (142, 143))
        self.assertEqual(set(selected) - set(modules), {"configuration_validation"})
        for name in set(modules) - set(self.source.COMPONENTS):
            self.assertEqual(selected[name], modules[name])

    def test_prepare_adds_distinct_profile_and_retains_every_old_profile(self):
        current = load(self.source.PREPARE)
        previous = load(self.source.PREPARE, self.old[self.source.PREPARE])
        self.assertEqual(set(current.NATIVE_PUBLIC_PROFILES) - set(previous.NATIVE_PUBLIC_PROFILES),
                         {self.source.PROFILE})
        for name, profile in previous.NATIVE_PUBLIC_PROFILES.items():
            self.assertEqual(current.NATIVE_PUBLIC_PROFILES[name], profile)
        restored, result = current.historical_migration_target(ROOT)
        self.assertEqual(result["source_profile"], self.source.PROFILE)
        self.assertFalse(result["current_product_qualified"])
        self.assertEqual(set(restored), {"native/migration_target.json", self.source.MIGRATION})

    def test_physical_source_modes_are_part_of_admission(self):
        with tempfile.TemporaryDirectory(prefix="hia-wait-mode-") as directory:
            root = Path(directory)
            path = root / "source.py"
            path.write_bytes(b"pass\n")
            path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "mode-0644"):
                self.source.read(root, "source.py")


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    unittest.main()
