#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Extend preparation controls while retaining every preceding test body."""
from pathlib import Path
import argparse
import ast
import hashlib
import json


NAME = ".github/scripts/test_hia_native_prepare.py"
PRIOR = {"bytes": 93992,
         "sha256": "851509bea9b93d5cefb5ab982d15c1a7688a93c0931790863edf36c115c943f5"}
HERE = "authoring/host_processes_public"


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def derive(root):
    original = (root / HERE / "retained_build" / NAME).read_bytes()
    assert identity(original) == PRIOR
    current, changes = original.decode(), []

    def replace(old, new, count=1):
        nonlocal current
        assert current.count(old) == count, (old, current.count(old), count)
        current = current.replace(old, new)
        changes.append({"before": old, "after": new, "count": count})

    # The earlier profile names remain admitted with their exact old pins.
    replace('"public-runtime-closure-1bd43bd", "public-runtime-clock-cache-v1"}',
            '"public-runtime-closure-1bd43bd", "public-runtime-clock-cache-v1", "public-host-processes-v1"}', 4)
    replace('                                   "public-runtime-clock-cache-v1"}:',
            '                                   "public-runtime-clock-cache-v1", "public-host-processes-v1"}:')
    replace('        if self.public_profile == "public-runtime-clock-cache-v1":',
            '        if self.public_profile in {"public-runtime-clock-cache-v1", "public-host-processes-v1"}:')
    anchor = '        self.assertEqual(self.added_native, {\n'
    added = '''        self.host_processes_additions = set()
        if self.public_profile == "public-host-processes-v1":
            # Cover every new source in the complete bound relation, including
            # retained authoring inputs and these exact preparation controls.
            old_binding = json.loads((ROOT / "authoring/host_processes_public/retained_admission/native/runtime_mcp_sources.json").read_bytes())
            self.host_processes_additions = set(binding["sources"]) - set(old_binding["sources"])
            self.assertTrue(self.host_processes_additions <= set(mapping["additions"]))
            self.assertTrue({
                "native/public_host_processes_frontend.hepta",
                "native/public_host_processes_config_v1.hepta",
                "scripts/public_host_processes_build.py",
                ".github/scripts/test_hia_native_prepare.py",
            } <= self.host_processes_additions)
'''
    replace(anchor, added + anchor)
    replace('          | self.closure_native_additions)',
            '          | self.closure_native_additions\n'
            '          | {name for name in self.host_processes_additions\n'
            '             if name.startswith("native/") and name.endswith(".hepta")})')
    replace('                     *sorted(self.closure_native_additions), *sorted(self.clock_source_changes),',
            '                     *sorted(self.closure_native_additions), *sorted(self.clock_source_changes),\n'
            '                     *sorted(self.host_processes_additions),')
    replace('                     *sorted(self.clock_source_changes)):',
            '                     *sorted(self.clock_source_changes), *sorted(self.host_processes_additions)):')

    # The original closure controls still run against their exact 35-route
    # migration input. New 36-route controls below have a distinct setup.
    anchor = '''        for name in prepare.RUNTIME_REFERENCE_PRIOR_PINS:
            shutil.copy2(ROOT / name, self.source / name)

    def test_exact_closure_references_roundtrip_without_production_qualification(self):
'''
    replace(anchor, '''        migration = "native/migration.json"
        if prepare.pin((self.source / migration).read_bytes()) == prepare.MIGRATION_HOST_PROCESSES_PINS[migration]:
            original = (ROOT / "authoring/host_processes_public/retained_admission" / migration).read_bytes()
            self.assertEqual(prepare.pin(original), prepare.MIGRATION_CLOSURE_PINS[migration])
            (self.source / migration).write_bytes(original)
        for name in prepare.RUNTIME_REFERENCE_PRIOR_PINS:
            shutil.copy2(ROOT / name, self.source / name)

    def test_exact_closure_references_roundtrip_without_production_qualification(self):
''')
    new_controls = '''class HostProcessesMigrationInputControls(unittest.TestCase):
    """The new registration tuple has no authority to change replacement claims."""

    def setUp(self):
        HistoricalInputControls.setUp(self)
        for name in prepare.MIGRATION_PRIOR_PINS:
            for selected in (name, prepare.MIGRATION_REFERENCE_ROOT + name):
                target = self.source / selected
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / selected, target)
            self.assertEqual(prepare.pin((self.source / name).read_bytes()),
                             prepare.MIGRATION_HOST_PROCESSES_PINS[name])

    def test_current_registration_retains_the_complete_original_production_obligations(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / "host-processes-input", self.base / "host-processes-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        relation = receipt["migration_target_input_relation"]
        self.assertEqual(relation["source_profile"], "public-host-processes-v1")
        for name, expected in prepare.MIGRATION_PRIOR_PINS.items():
            self.assertEqual(prepare.pin((output / name).read_bytes()), expected)
            self.assertEqual((output / name).read_bytes(),
                             (self.source / (prepare.MIGRATION_REFERENCE_ROOT + name)).read_bytes())
        value = json.loads((self.source / "native/migration.json").read_bytes())
        registration = value["current_source_registration"]
        self.assertEqual(registration, prepare.HOST_PROCESSES_SOURCE_REGISTRATION)
        self.assertEqual((registration["declaration_count"], registration["source_registered_route_count"],
                          registration["source_unregistered_route_count"]), (136, 36, 100))
        original = json.loads((output / "native/migration.json").read_bytes())
        self.assertEqual(len(value["legacy_tool_handlers"]), 125)
        for old, new in zip(original["legacy_tool_handlers"], value["legacy_tool_handlers"]):
            self.assertEqual({key: new[key] for key in old}, old)
            self.assertEqual(new["status"], "not_ported")
            self.assertIsNone(new["native_owner"])
        host = next(row for row in value["legacy_tool_handlers"] if row["name"] == "host_processes")
        self.assertTrue(host["source_registered"])
        self.assertEqual(host["source_registration"]["owner_slot"], 126)
        self.assertEqual(host["source_registration"]["tool_selector"], 44)
        self.assertFalse(host["source_registration"]["public_qualified"])
        for name in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[name])
        self.assertEqual(prepare.snapshot(self.source), before)

    def test_annotation_qualification_drift_and_mixed_historical_inputs_are_refused(self):
        path = self.source / "native/migration.json"
        original = path.read_bytes()
        candidates = [original + b"\\n", (self.source / (prepare.MIGRATION_REFERENCE_ROOT + "native/migration.json")).read_bytes()]
        for field in ("production_activated", "whole_runtime_replaced", "old_stack_removal_qualified"):
            value = json.loads(original)
            value[field] = True
            candidates.append((json.dumps(value, sort_keys=True, indent=2) + "\\n").encode())
        value = json.loads(original)
        value["current_source_registration"]["source_registered_route_count"] = 136
        candidates.append((json.dumps(value, sort_keys=True, indent=2) + "\\n").encode())
        value = json.loads(original)
        next(row for row in value["legacy_tool_handlers"] if row["name"] == "host_processes")["source_registration"]["public_qualified"] = True
        candidates.append((json.dumps(value, sort_keys=True, indent=2) + "\\n").encode())
        for changed in candidates:
            try:
                path.write_bytes(changed)
                with self.subTest(identity=prepare.pin(changed)), self.assertRaises(ValueError):
                    prepare.historical_migration_target(self.source)
            finally:
                path.write_bytes(original)
        for name in prepare.MIGRATION_HOST_PROCESSES_PINS:
            path = self.source / name
            try:
                path.chmod(0o600)
                with self.subTest(mode=name), self.assertRaises(ValueError):
                    prepare.historical_migration_target(self.source)
            finally:
                path.chmod(0o644)
        prepare.historical_migration_target(self.source)

    def test_current_registration_receipt_cannot_relabel_historical_success(self):
        output, evidence = self.base / "host-processes-input", self.base / "host-processes-mapping"
        prepare.normalize_source(self.source, output, evidence)
        path = evidence / "source-map.json"
        original = path.read_bytes()
        for field in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            value = json.loads(original)
            value["migration_target_input_relation"][field] = True
            path.write_text(json.dumps(value))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "source-map current identity changed"):
                prepare.verify_source_map(self.source, output, evidence)
        path.write_bytes(original)
        prepare.verify_source_map(self.source, output, evidence)


'''
    anchor = 'class HistoricalReaderDiagnosticControls(unittest.TestCase):\n'
    replace(anchor, new_controls + anchor)
    inverse = current
    for row in reversed(changes):
        assert inverse.count(row["after"]) == row["count"]
        inverse = inverse.replace(row["after"], row["before"])
    assert inverse.encode() == original
    ast.parse(current)
    def controls(raw):
        return {(cls.name, fn.name) for cls in ast.parse(raw).body if isinstance(cls, ast.ClassDef)
                for fn in cls.body if isinstance(fn, ast.FunctionDef) and fn.name.startswith("test_")}
    prior_controls, current_controls = controls(original), controls(current)
    assert prior_controls < current_controls
    assert len(current_controls - prior_controls) == 3
    proof = {"schema": "hepta.runtime.public-host-processes.preparation-control-relation.v1",
             "name": NAME, "prior": PRIOR, "current": identity(current.encode()),
             "changes": changes, "whole_original_source_inverse_exact": True,
             "prior_control_count": len(prior_controls), "current_control_count": len(current_controls),
             "new_controls": sorted(current_controls - prior_controls),
             "author": identity(Path(__file__).read_bytes()), "production_activated": False}
    return current.encode(), proof


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    raw, proof = derive(args.runtime.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "test_hia_native_prepare.py").write_bytes(raw)
    (args.output / "test_composition.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"current": proof["current"], "prior_controls": proof["prior_control_count"],
                      "current_controls": proof["current_control_count"]}, sort_keys=True))
