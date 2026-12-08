"""Exact current Rust compatibility relations for the frozen 131-source gate."""
from pathlib import Path
import importlib.util
import json
import shutil
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "unchanged_current_preparation_controls", ROOT / ".github/scripts/test_hia_native_prepare.py")
original = importlib.util.module_from_spec(spec)
spec.loader.exec_module(original)
prepare = original.prepare


class RuntimeCompatibilityInputControls(unittest.TestCase):
    """The complete current Rust tuple preserves the fixed 131 inputs."""

    def setUp(self):
        original.HistoricalInputControls.setUp(self)
        names = [prepare.RUNTIME_REFERENCE_PROFILE, prepare.RUNTIME_COMPATIBILITY_MAP]
        for name in prepare.RUNTIME_COMPATIBILITY_PRIOR_PINS:
            names.extend((name, prepare.RUNTIME_REFERENCE_ROOT + name))
        retained, _ = prepare.historical_runtime_main_convergence(ROOT)
        for name in names:
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
            if name in retained:
                target.write_bytes(retained[name])

    def test_complete_current_and_retained_tuples_preserve_fixed_reference_inputs(self):
        before = prepare.snapshot(self.source)
        output, evidence = self.base / "compatibility-input", self.base / "compatibility-mapping"
        receipt = prepare.normalize_source(self.source, output, evidence)
        self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        relation = receipt["runtime_compatibility_input_relation"]
        self.assertEqual(relation["source_profile"], "current-compatibility-d8275b3")
        self.assertEqual(relation["complete_original_reference_domain"], 131)
        profile = json.loads((self.source / prepare.RUNTIME_REFERENCE_PROFILE).read_bytes())
        for name, expected in prepare.RUNTIME_COMPATIBILITY_PRIOR_PINS.items():
            self.assertEqual(prepare.pin((output / name).read_bytes()), expected)
            self.assertEqual(expected, profile["current_inputs"].get(
                name, profile["original_runtime_files"].get(name)))
            self.assertNotEqual((output / name).read_bytes(), (self.source / name).read_bytes())
        self.assertEqual(prepare.snapshot(self.source), before)
        for claim in ("current_product_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(relation[claim])
        for name in prepare.RUNTIME_COMPATIBILITY_PRIOR_PINS:
            (self.source / name).write_bytes((output / name).read_bytes())
        _, retained = prepare.historical_runtime_compatibility(self.source)
        self.assertEqual(retained["source_profile"], "retained-reference131")

    def test_mixed_unknown_and_noncanonical_current_sources_are_refused(self):
        for name in prepare.RUNTIME_COMPATIBILITY_PRIOR_PINS:
            path = self.source / name
            original = path.read_bytes()
            retained = (self.source / (prepare.RUNTIME_REFERENCE_ROOT + name)).read_bytes()
            for changed in (retained, original + b"\n"):
                with self.subTest(name=name):
                    try:
                        path.write_bytes(changed)
                        with self.assertRaisesRegex(ValueError, "runtime compatibility source tuple differs"):
                            prepare.historical_runtime_compatibility(self.source)
                    finally:
                        path.write_bytes(original)
            try:
                path.chmod(0o600)
                with self.assertRaisesRegex(ValueError, "runtime compatibility source tuple differs"):
                    prepare.historical_runtime_compatibility(self.source)
            finally:
                path.chmod(0o644)

    def test_complete_reference_domain_restores_its_final_catalog_preimage(self):
        current = (self.source / prepare.CATALOG).read_bytes()
        historical = (self.source / prepare.CATALOG_REFERENCE).read_bytes()
        self.assertEqual(prepare.pin(current), {key: prepare.CATALOG_CURRENT_PIN[key]
                                               for key in ("bytes", "sha256", "git_blob")})
        self.assertNotEqual(current, historical)
        output, evidence = self.base / "catalog-input", self.base / "catalog-mapping"
        with mock.patch.object(prepare, "historical_native_graph",
                               return_value=({prepare.CATALOG: current}, {}, {"fixture_only": True})):
            receipt = prepare.normalize_source(self.source, output, evidence)
            self.assertEqual(prepare.verify_source_map(self.source, output, evidence), receipt)
        self.assertEqual((output / prepare.CATALOG).read_bytes(), historical)
        self.assertEqual((self.source / prepare.CATALOG).read_bytes(), current)

    def test_missing_current_member_is_refused(self):
        for name in prepare.RUNTIME_COMPATIBILITY_PRIOR_PINS:
            path = self.source / name
            original = path.read_bytes()
            try:
                path.unlink()
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "source tuple is incomplete"):
                    prepare.historical_runtime_compatibility(self.source)
            finally:
                path.write_bytes(original)

    def test_original_authority_fixtures_and_relation_remain_exact(self):
        names = [prepare.RUNTIME_REFERENCE_PROFILE, prepare.RUNTIME_COMPATIBILITY_MAP]
        names.extend(prepare.RUNTIME_REFERENCE_ROOT + name for name in prepare.RUNTIME_COMPATIBILITY_PRIOR_PINS)
        for name in names:
            path = self.source / name
            original = path.read_bytes()
            for missing in (False, True):
                try:
                    if missing:
                        path.unlink()
                    else:
                        path.write_bytes(original + b"\n")
                    with self.subTest(name=name, missing=missing), self.assertRaises((ValueError, FileNotFoundError)):
                        prepare.historical_runtime_compatibility(self.source)
                finally:
                    path.write_bytes(original)
            try:
                path.chmod(0o600)
                with self.subTest(mode=name), self.assertRaises(ValueError):
                    prepare.historical_runtime_compatibility(self.source)
            finally:
                path.chmod(0o644)

    def test_current_source_and_self_described_relation_cannot_change_together(self):
        name = "src/main.rs"
        path = self.source / name
        original = path.read_bytes()
        changed = original + b"\n"
        path.write_bytes(changed)
        map_path = self.source / prepare.RUNTIME_COMPATIBILITY_MAP
        mapping = json.loads(map_path.read_bytes())
        mapping["files"][name]["current"] = {**prepare.pin(changed), "mode": 0o644}
        mapping["files"][name]["edits"].append({
            "historical": original.decode(), "current": changed.decode(), "count": 1})
        map_path.write_text(json.dumps(mapping))
        with self.assertRaisesRegex(ValueError, "complete reviewed runtime compatibility relation changed"):
            prepare.historical_runtime_compatibility(self.source)

    def test_symlinked_or_dangling_current_and_reference_members_are_refused(self):
        for name in ("src/main.rs", prepare.RUNTIME_REFERENCE_ROOT + "src/main.rs",
                     prepare.RUNTIME_COMPATIBILITY_MAP):
            path = self.source / name
            original = path.read_bytes()
            outside = self.base / "outside"
            outside.write_bytes(original)
            for target in (outside, self.base / "missing"):
                try:
                    path.unlink()
                    path.symlink_to(target)
                    with self.subTest(name=name, target=str(target)), self.assertRaises((ValueError, OSError)):
                        prepare.historical_runtime_compatibility(self.source)
                finally:
                    path.unlink()
                    path.write_bytes(original)

    def test_receipt_relabelling_and_terminal_current_drift_are_refused(self):
        output, evidence = self.base / "compatibility-input", self.base / "compatibility-mapping"
        prepare.normalize_source(self.source, output, evidence)
        path = evidence / "source-map.json"
        original = path.read_bytes()
        receipt = json.loads(original)
        receipt["runtime_compatibility_input_relation"]["current_product_qualified"] = True
        path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "source-map current identity changed"):
            prepare.verify_source_map(self.source, output, evidence)
        path.write_bytes(original)
        target = self.source / "src/mcp/fs/shell_tests.rs"
        target.write_bytes(target.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "runtime compatibility source tuple differs"):
            prepare.verify_source_map(self.source, output, evidence)

    def test_mapped_output_cannot_be_relabelled_by_rehashing_inventory(self):
        output, evidence = self.base / "compatibility-input", self.base / "compatibility-mapping"
        prepare.normalize_source(self.source, output, evidence)
        name = "src/main.rs"
        target = output / name
        target.write_bytes((self.source / name).read_bytes())
        inventory_path = evidence / "source-files.json"
        inventory = json.loads(inventory_path.read_bytes())
        inventory["historical_input_files"][name] = {**prepare.pin(target.read_bytes()), "mode": 0o644}
        inventory_path.write_text(json.dumps(inventory))
        receipt_path = evidence / "source-map.json"
        receipt = json.loads(receipt_path.read_bytes())
        receipt["source_inventory"] = prepare.pin(inventory_path.read_bytes())
        receipt_path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "source-map complete inventory changed"):
            prepare.verify_source_map(self.source, output, evidence)


if __name__ == "__main__":
    unittest.main()
