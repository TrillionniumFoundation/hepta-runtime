"""Physical source and complete predecessor controls for the normal Batch input union."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import hia_native_batch_input_source_union as union
import hia_native_batch_plan_input_qualification as qualification


class Evidence:
    def __init__(self, root):
        self.root = root

    def source(self, name):
        return {"sha256": union.sha(union.regular(self.root / name))}


class BatchInputSourceUnionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pins = union.decode((ROOT / union.PROFILE).read_bytes())
        cls.relation = union.decode((ROOT / union.RELATION).read_bytes())

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-batch-source-union-")
        self.root = Path(self.temporary.name) / "source"
        self.root.mkdir()
        for name in set(self.pins) | {union.PROFILE}:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)

    def tearDown(self):
        self.temporary.cleanup()

    def admit(self):
        return qualification.verify_source_profile(Evidence(self.root))

    def payload(self, raw, mode="100644"):
        return {**union.identity(raw, mode), "base64": base64.b64encode(raw).decode()}

    def direct_relation(self, relation, changed=None):
        pins = dict(self.pins)
        for name, raw in (changed or {}).items():
            target = self.root / name
            target.write_bytes(raw)
            row = union.identity(raw, relation["current_files"][name]["mode"])
            relation["current_files"][name] = row
            old = union.payload(relation["ours_physical"]["files"][name])
            relation["edits"][name] = [] if old == raw else [{
                "offset": 0, "before": base64.b64encode(old).decode(),
                "after": base64.b64encode(raw).decode()}]
            pins[name] = row["sha256"]
        raw = (json.dumps(relation, sort_keys=True, indent=2) + "\n").encode()
        (self.root / union.RELATION).write_bytes(raw)
        relation_sha = union.sha(raw)
        pins[union.RELATION] = relation_sha
        raw = (json.dumps(pins, sort_keys=True, indent=2) + "\n").encode()
        (self.root / union.PROFILE).write_bytes(raw)
        return union.verify(self.root, pins, profile_sha256=union.sha(raw),
                            relation_sha256=relation_sha)

    def test_current_complete_forward_inverse_and_historical_scope(self):
        result = self.admit()
        self.assertEqual(result["source_count"], 26)
        self.assertTrue(result["full_forward_and_inverse"])
        self.assertTrue(result["both_complete_parent_programs_reconstructed"])
        self.assertEqual(result["original_profile_physical_mismatches_preserved"],
                         sorted(union.OLD_PREDECESSOR_ORIGINS))
        self.assertFalse(result["native_executed"])
        self.assertFalse(result["whole_runtime_replaced"])

    def test_original_exact_profile_and_actual_parent_are_distinct(self):
        original = Path(self.temporary.name) / "original"
        original.mkdir()
        for name, row in self.relation["ours"]["files"].items():
            path = original / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(union.payload(row))
            path.chmod(int(row["mode"], 8) & 0o777)
        path = original / union.PROFILE
        path.write_bytes(union.payload(self.relation["ours"]["profile"]))
        path.chmod(0o644)
        result = qualification.verify_source_profile(Evidence(original))
        self.assertEqual(result, {"scope": "unchanged-original-fixed-profile", "source_count": 26})
        for name in union.OLD_PREDECESSOR_ORIGINS:
            with self.subTest(name=name):
                path = original / name
                old = path.read_bytes()
                path.write_bytes(union.payload(self.relation["ours_physical"]["files"][name]))
                with self.assertRaises(ValueError):
                    qualification.verify_source_profile(Evidence(original))
                path.write_bytes(old)

    def test_current_rejects_full_source_byte_and_mode_drift(self):
        path = self.root / "scripts/hia_native_loader.py"
        old, mode = path.read_bytes(), path.stat().st_mode & 0o777
        path.write_bytes(old + b"\n")
        with self.assertRaises(ValueError):
            self.admit()
        path.write_bytes(old)
        path.chmod(0o600)
        with self.assertRaises(ValueError):
            self.admit()
        path.chmod(mode)
        self.admit()

    def test_current_rejects_each_unmerged_complete_parent_program(self):
        path = self.root / union.PROGRAM
        current = path.read_bytes()
        for endpoint in ("ours", "incoming"):
            with self.subTest(endpoint=endpoint):
                path.write_bytes(union.payload(self.relation[endpoint]["files"][union.PROGRAM]))
                with self.assertRaises(ValueError):
                    self.admit()
                path.write_bytes(current)

    def test_relation_complete_bytes_and_mode_are_fixed(self):
        path = self.root / union.RELATION
        old = path.read_bytes()
        path.write_bytes(old + b"\n")
        with self.assertRaises(ValueError):
            self.admit()
        path.write_bytes(old)
        path.chmod(0o600)
        with self.assertRaises(ValueError):
            self.admit()

    def test_unknown_profile_entry_cannot_expand_the_domain(self):
        pins = dict(self.pins)
        pins["native/unknown-extra.hepta"] = hashlib.sha256(b"extra").hexdigest()
        (self.root / "native/unknown-extra.hepta").write_bytes(b"extra")
        (self.root / union.PROFILE).write_text(json.dumps(pins, sort_keys=True))
        with self.assertRaises(ValueError):
            self.admit()

    def test_missing_source_is_not_a_smaller_successful_domain(self):
        (self.root / "tests/hia_native/batch_plan_input_cases.py").unlink()
        with self.assertRaises((OSError, ValueError)):
            self.admit()

    def test_symlink_and_hardlink_substitutions_are_refused(self):
        path = self.root / "scripts/hia_native_loader.py"
        original = path.read_bytes()
        outside = Path(self.temporary.name) / "loader.py"
        outside.write_bytes(original)
        path.unlink()
        path.symlink_to(outside)
        with self.assertRaises(ValueError):
            self.admit()
        path.unlink()
        os.link(outside, path)
        with self.assertRaises(ValueError):
            self.admit()

    def test_parent_directory_redirection_is_refused(self):
        folder = self.root / "scripts"
        moved = Path(self.temporary.name) / "moved-scripts"
        folder.rename(moved)
        folder.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.admit()

    def test_resigned_relation_cannot_replace_original_fixed_bytes(self):
        relation = copy.deepcopy(self.relation)
        name = "scripts/hia_native_loader.py"
        row = relation["ours"]["files"][name]
        relation["ours"]["files"][name] = self.payload(union.payload(row) + b"\n", row["mode"])
        with self.assertRaises(ValueError):
            self.direct_relation(relation)

    def test_resigned_relation_cannot_relabel_old_source_origins(self):
        relation = copy.deepcopy(self.relation)
        relation["ours"]["file_origins"]["native/serde_json_span.hepta"] = union.OLD_COMMIT
        with self.assertRaises(ValueError):
            self.direct_relation(relation)

    def test_resigned_relation_cannot_replace_physical_parent(self):
        relation = copy.deepcopy(self.relation)
        name = "scripts/hia_native_loader.py"
        row = relation["ours_physical"]["files"][name]
        relation["ours_physical"]["files"][name] = self.payload(
            union.payload(row) + b"\n", row["mode"])
        with self.assertRaises(ValueError):
            self.direct_relation(relation)

    def test_resigned_relation_cannot_change_forward_preimage(self):
        relation = copy.deepcopy(self.relation)
        edits = relation["edits"][union.PROGRAM]
        self.assertTrue(edits)
        edits[0]["before"] = base64.b64encode(
            base64.b64decode(edits[0]["before"]) + b"changed").decode()
        with self.assertRaises(ValueError):
            self.direct_relation(relation)

    def test_resigned_general_patch_cannot_replace_reviewed_hia_union(self):
        relation = copy.deepcopy(self.relation)
        altered = (self.root / union.PROGRAM).read_bytes() + b"\n"
        with self.assertRaisesRegex(ValueError, "reviewed normal union"):
            self.direct_relation(relation, {union.PROGRAM: altered})

    def test_resigned_relation_cannot_rewrite_old_derivation_receipt(self):
        relation = copy.deepcopy(self.relation)
        name = "native/batch_plan_input_composition.json"
        composition = union.decode((self.root / name).read_bytes())
        composition["derivation_history"][0]["composition"]["local_fixed_access_derivation"]["native_executed"] = True
        changed = (json.dumps(composition, sort_keys=True, indent=2) + "\n").encode()
        with self.assertRaisesRegex(ValueError, "derivation receipts"):
            self.direct_relation(relation, {name: changed})


if __name__ == "__main__":
    unittest.main()
