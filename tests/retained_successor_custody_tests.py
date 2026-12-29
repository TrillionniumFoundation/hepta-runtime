# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the fixed custody projection against original Git record bytes."""
import argparse
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import retained_successor_custody as custody

ORIGINAL = None
PUBLIC = None


class RetainedCustodyTests(unittest.TestCase):
    def compare(self, old, new, *, path=custody.CUSTODY_PATH, a=0o644, b=0o644):
        return custody.compare_retained_file(path, old, new, a, b)

    def test_fixed_original_and_public_pins(self):
        self.assertEqual(custody.digest(ORIGINAL), custody.ORIGINAL_SHA256)
        self.assertEqual(custody.digest(PUBLIC), custody.PUBLIC_SHA256)
        self.assertNotEqual(ORIGINAL, PUBLIC)
        a, b = json.loads(ORIGINAL), json.loads(PUBLIC)
        changed = {k for k in set(a) | set(b) if a.get(k) != b.get(k)}
        self.assertEqual(changed, set(custody.PUBLIC_FIELDS))
        self.assertEqual(a["copied_script_and_contract_files"],
                         b["copied_script_and_contract_files"])

    def test_exact_bytes_and_mode_remain_accepted(self):
        result = self.compare(b"original script\n", b"original script\n", path="tests/a.py")
        self.assertEqual(result["status"], "BYTE_AND_MODE_IDENTICAL")

    def test_actual_projection_is_reported_separately(self):
        result = self.compare(ORIGINAL, PUBLIC)
        self.assertEqual(result["status"], "PINNED_PUBLIC_METADATA_PROJECTION")
        self.assertTrue(result["other_bytes_equal"])
        self.assertFalse(result["historical_execution_identity_changed"])

    def test_another_record_cannot_inherit_projection(self):
        with self.assertRaises(ValueError):
            self.compare(ORIGINAL, PUBLIC, path="docs/another-record.json")

    def test_changed_original_does_not_acquire_a_new_pin(self):
        for raw in [ORIGINAL + b"\n",
                    ORIGINAL.replace(b'"runtime_launched": false', b'"runtime_launched": true')]:
            with self.subTest(bytes=len(raw)), self.assertRaises(ValueError):
                self.compare(raw, PUBLIC)

    def test_extra_redaction_and_semantic_rewrite_are_refused(self):
        changed = json.loads(PUBLIC)
        changed["compiled_source_modified"] = True
        values = [PUBLIC + b"\n", PUBLIC.replace(b"REDACTED_OPERATOR", b"ANOTHER_OPERATOR"),
                  json.dumps(json.loads(PUBLIC), sort_keys=True).encode(),
                  json.dumps(changed).encode()]
        for raw in values:
            with self.subTest(bytes=len(raw)), self.assertRaises(ValueError):
                self.compare(ORIGINAL, raw)

    def test_partial_projection_is_refused(self):
        document = json.loads(ORIGINAL)
        key = "draft_directory"
        partial = ORIGINAL.replace(json.dumps(document[key]).encode(),
                                   json.dumps(custody.PUBLIC_FIELDS[key]).encode(), 1)
        self.assertNotEqual(partial, PUBLIC)
        with self.assertRaises(ValueError):
            self.compare(ORIGINAL, partial)

    def test_mode_and_type_changes_are_refused(self):
        for a, b in [(0o644, 0o600), (0o644, 0o755), (True, 0o644)]:
            with self.subTest(a=a, b=b), self.assertRaises(ValueError):
                self.compare(ORIGINAL, PUBLIC, a=a, b=b)
        with self.assertRaises(ValueError):
            self.compare(ORIGINAL.decode(), PUBLIC)

    def test_inventory_members_and_regular_files_remain_exact(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old, new = root / "old", root / "new"
            for directory, raw in [(old, ORIGINAL), (new, PUBLIC)]:
                path = directory / custody.CUSTODY_PATH
                path.parent.mkdir(parents=True)
                path.write_bytes(raw)
                path.chmod(0o644)
            result = custody.check_inventory(new, old)
            self.assertEqual(result["files_checked"], 1)
            self.assertEqual(result["public_metadata_projections"], 1)
            extra = new / "tests/runtime_http_acceptance.py"
            extra.parent.mkdir()
            extra.write_bytes(b"new\n")
            with self.assertRaisesRegex(ValueError, "inventory changed"):
                custody.check_inventory(new, old)
            extra.unlink()
            path = new / custody.CUSTODY_PATH
            path.unlink()
            path.symlink_to(old / custody.CUSTODY_PATH)
            with self.assertRaisesRegex(ValueError, "not a regular file"):
                custody.check_inventory(new, old)


def main():
    global ORIGINAL, PUBLIC
    parser = argparse.ArgumentParser()
    parser.add_argument("--retained-record", type=Path, required=True)
    parser.add_argument("--public-record", type=Path, required=True)
    args = parser.parse_args()
    ORIGINAL = args.retained_record.read_bytes()
    PUBLIC = args.public_record.read_bytes()
    if (custody.digest(ORIGINAL) != custody.ORIGINAL_SHA256
            or custody.digest(PUBLIC) != custody.PUBLIC_SHA256):
        raise SystemExit("test inputs differ from reviewed original and public records")
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(RetainedCustodyTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
