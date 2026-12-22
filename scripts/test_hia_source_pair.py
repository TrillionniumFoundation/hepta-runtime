#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source-pair refusal controls; synthetic observations grant no qualification."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_hia_source_pair import ROOT, PAIR, read_pair, validate_worker_identity


class SourcePairControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-source-pair-")
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "pair.json"
        self.pair = json.loads((ROOT / PAIR).read_bytes())

    def write(self, value):
        self.path.write_text(json.dumps(value))
        return self.path

    def test_current_manifest_keeps_exact_source_and_default_owner_scope(self):
        selected = read_pair(ROOT / PAIR)
        self.assertEqual(selected, self.pair)
        self.assertEqual(validate_worker_identity(json.dumps(selected["default_worker_installation"]),
                                                 selected), selected["default_worker_installation"])

    def test_missing_or_cross_catalog_worker_identity_is_refused(self):
        for field in ("worker_sha256", "backend_sha256", "catalog_sha256"):
            value = deepcopy(self.pair["default_worker_installation"])
            value.pop(field)
            with self.subTest(missing=field), self.assertRaises(ValueError):
                validate_worker_identity(json.dumps(value), self.pair)
            value[field] = "0" * 64
            with self.subTest(changed=field), self.assertRaises(ValueError):
                validate_worker_identity(json.dumps(value), self.pair)
        optional = {**self.pair["default_worker_installation"], "native_helpers_sha256": "f" * 64}
        with self.assertRaises(ValueError):
            validate_worker_identity(json.dumps(optional), self.pair)

    def test_ambiguous_or_relaxed_source_and_scope_are_refused(self):
        mutations = (("hepta_source_sha", "main"), ("hepta_source_sha", "A" * 40),
                     ("hepta_repository", "another/repository"), ("tool_count", True),
                     ("catalog_bytes", True), ("catalog_bytes", 0),
                     ("production_activated", True), ("production_activated", 0),
                     ("selfhost_support_sha256", None), ("language_registry_sha256", "f" * 63))
        for field, wrong in mutations:
            value = deepcopy(self.pair)
            value[field] = wrong
            with self.subTest(field=field, wrong=wrong), self.assertRaises(ValueError):
                read_pair(self.write(value))
        value = deepcopy(self.pair)
        value["default_worker_installation"]["catalog_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            read_pair(self.write(value))

    def test_duplicate_members_and_non_json_constants_are_refused(self):
        self.path.write_text('{"schema":"one","schema":"two"}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            read_pair(self.path)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validate_worker_identity('{"worker_sha256":"a","worker_sha256":"b"}', self.pair)
        with self.assertRaisesRegex(ValueError, "non-JSON"):
            validate_worker_identity('{"worker_sha256":NaN}', self.pair)


if __name__ == "__main__":
    unittest.main()
