#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source-pair refusal controls; synthetic observations grant no qualification."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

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


class CapacitySourceControls(unittest.TestCase):
    def test_independent_revision_and_worker(self):
        from check_hia_source_pair import CAPACITY_V97_SOURCE, selected_pair
        ordinary = selected_pair(ROOT, False)
        expanded = selected_pair(ROOT, True)
        self.assertEqual(expanded["hepta_source_sha"], CAPACITY_V97_SOURCE)
        self.assertNotEqual(ordinary["hepta_source_sha"], expanded["hepta_source_sha"])
        self.assertFalse(expanded["production_activated"])
        self.assertEqual(ordinary["catalog_sha256"], expanded["catalog_sha256"])
        for actual, wanted in ((ordinary, expanded), (expanded, ordinary)):
            with self.assertRaisesRegex(ValueError, "identity differs"):
                validate_worker_identity(json.dumps(actual["default_worker_installation"]), wanted)

    def test_m3_distinct_worker_and_exclusive_selection(self):
        from check_hia_source_pair import CAPACITY_V97_M3_SOURCE, selected_pair
        desired = selected_pair(ROOT, False, capacity_v97_m3=True)
        self.assertEqual(desired["hepta_source_sha"], CAPACITY_V97_M3_SOURCE)
        for previous in (selected_pair(ROOT, False), selected_pair(ROOT, True)):
            self.assertNotEqual(desired["hepta_source_sha"], previous["hepta_source_sha"])
            self.assertNotEqual(desired["selfhost_support_sha256"], previous["selfhost_support_sha256"])
            self.assertEqual(desired["catalog_sha256"], previous["catalog_sha256"])
            with self.assertRaisesRegex(ValueError, "identity differs"):
                validate_worker_identity(json.dumps(previous["default_worker_installation"]), desired)
        with self.assertRaisesRegex(ValueError, "mutually exclusive"):
            selected_pair(ROOT, True, capacity_v97_m3=True)
        for value in (1, None, PAIR, "v97"):
            with self.assertRaisesRegex(ValueError, "explicit"):
                selected_pair(ROOT, False, capacity_v97_m3=value)

    def test_m3_does_not_accept_previous_capacity_identity(self):
        from check_hia_source_pair import CAPACITY_V97_PAIR, CAPACITY_V97_M3_PAIR, selected_pair
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / CAPACITY_V97_M3_PAIR
            cfg.parent.mkdir()
            with self.assertRaises(FileNotFoundError):
                selected_pair(root, False, capacity_v97_m3=True)
            cfg.write_bytes((ROOT / CAPACITY_V97_PAIR).read_bytes())
            with self.assertRaisesRegex(ValueError, "exact source revision"):
                selected_pair(root, False, capacity_v97_m3=True)

    def test_m3_stale_language_and_selfhost_pins_refused_before_worker(self):
        from check_hia_source_pair import CAPACITY_V97_M3_PAIR, check_pair, selected_pair
        temp = tempfile.TemporaryDirectory(prefix="hia-m3-pair-")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        cfg, docs = root / CAPACITY_V97_M3_PAIR, root / "docs"
        cfg.parent.mkdir()
        docs.mkdir()
        pair = selected_pair(ROOT, False, capacity_v97_m3=True)
        names = {"language_registry_sha256": "HIA_LANGUAGE_REGISTRY.json",
                 "selfhost_support_sha256": "HIA_SELFHOST_CORE_SUPPORT.json"}
        for field, name in names.items():
            (docs / name).write_bytes(name.encode("ascii"))
            pair[field] = sha256(name.encode("ascii")).hexdigest()
        (docs / "HIA_AGENT_NATIVE_TOOL_CATALOG.json").write_bytes(b"x" * pair["catalog_bytes"])
        with (patch("check_hia_source_pair.synchronize",
                    return_value={"catalog_sha256": pair["catalog_sha256"]}),
              patch("check_hia_source_pair.subprocess.run") as worker):
            cfg.write_text(json.dumps(pair))
            self.assertEqual(check_pair(root, runtime_root=root, capacity_v97_m3=True)["status"],
                             "SOURCE_PAIR_CHECKED")
            for field, name in names.items():
                cfg.write_text(json.dumps({**pair, field: "a" * 64}))
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, name):
                    check_pair(root, runtime_root=root, capacity_v97_m3=True,
                               observe_default_worker=True)
            worker.assert_not_called()

    def test_no_truthy_or_filename_override(self):
        from check_hia_source_pair import selected_pair
        for value in (None, 1, "v97", PAIR):
            with self.assertRaisesRegex(ValueError, "explicit"):
                selected_pair(ROOT, value)

    def test_no_missing_or_replaced_pair_fallback(self):
        from check_hia_source_pair import CAPACITY_V97_PAIR, selected_pair
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / PAIR).parent.mkdir()
            (root / PAIR).write_bytes((ROOT / PAIR).read_bytes())
            with self.assertRaises(FileNotFoundError):
                selected_pair(root, True)
            (root / CAPACITY_V97_PAIR).write_bytes((ROOT / PAIR).read_bytes())
            with self.assertRaisesRegex(ValueError, "exact source revision"):
                selected_pair(root, True)


if __name__ == "__main__":
    unittest.main()
