#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source-pair refusal controls; synthetic observations grant no qualification."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_hia_source_pair import (ROOT, PAIR, RELEASE, check_pair, read_pair,
                                   read_release_selection, validate_worker_identity)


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

    def release_fixture(self, *, source=None, tree=None, suffix=""):
        runtime = Path(self.temporary.name)
        selected = read_release_selection(ROOT / RELEASE)
        pair_path, release_path = runtime / PAIR, runtime / RELEASE
        pair_path.parent.mkdir(parents=True, exist_ok=True)
        release_path.parent.mkdir(parents=True, exist_ok=True)
        pair_path.write_text(json.dumps(self.pair))
        release_path.write_text("HEPTA_SOURCE = " + repr(source or selected["commit"])
                                + "\nHEPTA_TREE = " + repr(tree or selected["tree"])
                                + "\n" + suffix)
        return runtime, release_path

    def test_current_release_source_selection_is_bound_to_manifest(self):
        selected = read_release_selection(ROOT / RELEASE)
        self.assertEqual(selected["commit"], self.pair["hepta_source_sha"])
        self.assertEqual(set(selected), {"commit", "tree"})
        self.assertRegex(selected["tree"], r"^[0-9a-f]{40}$")

    def test_release_pin_read_never_imports_or_executes_packager(self):
        _, path = self.release_fixture(suffix="raise SystemExit('must not execute')\n")
        self.assertEqual(read_release_selection(path), read_release_selection(ROOT / RELEASE))

    def test_missing_nonliteral_or_duplicate_release_pins_are_refused(self):
        _, path = self.release_fixture()
        valid = path.read_text()
        cases = (
            "HEPTA_SOURCE = " + repr(self.pair["hepta_source_sha"]) + "\n",
            valid + "HEPTA_TREE = '" + "0" * 40 + "'\n",
            valid.replace("HEPTA_TREE = ", "OTHER = HEPTA_TREE = "),
            valid.replace("HEPTA_TREE = ", "HEPTA_TREE: str = "),
            valid.replace("HEPTA_TREE = ", "HEPTA_TREE = str(" ).rstrip() + ")\n",
            "HEPTA_SOURCE = '" + "A" * 40 + "'\nHEPTA_TREE = '" + "0" * 40 + "'\n",
            "HEPTA_SOURCE = 123\nHEPTA_TREE = '" + "0" * 40 + "'\n",
            "HEPTA_SOURCE = (\n",
        )
        for source in cases:
            with self.subTest(source=source):
                path.write_text(source)
                with self.assertRaises(ValueError):
                    read_release_selection(path)

    def test_release_pin_store_and_string_bindings_are_refused(self):
        suffixes = (
            "if False:\n    HEPTA_TREE = 'shadow'\n",
            "HEPTA_TREE += 'shadow'\n", "del HEPTA_SOURCE\n",
            "import os as HEPTA_TREE\n", "from os import HEPTA_SOURCE\n",
            "from os import *\n", "def HEPTA_TREE():\n    pass\n",
            "async def HEPTA_TREE():\n    pass\n", "class HEPTA_SOURCE:\n    pass\n",
            "def other(HEPTA_TREE):\n    pass\n",
            "try:\n    pass\nexcept ValueError as HEPTA_SOURCE:\n    pass\n",
            "match {}:\n    case {**HEPTA_TREE}:\n        pass\n",
            "match []:\n    case [*HEPTA_TREE]:\n        pass\n",
            "match None:\n    case HEPTA_SOURCE:\n        pass\n",
        )
        for suffix in suffixes:
            with self.subTest(suffix=suffix):
                _, path = self.release_fixture(suffix=suffix)
                with self.assertRaisesRegex(ValueError, "shadowed or nonliteral"):
                    read_release_selection(path)

    def test_release_commit_mismatch_refuses_before_source_or_worker_observation(self):
        runtime, _ = self.release_fixture(source="0" * 40)
        with patch("check_hia_source_pair.synchronize") as synchronize_call, \
                patch("check_hia_source_pair.subprocess.run") as worker:
            with self.assertRaisesRegex(ValueError, "release source commit differs"):
                check_pair(runtime / "Hepta", runtime_root=runtime, observe_default_worker=True)
            synchronize_call.assert_not_called()
            worker.assert_not_called()

    def test_release_tree_is_checked_before_default_worker_observation(self):
        runtime, _ = self.release_fixture(tree="0" * 40)
        hepta = runtime / "Hepta"
        with patch("check_hia_source_pair.synchronize", side_effect=ValueError(
                "pinned Hepta release tree differs from the complete selected Git source")) as synchronize_call, \
                patch("check_hia_source_pair.subprocess.run") as worker:
            with self.assertRaisesRegex(ValueError, "release tree differs"):
                check_pair(hepta, runtime_root=runtime, observe_default_worker=True)
            synchronize_call.assert_called_once_with(
                runtime.resolve(), hepta_root=hepta.resolve(),
                expected_hepta_sha=self.pair["hepta_source_sha"], expected_hepta_tree="0" * 40)
            worker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
