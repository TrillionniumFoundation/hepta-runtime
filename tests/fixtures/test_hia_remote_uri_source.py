"""Exact current URI bytes and historical-only source projection controls."""
from pathlib import Path
import copy
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "hia_remote_uri_prepare", ROOT / ".github/scripts/hia_native_prepare.py")
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)


class RemoteUriSourceControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-uri-source-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.source = self.base / "source"
        self.names = (prepare.URI_SOURCE_MAP, *prepare.URI_SOURCE_FILES)
        for name in self.names:
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
            target.chmod(0o644)
        self.current = {name: (self.source / name).read_bytes() for name in self.names}
        self.previous, self.receipt = prepare.historical_remote_uri_source(self.source)
        self.mapping = json.loads(self.current[prepare.URI_SOURCE_MAP])

    def historical_pair(self):
        for name, raw in self.previous.items():
            (self.source / name).write_bytes(raw)

    def relation_override(self, value):
        raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
        path = self.source / prepare.URI_SOURCE_MAP
        path.write_bytes(raw)
        return mock.patch.object(prepare, "URI_SOURCE_MAP_PIN",
                                 {**prepare.pin(raw), "mode": 0o644})

    def late_mutation(self, mutate):
        original = prepare._main_source_content
        changed = False
        def capture(root, name):
            nonlocal changed
            value = original(root, name)
            if not changed and name == prepare.URI_SOURCE_FILES[-1]:
                changed = True
                mutate()
            return value
        with mock.patch.object(prepare, "_main_source_content", side_effect=capture):
            with self.assertRaises(ValueError):
                prepare.historical_remote_uri_source(self.source)
        self.assertTrue(changed, "the mutation must actually occur after the complete initial capture")

    def test_current_pair_has_complete_bidirectional_bytes_and_no_execution_claim(self):
        restored, receipt = prepare.historical_remote_uri_source(self.source)
        self.assertEqual(restored, self.previous)
        self.assertEqual(receipt["source_profile"], "current-c2100cf5")
        self.assertEqual(receipt["current_file_source_commit"],
                         "c2100cf5f87e9842cb245e493ce15f1a06522321")
        self.assertEqual(receipt["historical_input_commit"],
                         "9e13ee817116668ecc5b6118bee7813ee188e78b")
        for name, old in restored.items():
            row = self.mapping["files"][name]
            self.assertEqual({**prepare.pin(old), "mode": 0o644}, row["historical_input"])
            replay = old
            for edit in row["edits"]:
                replay = replay.replace(edit["historical"].encode(), edit["current"].encode())
            self.assertEqual(replay, self.current[name])
            self.assertEqual({**prepare.pin(replay), "mode": 0o644}, row["current"])
        self.assertTrue(receipt["historical_admission_only"])
        for key in ("native_or_rust_executed", "current_product_qualified",
                    "current_workflow_qualified", "historical_pass_relabelled", "production_activated"):
            self.assertFalse(receipt[key])
        self.assertEqual(self.current, {name: (self.source / name).read_bytes() for name in self.names})

    def test_retained_pair_remains_exactly_its_distinct_historical_input(self):
        self.historical_pair()
        restored, receipt = prepare.historical_remote_uri_source(self.source)
        self.assertEqual(restored, self.previous)
        self.assertEqual(receipt["source_profile"], "retained-9e13ee81")
        self.assertEqual(receipt["current_file_source_commit"], receipt["historical_input_commit"])

    def test_both_mixed_pair_directions_are_refused(self):
        for selected in prepare.URI_SOURCE_FILES:
            with self.subTest(selected=selected):
                for name in prepare.URI_SOURCE_FILES:
                    (self.source / name).write_bytes(
                        self.previous[name] if name == selected else self.current[name])
                with self.assertRaisesRegex(ValueError, "both complete source profiles"):
                    prepare.historical_remote_uri_source(self.source)

    def test_same_length_unknown_bytes_and_missing_files_are_refused(self):
        for name in prepare.URI_SOURCE_FILES:
            path = self.source / name
            raw = self.current[name]
            with self.subTest(path=name, mutation="same-length"):
                path.write_bytes(bytes((raw[0] ^ 1,)) + raw[1:])
                with self.assertRaisesRegex(ValueError, "both complete source profiles"):
                    prepare.historical_remote_uri_source(self.source)
                path.write_bytes(raw)
            with self.subTest(path=name, mutation="missing"):
                path.unlink()
                with self.assertRaises(ValueError):
                    prepare.historical_remote_uri_source(self.source)
                path.write_bytes(raw)
                path.chmod(0o644)

    def test_complete_relation_bytes_are_frozen(self):
        path = self.source / prepare.URI_SOURCE_MAP
        path.write_bytes(self.current[prepare.URI_SOURCE_MAP] + b"\n")
        with self.assertRaisesRegex(ValueError, "complete frozen remote URI"):
            prepare.historical_remote_uri_source(self.source)

    def test_relation_scope_and_execution_claims_are_refused_even_with_controlled_pin(self):
        for key, value in (
            ("schema", "unknown"), ("current_file_source_commit", "0" * 40),
            ("historical_input_commit", "0" * 40), ("historical_admission_only", False),
            ("current_product_qualified", True), ("current_workflow_qualified", True),
            ("historical_pass_relabelled", True), ("production_activated", True)):
            relation = copy.deepcopy(self.mapping)
            relation[key] = value
            with self.subTest(field=key), self.relation_override(relation):
                with self.assertRaisesRegex(ValueError, "source relation scope"):
                    prepare.historical_remote_uri_source(self.source)

    def test_unknown_member_is_not_an_admitted_third_source_file(self):
        relation = copy.deepcopy(self.mapping)
        relation["files"]["src/mcp/fs/unbound.rs"] = copy.deepcopy(
            relation["files"][prepare.URI_SOURCE_FILES[0]])
        with self.relation_override(relation):
            with self.assertRaisesRegex(ValueError, "source relation scope"):
                prepare.historical_remote_uri_source(self.source)

    def test_edit_counts_are_positive_integers_with_exact_occurrences(self):
        for count in (True, 0, -1, 2, "1"):
            relation = copy.deepcopy(self.mapping)
            relation["files"][prepare.URI_SOURCE_FILES[0]]["edits"][0]["count"] = count
            with self.subTest(count=count), self.relation_override(relation):
                with self.assertRaisesRegex(ValueError, "positive integer|inverse occurrence"):
                    prepare.historical_remote_uri_source(self.source)

    def test_inverse_and_forward_must_reconstruct_whole_fixed_files(self):
        relation = copy.deepcopy(self.mapping)
        relation["files"][prepare.URI_SOURCE_FILES[0]]["edits"][0]["historical"] += "\n"
        with self.relation_override(relation):
            with self.assertRaisesRegex(ValueError, "complete historical remote URI"):
                prepare.historical_remote_uri_source(self.source)
        self.historical_pair()
        relation = copy.deepcopy(self.mapping)
        relation["files"][prepare.URI_SOURCE_FILES[0]]["edits"][0]["current"] += "\n"
        with self.relation_override(relation):
            with self.assertRaisesRegex(ValueError, "complete current remote URI"):
                prepare.historical_remote_uri_source(self.source)

    def test_all_input_modes_are_fixed(self):
        for name in self.names:
            path = self.source / name
            with self.subTest(path=name):
                path.chmod(0o600)
                with self.assertRaises(ValueError):
                    prepare.historical_remote_uri_source(self.source)
                path.chmod(0o644)

    def test_selected_symlinks_and_hardlinks_are_refused(self):
        for name in self.names:
            path = self.source / name
            raw = path.read_bytes()
            outside = self.base / "outside"
            for kind in ("symlink", "hardlink"):
                with self.subTest(path=name, kind=kind):
                    outside.write_bytes(raw)
                    path.unlink()
                    if kind == "symlink":
                        path.symlink_to(outside)
                    else:
                        os.link(outside, path)
                    with self.assertRaises(ValueError):
                        prepare.historical_remote_uri_source(self.source)
                    path.unlink()
                    outside.unlink()
                    path.write_bytes(raw)
                    path.chmod(0o644)

    def test_ancestor_redirection_is_refused(self):
        parent = self.source / "src/mcp/fs"
        outside = self.base / "redirected-fs"
        parent.rename(outside)
        parent.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValueError):
            prepare.historical_remote_uri_source(self.source)

    def test_same_length_terminal_uri_mutation_is_refused(self):
        path = self.source / prepare.URI_SOURCE_FILES[0]
        raw = path.read_bytes()
        self.late_mutation(lambda: path.write_bytes(bytes((raw[0] ^ 1,)) + raw[1:]))

    def test_same_length_terminal_relation_mutation_is_refused(self):
        path = self.source / prepare.URI_SOURCE_MAP
        raw = path.read_bytes()
        self.late_mutation(lambda: path.write_bytes(bytes((raw[0] ^ 1,)) + raw[1:]))

    def test_byte_identical_terminal_inode_replacement_is_refused(self):
        path = self.source / prepare.URI_SOURCE_FILES[1]
        replacement = self.base / "replacement"
        replacement.write_bytes(path.read_bytes())
        replacement.chmod(0o644)
        self.late_mutation(lambda: os.replace(replacement, path))

    def test_terminal_physical_parent_entry_change_is_refused(self):
        self.late_mutation(
            lambda: (self.source / "src/mcp/fs/unbound").write_bytes(b"late member"))

    def test_old_reference_restore_and_original_53_path_authority_remain_exact(self):
        prefix = ROOT / "tests/hia_native/historical_public58"
        raw = (prefix / "REFERENCE_PROFILE.json").read_bytes()
        self.assertEqual(prepare.pin(raw), {
            "bytes": 20051,
            "sha256": "aaad4c09937ba2c227a316e32ff0cd2beaa7de4f3c2358bf14c1533668c856ce",
            "git_blob": "0659b11c6760d02bb63208348188d23d891b34c4"})
        reference = json.loads(raw)
        name = prepare.URI_SOURCE_FILES[0]
        self.assertEqual(len(reference["original_runtime_files"]), 53)
        self.assertEqual(len(reference["restore"]), 18)
        self.assertEqual(prepare.pin(self.previous[name]), reference["current_inputs"][name])
        original = (prefix / "reference_source" / name).read_bytes()
        self.assertEqual(prepare.pin(original), reference["restore"][name])
        self.assertEqual(reference["restore"][name], reference["original_runtime_files"][name])
        self.assertEqual(prepare.pin(original)["git_blob"], "b570130be0f545e91160339076388f255bd83abe")


class RemoteUriSourceMapControls(unittest.TestCase):
    def setUp(self):
        fixture_spec = importlib.util.spec_from_file_location(
            "hia_uri_complete_source_fixture", ROOT / ".github/scripts/test_hia_native_prepare.py")
        fixture = importlib.util.module_from_spec(fixture_spec)
        fixture_spec.loader.exec_module(fixture)
        fixture.HistoricalInputControls.setUp(self)
        self.current = {name: (self.source / name).read_bytes()
                        for name in prepare.URI_SOURCE_FILES}
        self.previous, _ = prepare.historical_remote_uri_source(self.source)
        self.output, self.evidence = self.base / "historical", self.base / "evidence"

    def test_current_product_and_historical_copy_have_distinct_whole_uri_pairs(self):
        receipt = prepare.normalize_source(self.source, self.output, self.evidence)
        self.assertEqual(prepare.verify_source_map(self.source, self.output, self.evidence), receipt)
        self.assertEqual({name: (self.source / name).read_bytes() for name in self.current}, self.current)
        self.assertEqual({name: (self.output / name).read_bytes() for name in self.previous}, self.previous)
        uri = receipt["remote_uri_input_relation"]
        self.assertEqual(uri["source_profile"], "current-c2100cf5")
        self.assertFalse(uri["current_product_qualified"])
        self.assertFalse(receipt["native_or_rust_executed"])

    def test_retained_complete_pair_stays_historical_in_source_mapping(self):
        for name, raw in self.previous.items():
            (self.source / name).write_bytes(raw)
        receipt = prepare.normalize_source(self.source, self.output, self.evidence)
        self.assertEqual(prepare.verify_source_map(self.source, self.output, self.evidence), receipt)
        self.assertEqual(receipt["remote_uri_input_relation"]["source_profile"], "retained-9e13ee81")

    def test_changed_uri_receipt_or_historical_input_uri_is_refused(self):
        prepare.normalize_source(self.source, self.output, self.evidence)
        record = self.evidence / "source-map.json"
        original = record.read_bytes()
        receipt = json.loads(original)
        receipt["remote_uri_input_relation"]["current_product_qualified"] = True
        record.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "source-map current identity"):
            prepare.verify_source_map(self.source, self.output, self.evidence)
        record.write_bytes(original)
        target = self.output / prepare.URI_SOURCE_FILES[0]
        target.write_bytes(target.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "complete inventory"):
            prepare.verify_source_map(self.source, self.output, self.evidence)


if __name__ == "__main__":
    unittest.main()
