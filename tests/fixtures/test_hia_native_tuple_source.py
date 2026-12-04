"""Actual complete native-selector pairs and original physical readback controls."""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "hia_native_tuple_prepare", ROOT / ".github/scripts/hia_native_prepare.py")
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)


class NativeTupleSourceControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-native-tuple-source-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "source"
        self.names = tuple(dict.fromkeys((
            prepare.TUPLE_SOURCE_MAP, prepare.LAUNCH_PRODUCT_MAP, prepare.MAIN_PRODUCT_MAP,
            *prepare.MAIN_PRODUCT_FILES, *prepare.LAUNCH_PRODUCT_FILES, prepare.INSTALLED_SELECTOR)))
        for name in self.names:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, path)
            path.chmod(0o644)
        self.mapping = json.loads((self.source / prepare.TUPLE_SOURCE_MAP).read_bytes())
        self.launch = json.loads((self.source / prepare.LAUNCH_PRODUCT_MAP).read_bytes())
        self.main = json.loads((self.source / prepare.MAIN_PRODUCT_MAP).read_bytes())
        for directory, entries in self.launch["directory_entries"].items():
            parent = self.source / directory
            parent.mkdir(parents=True, exist_ok=True)
            for name in entries:
                path = parent / name
                if not path.exists():
                    path.write_bytes(b"")
        self.current = {name: (self.source / name).read_bytes() for name in self.names}
        self.previous, self.receipt = prepare.historical_native_tuple_source(self.source)
        self.assertEqual(self.receipt["source_profile"], "current-4f73b639")
        self.common, self.installed = prepare.TUPLE_SOURCE_FILES
        self.legacy = dict(self.previous)
        row = self.launch["files"][self.common]
        for edit in reversed(row["edits"]):
            self.legacy[self.common] = self.legacy[self.common].replace(
                edit["current"].encode(), edit["historical"].encode())
        self.assertEqual({**prepare.pin(self.legacy[self.common]), "mode": 0o644},
                         row["historical_input"])

    def restore(self):
        for name, raw in self.current.items():
            path = self.source / name
            if path.is_symlink():
                path.unlink()
            path.write_bytes(raw)
            path.chmod(0o644)

    def write_pair(self, pair):
        for name in prepare.TUPLE_SOURCE_FILES:
            (self.source / name).write_bytes(pair[name])

    def predecessor_rust(self, *, retained=False):
        for name, row in self.launch["files"].items():
            if name == self.common:
                continue
            raw = self.current[name]
            for edit in reversed(row["edits"]):
                raw = raw.replace(edit["current"].encode(), edit["historical"].encode())
            (self.source / name).write_bytes(raw)
        if retained:
            for name, row in self.main["files"].items():
                path = self.source / name
                raw = path.read_bytes()
                for edit in reversed(row["edits"]):
                    raw = raw.replace(edit["current"].encode(), edit["historical"].encode())
                path.write_bytes(raw)

    def test_current_pair_has_full_forward_and_inverse_without_a_qualification_claim(self):
        before = {name: (self.source / name).read_bytes() for name in self.names}
        restored, receipt = prepare.historical_native_tuple_source(self.source)
        self.assertEqual(set(restored), set(prepare.TUPLE_SOURCE_FILES))
        self.assertEqual(restored, self.previous)
        for name, raw in restored.items():
            row = self.mapping["files"][name]
            self.assertEqual({**prepare.pin(raw), "mode": 0o644}, row["historical_input"])
            replay = raw
            for edit in row["edits"]:
                replay = replay.replace(edit["historical"].encode(), edit["current"].encode())
            self.assertEqual(replay, self.current[name])
            self.assertEqual({**prepare.pin(replay), "mode": 0o644}, row["current"])
        self.assertEqual(receipt["current_selector_source_commit"],
                         "4f73b6393b2ef9b691883f2b83d7fe01c5e151b9")
        self.assertEqual(receipt["current_frontend"]["commit"],
                         "31d0243bb21602af401ed578d94c701997ed245c")
        self.assertEqual(receipt["current_distribution"], {
            "commit": "67addb8bf0b92e6620da7c7ec7b126ac6464c957",
            "tree": "07bfe4154e66185395dd182f2387c5fce5f21bde",
            "parent": "31d0243bb21602af401ed578d94c701997ed245c"})
        self.assertTrue(receipt["historical_admission_only"])
        for flag in ("current_product_qualified", "current_workflow_qualified",
                     "historical_pass_relabelled", "production_activated"):
            self.assertFalse(receipt[flag])
        self.assertEqual(before, {name: (self.source / name).read_bytes() for name in self.names})

    def test_retained_a911_complete_pair_stays_on_its_original_bytes(self):
        self.write_pair(self.previous)
        restored, receipt = prepare.historical_native_tuple_source(self.source)
        self.assertEqual(restored, self.previous)
        self.assertEqual(receipt["source_profile"], "retained-a911119a")
        _, main = prepare.historical_main_composition(self.source)
        self.assertEqual(main["source_pair"], "current-fb5584f")

    def test_legacy_pair_keeps_both_original_rust_profiles_distinct(self):
        self.write_pair(self.legacy)
        restored, receipt = prepare.historical_native_tuple_source(self.source)
        self.assertEqual(restored, self.legacy)
        self.assertEqual(receipt["source_profile"], "retained-legacy-0a7727ea")
        self.predecessor_rust()
        first, current = prepare.historical_main_composition(self.source)
        self.assertEqual(current["source_pair"], "current-b304384")
        self.predecessor_rust(retained=True)
        second, retained = prepare.historical_main_composition(self.source)
        self.assertEqual(retained["source_pair"], "retained-bb07377")
        self.assertEqual(first, second)

    def test_current_projection_preserves_the_existing_main_output_domain(self):
        before = {name: (self.source / name).read_bytes() for name in self.names}
        restored, receipt = prepare.historical_main_composition(self.source)
        expected = set(prepare.MAIN_PRODUCT_FILES) | set(prepare.LAUNCH_PRODUCT_FILES)
        self.assertEqual(set(restored), expected)
        self.assertEqual(receipt["source_pair"], "current-fb5584f")
        self.assertEqual(receipt["native_tuple_input_relation"]["source_profile"], "current-4f73b639")
        for name, raw in restored.items():
            row = self.main["files"].get(name, self.launch["files"].get(name))
            self.assertEqual({**prepare.pin(raw), "mode": 0o644}, row["historical_input"])
        self.assertEqual(before, {name: (self.source / name).read_bytes() for name in self.names})

    def test_all_three_mixed_selector_pairs_are_refused(self):
        new = {name: self.current[name] for name in prepare.TUPLE_SOURCE_FILES}
        pairs = ((new[self.common], self.previous[self.installed]),
                 (self.previous[self.common], new[self.installed]),
                 (self.legacy[self.common], new[self.installed]))
        for common, installed in pairs:
            self.restore()
            self.write_pair({self.common: common, self.installed: installed})
            with self.subTest(common_sha256=hashlib.sha256(common).hexdigest(),
                              installed_sha256=hashlib.sha256(installed).hexdigest()):
                with self.assertRaisesRegex(ValueError, "native selector pair"):
                    prepare.historical_native_tuple_source(self.source)

    def test_current_pair_cannot_be_joined_to_the_predecessor_rust_group(self):
        self.predecessor_rust()
        with self.assertRaisesRegex(ValueError, "complete frozen relation"):
            prepare.historical_main_composition(self.source)

    def test_each_selector_rejects_same_length_byte_mutation(self):
        for name in prepare.TUPLE_SOURCE_FILES:
            self.restore()
            path = self.source / name
            raw = path.read_bytes()
            offset = raw.index(b'"commit"') + len(b'"commit": "')
            changed = raw[:offset] + (b"0" if raw[offset:offset + 1] != b"0" else b"1") + raw[offset + 1:]
            self.assertEqual(len(raw), len(changed))
            path.write_bytes(changed)
            with self.subTest(path=name):
                with self.assertRaisesRegex(ValueError, "native selector pair"):
                    prepare.historical_native_tuple_source(self.source)

    def test_exact_json_bytes_reject_equivalent_whitespace_and_duplicate_keys(self):
        for name in prepare.TUPLE_SOURCE_FILES:
            self.restore()
            path = self.source / name
            raw = path.read_bytes()
            alternatives = (raw.replace(b"  ", b" ", 1),
                            raw.replace(b'{\n', b'{\n  "target": "linux-x86_64",\n', 1))
            for changed in alternatives:
                path.write_bytes(changed)
                with self.subTest(path=name,bytes=len(changed)):
                    with self.assertRaisesRegex(ValueError, "native selector pair"):
                        prepare.historical_native_tuple_source(self.source)
            self.restore()

    def test_frozen_relation_mutation_is_refused_before_any_inverse(self):
        path = self.source / prepare.TUPLE_SOURCE_MAP
        raw = path.read_bytes()
        path.write_bytes(raw.replace(b"4f73b639", b"0f73b639", 1))
        with self.assertRaisesRegex(ValueError, "complete native-tuple relation changed"):
            prepare.historical_native_tuple_source(self.source)

    def test_frozen_launch_relation_is_not_replaced_by_the_new_relation(self):
        path = self.source / prepare.LAUNCH_PRODUCT_MAP
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "complete frozen launch-observation"):
            prepare.historical_native_tuple_source(self.source)

    def test_each_selector_mode_is_bound(self):
        for name in prepare.TUPLE_SOURCE_FILES:
            self.restore()
            (self.source / name).chmod(0o600)
            with self.subTest(path=name):
                with self.assertRaisesRegex(ValueError, "native selector pair"):
                    prepare.historical_native_tuple_source(self.source)

    def test_relation_mode_is_bound(self):
        (self.source / prepare.TUPLE_SOURCE_MAP).chmod(0o600)
        with self.assertRaisesRegex(ValueError, "complete native-tuple relation"):
            prepare.historical_native_tuple_source(self.source)

    def test_each_selector_hard_link_is_refused(self):
        for number, name in enumerate(prepare.TUPLE_SOURCE_FILES):
            alias = self.base / ("alias-" + str(number))
            os.link(self.source / name, alias)
            try:
                with self.subTest(path=name):
                    with self.assertRaisesRegex(ValueError, "single-link"):
                        prepare.historical_native_tuple_source(self.source)
            finally:
                alias.unlink()

    def test_relation_hard_link_is_refused(self):
        alias = self.base / "relation-alias"
        os.link(self.source / prepare.TUPLE_SOURCE_MAP, alias)
        with self.assertRaisesRegex(ValueError, "single-link"):
            prepare.historical_native_tuple_source(self.source)

    def test_each_selector_symbolic_link_is_refused(self):
        for number, name in enumerate(prepare.TUPLE_SOURCE_FILES):
            self.restore()
            path = self.source / name
            outside = self.base / ("outside-" + str(number))
            outside.write_bytes(path.read_bytes())
            path.unlink()
            path.symlink_to(outside)
            with self.subTest(path=name):
                with self.assertRaisesRegex(ValueError, "missing or redirected"):
                    prepare.historical_native_tuple_source(self.source)
        self.restore()

    def test_redirected_selector_parent_is_refused(self):
        folder = self.source / ".github"
        outside = self.base / "outside-github"
        folder.rename(outside)
        folder.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "missing or redirected"):
            prepare.historical_native_tuple_source(self.source)

    def late_change(self, target, operation, *, main=False):
        original = prepare._native_tuple_projection
        done = False
        def changed(captured):
            nonlocal done
            result = original(captured)
            if not done:
                done = True
                path = self.source / target
                if operation == "bytes":
                    raw = path.read_bytes()
                    path.write_bytes(raw[:-2] + b" \n")
                elif operation == "mode":
                    path.chmod(0o600)
                elif operation == "replace":
                    replacement = path.with_name(path.name + ".replacement")
                    replacement.write_bytes(path.read_bytes())
                    replacement.chmod(0o644)
                    replacement.replace(path)
                elif operation == "parent":
                    folder = self.source / ".github"
                    old = self.base / "old-github"
                    folder.rename(old)
                    shutil.copytree(old, folder)
                else:
                    self.fail("unknown fixture operation")
            return result
        with mock.patch.object(prepare, "_native_tuple_projection", changed):
            with self.assertRaisesRegex(ValueError, "terminal.*readback"):
                (prepare.historical_main_composition if main else
                 prepare.historical_native_tuple_source)(self.source)
        self.assertTrue(done)

    def test_both_selector_terminal_reads_reject_same_length_mutation(self):
        for name in prepare.TUPLE_SOURCE_FILES:
            self.restore()
            with self.subTest(path=name):
                self.late_change(name, "bytes")

    def test_relation_terminal_read_rejects_same_length_mutation(self):
        self.late_change(prepare.TUPLE_SOURCE_MAP, "bytes")

    def test_selector_terminal_read_rejects_mode_change(self):
        self.late_change(self.installed, "mode")

    def test_selector_terminal_read_rejects_identical_byte_inode_replacement(self):
        self.late_change(self.installed, "replace")

    def test_relation_terminal_read_rejects_identical_byte_inode_replacement(self):
        self.late_change(prepare.TUPLE_SOURCE_MAP, "replace")

    def test_selector_terminal_read_rejects_identical_parent_replacement(self):
        self.late_change(self.installed, "parent")

    def test_main_terminal_read_checks_actual_installed_selector_not_normalized_copy(self):
        self.late_change(self.installed, "bytes", main=True)

    def test_main_terminal_read_checks_actual_relation_not_normalized_copy(self):
        self.late_change(prepare.TUPLE_SOURCE_MAP, "replace", main=True)


if __name__ == "__main__":
    unittest.main()
