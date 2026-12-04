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
            prepare.TUPLE_SUCCESSOR_MAP, prepare.TUPLE_SOURCE_MAP,
            prepare.LAUNCH_PRODUCT_MAP, prepare.MAIN_PRODUCT_MAP,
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
        # Retain these 24 original controls on their complete 7ae/4f73 pair.
        successor = json.loads((self.source / prepare.TUPLE_SUCCESSOR_MAP).read_bytes())
        for name, row in successor["files"].items():
            raw = (self.source / name).read_bytes()
            for edit in reversed(row["edits"]):
                self.assertEqual(raw.count(edit["current"].encode()), edit["count"])
                raw = raw.replace(edit["current"].encode(), edit["historical"].encode())
            self.assertEqual({**prepare.pin(raw), "mode": 0o644}, row["historical_input"])
            (self.source / name).write_bytes(raw)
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


class NativeTupleSuccessorSourceControls(unittest.TestCase):
    """Actual 5037664f pair, with the original three pairs retained separately."""

    restore = NativeTupleSourceControls.restore
    write_pair = NativeTupleSourceControls.write_pair
    late_change = NativeTupleSourceControls.late_change

    def setUp(self):
        NativeTupleSourceControls.setUp(self)
        self.predecessor = {name: self.current[name] for name in prepare.TUPLE_SOURCE_FILES}
        self.successor = json.loads((self.source / prepare.TUPLE_SUCCESSOR_MAP).read_bytes())
        self.current.update({name: (ROOT / name).read_bytes() for name in prepare.TUPLE_SOURCE_FILES})
        self.restore()
        self.current_pair = {name: self.current[name] for name in prepare.TUPLE_SOURCE_FILES}

    def forged_relation(self, relation):
        raw = (json.dumps(relation, indent=2) + "\n").encode()
        (self.source / prepare.TUPLE_SUCCESSOR_MAP).write_bytes(raw)
        return mock.patch.object(prepare, "TUPLE_SUCCESSOR_MAP_PIN",
                                 {**prepare.pin(raw), "mode": 0o644})

    def test_actual_pair_has_both_complete_inverses_and_physical_current_receipt(self):
        before = {name: (self.source / name).read_bytes() for name in self.names}
        restored, receipt = prepare.historical_native_tuple_source(self.source)
        self.assertEqual(restored, self.previous)
        self.assertEqual(receipt["source_profile"], "current-5037664f")
        self.assertEqual(receipt["current_selector_source_commit"],
                         "5037664f8105d49a1eaca13dac777ec1dde1b618")
        self.assertEqual(receipt["current_selector_source_tree"],
                         "b862426e763fc130142cf4be7e191ab69b7c055f")
        self.assertEqual(receipt["current_frontend"]["commit"],
                         "8b284fb584bf9c414b509a1511430e924aed9137")
        self.assertEqual(receipt["current_distribution"], {
            "commit": "8b488d3330972ddd950abfa4eea0c8e38b08bbcd",
            "tree": "9f44835204d76c9463c6989204c29cad3c7089c0",
            "parent": "8b284fb584bf9c414b509a1511430e924aed9137"})
        for name in prepare.TUPLE_SOURCE_FILES:
            old = self.predecessor[name]
            for edit in self.successor["files"][name]["edits"]:
                old = old.replace(edit["historical"].encode(), edit["current"].encode())
            self.assertEqual(old, self.current_pair[name])
            self.assertEqual(receipt["current_files"][name],
                             {**prepare.pin(old), "mode": 0o644})
            self.assertEqual(receipt["predecessor_input_files"][name],
                             self.mapping["files"][name]["current"])
        projected = receipt["retained_v1_projection"]
        self.assertEqual(projected["input_kind"], "projected_retained_bytes_not_physical_files")
        self.assertEqual(projected["projection_source_commit"],
                         "7ae9cb7ff5e653318040bdfb627b1533877fd775")
        self.assertNotIn("physical_input_custody", projected)
        self.assertNotIn("current_files", projected)
        self.assertEqual(projected["projected_input_files"], receipt["predecessor_input_files"])
        self.assertEqual(set(receipt["physical_input_custody"]), {
            prepare.TUPLE_SUCCESSOR_MAP, prepare.TUPLE_SOURCE_MAP,
            prepare.LAUNCH_PRODUCT_MAP, *prepare.TUPLE_SOURCE_FILES})
        for record in (receipt, projected):
            self.assertTrue(record["historical_admission_only"])
            for flag in ("current_product_qualified", "current_workflow_qualified",
                         "historical_pass_relabelled", "production_activated"):
                self.assertFalse(record[flag])
        self.assertEqual(before, {name: (self.source / name).read_bytes() for name in self.names})

    def test_original_three_pairs_keep_their_original_profiles_and_custody(self):
        for pair, expected in ((self.predecessor, "current-4f73b639"),
                               (self.previous, "retained-a911119a"),
                               (self.legacy, "retained-legacy-0a7727ea")):
            self.restore()
            self.write_pair(pair)
            with self.subTest(profile=expected):
                _, receipt = prepare.historical_native_tuple_source(self.source)
                self.assertEqual(receipt["source_profile"], expected)
                self.assertFalse(receipt["successor_projection_applied"])
                self.assertIn(prepare.TUPLE_SUCCESSOR_MAP, receipt["physical_input_custody"])
                self.assertEqual(receipt["current_files"], {
                    name: {**prepare.pin(pair[name]), "mode": 0o644} for name in prepare.TUPLE_SOURCE_FILES})

    def test_all_distinct_new_old_mixed_pairs_are_refused(self):
        pairs = set()
        for old in (self.predecessor, self.previous, self.legacy):
            pairs.add((self.current_pair[self.common], old[self.installed]))
            pairs.add((old[self.common], self.current_pair[self.installed]))
        self.assertEqual(len(pairs), 5)
        for common, installed in sorted(pairs):
            self.restore()
            self.write_pair({self.common: common, self.installed: installed})
            with self.subTest(common=prepare.pin(common), installed=prepare.pin(installed)):
                with self.assertRaisesRegex(ValueError, "native selector pair"):
                    prepare.historical_native_tuple_source(self.source)

    def test_same_length_selector_mutations_and_modes_are_refused(self):
        for name in prepare.TUPLE_SOURCE_FILES:
            self.restore()
            path = self.source / name
            raw = path.read_bytes()
            at = raw.index(b'"commit": "') + len(b'"commit": "')
            path.write_bytes(raw[:at] + (b"0" if raw[at:at+1] != b"0" else b"1") + raw[at+1:])
            with self.subTest(path=name, mutation="bytes"):
                with self.assertRaisesRegex(ValueError, "native selector pair"):
                    prepare.historical_native_tuple_source(self.source)
            self.restore()
            path.chmod(0o600)
            with self.subTest(path=name, mutation="mode"):
                with self.assertRaisesRegex(ValueError, "native selector pair"):
                    prepare.historical_native_tuple_source(self.source)

    def test_successor_relation_whole_bytes_and_mode_are_bound(self):
        path = self.source / prepare.TUPLE_SUCCESSOR_MAP
        for operation in ("bytes", "mode"):
            self.restore()
            if operation == "bytes":
                raw = path.read_bytes()
                path.write_bytes(raw[:-2] + b" \n")
            else:
                path.chmod(0o600)
            with self.subTest(operation=operation):
                with self.assertRaisesRegex(ValueError, "complete native-tuple successor relation"):
                    prepare.historical_native_tuple_source(self.source)

    def test_successor_relation_hard_link_and_symbolic_link_are_refused(self):
        path = self.source / prepare.TUPLE_SUCCESSOR_MAP
        alias = self.base / "successor-map-alias"
        os.link(path, alias)
        try:
            with self.assertRaisesRegex(ValueError, "single-link"):
                prepare.historical_native_tuple_source(self.source)
        finally:
            alias.unlink()
        outside = self.base / "outside-successor-map"
        outside.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "missing or redirected"):
            prepare.historical_native_tuple_source(self.source)

    def test_successor_relation_parent_redirect_is_refused(self):
        folder = self.source / "tests/fixtures"
        outside = self.base / "outside-fixtures"
        folder.rename(outside)
        folder.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "missing or redirected"):
            prepare.historical_native_tuple_source(self.source)

    def test_successor_map_owner_is_checked_before_projection(self):
        original = prepare._main_source_content
        def other_owner(source, name):
            raw, identity, physical = original(source, name)
            if name == prepare.TUPLE_SUCCESSOR_MAP:
                physical = dict(physical)
                fields = list(physical["file"])
                fields[3] = os.geteuid() + 1
                physical["file"] = tuple(fields)
            return raw, identity, physical
        with mock.patch.object(prepare, "_main_source_content", side_effect=other_owner):
            with self.assertRaisesRegex(ValueError, "owned single-link"):
                prepare.historical_native_tuple_source(self.source)

    def test_relation_source_tree_parent_catalog_and_scope_remain_explicit(self):
        paths = (("current_selector_source_commit",), ("current_selector_source_tree",),
                 ("historical_selector_source_commit",), ("historical_selector_source_tree",),
                 ("historical_selector_origin_commit",), ("historical_selector_origin_tree",),
                 ("current_frontend", "commit"), ("current_frontend", "tree"),
                 ("current_distribution", "commit"), ("current_distribution", "tree"),
                 ("current_distribution", "parent"), ("historical_frontend", "commit"),
                 ("catalog_sha256",), ("frozen_predecessor_relation", "sha256"),
                 ("current_product_qualified",), ("historical_admission_only",))
        for path in paths:
            self.restore()
            relation = json.loads(json.dumps(self.successor))
            parent = relation
            for key in path[:-1]:
                parent = parent[key]
            value = parent[path[-1]]
            parent[path[-1]] = not value if isinstance(value, bool) else ("0" if value[0] != "0" else "1") + value[1:]
            with self.subTest(path=path), self.forged_relation(relation):
                with self.assertRaisesRegex(ValueError, "successor relation scope"):
                    prepare.historical_native_tuple_source(self.source)

    def test_successor_preimage_cannot_replace_the_frozen_v1_pair(self):
        relation = json.loads(json.dumps(self.successor))
        relation["files"][self.common]["historical_input"] = self.mapping["files"][self.common]["historical_input"]
        with self.forged_relation(relation):
            with self.assertRaisesRegex(ValueError, "preimage does not meet the unchanged v1 relation"):
                prepare.historical_native_tuple_source(self.source)

    def test_selector_metadata_is_validated_even_with_a_forged_current_file_pin(self):
        fields = ((self.common, ("current", "hepta_source", "commit")),
                  (self.common, ("current", "hepta_source", "tree")),
                  (self.common, ("current", "hepta_source", "catalog_sha256")),
                  (self.common, ("current", "bootstrap_distribution", "parent")),
                  (self.installed, ("hepta", "commit")),
                  (self.installed, ("hepta", "tree")),
                  (self.installed, ("hepta", "catalog_sha256")))
        for name, keys in fields:
            self.restore()
            parsed = json.loads(self.current_pair[name])
            parent = parsed
            for key in keys[:-1]:
                parent = parent[key]
            value = parent[keys[-1]]
            parent[keys[-1]] = ("0" if value[0] != "0" else "1") + value[1:]
            raw = (json.dumps(parsed, indent=2) + "\n").encode()
            (self.source / name).write_bytes(raw)
            relation = json.loads(json.dumps(self.successor))
            relation["files"][name]["current"] = {**prepare.pin(raw), "mode": 0o644}
            with self.subTest(path=name, field=keys), self.forged_relation(relation):
                with self.assertRaisesRegex(ValueError, "selector source, distribution, parent or catalog differs"):
                    prepare.historical_native_tuple_source(self.source)

    def test_unrelated_selector_bytes_still_need_the_complete_historical_preimage(self):
        parsed = json.loads(self.current_pair[self.common])
        parsed["historical_references"][0]["hepta_source_commit"] = "0" * 40
        raw = (json.dumps(parsed, indent=2) + "\n").encode()
        (self.source / self.common).write_bytes(raw)
        relation = json.loads(json.dumps(self.successor))
        relation["files"][self.common]["current"] = {**prepare.pin(raw), "mode": 0o644}
        with self.forged_relation(relation):
            with self.assertRaisesRegex(ValueError, "successor complete historical preimage"):
                prepare.historical_native_tuple_source(self.source)

    def test_inverse_counts_and_complete_old_bytes_are_not_relaxed(self):
        for count in (0, -1, True, 3):
            self.restore()
            relation = json.loads(json.dumps(self.successor))
            relation["files"][self.common]["edits"][0]["count"] = count
            with self.subTest(count=count), self.forged_relation(relation):
                with self.assertRaisesRegex(ValueError, "successor complete inverse occurrence"):
                    prepare.historical_native_tuple_source(self.source)
        self.restore()
        relation = json.loads(json.dumps(self.successor))
        relation["files"][self.common]["edits"].pop()
        with self.forged_relation(relation):
            with self.assertRaisesRegex(ValueError, "successor complete historical preimage"):
                prepare.historical_native_tuple_source(self.source)

    def test_successor_relation_terminal_reads_cover_both_public_source_paths(self):
        for main in (False, True):
            for operation in ("bytes", "mode", "replace"):
                self.restore()
                with self.subTest(main=main, operation=operation):
                    self.late_change(prepare.TUPLE_SUCCESSOR_MAP, operation, main=main)

    def test_actual_new_selector_terminal_reads_keep_physical_custody(self):
        for name in prepare.TUPLE_SOURCE_FILES:
            for main in (False, True):
                self.restore()
                with self.subTest(path=name, main=main):
                    self.late_change(name, "replace", main=main)


class NativeTupleSuccessorWholeMapControls(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "hia_tuple_successor_complete_source_fixture", ROOT / ".github/scripts/test_hia_native_prepare.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.LaunchObservationInputControls.setUp(self)
        for name in prepare.TUPLE_SOURCE_FILES:
            (self.source / name).write_bytes((ROOT / name).read_bytes())
        self.output = self.base / "successor-mapped"
        self.evidence = self.base / "successor-evidence"

    restore_current = NativeTupleSourceControls.restore

    def test_whole_map_preserves_actual_current_pair_and_original_output_domain(self):
        before = prepare.snapshot(self.source)
        receipt = prepare.normalize_source(self.source, self.output, self.evidence)
        self.assertEqual(prepare.verify_source_map(self.source, self.output, self.evidence), receipt)
        self.assertEqual(prepare.snapshot(self.source), before)
        current = receipt["native_tuple_input_relation"]
        self.assertEqual(current["source_profile"], "current-5037664f")
        for name in prepare.TUPLE_SOURCE_FILES:
            self.assertEqual(current["current_files"][name], before[name])
        self.assertEqual(current, receipt["main_composition_input_relation"]["native_tuple_input_relation"])
        old = json.loads((ROOT / prepare.TUPLE_SOURCE_MAP).read_bytes())
        launch = json.loads((ROOT / prepare.LAUNCH_PRODUCT_MAP).read_bytes())
        expected = {
            prepare.TUPLE_SOURCE_FILES[0]: launch["files"][prepare.TUPLE_SOURCE_FILES[0]]["historical_input"],
            prepare.INSTALLED_SELECTOR: old["files"][prepare.INSTALLED_SELECTOR]["historical_input"],
        }
        for name, identity in expected.items():
            self.assertEqual({**prepare.pin((self.output / name).read_bytes()), "mode": 0o644}, identity)
        self.assertEqual((self.output / prepare.TUPLE_SUCCESSOR_MAP).read_bytes(),
                         (self.source / prepare.TUPLE_SUCCESSOR_MAP).read_bytes())
        self.assertFalse(receipt["current_workflow_qualified"])
        self.assertFalse(receipt["native_or_rust_executed"])

    def late_after_uri(self, operation):
        prepare.normalize_source(self.source, self.output, self.evidence)
        original = prepare.historical_remote_uri_source
        calls = 0
        def mutate(source):
            nonlocal calls
            result = original(source)
            calls += 1
            if calls == 2:
                path = self.source / prepare.TUPLE_SUCCESSOR_MAP
                raw = path.read_bytes()
                if operation == "bytes":
                    path.write_bytes(raw[:-2] + b" \n")
                else:
                    replacement = path.with_name(path.name + ".replacement")
                    replacement.write_bytes(raw)
                    replacement.chmod(0o644)
                    replacement.replace(path)
            return result
        with mock.patch.object(prepare, "historical_remote_uri_source", side_effect=mutate):
            with self.assertRaisesRegex(ValueError, "native-tuple successor relation|native selector input changed at terminal"):
                prepare.verify_source_map(self.source, self.output, self.evidence)
        self.assertEqual(calls, 2)

    def test_final_source_map_read_rejects_late_same_length_relation_change(self):
        self.late_after_uri("bytes")

    def test_final_source_map_read_rejects_late_identical_inode_replacement(self):
        self.late_after_uri("replace")

    def test_source_map_refuses_projected_hashes_claimed_as_physical_current(self):
        receipt = prepare.normalize_source(self.source, self.output, self.evidence)
        native = receipt["native_tuple_input_relation"]
        native["current_files"] = native["predecessor_input_files"]
        (self.evidence / "source-map.json").write_text(json.dumps(receipt) + "\n")
        with self.assertRaisesRegex(ValueError, "source-map current identity changed"):
            prepare.verify_source_map(self.source, self.output, self.evidence)


if __name__ == "__main__":
    unittest.main()
