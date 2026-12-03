# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Physical and complete logical controls for explicit relation pages v2."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_prepare as original
import hia_fusion_relation_pages as pages

INDEX = ".github/scripts/hia_runtime_fusion_source_relation.json"


def fixture():
    files = {}
    for index in range(30):
        name = "src/source_" + format(index, "03d") + ".rs"
        text = "source_" + str(index) + "\n" + ("x" * 40000) + "\n"
        raw = text.encode()
        files[name] = {
            "native": None, "current": dict(original.pin(raw), mode=0o644),
            "selected_by_original_historical_domain": True,
            "native_to_current_edits": [{
                "native_lines": [0, 0], "current_lines": [0, 2],
                "native_text": "", "current_text": text,
            }],
        }
    return {
        "schema": pages.LOGICAL_SCHEMA,
        "current_product_source_commit": "a" * 40,
        "current_product_source_tree": "b" * 40,
        "native_input_commit": "c" * 40,
        "native_input_tree": "d" * 40,
        "historical_admission_only": True,
        "current_product_qualified": False,
        "current_workflow_qualified": False,
        "historical_pass_relabelled": False,
        "production_activated": False,
        "files": files,
    }


class RelationPages(unittest.TestCase):
    def setUp(self):
        self.owned = tempfile.TemporaryDirectory(prefix="hia-relation-pages-control-")
        self.addCleanup(self.owned.cleanup)
        self.root = Path(self.owned.name).resolve()
        self.relation = fixture()
        self.index_raw, self.page_bytes, self.logical = pages.paginate(self.relation)
        self.paths = tuple(self.page_bytes)
        self.index = pages.unique_json(self.index_raw)
        self.publish()

    def write(self, name, raw):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(0o644)

    def publish(self):
        self.write(INDEX, self.index_raw)
        for name, raw in self.page_bytes.items():
            self.write(name, raw)
        self.index_pin = pages.pin(self.index_raw)

    def update_index(self):
        self.index_raw = pages.encoded(self.index)
        self.write(INDEX, self.index_raw)
        self.index_pin = pages.pin(self.index_raw)

    def update_page(self, number, raw):
        name = self.paths[number]
        self.write(name, raw)
        self.index["pages"][number].update(pages.pin(raw))
        self.update_index()

    def read(self, *, regular=None, logical=None, paths=None, index_pin=None):
        return pages.read_relation(self.root, INDEX,
            self.index_pin if index_pin is None else index_pin,
            self.logical if logical is None else logical,
            self.paths if paths is None else paths,
            original.fusion_regular if regular is None else regular)

    def test_larger_than_one_mib_complete_map_roundtrip_keeps_member_bound(self):
        self.assertGreater(self.logical["bytes"], 1 << 20)
        self.assertEqual(len(self.paths), 2)
        self.assertTrue(all(len(raw) <= 1 << 20 for raw in (self.index_raw, *self.page_bytes.values())))
        raw, receipt = self.read()
        self.assertEqual(raw, pages.encoded(self.relation))
        self.assertEqual(pages.unique_json(raw), self.relation)
        self.assertEqual(receipt["ordered_pages"], list(self.paths))
        self.assertTrue(receipt["all_physical_members_fully_read_twice"])
        self.assertFalse(receipt["legacy_single_map_qualified"])
        for name in ("current_product_qualified", "current_workflow_qualified",
                     "historical_pass_relabelled", "production_activated"):
            self.assertIs(receipt[name], False)

    def test_original_source_member_reader_and_full_inverse_consume_reassembled_rows(self):
        raw, _ = self.read()
        for name, row in pages.unique_json(raw)["files"].items():
            current = row["native_to_current_edits"][0]["current_text"].encode()
            self.write(name, current)
            observed, mode = original.fusion_regular(self.root, name)
            self.assertEqual(dict(original.pin(observed), mode=mode), row["current"])
            old = original.fusion_replay(observed, row["native_to_current_edits"], reverse=True)
            self.assertEqual(old, b"")
            self.assertEqual(original.fusion_replay(old, row["native_to_current_edits"], reverse=False), current)

    def test_every_index_and_page_has_two_complete_original_reads(self):
        calls = []
        def read(root, name):
            value = original.fusion_regular(root, name)
            calls.append((name, pages.pin(value[0])))
            return value
        self.read(regular=read)
        self.assertEqual([name for name, _ in calls], [INDEX, *self.paths, INDEX, *self.paths])
        for index, name in enumerate((INDEX, *self.paths)):
            self.assertEqual(calls[index], calls[index + len(self.paths) + 1])

    def test_old_single_map_is_not_mislabeled_v2(self):
        self.write(INDEX, pages.encoded(self.relation))
        with self.assertRaises(ValueError):
            self.read(index_pin=pages.pin(pages.encoded(self.relation)))

    def test_missing_index_is_refused(self):
        (self.root / INDEX).unlink()
        with self.assertRaises(ValueError):
            self.read()

    def test_missing_page_is_refused(self):
        (self.root / self.paths[-1]).unlink()
        with self.assertRaises(ValueError):
            self.read()

    def test_unlisted_extra_page_is_refused(self):
        self.write(pages.PAGE_ROOT + "/9999.json", b"{}\n")
        with self.assertRaises(ValueError):
            self.read()

    def test_unlisted_extra_directory_is_refused(self):
        (self.root / pages.PAGE_ROOT / "extra").mkdir()
        with self.assertRaises(ValueError):
            self.read()

    def test_external_order_cannot_be_reversed(self):
        with self.assertRaises(ValueError):
            self.read(paths=tuple(reversed(self.paths)))

    def test_index_cannot_omit_a_fixed_page(self):
        self.index["pages"].pop()
        self.update_index()
        with self.assertRaises(ValueError):
            self.read()

    def test_index_cannot_repeat_a_page(self):
        self.index["pages"][1] = self.index["pages"][0]
        self.update_index()
        with self.assertRaises(ValueError):
            self.read()

    def test_external_page_path_alias_is_refused(self):
        with self.assertRaises(ValueError):
            self.read(paths=(self.paths[0], self.paths[1].replace("/0001", "/./0001")))

    def test_declared_index_boolean_is_not_integer_zero(self):
        self.index["pages"][0]["index"] = False
        self.update_index()
        with self.assertRaises(ValueError):
            self.read()

    def test_declared_member_mode_must_match_original_integer_mode(self):
        self.index["pages"][0]["mode"] = 0o600
        self.update_index()
        with self.assertRaises(ValueError):
            self.read()

    def test_page_source_mode_is_read_from_actual_inode(self):
        (self.root / self.paths[0]).chmod(0o600)
        with self.assertRaises(ValueError):
            self.read()

    def test_actual_index_mode_is_bound(self):
        (self.root / INDEX).chmod(0o600)
        with self.assertRaises(ValueError):
            self.read()

    def test_complete_page_content_pin_cannot_be_reused_after_change(self):
        self.write(self.paths[0], self.page_bytes[self.paths[0]].replace(b"source_0", b"source_z", 1))
        with self.assertRaises(ValueError):
            self.read()

    def test_new_page_hash_does_not_override_frozen_whole_logical_hash(self):
        value = pages.unique_json(self.page_bytes[self.paths[0]])
        row = value["files"][sorted(value["files"])[0]]
        row["current"]["sha256"] = "0" * 64
        self.update_page(0, pages.encoded(value))
        with self.assertRaises(ValueError):
            self.read()

    def test_frozen_count_is_not_replaced_by_self_reported_smaller_domain(self):
        self.index["logical_relation"]["files"] -= 1
        self.update_index()
        with self.assertRaises(ValueError):
            self.read()

    def test_header_scope_is_covered_by_whole_logical_hash(self):
        self.index["header"]["production_activated"] = True
        self.update_index()
        with self.assertRaises(ValueError):
            self.read()

    def test_header_cannot_smuggle_second_files_table(self):
        self.index["header"]["files"] = {}
        self.update_index()
        with self.assertRaises(ValueError):
            self.read()

    def test_full_page_keys_are_exact(self):
        value = pages.unique_json(self.page_bytes[self.paths[0]])
        value["ignore"] = True
        self.update_page(0, pages.encoded(value))
        with self.assertRaises(ValueError):
            self.read()

    def test_page_ordinal_is_not_self_selected(self):
        value = pages.unique_json(self.page_bytes[self.paths[0]])
        value["index"] = 1
        self.update_page(0, pages.encoded(value))
        with self.assertRaises(ValueError):
            self.read()

    def test_rows_cannot_overlap_even_with_new_page_pin(self):
        value = pages.unique_json(self.page_bytes[self.paths[1]])
        previous = pages.unique_json(self.page_bytes[self.paths[0]])
        name = sorted(previous["files"])[-1]
        value["files"][name] = previous["files"][name]
        self.index["pages"][1].update(files=len(value["files"]), first=sorted(value["files"])[0])
        self.update_page(1, pages.encoded(value))
        with self.assertRaises(ValueError):
            self.read()

    def test_duplicate_json_key_at_any_layer_is_refused(self):
        raw = self.page_bytes[self.paths[0]].replace(b'"files":{', b'"files":{},"files":{', 1)
        self.update_page(0, raw)
        with self.assertRaises(ValueError):
            self.read()

    def test_invalid_utf8_and_nonfinite_json_are_refused(self):
        for raw in (b'\xff', b'{"files":{},"index":0,"schema":NaN}\n'):
            with self.subTest(raw=raw):
                self.update_page(0, raw)
                with self.assertRaises((ValueError, UnicodeError)):
                    self.read()

    def test_noncanonical_page_whitespace_is_not_normalized(self):
        raw = b" " + self.page_bytes[self.paths[0]]
        self.update_page(0, raw)
        with self.assertRaises(ValueError):
            self.read()

    def test_oversized_physical_member_keeps_original_one_mib_refusal(self):
        self.write(self.paths[0], b" " * ((1 << 20) + 1))
        with self.assertRaises(ValueError):
            self.read()

    def test_one_row_larger_than_a_page_is_refused_not_split_or_dropped(self):
        relation = copy.deepcopy(self.relation)
        relation["files"] = {"src/large.rs": {"text": "x" * (1 << 20)}}
        with self.assertRaises(ValueError):
            pages.paginate(relation)

    def test_symlink_hardlink_fifo_and_directory_page_are_refused(self):
        target = self.root / self.paths[0]
        saved = target.read_bytes()
        for kind in ("symlink", "hardlink", "fifo", "directory"):
            with self.subTest(kind=kind):
                target.unlink()
                outside = self.root / ("outside-" + kind)
                outside.write_bytes(saved)
                if kind == "symlink":
                    target.symlink_to(outside)
                elif kind == "hardlink":
                    os.link(outside, target)
                elif kind == "fifo":
                    os.mkfifo(target)
                else:
                    target.mkdir()
                try:
                    with self.assertRaises((ValueError, OSError)):
                        self.read()
                finally:
                    if target.is_dir() and not target.is_symlink():
                        target.rmdir()
                    else:
                        target.unlink()
                    self.write(self.paths[0], saved)

    def test_page_directory_alias_is_refused(self):
        directory = self.root / pages.PAGE_ROOT
        old = directory.with_name(directory.name + ".original")
        directory.rename(old)
        directory.symlink_to(old, target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            self.read()

    def test_change_between_first_and_terminal_page_read_is_refused(self):
        changed = False
        def read(root, name):
            nonlocal changed
            result = original.fusion_regular(root, name)
            if name == self.paths[-1] and not changed:
                changed = True
                self.write(self.paths[0], b"{}\n")
            return result
        with self.assertRaises(ValueError):
            self.read(regular=read)
        self.assertTrue(changed)

    def test_namespace_added_during_read_is_refused_even_if_all_pins_match(self):
        changed = False
        def read(root, name):
            nonlocal changed
            result = original.fusion_regular(root, name)
            if name == self.paths[-1] and not changed:
                changed = True
                self.write(pages.PAGE_ROOT + "/unbound.json", b"{}\n")
            return result
        with self.assertRaises(ValueError):
            self.read(regular=read)
        self.assertTrue(changed)

    def test_identical_page_directory_replacement_is_refused_by_held_identity(self):
        changed = False
        def read(root, name):
            nonlocal changed
            result = original.fusion_regular(root, name)
            if name == self.paths[-1] and not changed:
                changed = True
                directory = self.root / pages.PAGE_ROOT
                old = directory.with_name(directory.name + ".retired")
                directory.rename(old)
                shutil.copytree(old, directory)
            return result
        with self.assertRaises(ValueError):
            self.read(regular=read)
        self.assertTrue(changed)

    def test_index_and_pages_writer_roundtrip_is_deterministic(self):
        first = pages.paginate(self.relation)
        second = pages.paginate(pages.unique_json(pages.encoded(self.relation)))
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main(verbosity=2)
