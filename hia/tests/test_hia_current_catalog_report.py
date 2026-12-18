# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Whole-report serialization controls; all native producer data is synthetic."""
import ast
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]
import public_current_full_catalog_g3 as catalog
import public_current_member_compiler as current
import test_hia_current_full_catalog_g3 as original_controls


class CatalogReportControls(unittest.TestCase):
    def report(self):
        return {"patches": [(2, 857 + index * 5, index) for index in range(5)],
                "nested": {"unknown_to_reader": [None, False, "\u03bb", {"elapsed": 0.125}]},
                "status": "PASS", "public_dispatch_qualified": False}

    def fixture(self):
        original = original_controls.CurrentCatalogControls()
        self.addCleanup(original.doCleanups)
        fixture = original.fixture()
        fixture.built["patches"] = [tuple(row) for row in fixture.built["patches"]]
        fixture.put(fixture.output / "BUILD.json", current.encode(fixture.built))
        return original, fixture

    def test_complete_original_encoder_matches_without_changing_memory_result(self):
        source = (ROOT / catalog.ORIGINAL).read_bytes()
        nodes = [node for node in ast.parse(source).body
                 if isinstance(node, ast.FunctionDef) and node.name == "encoded"]
        self.assertEqual(len(nodes), 1)
        namespace = {"json": json}
        exec(compile(ast.Module(body=nodes, type_ignores=[]), "original-catalog-encoder", "exec"), namespace)
        built = self.report()
        before = copy.deepcopy(built)
        raw = namespace["encoded"](built)
        document = catalog.read_build_document(raw, built)
        self.assertEqual(raw, current.encode(built))
        self.assertEqual(document, json.loads(raw))
        self.assertEqual(built, before)
        self.assertTrue(all(type(row) is tuple for row in built["patches"]))
        self.assertTrue(all(type(row) is list for row in document["patches"]))
        self.assertEqual(document["nested"], built["nested"])

    def test_five_actual_constructor_tuple_shapes_pass_complete_producer_readback(self):
        original, fixture = self.fixture()
        self.assertEqual(len(fixture.built["patches"]), 5)
        self.assertTrue(all(type(row) is tuple for row in fixture.built["patches"]))
        with mock.patch("subprocess.Popen", side_effect=AssertionError("source control entered a target")):
            held = original.admit(fixture)
            record = held.recheck()
        self.assertEqual(set(record["members"]), catalog.NAMES)
        self.assertEqual(record["complete_declaration_input_count"], 136)
        self.assertFalse(record["public_behavior_qualified"])

    def test_omitted_or_extra_unrecognized_report_fields_are_refused(self):
        built = self.report()
        for change in ("missing", "extra", "nested"):
            with self.subTest(change=change):
                document = json.loads(current.encode(built))
                if change == "missing":
                    del document["nested"]
                elif change == "extra":
                    document["additional"] = 0
                else:
                    document["nested"]["unknown_to_reader"].append(0)
                with self.assertRaisesRegex(ValueError, "serialization differs"):
                    catalog.read_build_document(current.encode(document), built)

    def test_each_patch_position_and_array_length_are_bound(self):
        built = self.report()
        for index in range(5):
            for position in range(3):
                with self.subTest(index=index, position=position):
                    document = json.loads(current.encode(built))
                    document["patches"][index][position] += 1
                    with self.assertRaisesRegex(ValueError, "serialization differs"):
                        catalog.read_build_document(current.encode(document), built)
        document = json.loads(current.encode(built))
        document["patches"].pop()
        with self.assertRaisesRegex(ValueError, "serialization differs"):
            catalog.read_build_document(current.encode(document), built)

    def test_json_boolean_integer_and_float_values_are_distinct(self):
        for replacement in (True, 1.0):
            with self.subTest(replacement=type(replacement).__name__):
                built = {"value": 1}
                self.assertEqual(built, {"value": replacement})
                with self.assertRaisesRegex(ValueError, "serialization differs"):
                    catalog.read_build_document(current.encode({"value": replacement}), built)

    def test_independent_memory_result_is_not_replaced_by_saved_report(self):
        built = self.report()
        raw = current.encode(built)
        built["nested"]["unknown_to_reader"][3]["elapsed"] = 0.25
        with self.assertRaisesRegex(ValueError, "serialization differs"):
            catalog.read_build_document(raw, built)

    def test_non_string_nested_object_keys_are_not_silently_converted(self):
        for key in (1, None, False):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "JSON object key"):
                catalog.read_build_document(b"{}", {"nested": ({key: "value"},)})

    def test_nonfinite_floats_are_refused_in_memory_and_saved_json(self):
        for value in (float("nan"), float("inf"), -float("inf")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                built = {"nested": [value]}
                raw = (json.dumps(built, sort_keys=True, indent=2) + "\n").encode()
                catalog.read_build_document(raw, built)
        with self.assertRaisesRegex(ValueError, "serialization differs"):
            catalog.read_build_document(b'{"value": NaN}', {"value": 0})

    def test_non_json_objects_and_container_subclasses_are_refused(self):
        class SpecialList(list):
            pass
        class SpecialString(str):
            pass
        for value in (b"raw", {1, 2}, Path("source"), SpecialList([1]), SpecialString("x")):
            with self.subTest(kind=type(value).__name__), self.assertRaisesRegex(ValueError, "JSON value"):
                catalog.read_build_document(b"{}", {"value": value})

    def test_duplicate_saved_fields_are_refused(self):
        with self.assertRaisesRegex(ValueError, "serialization differs"):
            catalog.read_build_document(b'{"value": 1, "value": 1}\n', {"value": 1})

    def test_saved_bytes_use_the_original_complete_canonical_encoding(self):
        built = self.report()
        raw = current.encode(built)
        for changed in (raw.rstrip(), json.dumps(built).encode(), b" " + raw):
            with self.subTest(length=len(changed)), self.assertRaisesRegex(ValueError, "serialization differs"):
                catalog.read_build_document(changed, built)

    def test_cycles_are_refused_without_an_unbounded_type_walk(self):
        built = {"cycle": []}
        built["cycle"].append(built)
        with self.assertRaisesRegex(ValueError, "Circular reference"):
            catalog.read_build_document(b"{}", built)

    def test_complete_admission_retains_tuple_report_until_final_recheck(self):
        original, fixture = self.fixture()
        held = original.admit(fixture)
        document = json.loads(held.build_raw)
        document["patches"][0][1] += 1
        fixture.put(fixture.output / "BUILD.json", current.encode(document))
        with self.assertRaises(ValueError):
            held.recheck()

    def test_saved_bytes_and_constructor_root_types_are_explicit(self):
        for raw, built in (("{}", {}), (bytearray(b"{}"), {}), (b"[]", []), (b"null", None)):
            with self.subTest(raw=type(raw).__name__, built=type(built).__name__):
                with self.assertRaisesRegex(ValueError, "constructor result or saved bytes"):
                    catalog.read_build_document(raw, built)


if __name__ == "__main__":
    unittest.main()
