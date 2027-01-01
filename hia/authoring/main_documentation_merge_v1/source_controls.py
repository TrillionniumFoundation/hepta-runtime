#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Logical documentation authority and exact source-inverse controls.

These controls execute the precise production helper with byte fixtures.
The original registry's full physical 18 + predecessor 16 controls remain
separate and must also execute on the complete reviewed source tree.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import types
import unittest

ROOT = Path(__file__).resolve().parents[2]
AUTHOR = "authoring/current_registry_source_v2/integrate_source.py"
CONTROLS = "authoring/current_registry_source_v2/source_controls.py"
DOMAIN = "authoring/main_documentation_merge_v1/"
RETAINED = "authoring/current_registry_source_v2/retained/native/README.md"
ORIGINAL_AUTHOR_SHA = "3d03b77d945bb423904fd913451d47d17c323189ca22a6c7c72540be765fbffd"
ORIGINAL_CONTROLS_SHA = "6697bd973a418ad704ef4ad4ec05cd8aa9bb77089aeed8476b07fda0afa3b1d0"

def selected_namespace(source, names, constants=()):
    tree = ast.parse(source)
    chosen = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            chosen.append(node)
        if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id in constants
                for target in node.targets):
            chosen.append(node)
    functions = {node.name for node in chosen if isinstance(node, ast.FunctionDef)}
    if functions != set(names):
        raise AssertionError("complete selected production functions required")
    namespace = {"ast": ast, "hashlib": hashlib}
    exec(compile(ast.Module(body=chosen, type_ignores=[]), "<exact-selected-source>", "exec"), namespace)
    return namespace

class ByteCapture:
    def __init__(self, rows):
        self.rows = rows
        self.taken = []

    def take(self, name):
        self.taken.append(name)
        return self.rows[name]

class MainDocumentationControls(unittest.TestCase):
    def setUp(self):
        self.author = (ROOT / AUTHOR).read_text()
        self.controls = (ROOT / CONTROLS).read_text()
        self.ns = selected_namespace(self.author,
            {"require", "pin", "replace", "documentation_publication"},
            {"MAIN_DOCUMENTATION_PUBLICATION"})
        self.inverse = selected_namespace(self.controls,
            {"inverse_main_documentation_author"})["inverse_main_documentation_author"]
        self.rows = {DOMAIN + name: (ROOT / DOMAIN / name).read_bytes()
                     for name in ("PUBLICATION.json", "base-native-README.md", "main-native-README.md")}
        self.old = (ROOT / RETAINED).read_bytes()
        self.reviewed_inputs = (ROOT / "authoring/current_registry_source_v2/INPUTS.json").read_bytes()
        self.api = types.SimpleNamespace(decode=json.loads)

    def invoke(self):
        capture = ByteCapture(self.rows)
        result = self.ns["documentation_publication"](self.api, capture, self.old)
        return result, capture

    @staticmethod
    def parts(raw):
        begin = b"<!-- BEGIN CURRENT HIA SOURCE REGISTRATION -->"
        end = b"<!-- END CURRENT HIA SOURCE REGISTRATION -->"
        assert raw.count(begin) == raw.count(end) == 1
        start, stop = raw.index(begin), raw.index(end) + len(end)
        return raw[:start], raw[start:stop], raw[stop:]

    def test_complete_three_input_authority_and_declared_main_bytes(self):
        result, capture = self.invoke()
        self.assertEqual(capture.taken, [
            DOMAIN + "PUBLICATION.json", DOMAIN + "base-native-README.md",
            DOMAIN + "main-native-README.md"])
        old_parts, result_parts = self.parts(self.old), self.parts(result)
        main_parts = self.parts(self.rows[DOMAIN + "main-native-README.md"])
        self.assertEqual(result_parts[1], old_parts[1])
        self.assertEqual((result_parts[0], result_parts[2]), (main_parts[0], main_parts[2]))
        self.assertIs(type(result), bytes)

    def test_both_complete_readme_inverses_restore_every_original_byte(self):
        document = json.loads(self.rows[DOMAIN + "PUBLICATION.json"])
        self.assertEqual(len(document["changes"]), 3)
        self.assertIs(document["qualification_transferred"], False)
        for original in (self.rows[DOMAIN + "base-native-README.md"], self.old):
            result, proof = self.ns["replace"](original, document["changes"])
            self.assertIs(proof["whole_original_source_inverse_exact"], True)
            restored = result.decode()
            for before, after in reversed(document["changes"]):
                self.assertEqual(restored.count(after), 1)
                restored = restored.replace(after, before, 1)
            self.assertEqual(restored.encode(), original)

    def test_exact_author_source_inverse_keeps_all_original_bytes(self):
        restored = self.inverse(self.author, self, self.reviewed_inputs)
        self.assertEqual(len(restored.encode()), 49327)
        self.assertEqual(hashlib.sha256(restored.encode()).hexdigest(), ORIGINAL_AUTHOR_SHA)

    def test_exact_original_control_file_survives_new_inverse_and_call(self):
        node, = [node for node in ast.parse(self.controls).body
                 if isinstance(node, ast.FunctionDef)
                 and node.name == "inverse_main_documentation_author"]
        addition = ast.get_source_segment(self.controls, node) + "\n\n"
        call = "        current = inverse_main_documentation_author(current, self, (self.source / self.author.INPUTS).read_bytes())\n"
        self.assertEqual(self.controls.count(addition), 1)
        self.assertEqual(self.controls.count(call), 1)
        restored = self.controls.replace(addition, "", 1).replace(call, "", 1).encode()
        self.assertEqual(len(restored), 41471)
        self.assertEqual(hashlib.sha256(restored).hexdigest(), ORIGINAL_CONTROLS_SHA)

    def test_each_complete_document_input_refuses_a_last_byte_change(self):
        for name in tuple(self.rows):
            original = self.rows[name]
            with self.subTest(path=name):
                self.rows[name] = original + b"\n"
                with self.assertRaises(ValueError):
                    self.invoke()
                self.rows[name] = original

    def test_retained_predecessor_readme_cannot_be_rebound(self):
        self.old += b"\n"
        with self.assertRaises(ValueError):
            self.invoke()

    def test_equivalent_manifest_serialization_is_not_original_publication(self):
        name = DOMAIN + "PUBLICATION.json"
        self.rows[name] = json.dumps(json.loads(self.rows[name]), sort_keys=False).encode()
        with self.assertRaises(ValueError):
            self.invoke()

    def test_omitted_duplicate_or_extra_edits_cannot_self_sign_authority(self):
        name = DOMAIN + "PUBLICATION.json"
        original = self.rows[name]
        for change in ("omitted", "duplicate", "extra-member"):
            document = json.loads(original)
            if change == "omitted":
                document["changes"].pop()
            elif change == "duplicate":
                document["changes"].append(document["changes"][0])
            else:
                document["unreviewed"] = True
            self.rows[name] = json.dumps(document).encode()
            self.ns["MAIN_DOCUMENTATION_PUBLICATION"] = (
                name, self.ns["pin"](self.rows[name]))
            with self.subTest(mutation=change), self.assertRaises(ValueError):
                self.invoke()

    def test_changed_source_identity_in_a_self_signed_manifest_is_refused(self):
        name = DOMAIN + "PUBLICATION.json"
        document = json.loads(self.rows[name])
        document["main"]["source"]["commit"] = "0" * 40
        self.rows[name] = json.dumps(document).encode()
        self.ns["MAIN_DOCUMENTATION_PUBLICATION"] = (name, self.ns["pin"](self.rows[name]))
        with self.assertRaises(ValueError):
            self.invoke()

    def test_equal_mutable_document_bytes_are_refused(self):
        for name in tuple(self.rows):
            original = self.rows[name]
            self.rows[name] = bytearray(original)
            with self.subTest(path=name), self.assertRaises(ValueError):
                self.invoke()
            self.rows[name] = original

    def test_new_helper_body_cannot_drop_a_refusal(self):
        changed = self.author.replace(
            "fixed main documentation declaration differs",
            "changed main documentation declaration", 1)
        self.assertNotEqual(changed, self.author)
        with self.assertRaises(AssertionError):
            self.inverse(changed, self, self.reviewed_inputs)

    def test_duplicate_authority_declaration_is_refused(self):
        declaration, = [node for node in ast.parse(self.author).body
                         if isinstance(node, ast.Assign)
                         and any(isinstance(target, ast.Name)
                                 and target.id == "MAIN_DOCUMENTATION_PUBLICATION"
                                 for target in node.targets)]
        changed = self.author + "\n" + ast.get_source_segment(self.author, declaration) + "\n"
        with self.assertRaises(AssertionError):
            self.inverse(changed, self, self.reviewed_inputs)

    def test_omitted_new_author_call_is_refused(self):
        changed = self.author.replace(
            "    documentation = documentation_publication(api, capture, old[README]).decode()\n",
            "    documentation = old[README].decode()\n", 1)
        self.assertNotEqual(changed, self.author)
        with self.assertRaises(AssertionError):
            self.inverse(changed, self, self.reviewed_inputs)

    def test_unreviewed_original_function_change_is_not_erased(self):
        changed = self.author.replace("def pin(raw):\n", "def pin(raw):\n    pass\n", 1)
        self.assertNotEqual(changed, self.author)
        with self.assertRaises(AssertionError):
            self.inverse(changed, self, self.reviewed_inputs)

    def test_extra_top_level_function_is_not_filtered_from_original_inverse(self):
        changed = self.author + "\ndef unreviewed_extra_function():\n    return True\n"
        with self.assertRaises(AssertionError):
            self.inverse(changed, self, self.reviewed_inputs)

    def test_main_commit_did_not_rewrite_the_registration_block(self):
        before = self.parts(self.rows[DOMAIN + "base-native-README.md"])
        current = self.parts(self.rows[DOMAIN + "main-native-README.md"])
        self.assertEqual(before[1], current[1])
        result, _ = self.invoke()
        self.assertEqual(self.parts(result)[1], self.parts(self.old)[1])

    def test_reviewed_input_bytes_are_required_for_metadata_inverse(self):
        with self.assertRaises(AssertionError):
            self.inverse(self.author, self, self.reviewed_inputs + b"\n")

    def test_equal_mutable_reviewed_input_bytes_are_refused(self):
        with self.assertRaises(AssertionError):
            self.inverse(self.author, self, bytearray(self.reviewed_inputs))

    def test_duplicate_reviewed_input_declaration_is_refused(self):
        declaration, = [line for line in self.author.splitlines()
                         if line.startswith("INPUTS_PIN = ")]
        changed = self.author + "\n" + declaration + "\n"
        with self.assertRaises(AssertionError):
            self.inverse(changed, self, self.reviewed_inputs)

    def test_changed_reviewed_input_declaration_is_refused(self):
        declaration, = [line for line in self.author.splitlines()
                         if line.startswith("INPUTS_PIN = ")]
        value = ast.literal_eval(declaration.split(" = ", 1)[1])
        value["sha256"] = "0" * 64
        changed = self.author.replace(declaration, "INPUTS_PIN = " + repr(value), 1)
        with self.assertRaises(AssertionError):
            self.inverse(changed, self, self.reviewed_inputs)

    def test_equivalent_reviewed_input_declaration_is_not_erased(self):
        declaration, = [line for line in self.author.splitlines()
                         if line.startswith("INPUTS_PIN = ")]
        changed = self.author.replace(declaration, declaration.replace(" = ", "  = ", 1), 1)
        with self.assertRaises(AssertionError):
            self.inverse(changed, self, self.reviewed_inputs)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT)
    args = parser.parse_args()
    ROOT = args.source.resolve()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(MainDocumentationControls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
