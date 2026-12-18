#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Strict controls for the complete 136-to-137 policy source successor."""
from __future__ import annotations
import argparse
import ast
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
AUTHOR_RAW = (HERE / "author_policy.py").read_bytes()
AUTHOR = types.ModuleType("_catalog137_source_author_controls")
AUTHOR.__file__ = str(HERE / "author_policy.py")
exec(compile(AUTHOR_RAW, AUTHOR.__file__, "exec", dont_inherit=True), AUTHOR.__dict__)
CAPTURED = {}

def changed(path, before, after):
    result = dict(CAPTURED)
    assert result[path].count(before) == 1
    result[path] = result[path].replace(before, after, 1)
    return result

class SourceControls(unittest.TestCase):
    def test_exact_current137_domain(self):
        names = AUTHOR.names_from(CAPTURED)
        self.assertEqual(len(names["tool_names"]), 137)
        self.assertEqual(len(names["runtime_tool_names"]), 127)
        self.assertEqual(len(names["hia_tool_names"]), 12)
        self.assertEqual(len(names["weight_tool_names"]), 6)
        self.assertEqual(names["tool_names"], sorted(set(names["tool_names"])))

    def test_only_slot_is_added(self):
        names = AUTHOR.names_from(CAPTURED)
        old = json.loads(CAPTURED[AUTHOR.BASE + "declarations.json"])
        old_names = {json.loads(value)["name"] for value in old["raw_tool_wires"]}
        self.assertEqual(set(names["tool_names"]) - old_names, {"hia_slot_status"})
        self.assertTrue(old_names <= set(names["tool_names"]))

    def test_classification_asset_has_no_result_or_tool_metadata(self):
        names = AUTHOR.names_from(CAPTURED)
        self.assertEqual(set(names), {"schema", "target_commit", "tool_names", "runtime_tool_names", "weight_tool_names", "hia_tool_names"})
        self.assertNotIn("raw_tool_wires", names)
        self.assertNotIn("inputSchema", AUTHOR.encode(names).decode())

    def test_missing_registered_declaration_refused(self):
        source = changed("src/mcp/server.rs", b"\tasync fn hia_slot_status(", b"\tfn hia_slot_status(")
        with self.assertRaises(ValueError): AUTHOR.names_from(source)

    def test_duplicate_registered_name_refused(self):
        source = changed("src/mcp/server.rs", b"\tasync fn hia_slot_status(", b"\tasync fn hia_describe(")
        with self.assertRaises(ValueError): AUTHOR.names_from(source)

    def test_extra_registered_declaration_refused(self):
        source = dict(CAPTURED)
        source["src/mcp/server.rs"] += b"\n\t#[tool(title = \"unreviewed\")]\n\tasync fn extra_catalog_entry(\n"
        with self.assertRaises(ValueError): AUTHOR.names_from(source)

    def test_different_new_name_refused(self):
        source = changed("src/mcp/server.rs", b"\tasync fn hia_slot_status(", b"\tasync fn hia_slot_unknown(")
        with self.assertRaises(ValueError): AUTHOR.names_from(source)

    def test_slot_runtime_classification_cannot_disappear(self):
        source = dict(CAPTURED)
        old = source["src/mcp/server.rs"]
        at = old.index(b"const RUNTIME_TOOL_NAMES:")
        end = old.index(b"\n];", at)
        body = old[at:end]
        self.assertEqual(body.count(b'\n\t"hia_slot_status",'), 1)
        source["src/mcp/server.rs"] = old[:at] + body.replace(b'\n\t"hia_slot_status",', b"", 1) + old[end:]
        with self.assertRaises(ValueError): AUTHOR.names_from(source)

    def test_nonliteral_classification_refused(self):
        with self.assertRaises(ValueError):
            AUTHOR.array('const TEST: &[&str] = &[\n"read", function(),\n];', "TEST")

    def test_duplicate_classification_refused(self):
        with self.assertRaises(ValueError):
            AUTHOR.array('const TEST: &[&str] = &[\n"read", "read",\n];', "TEST")

    def test_hia_catalog_and_contract_must_match(self):
        source = dict(CAPTURED)
        catalog = json.loads(source["src/mcp/hia_tool_catalog.json"])
        catalog["tools"][-1]["name"] = "hia_slot_unknown"
        source["src/mcp/hia_tool_catalog.json"] = AUTHOR.encode(catalog)
        with self.assertRaises(ValueError): AUTHOR.names_from(source)

    def test_hia_catalog_order_is_preserved(self):
        source = dict(CAPTURED)
        catalog = json.loads(source["src/mcp/hia_tool_catalog.json"])
        catalog["tools"][0], catalog["tools"][1] = catalog["tools"][1], catalog["tools"][0]
        source["src/mcp/hia_tool_catalog.json"] = AUTHOR.encode(catalog)
        with self.assertRaises(ValueError): AUTHOR.names_from(source)

    def test_both_whole_originals_inverse_exact(self):
        names, pseudo, author, relation = AUTHOR.derive(CAPTURED)
        for key, actual, original in (("policy", pseudo, "catalog_policy.pseudo"), ("author", author, "author_catalog_policy.py")):
            text = actual.decode()
            for before, after in reversed(relation[key]["changes"]):
                self.assertEqual(text.count(after), 1)
                text = text.replace(after, before, 1)
            self.assertEqual(text.encode(), CAPTURED[AUTHOR.BASE + original])
        self.assertEqual(len(relation["policy"]["changes"]), 2)
        self.assertEqual(len(relation["author"]["changes"]), 6)

    def test_old_parser_and_serializer_body_ast_unchanged(self):
        _, pseudo, _, _ = AUTHOR.derive(CAPTURED)
        old = ast.parse(CAPTURED[AUTHOR.BASE + "catalog_policy.pseudo"])
        new = ast.parse(pseudo)
        self.assertEqual(len(old.body), len(new.body))
        for a, b in zip(old.body, new.body):
            self.assertEqual(a.name, b.name)
            if a.name != "catalog": self.assertEqual(ast.dump(a), ast.dump(b))
        self.assertEqual([node.name for node in new.body].count("catalog"), 1)

    def test_changed_transform_context_is_refused(self):
        source = changed(AUTHOR.BASE + "catalog_policy.pseudo", b"if ordinal != 136:", b"if ordinal != 135:")
        with self.assertRaises(ValueError): AUTHOR.derive(source)

    def test_duplicate_transform_context_is_refused(self):
        source = dict(CAPTURED)
        source[AUTHOR.BASE + "catalog_policy.pseudo"] += b"\n# if ordinal != 136:\n"
        with self.assertRaises(ValueError): AUTHOR.derive(source)

    def test_ordinary_physical_capture(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "source"; path.write_bytes(b"source bytes\n")
            raw, identity = AUTHOR.physical(path)
            self.assertEqual(raw, b"source bytes\n")
            self.assertEqual(identity, AUTHOR.stamp(path.lstat()))

    def test_symlink_hardlink_and_fifo_refused_before_read(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); path = root / "source"; path.write_bytes(b"source")
            link = root / "link"; link.symlink_to(path)
            with self.assertRaises(ValueError): AUTHOR.physical(link)
            link.unlink(); os.link(path, link)
            with self.assertRaises(ValueError): AUTHOR.physical(path)
            link.unlink(); path.unlink(); os.mkfifo(path)
            with patch.object(AUTHOR.os, "open", side_effect=AssertionError("must reject before opening FIFO")):
                with self.assertRaises(ValueError): AUTHOR.physical(path)

    def test_same_bytes_new_inode_during_capture_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); path = root / "source"; path.write_bytes(b"original source\n")
            replacement = root / "replacement"; replacement.write_bytes(path.read_bytes())
            actual = AUTHOR.os.read; first = True
            def read(fd, size):
                nonlocal first
                raw = actual(fd, size)
                if first:
                    first = False; replacement.replace(path)
                return raw
            with patch.object(AUTHOR.os, "read", side_effect=read):
                with self.assertRaises(ValueError): AUTHOR.physical(path)

    def test_mode_change_during_capture_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "source"; path.write_bytes(b"source\n"); path.chmod(0o600)
            actual = AUTHOR.os.read; first = True
            def read(fd, size):
                nonlocal first
                raw = actual(fd, size)
                if first:
                    first = False; path.chmod(0o644)
                return raw
            with patch.object(AUTHOR.os, "read", side_effect=read):
                with self.assertRaises(ValueError): AUTHOR.physical(path)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    for name, (size, sha) in AUTHOR.PINS.items():
        raw, _ = AUTHOR.physical(args.runtime.resolve(strict=True) / name)
        AUTHOR.need(AUTHOR.pin(raw) == {"bytes": size, "sha256": sha}, "exact current source input differs: " + name)
        CAPTURED[name] = raw
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SourceControls)
    expected = suite.countTestCases()
    AUTHOR.need(expected == 20, "complete source control domain required")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    passed = result.testsRun == expected and result.wasSuccessful() and not (result.skipped or result.expectedFailures or result.unexpectedSuccesses)
    report = {"schema": "hepta.runtime.catalog137-source-controls.v1", "passed": passed,
        "expected": expected, "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "skipped": len(result.skipped), "expected_failures": len(result.expectedFailures),
        "unexpected_successes": len(result.unexpectedSuccesses), "native_calls": 0,
        "author": AUTHOR.pin(AUTHOR_RAW), "inputs": {name: AUTHOR.pin(raw) for name, raw in CAPTURED.items()}}
    args.output.write_bytes(AUTHOR.encode(report))
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(0 if passed else 1)

if __name__ == "__main__": main()
