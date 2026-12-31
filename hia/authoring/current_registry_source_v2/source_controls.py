#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Physical source refusal controls, with no native or installed execution."""
from __future__ import annotations

import argparse
import ast
from contextlib import contextmanager
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
HERE = "authoring/current_registry_source_v2/"
HISTORICAL_FIXTURE = None
# These three ordinary files existed in the retained physical reader domain,
# outside its public binding. Their newly reviewed current entries must not
# erase them when reconstructing that same 4532-file physical input.
PHYSICAL_PREDECESSOR = {
    "authoring/worker_terminal_failure_v1/failure_evidence.py":
        "97fe446df77beff11894b925e5316d35e7f18a6b94ed7dca2c886c9565786429",
    "authoring/worker_terminal_failure_v1/kernel_audit_tests.py":
        "e78b67ca83609934f37b807ffa4b64e9846f7d3760c94cbcc6569f268b61b27d",
    "authoring/worker_terminal_failure_v1/observe_kernel_audit.py":
        "048693a521c545974e2a74b320dd3ee123e8fe14b307bbb3838da4dbe4547863",
}


def module(name, path):
    raw = path.read_bytes()
    result = types.ModuleType(name)
    result.__file__ = str(path)
    sys.modules[name] = result
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True), result.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return result


PUBLICATION_AUTHOR_FUNCTIONS = {'publication_declaration': '4a58f626eed64474e18894e59f202b83cf934fcf3bb58ca33b0ebbe11f5824e6', 'publication_leaf': 'd062ef41a3731f06bc8464f3ee2b65d52644a440bc4989820493250b097d72fc', 'published_summary': '83d4ec63c831a30a6a20ee72dd0388d1bb4a796137ba2e83154a5a1de71bcaaf', 'historical_summary_relation': '017aa3533e84cb943f0c1905dbe9764f4e01e34aab6766efdf0513f6fb042496', 'private_history_read': '930d46d0bcb7597de0d2190bd72a47d044458d77fbae2d4dd974089dcfe9bd99', 'HistoricalFixture': '1692f6c761e3a047a88a5b44e14a803c14af3842a9c74437a96095ec7ef73323', 'history_git': '87105d080fdf3d34c223474fca2bed515f555bd2aac7734dbd8b3c212fbe8bba', 'history_git_source': '3e455d5337efddc102c75aed9c046c276a739017f1a4b00c5353111fa930d0c2', 'prepare_historical_fixture': 'dff5fadbae43200f70f47e509a343fab2f9ab6af8aca8144a69a142742b0a6ed'}
PUBLICATION_AUTHOR_EDITS = [['import json\nfrom pathlib import Path\nimport stat\nimport types\n', 'import json\nimport os\nfrom pathlib import Path\nimport signal\nimport stat\nimport subprocess\nimport tempfile\nimport time\nimport types\n'], ['                "new_source_paths": list(names), "programs": programs(api, capture, old),\n', '                "new_source_paths": list(names), "programs": programs(api, capture, old),\n                "historical_publication": published_summary(api, capture, old),\n'], ['    for name in relation["new_source_paths"]:\n        require(name not in value["additions"], "new attachment replaced an old source")\n', '    publication = published_summary(api, capture, old)\n    require(relation["historical_publication"] == publication,\n            "historical publication source relation differs")\n    value["additions"][publication["path"]] = capture.record(publication["path"])\n    for name in relation["new_source_paths"]:\n        require(name not in value["additions"], "new attachment replaced an old source")\n'], ['    if BUILDER in CHANGED:\n        changes = relation["programs"][BUILDER]["changes"]\n', '    publication = publication_declaration(api)\n    name = publication["path"]\n    require(relation["historical_publication"] == publication\n            and value["additions"][name] == publication["published_source"]["identity"]\n            and prior["additions"][name] == publication["original_source"]["identity"],\n            "historical publication map inverse differs")\n    value["additions"][name] = prior["additions"][name]\n    if BUILDER in CHANGED:\n        changes = relation["programs"][BUILDER]["changes"]\n'], ['    value["public_hia_service_extension"] = prior["public_hia_service_extension"]\n', '    publication = publication_declaration(api)\n    name = publication["path"]\n    require(relation["historical_publication"] == publication\n            and value["sources"][name] == {key: publication["published_source"]["identity"][key]\n                                           for key in ("bytes", "sha256")}\n            and prior["sources"][name] == {key: publication["original_source"]["identity"][key]\n                                           for key in ("bytes", "sha256")},\n            "historical publication binding inverse differs")\n    value["sources"][name] = prior["sources"][name]\n    value["public_hia_service_extension"] = prior["public_hia_service_extension"]\n'], ['    choice.add_argument("--check", action="store_true")\n    args = parser.parse_args()\n    print(json.dumps(generate(args.source, args.write), sort_keys=True, indent=2))\n', '    choice.add_argument("--check", action="store_true")\n    choice.add_argument("--prepare-historical-fixture", type=Path, metavar="PRIVATE_DIRECTORY")\n    parser.add_argument("--historical-git-root", type=Path)\n    parser.add_argument("--fetch-missing-history", action="store_true",\n                        help="explicitly fetch only the fixed predecessor into a new private Git repository")\n    args = parser.parse_args()\n    if args.prepare_historical_fixture is not None:\n        value = prepare_historical_fixture(args.source, args.prepare_historical_fixture,\n                                           args.historical_git_root, args.fetch_missing_history)\n    else:\n        if args.historical_git_root is not None or args.fetch_missing_history:\n            parser.error("historical preparation options require --prepare-historical-fixture")\n        value = generate(args.source, args.write)\n    print(json.dumps(value, sort_keys=True, indent=2))\n']]


def inverse_publication_author(source, testcase):
    tree = ast.parse(source)
    selected = [node for node in tree.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                and node.name in PUBLICATION_AUTHOR_FUNCTIONS]
    testcase.assertEqual(len(selected), len(PUBLICATION_AUTHOR_FUNCTIONS))
    testcase.assertEqual({node.name for node in selected}, set(PUBLICATION_AUTHOR_FUNCTIONS))
    captured_source = source
    for node in selected:
        segment = ast.get_source_segment(captured_source, node)
        testcase.assertEqual(hashlib.sha256(segment.encode()).hexdigest(),
                             PUBLICATION_AUTHOR_FUNCTIONS[node.name])
        testcase.assertEqual(source.count(segment), 1)
        source = source.replace(segment, "", 1)
    for before, after in reversed(PUBLICATION_AUTHOR_EDITS):
        testcase.assertEqual(source.count(after), 1)
        source = source.replace(after, before, 1)
    return source


# The reviewed current README scope is an exact, reversible source extension.
README_AUTHOR_EDITS = (
    ("README = \"native/README.md\"\n",
     "README = \"native/README.md\"\n\n# Retain the reviewed main documentation when the registry writer replays its frozen input.\nREADME_CURRENT_SCOPE_CHANGES = (\n    (\"This directory holds the current HIA implementations, ABI contracts and\\nreproducible qualification inputs. The production target has **136 MCP\\nhandlers**; no production handler is declared replaced. `whole_runtime_replaced`,\\n`production_activated` and `old_stack_removal_qualified` remain **false**.\",\n     \"This directory holds the current HIA implementations, ABI contracts and\\nreproducible qualification inputs. The retained migration target has **136 MCP\\nhandlers**; this is not today's production declaration count. No production\\nhandler is declared replaced. `whole_runtime_replaced`, `production_activated`\\nand `old_stack_removal_qualified` remain **false**.\"),\n    (\"| Production target (`main` snapshot) | `d3d75c30719db966b004756f610007a7c723729e` |\",\n     \"| Retained migration target (`migration_target.json`) | `0d6496483b0119bc8a55ee08779ac4e4d4ec0366` |\"),\n    (\"<!-- BEGIN CURRENT HIA SOURCE REGISTRATION -->\",\n     \"### Frozen registration and current production declarations\\n\\nThe generated block below describes the retained 136-name declaration input\\nin `hia/tests/hia_native/catalog_policy_ci/source/catalog-input.json`, which matches\\nthe tool inventory in `hia/native/migration_target.json`. Its 39 registered and 97\\nunregistered routes are snapshot counts, not today's production denominator.\\nAt Runtime `89d4996c01cbdeabc8ba0b9fc84b53517b792712`, `src/mcp/server.rs`\\ndeclares 138 handlers: 39 are registered by that native subset and 99 are\\nunregistered. `hia_slot_status` and `process_retire_unobserved` are outside the\\nretained declaration input. These are source counts, not an installed tool\\nlisting or a production replacement qualification.\\n\\nFor the current checkout, run from the repository root:\\n\\n```sh\\npython3 -B scripts/check_hia_rewrite_coverage.py\\npython3 -B scripts/check_hia_rewrite_coverage.py --require-source-complete\\n```\\n\\nThe second command returns 2 while current source registration is incomplete.\\nThe compact registration gate below still checks its original frozen domain;\\nits recorded declarations, qualification flags and evidence remain unchanged.\\n\\n<!-- BEGIN CURRENT HIA SOURCE REGISTRATION -->\"),\n)\n"),
    ("    documentation = old[README].decode()\n",
     "    documentation, _ = replace(old[README], README_CURRENT_SCOPE_CHANGES)\n    documentation = documentation.decode(\"utf-8\")\n"),
)


def inverse_readme_author(source, testcase):
    tree = ast.parse(source)
    references = [node for node in ast.walk(tree)
                  if isinstance(node, ast.Name)
                  and node.id == "README_CURRENT_SCOPE_CHANGES"]
    testcase.assertEqual(len(references), 2)
    testcase.assertEqual(sum(isinstance(node.ctx, ast.Store) for node in references), 1)
    testcase.assertEqual(sum(isinstance(node.ctx, ast.Load) for node in references), 1)
    declaration = README_AUTHOR_EDITS[0][1]
    assignment = declaration[declaration.index("README_CURRENT_SCOPE_CHANGES = "):]
    expected, = ast.parse(assignment).body
    definitions = [node for node in tree.body if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name)
                           and target.id == "README_CURRENT_SCOPE_CHANGES"
                           for target in node.targets)]
    testcase.assertEqual(len(definitions), 1)
    testcase.assertEqual(ast.dump(definitions[0], include_attributes=False),
                         ast.dump(expected, include_attributes=False))
    for before, after in reversed(README_AUTHOR_EDITS):
        testcase.assertEqual(source.count(after), 1)
        source = source.replace(after, before, 1)
    return source


class CurrentServiceSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Put the physical fixture on the source filesystem, not a RAM-backed
        # system temporary directory. Every file is an independent ordinary copy.
        cls.temporary = tempfile.TemporaryDirectory(prefix="current-service-source-",
                                                     dir=ROOT.parent.parent)
        cls.base = Path(cls.temporary.name)
        cls.source = cls.base / "source"
        shutil.copytree(ROOT, cls.source, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        cls.author = module("current_service_source_under_test", cls.source / HERE / "integrate_source.py")
        cls.api = cls.author.api_at(cls.source)
        cls.original = cls.api.decode((cls.source / HERE / "retained/native/runtime_mcp_sources.json").read_bytes())
        cls.history = cls.author.HistoricalFixture(HISTORICAL_FIXTURE, ROOT, cls.author.api_at(ROOT))
        cls.reviewed = cls.api.decode((cls.source / HERE / "INPUTS.json").read_bytes())
        cls.verified = cls.author.generate(cls.source)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.history.recheck()
        finally:
            cls.temporary.cleanup()

    @contextmanager
    def changed(self, name, body=None, mode=None):
        path = self.source / name
        before, old_mode = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
        try:
            if body is not None:
                path.write_bytes(body)
            if mode is not None:
                path.chmod(mode)
            yield path
        finally:
            path.write_bytes(before)
            path.chmod(old_mode)

    def rejects(self):
        with self.assertRaises((ValueError, FileNotFoundError, KeyError, TypeError)):
            self.author.generate(self.source)


    @contextmanager
    def private_history_case(self):
        with tempfile.TemporaryDirectory(prefix="private-history-control-",
                                         dir=self.base.parent) as temporary:
            directory = Path(temporary)
            directory.chmod(0o700)
            for name, raw in (("MANIFEST.json", self.history.manifest[0]),
                              ("summary.json", self.history.read()[0])):
                path = directory / name
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(raw)
            yield directory

    def test_complete_replay_keeps_original_registration_and_false_qualification(self):
        result = self.author.generate(self.source)
        current = self.api.decode((self.source / self.author.BINDING).read_bytes())
        self.assertEqual(result, self.verified)
        self.assertEqual(result["predecessor_source_count"], 3321)
        self.assertEqual(result["current_source_count"], self.reviewed["current_source_count"])
        for name in ("source_registration", "current_layout", "current_catalog_validator"):
            self.assertEqual(current[name], self.original[name])
        for name in self.author.FALSE_FLAGS:
            self.assertIs(result[name], False)

    def test_author_function_bodies_preserve_original_checks(self):
        original = (self.source / "authoring/current_registry_source_v1/integrate_source.py").read_text()
        current = (self.source / self.author.SELF).read_text()
        admitted_documentation = current
        current = inverse_readme_author(current, self)
        declaration = README_AUTHOR_EDITS[0][1]
        original_declaration = README_AUTHOR_EDITS[0][0]
        original_assignment = README_AUTHOR_EDITS[1][0]
        assignment = README_AUTHOR_EDITS[1][1]
        changes = ast.literal_eval(ast.parse(
            declaration[declaration.index("README_CURRENT_SCOPE_CHANGES = "):]).body[0].value)
        self.assertEqual(len(changes), 3)
        for index, (old_text, new_text) in enumerate(changes):
            for side, original_text in (("predecessor", old_text), ("current", new_text)):
                literal = json.dumps(original_text)
                self.assertEqual(declaration.count(literal), 1)
                altered_declaration = declaration.replace(
                    literal, json.dumps(original_text + " unreviewed drift"), 1)
                mutated = admitted_documentation.replace(declaration, altered_declaration, 1)
                with self.subTest(readme_pair=index, side=side):
                    with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                        inverse_readme_author(mutated, self)
        mutations = {
            "missing declaration": admitted_documentation.replace(
                declaration, original_declaration, 1),
            "duplicate declaration": admitted_documentation.replace(
                declaration, declaration + declaration, 1),
            "reordered replacements": admitted_documentation.replace(
                declaration, original_declaration
                + "README_CURRENT_SCOPE_CHANGES = " + repr(tuple(reversed(changes))) + "\n", 1),
            "missing replacement": admitted_documentation.replace(
                declaration, original_declaration
                + "README_CURRENT_SCOPE_CHANGES = " + repr(changes[:-1]) + "\n", 1),
            "duplicate replacement": admitted_documentation.replace(
                declaration, original_declaration
                + "README_CURRENT_SCOPE_CHANGES = " + repr(changes + changes[-1:]) + "\n", 1),
            "unreviewed reference": admitted_documentation.replace(
                declaration, declaration + "_unreviewed = README_CURRENT_SCOPE_CHANGES\n", 1),
            "skipped complete replacement": admitted_documentation.replace(
                assignment, original_assignment, 1),
            "different decode": admitted_documentation.replace(
                assignment, assignment.replace('decode("utf-8")', 'decode("ascii")'), 1),
        }
        for name, mutated in mutations.items():
            with self.subTest(readme_author_mutation=name):
                self.assertNotEqual(mutated, admitted_documentation)
                with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                    inverse_readme_author(mutated, self)
        admitted_publication = current
        current = inverse_publication_author(current, self)
        altered = admitted_publication.replace(
            'require(pin(api.encode(HISTORICAL_PUBLICATION)) == HISTORICAL_PUBLICATION_PIN,',
            'require(True,', 1)
        self.assertNotEqual(altered, admitted_publication)
        with self.assertRaises(AssertionError):
            inverse_publication_author(altered, self)
        # The only new author behavior is one complete preparation transform.
        # Verify the exact reviewed body and historical tuple before reversing it;
        # the final comparison still includes every original top-level function.
        original_preparation = 'def preparation(api, old, binding, mapping, owner):\n    full = lambda raw: {key: value for key, value in api.record(raw).items() if key != "mode"}\n    profile = {"binding": full(binding), "map": full(mapping), "helper": full(owner)}\n    anchor = "NATIVE_PUBLIC_PROFILES = {\\n"\n    added = \'    "\' + PROFILE + \'": \' + json.dumps(profile, indent=4).replace("\\n", "\\n    ") + ",\\n"\n    return replace(old[PREPARE], [[anchor, anchor + added]])[0]'
        current_preparation = 'def preparation(api, old, binding, mapping, owner):\n    full = lambda raw: {key: value for key, value in api.record(raw).items() if key != "mode"}\n    profile = {"binding": full(binding), "map": full(mapping), "helper": full(owner)}\n    anchor = "NATIVE_PUBLIC_PROFILES = {\\n"\n    profiles = {PROFILE: profile, **RETAINED_SOURCE_PROFILES}\n    require(PROFILE not in RETAINED_SOURCE_PROFILES,\n            "current and historical preparation domains overlap")\n    added = "".join(\'    "\' + name + \'": \' +\n                    json.dumps(value, indent=4).replace("\\n", "\\n    ") + ",\\n"\n                    for name, value in profiles.items())\n    return replace(old[PREPARE], [[anchor, anchor + added]])[0]'
        expected_history = {'public-current-source-closure-v1': {'binding': {'bytes': 690561, 'sha256': '3399f570e61ad80d33a62a271d2c4770d7b02ba8198bed0490acb07b8dded1cc', 'git_blob': '8952270adbf4e9765d9ac652f550ac35681b9215'}, 'map': {'bytes': 973986, 'sha256': 'e22d4ebd6a874ef9423207dd599430da4e9fd964d4f15e92244a0ccd23aeb464', 'git_blob': '76ec431008de201ccbf597478d430b797c55f445'}, 'helper': {'bytes': 21519, 'sha256': '81ecea236b7450ebb33763812d059f290fe4ebaed087b0c94d3b03f64382a284', 'git_blob': 'fe6426315abfdda90fc22547450916b845de9fbe'}}}
        original_node, = [node for node in ast.parse(original).body
                          if isinstance(node, ast.FunctionDef) and node.name == "preparation"]
        self.assertEqual(ast.get_source_segment(original, original_node), original_preparation)
        def inverse_preparation(source):
            tree = ast.parse(source)
            def literal(name):
                assignments = []
                for node in tree.body:
                    targets = node.targets if isinstance(node, ast.Assign) else (
                        [node.target] if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else [])
                    if any(isinstance(target, ast.Name) and target.id == name for target in targets):
                        assignments.append(node)
                self.assertEqual(len(assignments), 1)
                node = assignments[0]
                self.assertIsInstance(node, ast.Assign)
                self.assertEqual(len(node.targets), 1)
                self.assertIsInstance(node.targets[0], ast.Name)
                for item in ast.walk(node.value):
                    if isinstance(item, ast.Dict):
                        self.assertTrue(all(isinstance(key, ast.Constant) and type(key.value) is str
                                            for key in item.keys))
                        keys = [key.value for key in item.keys]
                        self.assertEqual(len(keys), len(set(keys)))
                return ast.literal_eval(node.value)
            self.assertEqual(literal("PROFILE"), "public-current-registry-source-v2")
            self.assertEqual(literal("RETAINED_SOURCE_PROFILES"), expected_history)
            nodes = [node for node in tree.body
                     if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and node.name == "preparation"]
            self.assertEqual(len(nodes), 1)
            self.assertEqual(ast.get_source_segment(source, nodes[0]), current_preparation)
            self.assertEqual(source.count(current_preparation), 1)
            return source.replace(current_preparation, original_preparation, 1)
        admitted = current
        current = inverse_preparation(admitted)
        declaration, = [line for line in admitted.splitlines()
                         if line.startswith("RETAINED_SOURCE_PROFILES = ")]
        refusal = ('    require(PROFILE not in RETAINED_SOURCE_PROFILES,\n'
                   '            "current and historical preparation domains overlap")\n')
        self.assertEqual(admitted.count(refusal), 1)
        mutations = {
            "removed overlap refusal": admitted.replace(refusal, "", 1),
            "omitted historical tuple": admitted.replace(
                "profiles = {PROFILE: profile, **RETAINED_SOURCE_PROFILES}",
                "profiles = {PROFILE: profile}", 1),
            "mixed historical binding": admitted.replace(
                expected_history["public-current-source-closure-v1"]["binding"]["sha256"], "0" * 64, 1),
            "duplicate declaration": admitted.replace(declaration, declaration + "\n" + declaration, 1),
            "duplicate profile key": admitted.replace("RETAINED_SOURCE_PROFILES = {",
                "RETAINED_SOURCE_PROFILES = {'public-current-source-closure-v1': {}, ", 1),
            "unknown profile key": admitted.replace("RETAINED_SOURCE_PROFILES = {",
                "RETAINED_SOURCE_PROFILES = {'unreviewed-profile': {}, ", 1),
            "current historical collision": admitted.replace(
                'PROFILE = "public-current-registry-source-v2"',
                'PROFILE = "public-current-source-closure-v1"', 1),
        }
        for name, mutated in mutations.items():
            with self.subTest(preparation_mutation=name):
                self.assertNotEqual(mutated, admitted)
                with self.assertRaises((AssertionError, ValueError, SyntaxError)):
                    inverse_preparation(mutated)
        for before, after in (
            ("hepta.runtime.current-registry-retained-source.v1", "hepta.runtime.current-registry-retained-source.v2"),
            ("hepta.runtime.current-registry-reviewed-source-inputs.v1", "hepta.runtime.current-registry-reviewed-source-inputs.v2"),
            ("hepta.runtime.current-registry-source-successor.v1", "hepta.runtime.current-registry-source-successor.v2"),
            ("whole 3296-source binding inverse differs", "whole 3321-source binding inverse differs"),
        ):
            self.assertEqual(current.count(after), 1)
            current = current.replace(after, before, 1)
        functions = lambda text: {node.name: ast.dump(node, include_attributes=False)
                                  for node in ast.parse(text).body
                                  if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
        self.assertEqual(functions(current), functions(original))

    def test_all_complete_retained_bodies_are_required(self):
        for name in self.author.RETAINED:
            selected = HERE + "retained/" + name
            with self.subTest(name=name), self.changed(selected, (self.source / selected).read_bytes() + b"\n"):
                self.rejects()

    def test_current_compiler_and_worker_inputs_are_not_replaced_by_new_hashes(self):
        for name in ("scripts/public_hia_service_g3.py",
                     "authoring/worker_terminal_failure_v1/qualify_worker.py",
                     "native/public_hia_service_current_sources.json"):
            with self.subTest(name=name), self.changed(name, (self.source / name).read_bytes() + b"\n"):
                self.rejects()

    def test_actual_input_modes_and_symlink_are_refused(self):
        name = "scripts/public_hia_service_g3.py"
        for mode in (0o600, 0o755):
            with self.subTest(mode=mode), self.changed(name, mode=mode):
                self.rejects()
        path = self.source / name
        raw = path.read_bytes()
        replacement = self.base / "original-g3.py"
        replacement.write_bytes(raw)
        path.unlink()
        try:
            path.symlink_to(replacement)
            self.rejects()
        finally:
            path.unlink()
            path.write_bytes(raw)
            path.chmod(0o644)


        with self.assertRaisesRegex(ValueError, "explicit --historical-fixture"):
            self.author.HistoricalFixture(None, self.source, self.api)
        for mutation in ("published payload masquerade", "changed original", "manifest extra key",
                         "wrong fixed commit", "path escape", "duplicate key",
                         "public file mode", "public directory mode", "hard link", "symlink"):
            with self.subTest(private_fixture=mutation), self.private_history_case() as private:
                manifest, payload = private / "MANIFEST.json", private / "summary.json"
                if mutation == "published payload masquerade":
                    payload.write_bytes((self.source / self.author.HISTORICAL_PUBLICATION["path"]).read_bytes())
                elif mutation == "changed original":
                    raw = payload.read_bytes()
                    payload.write_bytes(b"[" + raw[1:])
                elif mutation in ("manifest extra key", "wrong fixed commit", "path escape"):
                    value = self.api.decode(manifest.read_bytes())
                    if mutation == "manifest extra key":
                        value["unreviewed"] = False
                    elif mutation == "wrong fixed commit":
                        value["original_source"]["commit"] = "0" * 40
                    else:
                        value["file"] = "../summary.json"
                    manifest.write_bytes(self.api.encode(value))
                elif mutation == "duplicate key":
                    raw = manifest.read_bytes()
                    manifest.write_bytes(raw.replace(b"{\n", b'{\n  "file": "summary.json",\n', 1))
                elif mutation == "public file mode":
                    payload.chmod(0o644)
                elif mutation == "public directory mode":
                    private.chmod(0o755)
                elif mutation == "hard link":
                    os.link(payload, private / "other-link")
                else:
                    raw = payload.read_bytes()
                    payload.unlink()
                    target = private / "other"
                    target.write_bytes(raw)
                    target.chmod(0o600)
                    payload.symlink_to(target)
                with self.assertRaises((ValueError, FileNotFoundError, KeyError, TypeError)):
                    self.author.HistoricalFixture(manifest, self.source, self.api)
        for mutation in ("same bytes new inode", "changed bytes after admission"):
            with self.subTest(private_fixture=mutation), self.private_history_case() as private:
                value = self.author.HistoricalFixture(private / "MANIFEST.json", self.source, self.api)
                path = private / "summary.json"
                raw = path.read_bytes()
                if mutation == "same bytes new inode":
                    replacement = private / "replacement"
                    replacement.write_bytes(raw)
                    replacement.chmod(0o600)
                    os.replace(replacement, path)
                else:
                    path.write_bytes(b"[" + raw[1:])
                with self.assertRaisesRegex(ValueError, "captured private historical fixture changed"):
                    value.read()
        self.history.recheck()

    def test_reviewed_manifest_is_complete_and_duplicate_json_is_refused(self):
        path = self.source / self.author.INPUTS
        original = path.read_bytes()
        for mutated in (original + b"\n", b'{"files":{},"files":{}}\n'):
            with self.subTest(raw=mutated[:60]), self.changed(self.author.INPUTS, mutated):
                self.rejects()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.api.decode(b'{"one":1,"one":2}')

    def test_all_whole_program_inverses_preserve_every_old_byte(self):
        relation = self.api.decode((self.source / self.author.RELATION).read_bytes())
        self.assertEqual(set(relation["programs"]), set(self.author.CHANGED))
        for name, row in relation["programs"].items():
            old = (self.source / HERE / "retained" / name).read_bytes()
            current = (self.source / name).read_bytes()
            rebuilt, proof = self.author.replace(old, row["changes"])
            self.assertEqual(rebuilt, current)
            self.assertEqual(proof, row)
            self.assertEqual(row["changes"], [[old.decode(), current.decode()]])

    def test_extra_and_missing_binding_member_are_rejected(self):
        path = self.source / self.author.BINDING
        original = self.api.decode(path.read_bytes())
        for mutation in ("extra", "missing"):
            current = copy.deepcopy(original)
            if mutation == "extra":
                current["sources"]["unreviewed.py"] = {"bytes": 0, "sha256": "0" * 64}
            else:
                del current["sources"]["scripts/public_hia_service_g3.py"]
            with self.subTest(mutation=mutation), self.changed(self.author.BINDING, self.api.encode(current)):
                self.rejects()

    def test_map_additions_and_qualification_flags_are_not_blindly_rehashed(self):
        path = self.source / self.author.MAP
        original = self.api.decode(path.read_bytes())
        for mutation in ("new_hash", "qualification", "missing_native"):
            current = copy.deepcopy(original)
            if mutation == "new_hash":
                current["additions"]["scripts/public_hia_service_g3.py"]["sha256"] = "0" * 64
            elif mutation == "qualification":
                current["production_activated"] = True
            else:
                current["native_implementation_additions"].pop()
            with self.subTest(mutation=mutation), self.changed(self.author.MAP, self.api.encode(current)):
                self.rejects()


        name = self.author.HISTORICAL_PUBLICATION["path"]
        published = (self.source / name).read_bytes()
        declaration = self.author.publication_declaration(self.api)
        self.assertEqual(self.author.historical_summary_relation(
            self.api, self.history.read()[0], published), {
                "string_leaf_changes": 4, "all_other_json_values_unchanged": True,
                "complete_original_and_published_identities_checked": True,
                "historical_qualification_transferred": False})
        self.assertEqual(self.api.decode((self.source / self.author.RELATION).read_bytes())[
            "historical_publication"], declaration)
        for mutation in ("extra semantic key", "wrong published leaf", "wrong scalar type",
                         "different serialization"):
            value = self.api.decode(published)
            if mutation == "extra semantic key":
                value["undeclared_publication_change"] = True
            elif mutation == "wrong published leaf":
                value["actual_native_worker_processes"][0]["argv"][7] += "/changed"
            elif mutation == "wrong scalar type":
                value["actual_native_worker_processes"][0]["argv"][15] = False
            raw = self.api.encode(value) if mutation != "different serialization" else published + b"\n"
            with self.subTest(publication_mutation=mutation), self.changed(name, raw):
                with self.assertRaisesRegex(ValueError, "complete published historical summary differs"):
                    self.author.generate(self.source)
        for mutation in ("self-signed public pin", "unknown publication member", "authority",
                         "extra leaf", "old identity"):
            changed = copy.deepcopy(declaration)
            if mutation == "self-signed public pin":
                changed["published_source"]["identity"] = self.api.record(published + b"\n")
            elif mutation == "unknown publication member":
                changed["unreviewed"] = {}
            elif mutation == "authority":
                changed["historical_qualification_transferred"] = True
            elif mutation == "extra leaf":
                changed["string_leaf_changes"].append(copy.deepcopy(
                    changed["string_leaf_changes"][0]))
            else:
                changed["original_source"]["identity"]["sha256"] = "0" * 64
            with self.subTest(publication_declaration=mutation), patch.object(
                    self.author, "HISTORICAL_PUBLICATION", changed):
                with self.assertRaisesRegex(ValueError, "fixed historical publication declaration differs"):
                    self.author.generate(self.source)

    def test_original_source_owner_is_changed_only_at_its_explicit_map_pin(self):
        path = self.source / self.author.OWNER
        old = (self.source / HERE / "retained" / self.author.OWNER).read_bytes()
        mapping = (self.source / self.author.MAP).read_bytes()
        before = "MAP_PIN = " + repr(self.author.pin((self.source / HERE / "retained" / self.author.MAP).read_bytes())) + "\n"
        after = "MAP_PIN = " + repr(self.author.pin(mapping)) + "\n"
        expected, _ = self.author.replace(old, [[before, after]])
        self.assertEqual(path.read_bytes(), expected)
        with self.changed(self.author.OWNER, expected + b"\n"):
            self.rejects()

    def test_preparation_keeps_all_original_profiles_and_function_bodies(self):
        old = (self.source / HERE / "retained" / self.author.PREPARE).read_bytes()
        new = (self.source / self.author.PREPARE).read_bytes()
        functions = lambda raw: {node.name: ast.dump(node, include_attributes=False)
                                for node in ast.parse(raw).body
                                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
        self.assertEqual(functions(old), functions(new))
        def profiles(raw):
            node, = [node for node in ast.parse(raw).body if isinstance(node, ast.Assign)
                     and any(isinstance(target, ast.Name) and target.id == "NATIVE_PUBLIC_PROFILES"
                             for target in node.targets)]
            self.assertIsInstance(node.value, ast.Dict)
            self.assertTrue(all(isinstance(key, ast.Constant) and isinstance(key.value, str)
                                for key in node.value.keys))
            names = [key.value for key in node.value.keys]
            self.assertEqual(len(names), len(set(names)))
            # Original profiles contain named constants as well as literals.
            # Compare their complete expression trees without evaluating or
            # rewriting the original source, including each constant reference.
            return {key.value: ast.dump(value, include_attributes=False)
                    for key, value in zip(node.value.keys, node.value.values, strict=True)}
        before, after = profiles(old), profiles(new)
        self.assertEqual(set(after) - set(before),
                         {self.author.PROFILE, *self.author.RETAINED_SOURCE_PROFILES})
        for name, expected in self.author.RETAINED_SOURCE_PROFILES.items():
            self.assertEqual(after[name],
                             ast.dump(ast.parse(repr(expected), mode="eval").body,
                                      include_attributes=False))
        self.assertEqual({name: after[name] for name in before}, before)
        self.assertEqual((self.source / self.author.MIGRATION).read_bytes(),
                         (self.source / HERE / "retained" / self.author.MIGRATION).read_bytes())

    def test_original_physical_readers_keep_1554_1539_and_296_domains(self):
        prepare = module("current_service_original_preparation", self.source / self.author.PREPARE)
        restored, excluded, report = prepare.historical_native_graph(self.source)
        self.assertEqual(report["public_extension_prior_source_count"], 1554)
        self.assertEqual(report["complete_prior_bound_sources"], 1539)
        self.assertEqual(report["historical_input_native_sources"], 296)
        self.assertIs(report["complete_prior_source_bytes_and_modes_checked"], True)
        self.assertIs(report["historical_admission_only"], True)
        self.assertIs(report["current_product_qualified"], False)
        self.assertTrue(restored)
        self.assertTrue(excluded)
        unknown = self.source / "native/unreviewed-current-service-control.S"
        unknown.write_bytes(b"unreviewed current native source\n")
        try:
            with self.assertRaisesRegex(ValueError, "unknown or mixed members"):
                prepare.historical_native_graph(self.source)
        finally:
            unknown.unlink()

    def test_whole_predecessor_binding_and_map_inverses_are_byte_identical(self):
        capture = self.author.Capture(self.source, self.api)
        old = self.author.retained(self.source, self.api, capture)
        relation = self.api.decode((self.source / self.author.RELATION).read_bytes())
        mapping = self.api.decode((self.source / self.author.MAP).read_bytes())
        binding = self.api.decode((self.source / self.author.BINDING).read_bytes())
        self.assertEqual(self.author.inverse_mapping(self.api, old, mapping, relation), old[self.author.MAP])
        self.assertEqual(self.author.inverse_binding(self.api, old, binding, relation), old[self.author.BINDING])
        capture.recheck()

    def test_path_replacement_after_actual_owner_admission_is_refused(self):
        api = self.author.api_at(self.source)
        original_module = api.module
        selected = "native/request_pending_transition_v2.hepta"
        path = self.source / selected
        raw = path.read_bytes()
        changed = False
        def loader(root, name, captured=None):
            nonlocal changed
            value = original_module(root, name, captured)
            if name == self.author.OWNER:
                verify = value.verify_current
                def observe_then_replace(candidate):
                    nonlocal changed
                    report = verify(candidate)
                    replacement = self.base / "changed-after-owner.md"
                    replacement.write_bytes(raw + b"changed after actual admission\n")
                    replacement.chmod(0o644)
                    os.replace(replacement, path)
                    changed = True
                    return report
                value.verify_current = observe_then_replace
            return value
        try:
            with patch.object(self.author, "api_at", return_value=api), patch.object(api, "module", side_effect=loader):
                with self.assertRaisesRegex(ValueError, "captured source changed after admission"):
                    self.author.generate(self.source)
            self.assertTrue(changed)
        finally:
            path.write_bytes(raw)
            path.chmod(0o644)


    def test_complete_3321_source_predecessor_replays_unchanged_v1_author(self):
        previous = self.base / "complete-predecessor-3321"
        previous.mkdir()
        capture = self.author.Capture(self.source, self.api)
        retained = self.author.retained(self.source, self.api, capture)
        names = set(self.original["sources"]) | set(self.author.RETAINED)
        for name in sorted(names):
            if name == self.author.HISTORICAL_PUBLICATION["path"]:
                raw, _identity = self.history.read()
                mode = 0o644
            elif name in retained:
                raw = retained[name]
                mode = stat.S_IMODE((self.source / HERE / "retained" / name).stat().st_mode)
            else:
                source = self.source / name
                raw = source.read_bytes()
                mode = stat.S_IMODE(source.stat().st_mode)
            if name in self.original["sources"]:
                self.assertEqual(self.author.pin(raw), self.original["sources"][name])
            destination = previous / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(raw)
            destination.chmod(mode)
        original_author = "authoring/current_registry_source_v1/integrate_source.py"
        prior = module("unchanged_3321_source_predecessor", previous / original_author)
        result = prior.generate(previous)
        self.assertEqual(result["predecessor_source_count"], 3296)
        self.assertEqual(result["current_source_count"], 3321)
        self.assertEqual((previous / prior.BINDING).read_bytes(), retained[self.author.BINDING])
        self.assertEqual((previous / prior.MAP).read_bytes(), retained[self.author.MAP])
        self.assertEqual((previous / prior.PREPARE).read_bytes(), retained[self.author.PREPARE])
        for name in prior.FALSE_FLAGS:
            self.assertIs(result[name], False)
        capture.recheck()


    def test_original_executable_qualifier_modes_are_preserved(self):
        name = "authoring/worker_terminal_failure_v1/qualify_worker.py"
        for selected in (name, "authoring/current_registry_source_v1/retained/" + name):
            with self.subTest(path=selected):
                self.assertEqual(stat.S_IMODE((self.source / selected).stat().st_mode), 0o755)
                with self.changed(selected, mode=0o644):
                    self.rejects()


    def test_original_predecessor_source_controls_execute_unchanged(self):
        previous = self.base / "predecessor-original-controls-3321"
        previous.mkdir()
        capture = self.author.Capture(self.source, self.api)
        retained = self.author.retained(self.source, self.api, capture)
        relation = self.api.decode((self.source / self.author.RELATION).read_bytes())
        additions = set(relation["new_source_paths"])
        present = {path.relative_to(self.source).as_posix()
                   for path in self.source.rglob("*") if path.is_file()}
        self.assertTrue(additions <= present)
        prior_paths = (present - additions) | set(PHYSICAL_PREDECESSOR)
        physical_retained = {}
        for name, expected_sha256 in PHYSICAL_PREDECESSOR.items():
            selected = HERE + "retained_physical_92d/" + Path(name).name
            self.assertIn(name, additions)
            self.assertIn(selected, additions)
            self.assertEqual(self.author.pin(capture.take(selected))["sha256"], expected_sha256)
            self.assertEqual(capture.record(selected), self.reviewed["files"][selected])
            physical_retained[name] = selected
        # The original inode reader also owns native attachments outside the
        # 3321-member public binding. Its complete physical predecessor has
        # 4532 files; a binding-only copy cannot exercise the original reader.
        self.assertEqual(len(prior_paths), 4532)
        self.assertTrue(set(self.original["sources"]) <= prior_paths)
        identities = {}
        for name in sorted(prior_paths):
            selected = physical_retained.get(name, HERE + "retained/" + name if name in retained else name)
            source = self.source / selected
            if name == self.author.HISTORICAL_PUBLICATION["path"]:
                raw, before = self.history.read()
                copied_mode = 0o644
            else:
                raw, before = self.api.physical(source)
                copied_mode = stat.S_IMODE(source.stat().st_mode)
            if name in self.original["sources"]:
                self.assertEqual(self.author.pin(raw), self.original["sources"][name])
            target = previous / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(copied_mode)
            copied, after = self.api.physical(target)
            self.assertEqual(copied, raw)
            identities[name] = (selected, before, after)
        # Keep the complete bytes in independent owned files while the original
        # controls allocate their own snapshots. Recheck both physical identities
        # and every copied byte afterward without a second in-memory source tree.
        del raw, copied
        original = module("unchanged_registry_v1_controls",
                          previous / "authoring/current_registry_source_v1/source_controls.py")
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(original.CurrentServiceSourceControls)
        self.assertEqual(suite.countTestCases(), 16)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        self.assertEqual(result.testsRun, 16)
        self.assertTrue(result.wasSuccessful())
        self.assertFalse(result.skipped or result.expectedFailures or result.unexpectedSuccesses)
        for name, (selected, before, after) in identities.items():
            if name == self.author.HISTORICAL_PUBLICATION["path"]:
                current, current_identity = self.history.read()
            else:
                current, current_identity = self.api.physical(self.source / selected)
            copied, copy_identity = self.api.physical(previous / name)
            self.assertEqual(current_identity, before)
            self.assertEqual(copy_identity, after)
            self.assertEqual(current, copied)
        capture.recheck()

    def test_each_added_component_input_retains_its_complete_reviewed_bytes(self):
        for name in self.reviewed["files"]:
            with self.subTest(path=name), self.changed(name, (self.source / name).read_bytes() + b"\n"):
                self.rejects()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--historical-fixture", required=True, type=Path,
                        help="explicit task-private MANIFEST.json from the fixed 8dadd Git source")
    HISTORICAL_FIXTURE = parser.parse_args().historical_fixture
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CurrentServiceSourceControls)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    complete = expected == 18 and result.testsRun == expected
    clean = not (result.errors or result.failures or result.skipped
                 or result.expectedFailures or result.unexpectedSuccesses)
    raise SystemExit(0 if complete and clean and result.wasSuccessful() else 1)
