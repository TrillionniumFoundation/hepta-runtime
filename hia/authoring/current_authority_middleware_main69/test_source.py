#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Independent refusal controls for the explicit main69 source relation."""
import ast
import copy
from pathlib import Path
import types
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PATH = HERE / "profile.py"
profile = types.ModuleType("main69_profile_under_test")
profile.__file__ = str(PATH)
exec(compile(PATH.read_bytes(), str(PATH), "exec"), profile.__dict__)


class Main69ProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile = profile.Profile(ROOT)
        cls.original = (ROOT / profile.PRIOR / "qualify.py").read_bytes()
        cls.selected, cls.selection = profile.select(cls.original)
        cls.captured = {name: (ROOT / name).read_bytes() for name in cls.profile.inputs["files"]}
        # These are source-relation controls, not a Runtime qualification. In an
        # author-only parent checkout reconstruct exactly the already-observed
        # main69 file from the complete reviewed three-change relation.
        main = cls.captured["src/main.rs"]
        record = cls.profile.relation["files"]["src/main.rs"]
        if profile.pin(main) == record["prior"]:
            text = main.decode()
            for row in record["changes"]:
                assert text.count(row["before"]) == row["count"] == 1
                text = text.replace(row["before"], row["after"])
            main = text.encode()
        assert profile.pin(main) == record["current"]
        cls.captured["src/main.rs"] = main

    def test_whole_original_qualification_ast_is_exactly_recoverable(self):
        profile.validate_selected(ast.parse(self.selected), self.original)
        self.assertTrue(self.selection["whole_original_qualification_ast_inverse_exact"])
        self.assertEqual(self.selection["explicit_runtime_tuple_arguments_added"], 2)
        self.assertEqual(self.selection["original_default_and_native_replay_rows"], 486)
        self.assertEqual([row["count"] for row in self.selection["node_changes"]], [1, 1, 1, 1, 2])

    def test_inverse_rejects_weakened_complete_expected_output_comparison(self):
        text = self.selected.decode()
        self.assertEqual(text.count("require(output == expected,"), 1)
        changed = text.replace("require(output == expected,", "require(output != expected,")
        with self.assertRaisesRegex(ValueError, "whole original qualification AST inverse"):
            profile.validate_selected(ast.parse(changed), self.original)

    def test_inverse_rejects_changed_original_fresh_build_deadline(self):
        tree = ast.parse(self.selected)
        found = [item for item in ast.walk(tree) if isinstance(item, ast.Constant)
                 and type(item.value) is int and item.value == 300]
        self.assertEqual(len(found), 1)
        found[0].value = 301
        with self.assertRaisesRegex(ValueError, "whole original qualification AST inverse"):
            profile.validate_selected(tree, self.original)

    def test_inverse_rejects_an_added_skip_of_an_original_replay_domain(self):
        tree = ast.parse(self.selected)
        nodes = [item for item in ast.walk(tree) if isinstance(item, ast.For)
                 and isinstance(item.iter, ast.Name) and item.iter.id == "DOMAINS"]
        self.assertGreater(len(nodes), 0)
        nodes[0].body.insert(0, ast.Continue())
        with self.assertRaisesRegex(ValueError, "whole original qualification AST inverse"):
            profile.validate_selected(tree, self.original)

    def test_cli_requires_both_full_runtime_git_identities(self):
        namespace = self.profile.namespace()
        doc = self.profile.input_document(ROOT, "1" * 40, "2" * 40)
        self.assertEqual(doc["runtime_commit"], "1" * 40)
        self.assertEqual(doc["runtime_tree"], "2" * 40)
        self.assertFalse(doc["prior_runtime_qualification_transferred"])
        for commit, tree in (("", "2" * 40), ("1" * 39, "2" * 40),
                             ("1" * 40, "x" * 40), (None, "2" * 40)):
            with self.assertRaisesRegex(ValueError, "explicit exact Runtime tuple"):
                self.profile.input_document(ROOT, commit, tree)
        arguments = [item.arg for item in ast.parse(self.selected).body
                     if isinstance(item, ast.FunctionDef) and item.name == "capture_source"
                     for item in item.args.args]
        self.assertEqual(arguments, ["runtime", "author_root", "runtime_commit", "runtime_tree"])
        self.assertEqual(namespace["COMPILER"]["commit"], "d5e29598a4834e65e283099c20b3cfb6cb69c0e2")

    def test_original_inputs_and_all_eight_original_author_files_are_unchanged(self):
        self.assertEqual(self.profile.inputs["baseline_runtime"], profile.BASELINE)
        self.assertEqual(len(self.profile.inputs["prior_author"]), 8)
        for name, expected in self.profile.inputs["prior_author"].items():
            self.assertEqual(profile.pin((ROOT / name).read_bytes()), expected)
        self.assertEqual(self.profile.baseline["runtime_commit"], profile.BASELINE["runtime_commit"])
        self.assertEqual(self.profile.baseline["runtime_tree"], profile.BASELINE["runtime_tree"])

    def test_complete_main_source_inverse_retains_the_old_logging_source(self):
        original = profile.revert_main(self.captured["src/main.rs"], self.profile.relation)
        expected = {key: self.profile.baseline["files"]["src/main.rs"][key]
                    for key in ("bytes", "sha256")}
        self.assertEqual(profile.pin(original), expected)
        self.assertIn(b"struct StderrSubscriber", original)
        self.assertIn(b"mcp_logging::install(level)?", self.captured["src/main.rs"])

    def test_main_inverse_rejects_any_extra_complete_file_change(self):
        with self.assertRaisesRegex(ValueError, "current complete main source"):
            profile.revert_main(self.captured["src/main.rs"] + b"\n", self.profile.relation)

    def test_main_inverse_rejects_changed_prior_reconstruction(self):
        relation = copy.deepcopy(self.profile.relation)
        relation["files"]["src/main.rs"]["changes"][0]["before"] += "// changed inverse\n"
        with self.assertRaisesRegex(ValueError, "whole original main inverse"):
            profile.revert_main(self.captured["src/main.rs"], relation)

    def test_main_inverse_rejects_missing_or_ambiguous_context(self):
        relation = copy.deepcopy(self.profile.relation)
        relation["files"]["src/main.rs"]["changes"][0]["after"] = "never-existing exact context"
        with self.assertRaisesRegex(ValueError, "complete main inverse context"):
            profile.revert_main(self.captured["src/main.rs"], relation)

    def test_all_23_inputs_and_17_complete_constructed_files_match(self):
        relation = self.profile.compare_composition(self.captured)
        self.assertEqual(relation["complete_current_inputs"], 23)
        self.assertEqual(len(relation["selected_complete_files"]), 17)
        self.assertTrue(relation["selected_17_complete_byte_comparison"])
        self.assertTrue(relation["current_source_compilation_required"])
        self.assertFalse(relation["prior_qualification_transferred"])
        self.assertFalse(relation["complete_mcp_http_listener_qualified"])

    def test_composition_rejects_incomplete_capture(self):
        changed = dict(self.captured)
        del changed["Cargo.lock"]
        with self.assertRaisesRegex(ValueError, "incomplete current input capture"):
            self.profile.compare_composition(changed)

    def test_composition_rejects_changed_complete_current_owner(self):
        changed = dict(self.captured)
        changed["src/mcp/runtime/caller_scope.rs"] += b"\n"
        with self.assertRaisesRegex(ValueError, "captured current source changed"):
            self.profile.compare_composition(changed)

    def test_composition_rejects_unlisted_source(self):
        changed = dict(self.captured, unlisted=b"")
        with self.assertRaisesRegex(ValueError, "incomplete current input capture"):
            self.profile.compare_composition(changed)

    def test_corpus_guard_checks_every_original_current_comparison_owner(self):
        for name in ("Cargo.toml", "Cargo.lock", "src/main.rs",
                     "src/mcp/runtime/caller_scope.rs",
                     "src/mcp/runtime/operation_crypto.rs", "src/mcp/runtime/search_jobs.rs"):
            expected = {key: self.profile.baseline["files"][name][key] for key in ("bytes", "sha256")}
            self.assertTrue(self.profile.original_equal(name, self.captured[name], expected))

    def test_corpus_guard_refuses_a_changed_original_expected_owner(self):
        name = "src/main.rs"
        expected = {key: self.profile.baseline["files"][name][key] for key in ("bytes", "sha256")}
        expected["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "original corpus current-comparison owner"):
            self.profile.original_equal(name, self.captured[name], expected)

    def test_corpus_guard_refuses_substituted_current_main(self):
        name = "src/main.rs"
        expected = {key: self.profile.baseline["files"][name][key] for key in ("bytes", "sha256")}
        wrong = profile.revert_main(self.captured[name], self.profile.relation)
        with self.assertRaisesRegex(ValueError, "actual current upstream comparison member"):
            self.profile.original_equal(name, wrong, expected)

    def test_new_profile_does_not_grant_whole_graph_or_listener_qualification(self):
        scope = self.profile.namespace()["SCOPE"]
        for name in ("complete_mcp_http_listener_qualified", "public_route_qualified",
                     "whole_public_graph_current", "production_activated", "old_stack_removal_qualified"):
            self.assertIs(scope[name], False)

    def test_original_143_registry_closure_and_locked_feature_edges_remain(self):
        result = self.profile.source.dependencies(self.captured["Cargo.lock"],
            (ROOT / profile.PRIOR / "Cargo.lock").read_bytes())
        self.assertEqual(result["complete_registry_packages"], 143)
        self.assertTrue(result["all_versions_checksums_and_feature_edges_within_current_target"])


if __name__ == "__main__":
    unittest.main()
