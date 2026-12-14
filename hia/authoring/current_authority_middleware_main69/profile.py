#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admit the complete main69 middleware relation without changing the old author."""
from __future__ import annotations

import ast
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import types

HERE = "authoring/current_authority_middleware_main69"
PRIOR = "authoring/current_authority_middleware"
PROFILE = "current-middleware-main69-v1"
FILES = ("INPUTS.json", "SOURCE_RELATION.json", "profile.py", "qualify.py",
         "test_source.py", "composition.json", "README.md")
OLD_FILES = ("Cargo.lock", "INPUTS.json", "README.md", "composition.json",
             "probes.rs", "qualify.py", "source.py", "test_source.py")
BASELINE = {"runtime_commit": "11b6a06a93f982120694389b136f5efed6e3c940",
            "runtime_tree": "2553f3a756b76edb816f1faf1aeaedc5d298cd37"}


def require(ok, message):
    if not ok:
        raise ValueError("current main69 middleware: " + message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def pairs(rows):
    value = {}
    for key, item in rows:
        require(key not in value, "duplicate profile key")
        value[key] = item
    return value


def document(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=pairs)


def dump(node):
    return ast.dump(node, include_attributes=False)


def node(text, expression=False):
    return ast.parse(text, mode="eval").body if expression else ast.parse(text).body[0]


NODE_RULES = (
    ("return root, dict(value, files=files)",
     "return _profile_author(root, dict(value, files=files))", False, 1),
    ('inputs = document(author_root / HERE / "INPUTS.json")',
     "inputs = _profile_input_document(author_root, runtime_commit, runtime_tree)", False, 1),
    ('return {"runtime": value, "binding": pin(raw), "bound_sources": len(bound), "inputs": inputs}, captured',
     'return _profile_capture({"runtime": value, "binding": pin(raw), "bound_sources": len(bound), "inputs": inputs}, captured, author_root)', False, 1),
    ('pin(captured[name]) == {key: previous[name][key] for key in ("bytes", "sha256")}',
     '_profile_original_equal(name, captured[name], {key: previous[name][key] for key in ("bytes", "sha256")})', True, 1),
    ("capture_source(runtime, author_root)",
     "capture_source(runtime, author_root, args.runtime_commit, args.runtime_tree)", True, 2),
)
CLI_BEFORE = 'parser.add_argument("--reference-qualification-sha256", required=True)'
CLI_AFTER = CLI_BEFORE + '\nparser.add_argument("--runtime-commit", required=True)\nparser.add_argument("--runtime-tree", required=True)'


def replace_node(tree, before, after, count):
    matches = 0

    class Replace(ast.NodeTransformer):
        def visit(self, current):
            nonlocal matches
            if isinstance(current, ast.AST) and dump(current) == dump(before):
                matches += 1
                return copy.deepcopy(after)
            return super().visit(current)

    result = Replace().visit(tree)
    require(matches == count, "complete qualification node context differs")
    return result


def replace_statements(tree, before, after):
    matches = 0
    wanted = [dump(item) for item in before]

    def walk(current):
        nonlocal matches
        for field, value in ast.iter_fields(current):
            if isinstance(value, list):
                output, offset = [], 0
                while offset < len(value):
                    segment = value[offset:offset + len(before)]
                    if (len(segment) == len(before) and all(isinstance(x, ast.AST) for x in segment)
                            and [dump(x) for x in segment] == wanted):
                        output.extend(copy.deepcopy(after))
                        offset += len(before)
                        matches += 1
                    else:
                        item = value[offset]
                        if isinstance(item, ast.AST):
                            walk(item)
                        output.append(item)
                        offset += 1
                setattr(current, field, output)
            elif isinstance(value, ast.AST):
                walk(value)
    walk(tree)
    require(matches == 1, "explicit CLI statement context differs")
    return tree


def arguments(tree, reverse=False):
    old = ast.parse("def capture_source(runtime, author_root): pass").body[0].args
    new = ast.parse("def capture_source(runtime, author_root, runtime_commit, runtime_tree): pass").body[0].args
    before, after = (new, old) if reverse else (old, new)
    found = [x for x in ast.walk(tree) if isinstance(x, ast.FunctionDef) and x.name == "capture_source"]
    require(len(found) == 1 and dump(found[0].args) == dump(before), "capture signature context differs")
    found[0].args = copy.deepcopy(after)


def restore(selected):
    tree = copy.deepcopy(selected)
    tree = replace_statements(tree, ast.parse(CLI_AFTER).body, ast.parse(CLI_BEFORE).body)
    for before, after, expression, count in reversed(NODE_RULES):
        tree = replace_node(tree, node(after, expression), node(before, expression), count)
    arguments(tree, reverse=True)
    return tree


def validate_selected(selected, original):
    require(dump(restore(selected)) == dump(ast.parse(original)),
            "whole original qualification AST inverse differs")


def select(raw):
    original = ast.parse(raw)
    tree = copy.deepcopy(original)
    arguments(tree)
    for before, after, expression, count in NODE_RULES:
        tree = replace_node(tree, node(before, expression), node(after, expression), count)
    tree = replace_statements(tree, ast.parse(CLI_BEFORE).body, ast.parse(CLI_AFTER).body)
    validate_selected(tree, raw)
    selected = (ast.unparse(ast.fix_missing_locations(tree)) + "\n").encode()
    require(dump(ast.parse(selected)) == dump(tree), "selected qualification serialization differs")
    return selected, {
        "original": pin(raw), "selected": pin(selected),
        "whole_original_qualification_ast_inverse_exact": True,
        "node_changes": [{"before": a, "after": b, "expression": expression, "count": count}
                         for a, b, expression, count in NODE_RULES],
        "explicit_runtime_tuple_arguments_added": 2,
        "capture_signature_only_adds_explicit_runtime_tuple": True,
        "original_process_limits_and_case_bodies_unchanged": True,
        "original_default_and_native_replay_rows": 486,
    }


def revert_main(current, relation):
    record = relation["files"]["src/main.rs"]
    require(pin(current) == record["current"], "current complete main source differs")
    value = current.decode()
    require(len(record["changes"]) == 3 and record["whole_original_source_inverse_exact"] is True,
            "complete main relation inventory differs")
    for row in reversed(record["changes"]):
        require(row["count"] == 1 and row["before"] != row["after"]
                and value.count(row["after"]) == 1, "complete main inverse context differs")
        value = value.replace(row["after"], row["before"])
    original = value.encode()
    require(pin(original) == record["prior"], "whole original main inverse differs")
    return original


class Profile:
    def __init__(self, root):
        self.root = Path(root).resolve(strict=True)
        self.inputs = document(self.root / HERE / "INPUTS.json")
        self.relation = document(self.root / HERE / "SOURCE_RELATION.json")
        require(self.inputs["schema"] == "hepta.runtime.middleware-main69-inputs.v1"
                and self.inputs["profile"] == PROFILE
                and self.inputs["explicit_runtime_commit_and_tree_required"] is True
                and self.inputs["baseline_runtime"] == BASELINE, "explicit input profile differs")
        require(self.relation["schema"] == "hepta.runtime.middleware-main69-complete-source-relation.v1"
                and self.relation["profile"] == PROFILE
                and set(self.relation["files"]) == {"src/main.rs"}
                and len(self.relation["selected_files"]) == 17
                and self.relation["selected_17_complete_sources_equal"] is True
                and self.relation["candidate_execution_qualified"] is False,
                "complete source relation scope differs")
        expected = {PRIOR + "/" + name for name in OLD_FILES}
        require(set(self.inputs["prior_author"]) == expected, "complete original author inventory differs")
        for name, item in self.inputs["prior_author"].items():
            require(pin((self.root / name).read_bytes()) == item, "original author changed: " + name)
        baseline_raw = (self.root / PRIOR / "INPUTS.json").read_bytes()
        require(pin(baseline_raw) == self.inputs["baseline_inputs"], "original tuple manifest changed")
        self.baseline = json.loads(baseline_raw, object_pairs_hook=pairs)
        require({k: self.baseline[k] for k in BASELINE} == BASELINE, "original Runtime tuple changed")
        source_path = self.root / PRIOR / "source.py"
        source_raw = source_path.read_bytes()
        require(pin(source_raw) == self.inputs["prior_author"][PRIOR + "/source.py"],
                "current source author changed before execution")
        self.source = types.ModuleType("_admitted_main69_middleware_source")
        self.source.__file__ = str(source_path)
        exec(compile(source_raw, str(source_path), "exec"), self.source.__dict__)
        require(set(self.inputs["files"]) == set(self.baseline["files"]) == set(self.source.INPUTS)
                and len(self.inputs["files"]) == 23, "complete 23 input source inventory differs")
        changed = [name for name in self.inputs["files"]
                   if self.inputs["files"][name] != self.baseline["files"][name]]
        require(changed == ["src/main.rs"], "unlisted production/reference input changed")
        require(self.relation["files"]["src/main.rs"]["prior"]
                == {k: self.baseline["files"]["src/main.rs"][k] for k in ("bytes", "sha256")}
                and self.relation["files"]["src/main.rs"]["current"]
                == {k: self.inputs["files"]["src/main.rs"][k] for k in ("bytes", "sha256")},
                "main relation and complete source pins disagree")

    def input_document(self, author_root, runtime_commit, runtime_tree):
        require(Path(author_root).resolve() == self.root, "qualification author root changed")
        require(all(isinstance(value, str) and re.fullmatch("[0-9a-f]{40}", value)
                    for value in (runtime_commit, runtime_tree)), "explicit exact Runtime tuple required")
        return {"schema": "hepta.runtime.current-authority-middleware-inputs.v1",
                "runtime_commit": runtime_commit, "runtime_tree": runtime_tree,
                "files": self.inputs["files"], "explicit_current_profile": PROFILE,
                "prior_runtime_qualification_transferred": False}

    def original_equal(self, name, raw, expected):
        require(name in self.inputs["files"], "unknown upstream comparison member")
        require(pin(raw) == {k: self.inputs["files"][name][k] for k in ("bytes", "sha256")},
                "actual current upstream comparison member changed")
        original = revert_main(raw, self.relation) if name == "src/main.rs" else raw
        baseline = {k: self.baseline["files"][name][k] for k in ("bytes", "sha256")}
        require(expected == baseline, "original corpus current-comparison owner differs")
        return pin(original) == expected

    def compare_composition(self, captured):
        require(set(captured) == set(self.inputs["files"]), "incomplete current input capture")
        for name, raw in captured.items():
            require(pin(raw) == {k: self.inputs["files"][name][k] for k in ("bytes", "sha256")},
                    "captured current source changed: " + name)
        original = dict(captured)
        original["src/main.rs"] = revert_main(captured["src/main.rs"], self.relation)
        for name, raw in original.items():
            require(pin(raw) == {k: self.baseline["files"][name][k] for k in ("bytes", "sha256")},
                    "complete original inverse input differs: " + name)
        probes = (self.root / PRIOR / "probes.rs").read_bytes()
        prior_files, _ = self.source.compose(original, probes)
        current_files, current_relation = self.source.compose(captured, probes)
        require(set(current_files) == set(prior_files) == set(self.relation["selected_files"]),
                "selected 17 construction inventory differs")
        for name, raw in current_files.items():
            require(raw == prior_files[name] and pin(raw) == self.relation["selected_files"][name],
                    "selected complete current construction differs: " + name)
        return {
            "profile": PROFILE, "complete_current_inputs": 23,
            "complete_main_inverse": self.relation["files"]["src/main.rs"],
            "selected_complete_files": {name: pin(raw) for name, raw in current_files.items()},
            "selected_17_complete_byte_comparison": True,
            "current_source_compilation_required": True,
            "prior_qualification_transferred": False,
            "complete_mcp_http_listener_qualified": False,
            "current_composition_relation": current_relation,
        }

    def capture(self, value, captured, author_root):
        require(Path(author_root).resolve() == self.root, "current capture author root changed")
        value["explicit_current_source_relation"] = self.compare_composition(captured)
        return value, captured

    def author(self, root, value):
        require(Path(root).resolve() == self.root, "current author root changed")
        rows = subprocess.check_output(["git", "-C", str(root), "ls-tree", "-rz", "HEAD", "--", HERE], timeout=30)
        actual = {}
        for row in rows.split(b"\0"):
            if not row:
                continue
            metadata, name = row.decode().split("\t")
            mode, kind, blob = metadata.split()
            path = self.root / name
            require(kind == "blob" and mode in ("100644", "100755")
                    and path.is_file() and not path.is_symlink(), "current author input kind differs")
            raw = path.read_bytes()
            require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == blob,
                    "complete current author Git bytes changed")
            actual[name] = dict(pin(raw), git_blob=blob, mode=mode)
        require(set(actual) == {HERE + "/" + name for name in FILES},
                "complete current profile author inventory differs")
        _, selection = select((self.root / PRIOR / "qualify.py").read_bytes())
        value["explicit_current_profile"] = {
            "name": PROFILE, "files": actual,
            "complete_original_qualification_selection": selection,
        }
        return self.root, value

    def namespace(self):
        raw = (self.root / PRIOR / "qualify.py").read_bytes()
        require(pin(raw) == self.inputs["prior_author"][PRIOR + "/qualify.py"],
                "complete original qualification author changed")
        selected, relation = select(raw)
        namespace = {
            "__name__": "_selected_current_main69_middleware",
            "__file__": str(self.root / HERE / "qualify.py"),
            "_profile_author": self.author,
            "_profile_input_document": self.input_document,
            "_profile_capture": self.capture,
            "_profile_original_equal": self.original_equal,
        }
        exec(compile(selected, str(self.root / HERE / "qualify.py"), "exec"), namespace)
        namespace["PROFILE_SELECTION_RELATION"] = relation
        return namespace
