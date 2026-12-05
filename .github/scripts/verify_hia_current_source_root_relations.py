#!/usr/bin/env python3
"""Verify the exact finite-source relation without importing a product."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path

EVIDENCE = "docs/evidence/hia-current-source-root-boundary-20261204-b1359"
RELATION_SHA256 = "3399c65f636b83597d76b47e9a3f594b4e6531a904300176eae0213906419d77"
FILES = (
    "tests/hia_current_runtime_source_scope.py",
    "tests/hia_current_native_campaign.py",
    "tests/hia_current_native_acceptance.py",
    "tests/hia_current_native_lifecycle.py",
    "tests/hia_current_rust_native_campaign.py",
    "tests/hia_current_rust_native_acceptance.py",
    ".github/scripts/hia_common_candidate.py",
    "tests/test_hia_current_runtime_source_scope.py",
    ".github/scripts/test_hia_common_candidate_current_scope.py",
    "tests/hia_current_installed_workspace_toolchain.py",
)
MODERN = FILES[1:6]


def require(value, message):
    if not value:
        raise AssertionError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def functions(raw):
    text = raw.decode()
    return {node.name: ast.get_source_segment(text, node) for node in ast.parse(text).body
            if isinstance(node, (ast.FunctionDef, ast.ClassDef))}


def methods(raw):
    text = raw.decode()
    result = {}
    for cls in (node for node in ast.parse(text).body if isinstance(node, ast.ClassDef)):
        for node in cls.body:
            if isinstance(node, ast.FunctionDef):
                result[cls.name + "." + node.name] = ast.get_source_segment(text, node)
    return result


def constant(raw, name):
    for node in ast.parse(raw).body:
        if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == name
                                               for target in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError("missing fixed constant: " + name)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    args = parser.parse_args()
    root = args.source.absolute()
    require(root.resolve(strict=True) == root, "canonical finite source root required")
    relation_raw = (root / EVIDENCE / "SOURCE-RELATION.json").read_bytes()
    require(pin(relation_raw)["sha256"] == RELATION_SHA256, "frozen complete relation differs")
    relation = json.loads(relation_raw)
    require(relation["parent"] == "2a951c4f7d91f280a8ae036533670eda2d570856"
            and tuple(row["path"] for row in relation["files"]) == FILES, "source relation domain differs")
    before, after, rows = {}, {}, []
    for row in relation["files"]:
        name = row["path"]
        actual = (root / name).read_bytes()
        require(pin(actual) == row["after"], "complete candidate differs: " + name)
        restored = actual.decode()
        for edit in reversed(row["edits"]):
            require(restored.count(edit["after"]) == 1, "inverse anchor is not unique: " + name)
            restored = restored.replace(edit["after"], edit["before"], 1)
        original = restored.encode()
        require(pin(original) == row["before"], "complete inverse differs: " + name)
        forward = restored
        for edit in row["edits"]:
            require(forward.count(edit["before"]) == 1, "forward anchor is not unique: " + name)
            forward = forward.replace(edit["before"], edit["after"], 1)
        require(forward.encode() == actual, "whole forward differs: " + name)
        compile(actual, name, "exec")
        before[name], after[name] = original, actual
        rows.append({"path": name, "before": pin(original), "after": pin(actual),
                     "whole_inverse_equal": True, "whole_forward_equal": True})

    changed = {}
    for name in FILES[:7]:
        old, current = functions(before[name]), functions(after[name])
        difference = sorted(key for key in old if old[key] != current.get(key))
        added = sorted(set(current) - set(old))
        expected_changed = ["SourceScope"] if name == FILES[0] else ["verify"] if name == FILES[6] else ["main"]
        expected_added = ["source_root_boundary"] if name in (FILES[0], FILES[6]) else []
        require(difference == expected_changed and added == expected_added,
                "unrelated production function changed: " + name)
        changed[name] = {"changed": difference, "added": added}

    old_scope_methods = methods(before[FILES[0]])
    current_scope_methods = methods(after[FILES[0]])
    require(all(current_scope_methods.get(key) == value for key, value in old_scope_methods.items()),
            "an existing SourceScope method changed")
    require(set(current_scope_methods) - set(old_scope_methods) == {"SourceScope.admit_hepta"},
            "unexpected SourceScope method")
    require(functions(after[FILES[0]])["source_root_boundary"] ==
            functions(after[FILES[6]])["source_root_boundary"], "the two root guards differ")

    preserved_test_counts = {}
    for name, expected in ((FILES[7], 34), (FILES[8], 28)):
        old, current = methods(before[name]), methods(after[name])
        selected = {key: body for key, body in old.items() if key.rsplit(".", 1)[-1].startswith("test_")}
        require(len(selected) == expected and all(current.get(key) == body for key, body in selected.items()),
                "original finite test method changed: " + name)
        preserved_test_counts[name] = expected

    workspace = FILES[9]
    retained = (root / EVIDENCE / "ORIGINAL-RETAINED-TOOLCHAIN.py").read_bytes()
    old_observer = (root / EVIDENCE / "ORIGINAL-WORKSPACE-OBSERVER.py").read_bytes()
    original_ten = (root / EVIDENCE / "ORIGINAL-TOOLCHAIN-10-CONTROLS.py").read_bytes()
    workspace_tests = (root / "tests/test_hia_current_installed_workspace_scope_adapter.py").read_bytes()
    require(old_observer == before[workspace], "frozen old workspace observer differs")
    require(pin(retained) == {"bytes": 39139,
            "sha256": "b2c6b74b84379076f1ed88df408ad2e8b228cde84123d6cd0abaee1687a99973",
            "git_blob": "57cf07f0dcae733acb756a7386f956283f49d134"}, "retained observer differs")
    old, current = functions(old_observer), functions(after[workspace])
    require(sorted(key for key in old if old[key] != current.get(key)) ==
            ["checked_runtime_modules", "child", "launch", "pair_contract", "scope"],
            "unrelated original workspace function changed")
    require(sorted(set(current) - set(old)) == ["captured_runtime_scope", "captured_runtime_scope_module",
            "checked_parent_runtime_scope", "checked_source_roots"], "unexpected workspace dependency")
    require(functions(original_ten)["InstalledPairControls"] ==
            functions(workspace_tests)["InstalledPairControls"], "retained ten-method class changed")
    require(len([key for key in methods(original_ten) if key.rsplit(".", 1)[-1].startswith("test_")]) == 10,
            "retained toolchain control count differs")
    for name in ("TESTS", "AGGREGATE_SECONDS", "CLEANUP_SECONDS", "OWNER_SHA256", "INSTALLED_TOOLS"):
        require(constant(after[workspace], name) == constant(old_observer, name) == constant(retained, name),
                "retained toolchain selection or budget changed: " + name)
    for name in ("bind_pipeline_class", "owner_cleanup_closed", "checked_owner_result"):
        require(current[name] == functions(retained)[name], "retained tool/owner body changed: " + name)

    actual_tests = []
    source_names = ("F2-WORKSPACE-NATIVE.py.txt", "F2-WORKSPACE-CLI.py.txt", "F2-WORKSPACE-PIPELINE.py.txt")
    for (module, count, blob), name in zip(constant(after[workspace], "TESTS"), source_names):
        source = (root / EVIDENCE / name).read_bytes()
        actual_count = len([node for node in ast.walk(ast.parse(source))
                            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")])
        require(pin(source)["git_blob"] == blob and actual_count == count,
                "original forty-five-method source differs: " + module)
        actual_tests.append({"module": module, "methods": count, **pin(source), "executed": False})
    require(sum(row["methods"] for row in actual_tests) == 45, "original native method count differs")
    require(constant(after[workspace], "SOURCE_F") ==
            ("4783b6fae98d414f58b079385c32f7193c5d5c6f", "c00bf22540d06794fedf8f81117a9ebb916d761a"),
            "workspace F2 source differs")
    require(constant(after[workspace], "RUNTIME_SCOPE_READER_SHA256") == pin(after[FILES[0]])["sha256"],
            "workspace helper pin differs")
    for key, name in constant(after[workspace], "RUNTIME_MODULES").items():
        full_name = "tests/" + name
        content = after[full_name] if full_name in after else (root / full_name).read_bytes()
        require(pin(content)["sha256"] == constant(after[workspace], "RUNTIME_READER_SHA256")[key],
                "workspace Runtime reader pin differs")
    require(pin((root / "tests/hia_current_bootstrap_distribution.py").read_bytes())["sha256"] ==
            constant(after[workspace], "DISTRIBUTION_READER_SHA256"), "workspace distribution reader pin differs")
    require(constant(after[workspace], "AGGREGATE_SECONDS") == 1800
            and constant(after[workspace], "CLEANUP_SECONDS") == 3, "workspace aggregate budget differs")
    # Only the reviewed fixed files above are opened. The remaining Runtime
    # worktree is neither enumerated nor passed to a legacy source reader.
    result = {"schema": "hepta.runtime.current-source-root-boundary-relation-readback.v1",
              "passed": True, "files": rows, "unchanged_function_scope": changed,
              "preserved_finite_test_methods": preserved_test_counts,
              "preserved_neutral_tool_pair_methods": 10, "original_native_test_sources": actual_tests,
              "whole_runtime_physical_inventory": False, "native_tests_executed": 0,
              "installed_parent_qualified": False, "campaign_executed": False,
              "previous_36_local_observation_not_reused": relation["previous_unavailable_observation"]}
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
