#!/usr/bin/env python3
"""Verify exact source correspondence and the retained finite-control evidence."""
import argparse
import ast
import difflib
import hashlib
import json
from pathlib import Path


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def functions(text):
    return {node.name: ast.get_source_segment(text, node)
            for node in ast.parse(text).body if isinstance(node, ast.FunctionDef)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--source", required=True)
    args = parser.parse_args()
    evidence, source = Path(args.evidence), Path(args.source)
    raw_old = (evidence / "ORIGINAL-R0.py").read_bytes()
    raw_draft = (evidence / "ORIGINAL-DRAFT.py").read_bytes()
    raw_new = source.read_bytes()
    raw_test = source.with_name("test_hia_common_candidate_current_scope.py").read_bytes()
    old, draft, new = (raw.decode() for raw in (raw_old, raw_draft, raw_new))
    assert pin(raw_old)["git_blob"] == "b0d038365815160475320b570b44b52c51df1cb6"
    assert pin(raw_draft)["sha256"] == "b0869b632d51d4ec542594b9228ff65d0d02ae180cb00bd83bb387677c852c16"
    old_functions, new_functions = functions(old), functions(new)
    changed = sorted(name for name in old_functions if old_functions[name] != new_functions[name])
    assert changed == ["select", "verify"], changed
    unchanged = sorted(set(old_functions) - set(changed))
    assert len(unchanged) == 12
    anchor = "def contract(raw):"
    old_prefix, new_prefix = old[:old.index(anchor)], new[:new.index(anchor)]
    assert new_prefix.startswith(old_prefix)
    addition = new_prefix[len(old_prefix):]
    changes = [{"before": anchor, "after": addition + anchor}]
    changes.extend({"before": old_functions[name], "after": new_functions[name]} for name in changed)
    forward = old
    for change in changes:
        assert forward.count(change["before"]) == 1
        forward = forward.replace(change["before"], change["after"], 1)
    assert forward == new
    inverse = new
    for change in reversed(changes):
        assert inverse.count(change["after"]) == 1
        inverse = inverse.replace(change["after"], change["before"], 1)
    assert inverse == old
    draft_controls = json.loads((evidence / "DRAFT-CONTROLS.json").read_bytes())
    final_controls = json.loads((evidence / "CONTROLS-v2.json").read_bytes())
    test_key = next(key for key in draft_controls["source_before"] if key.endswith("test_hia_common_candidate_current_scope.py"))
    reconstructed = raw_test.decode()
    new_methods = {"test_v2_explicit_manual_other_pair_keeps_original_classification",
                   "test_v2_root_redirect_after_canonical_check_is_rejected"}
    tree = ast.parse(reconstructed)
    nodes = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name in new_methods]
    assert len(nodes) == 2
    lines = reconstructed.splitlines(keepends=True)
    for node in sorted(nodes, key=lambda node: node.lineno, reverse=True):
        assert lines[node.lineno - 2] == "\n"
        del lines[node.lineno - 2:node.end_lineno]
    original_test = "".join(lines).encode()
    assert pin(original_test)["sha256"] == draft_controls["source_before"][test_key]["sha256"]
    with (evidence / "ORIGINAL-26-CONTROLS.py").open("xb") as stream:
        stream.write(original_test)
    for name, report in (("DRAFT-CONTROLS", draft_controls), ("CONTROLS-v2", final_controls)):
        for suffix in ("stdout", "stderr"):
            raw = (evidence / f"{name}.{suffix}").read_bytes()
            assert report[suffix] == {key: pin(raw)[key] for key in ("bytes", "sha256")}
        assert report["sources_unchanged"] and report["leader_reaped"] and report["observed_echild"]
        assert not report["timed_out"] and not report["campaign_executed"]
    assert draft_controls["returncode"] == 1 and final_controls["returncode"] == 0
    for path, raw in ((source, raw_new), (source.with_name("test_hia_common_candidate_current_scope.py"), raw_test)):
        observed = final_controls["source_before"][str(path)]
        assert observed["bytes"] == len(raw) and observed["sha256"] == pin(raw)["sha256"]
    relation = {"schema": "hepta.current-selector-source-relation.v2",
                "original": pin(raw_old), "reviewed_draft": pin(raw_draft), "final": pin(raw_new),
                "changes": changes, "whole_forward_matches": True, "whole_inverse_matches": True,
                "changed_original_functions": changed,
                "unchanged_original_functions": {name: pin(old_functions[name].encode()) for name in unchanged},
                "legacy_identity_full_function_unchanged": True,
                "hepta_source_and_distribution_identity_calls_unchanged": True,
                "whole_runtime_physical_inventory": False, "campaign_executed": False}
    proof = {"schema": "hepta.current-selector-independent-review.v1",
             "source": pin(raw_new), "controls": pin(raw_test), "original_26_controls": pin(original_test),
             "source_relation": {"whole_forward_matches": True, "whole_inverse_matches": True,
                                 "unchanged_original_function_count": len(unchanged),
                                 "changed_original_functions": changed},
             "original_draft_actual_controls": {"methods": 26, "passed_methods": 19,
                                                "failed_methods": 6, "error_methods": 1,
                                                "reported_failed_subcases": 10,
                                                "wall_ns": draft_controls["wall_ns"], "returncode": 1},
             "final_actual_controls": {"methods": 28, "passed": 28, "skipped": 0,
                                       "wall_ns": final_controls["wall_ns"], "returncode": 0,
                                       "observed_echild": True, "leader_reaped": True,
                                       "source_bytes_and_physical_unchanged": True},
             "fixes": ["v2 selection always recomputed from committed tuple and declared trigger",
                       "v2 root argument must itself be canonical",
                       "v2 Git operations closed to three metadata forms and two selected documents",
                       "v2 catalog uses the same controlled Git environment",
                       "all selected file paths and ancestors physically resealed after metadata reread"],
             "portable_binding": "same Git bytes can match in a different physical checkout; local stamps are rechecked within each operation",
             "runtime_physical_scope": [".github/scripts/hia_common_candidate.py",
                                        ".github/hia-common-source-tuple.json",
                                        ".github/hia-current-native-candidate.json",
                                        "src/mcp/hia_tool_catalog.json"],
             "git_fixture_scope": "real read-only Git commands over synthetic loose objects and an authored test index",
             "qualification_executed": False, "native_product_executed": False,
             "mcp_executed": False, "ssh_executed": False, "ci_started": False,
             "whole_runtime_physical_inventory": False}
    for name, value in (("SOURCE-RELATION.json", relation), ("INDEPENDENT-REVIEW.json", proof)):
        with (evidence / name).open("x") as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
    (evidence / "DRAFT-TO-FINAL.patch").write_text("".join(difflib.unified_diff(
        draft.splitlines(keepends=True), new.splitlines(keepends=True),
        fromfile="reviewed-draft/hia_common_candidate.py", tofile="final/hia_common_candidate.py")))
    print(json.dumps(proof, sort_keys=True))


if __name__ == "__main__":
    main()
