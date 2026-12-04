"""Exact, source-only dependency and write-boundary record for the optional overlap."""
from __future__ import annotations
import ast
import base64
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BASE = ROOT.parent / "service-boundary-v4"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def top(raw):
    return {node.name: ast.get_source_segment(raw.decode(), node).encode()
            for node in ast.parse(raw).body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}


def main():
    before, after = (BASE / "parallel_reader.py").read_bytes(), (ROOT / "parallel_reader.py").read_bytes()
    transform = json.loads((ROOT / "source-transformation.json").read_bytes())
    assert pin(before) == transform["before"] and pin(after) == transform["after"]
    value = before.decode()
    for row in transform["edits"]:
        assert value.count(row["before"]) == 1
        value = value.replace(row["before"], row["after"], 1)
    assert value.encode() == after
    for row in reversed(transform["edits"]):
        assert value.count(row["after"]) == 1
        value = value.replace(row["after"], row["before"], 1)
    assert value.encode() == before
    old_nodes, new_nodes = top(before), top(after)
    changed = sorted(name for name, raw in old_nodes.items() if new_nodes[name] != raw)
    added = sorted(set(new_nodes) - set(old_nodes))
    assert changed == ["execute_group", "run", "run_children"]
    assert added == ["MaterializationInputs", "ReaderExitFailure", "reader_exit_during_materialization"]
    assert old_nodes["ReadOnlyCalls"] == new_nodes["ReadOnlyCalls"]
    assert old_nodes["original_owner"] == new_nodes["original_owner"]
    assert old_nodes["semantic_results"] == new_nodes["semantic_results"]
    plan_raw = (ROOT / "plan.json").read_bytes()
    assert plan_raw == (BASE / "plan.json").read_bytes()
    plan = json.loads(plan_raw)["check_input_pins"]
    source = (ROOT / "frozen_compare.py").read_bytes()
    checker = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)
                   and n.name == "check_input_pins")
    assert len(checker.body) == len(plan["statements"]) == 144
    selected = {}
    for group, indexes in plan["groups"].items():
        assert indexes == sorted(indexes)
        for index in indexes:
            assert index not in selected
            selected[index] = group
            node = checker.body[index]
            digest = hashlib.sha256(ast.dump(node, include_attributes=False).encode()).hexdigest()
            assert digest == plan["statements"][index]["ast_sha256"]
            assert plan["statements"][index]["owner"] == group
    assert sorted(selected) == list(range(144))
    assert len(plan["dependencies"]) == 51
    for edge in plan["dependencies"]:
        assert edge["producer"] < edge["consumer"]
        assert selected[edge["producer"]] == selected[edge["consumer"]]
    owner = (ROOT / "prepare.py").read_bytes()
    assert owner == (BASE / "prepare.py").read_bytes()
    owner_tree = ast.parse(owner)
    owner_class = next(n for n in owner_tree.body if isinstance(n, ast.ClassDef) and n.name == "Owner")
    methods = [n for n in owner_class.body if isinstance(n, ast.FunctionDef)]
    assert len(methods) == 8
    owner_parts = {n.name: pin(ast.get_source_segment(owner.decode(), n).encode()) for n in methods}
    proc = next(n for n in owner_tree.body if isinstance(n, ast.FunctionDef) and n.name == "proc_table")
    audit = json.loads((ROOT.parent / "transitive-write-audit-v2.json").read_bytes())
    service = json.loads((BASE / "write-path-review.json").read_bytes())
    parent_writes = audit["actual_parent_write_paths"]
    old_tests = {name: pin((ROOT / name).read_bytes()) for name in ("test_parallel_reader.py", "test_reader_profile.py")}
    for name in old_tests:
        assert (ROOT / name).read_bytes() == (BASE / name).read_bytes()
    raw_report = (ROOT / "source-controls-v5/report.json").read_bytes()
    report = json.loads(raw_report)
    assert report["status"] == "PASS_SOURCE_CONTROLS_ONLY" and len(report["actual_pass_methods"]) == 68
    assert report["source_before"] == report["source_after"] and report["returncode"] == 0
    boundary = json.loads((ROOT / "retained-boundary-controls-v2/report.json").read_bytes())
    assert boundary["status"] == "PASS_SOURCE_CONTROLS_ONLY" and len(boundary["actual_pass_methods"]) == 6
    assert boundary["source_before"] == boundary["source_after"] and boundary["returncode"] == 0
    out = {
        "schema": "runtime.original-reader-parent-overlap-boundaries.v1",
        "status": "SOURCE_CONTROLS_PASS_FULL_CORPUS_NOT_RUN",
        "before_helper": pin(before), "candidate_helper": pin(after),
        "whole_exact_edits": transform["edits"], "whole_forward_inverse_equal": True,
        "changed_existing_top_level_bodies": changed, "added_top_level_bodies": added,
        "unchanged_top_level_bodies": {n: pin(raw) for n, raw in old_nodes.items() if n not in changed},
        "original_checker": pin(source), "unchanged_complete_plan": pin(plan_raw),
        "all_144_statements": [{"index": index, "group": selected[index],
                                "ast_sha256": row["ast_sha256"], "source": row["source"],
                                "input_report_keys": row["input_report_keys"],
                                "output_report_keys": row["output_report_keys"]}
                               for index, row in enumerate(plan["statements"])],
        "complete_51_dependency_edges": plan["dependencies"], "all_dependency_edges_same_group": True,
        "groups_in_original_internal_order": plan["groups"], "cross_group_locals": [],
        "scheduling": {"default": "11 admission, 22 materialization, reader(s), 5 final",
                       "explicit_overlap_only": "11 admission, complete constructor-input guard, release the same two readers, execute all 22 parent materialization statements, join/reap, 5 final",
                       "same_worker_count": 2, "same_absolute_deadline": True,
                       "same_single_cleanup_seconds": 3, "complete_result_limits": [64 << 20, 128 << 20],
                       "total_cross_group_event_order_preserved": False,
                       "each_original_dependency_order_preserved": True,
                       "report_generation_whole_inventory_and_two_seals": "remain in the unchanged original outer entry after this helper returns"},
        "parent_write_paths_original_complete_bodies": parent_writes,
        "original_service_constructor_and_transitive_bodies": service["source_functions"],
        "existing_directories_and_files": {"directories": ["output", "output/build", "output/build/bootstrap"],
            "files": ["output/build/bootstrap/bootstrap.json", "output/build/bootstrap/B1.image.bin",
                      "output/build/bootstrap/B2.image.bin", "output/build/bootstrap/B3.image.bin"],
            "before_fork": "held no-follow ancestors and complete 8-field identity; all four full byte pins equal original admitted report",
            "physical_rechecks": "before and after parent group, after join, and final cleanup boundary; every file reopened and hashed, never a retained return value",
            "original_constructor_behavior": "existing mkdir(exist_ok=True) and bootstrap receipt branch remain original; accepted execution requires all recorded directory/file identities and bytes unchanged",
            "temporary_crates": "unchanged TemporaryDirectory/mkdtemp create fresh private 0700 names; parent retains ownership and original context cleanup; no worker receives these names",
            "scope_limit": "detect-and-refuse guards, not an OS sandbox or an atomic prevention proof against an adversarial external path swap"},
        "readonly_workers": {"audit_class_whole_unchanged": pin(new_nodes["ReadOnlyCalls"]),
                             "input_paths": "original output, original report, original frozen source/profile globals, and existing retained artifact paths",
                             "no_shared_output_write": True, "no_parent_temporary_path_argument": True,
                             "frozen_reader_functions_changed": False, "physical_hashes_skipped": False,
                             "validation_return_value_cache": False},
        "fork_state": {"selected_profiles_installed_before_fork": True,
                       "parent_materialization_module_imports_after_fork": "private to parent; independent worker imports continue under their exact original source bindings",
                       "same_semantic_values_not_yet_measured": True,
                       "limitation": "complete Python dynamic-global equivalence is not inferred from local-variable edges; full fixed-corpus AB remains required"},
        "owner": {"whole_source": pin(owner), "eight_complete_methods": owner_parts,
                  "proc_table": pin(ast.get_source_segment(owner.decode(), proc).encode()),
                  "unchanged_actual_method_code_binding": pin(new_nodes["original_owner"]),
                  "parent_git_child_waiters": "SIGCHLD uses waitid(P_PIDFD, WNOWAIT) for only the two registered readers; never waitpid(-1) during parent materialization",
                  "first_parent_failure": "active parent exception is recorded before deferred worker failure; complete unchanged original exception object is raised",
                  "handled_parent_error": "a deferred worker failure is rechecked before/after every original materialization statement; next statement cannot begin",
                  "original_reap_and_cleanup": "unchanged original Owner methods after callback or on unwind; one cleanup covers both readers and descendants"},
        "old52_tests_whole_unchanged": old_tests,
        "actual68": {"report": pin(raw_report), "elapsed_seconds": report["elapsed_seconds"],
                     "tests": report["actual_pass_methods"], "source_before_after_equal": True},
        "actual6_retained_boundaries": {"report": pin((ROOT / "retained-boundary-controls-v2/report.json").read_bytes()),
                      "elapsed_seconds": boundary["elapsed_seconds"], "tests": boundary["actual_pass_methods"],
                      "all_full_raw_owner_group_receipts_preserved": True},
        "historical_failures": [
            {"record": pin((ROOT / "first-controls-terminal.json").read_bytes()),
             "actual": "12 completed, 11 pass, 1 original 5-second fixture timeout; unavailable initial tool chunk explicitly recorded"},
            {"report": pin((ROOT / "source-controls-v2/report.json").read_bytes()),
             "actual": "64 completed, 63 pass, 1 SIGCHLD-overwrites-parent-exception error; full stdout/stderr and exact input sources retained",
             "old_per_test_owner_receipts": "not retained before unittest temporary-directory cleanup; no reconstructed cleanup claim"},
            {"report": pin((ROOT / "source-controls-v4/report.json").read_bytes()),
             "actual": "67 completed, 66 pass, 1 same-parent-error overwrite during terminal encoding after except; full streams and sources retained",
             "old_per_test_owner_receipts": "not retained before unittest cleanup; later deterministic full-raw reproduction and original-exception-object controls are separate evidence"}],
        "full_fixed_corpus_ab": "NOT_RUN", "original900": "OPEN_NOT_RERUN",
        "r9_owner_qualified": False, "production_activated": False,
    }
    raw = (json.dumps(out, sort_keys=True, indent=2) + "\n").encode()
    (ROOT / "boundary-audit.json").write_bytes(raw)
    print(json.dumps({"audit": pin(raw), "source_controls": 68, "retained_boundary_controls": 6,
                      "original_owner_methods": len(methods), "statements": 144, "edges": 51}))


if __name__ == "__main__":
    main()
