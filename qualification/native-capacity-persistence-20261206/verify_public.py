"""Check public bytes and anonymous contracts; no Rust, model, or owner execution."""
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize:
    raise RuntimeError("run without Python optimization")

CHECKS = 0

def require(condition, message):
    global CHECKS
    if not condition:
        raise ValueError(message)
    CHECKS += 1

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def checked_file(root, item):
    relative = Path(item["path"])
    require(not relative.is_absolute() and ".." not in relative.parts, "relative path")
    path = root / relative
    require(path.is_file() and not path.is_symlink(), "regular public file")
    raw = path.read_bytes()
    require(len(raw) == item["bytes"] and digest(raw) == item["sha256"], "public file identity: " + str(relative))
    return raw

def source_identity(root, domain, rows, inherited=None):
    result = hashlib.sha256(domain)
    if inherited is not None:
        value = inherited.encode("ascii")
        result.update(len(value).to_bytes(8, "little"))
        result.update(value)
    for row in rows:
        path = row["path"].encode("utf-8")
        raw = checked_file(root, row)
        result.update(len(path).to_bytes(8, "little"))
        result.update(path)
        result.update(len(raw).to_bytes(8, "little"))
        result.update(raw)
    return result.hexdigest()

def main():
    scope = Path(__file__).resolve().parent
    root = scope.parent.parent
    manifest = json.loads((scope / "PUBLIC_FILES.json").read_bytes())
    require(manifest["schema"] == "hepta.capacity-persistence.public-files.v1", "manifest schema")
    paths = [row["path"] for row in manifest["files"]]
    require(len(paths) == len(set(paths)), "unique public bindings")
    for row in manifest["files"]:
        checked_file(root, row)
    pins = json.loads((scope / "SOURCE_IDENTITIES.json").read_bytes())
    require(len(pins["global"]) == 28 and len(pins["inherited"]) == 30, "source domain sizes")
    require(len({r["path"] for r in pins["global"] + pins["inherited"]}) == 57, "overlap count")
    inherited = source_identity(root, b"hepta.policy-delta-guard-source.v1\0", pins["inherited"])
    require(inherited == pins["inherited_identity"], "inherited source identity")
    global_id = source_identity(root, b"hepta.global-q32.native-owner-source.v1\0", pins["global"], inherited)
    require(global_id == pins["global_identity"], "global source identity")
    summary = json.loads((scope / "VALIDATION_SUMMARY.json").read_bytes())
    require(summary["qualified_source"]["compiled_global_identity"] == global_id, "summary global identity")
    require(summary["qualified_source"]["inherited_policy_identity"] == inherited, "summary inherited identity")
    fixture = summary["qualified_source"]["ordinary_fixture_body"]
    checked_file(root, fixture)
    require(fixture["directly_in_global_identity"] is False and fixture["separately_in_full_input_manifest"] is True, "fixture separate binding")
    require(summary["qualified_source"]["input_files"] == 788, "qualified input count")
    require(summary["qualified_source"]["public_git_tree_is_full_qualification_input_tree"] is False, "tree boundary")
    require(summary["build"]["focused_test_counts"] == [145, 62, 2], "actual test counts")
    require(summary["build"]["commands_completed"] == 8 and summary["build"]["test_retries"] == 0, "actual command/retry scope")
    require(summary["build"]["inherited_test_passes"] is False, "no inherited tests")
    tests = json.loads((scope / "EXPECTED_TEST_NAMES.json").read_bytes())
    groups = tests["by_configuration"]
    require([g["pass_count"] for g in groups] == [145, 62, 2], "exact-name groups")
    for group in groups:
        require(len(group["test_names"]) == len(set(group["test_names"])) == group["pass_count"], "unique exact names")
    all_names = [name for group in groups for name in group["test_names"]]
    require(len(all_names) == tests["executions"] == 209, "test executions")
    require(len(set(all_names)) == tests["distinct_names"] == 147, "distinct test names")
    controls = json.loads((scope / "ANONYMOUS_CONTROLS.json").read_bytes())
    boundary = controls["state_range"]
    require(boundary["counts"] == [0, 1, 512, 513, 1024, 1025], "fixed anonymous boundaries")
    require([1 <= n <= 1024 for n in boundary["counts"]] == boundary["accepted_state_count_domain"], "state-count domain")
    require(boundary["preflight_validations"] == 12, "two profiles")
    require(boundary["model_open_calls"] == boundary["graph_enumerations"] == boundary["baseline_encodes"] == 0, "preflight-only scope")
    ordinary = controls["ordinary_persistence"]
    for name in ordinary["test_names"] + [boundary["test_name"]]:
        require(all(name in group["test_names"] for group in groups[:2]), "new control actual membership")
    require(len(ordinary["test_names"]) == 2, "ordinary fixture pair")
    require(ordinary["normal_drop_and_reopen"] is True and ordinary["process_termination_or_fault_injection"] is False, "normal persistence scope")
    require(ordinary["model_authority"] is False and ordinary["owner_invocations"] == 0, "anonymous fixture authority")
    require(ordinary["first_stage"] == {"baseline": True, "candidate": True, "intent": True, "candidate_record": False, "inverse": False, "first_failure": False, "completion": False}, "candidate stage")
    require(ordinary["second_stage"] == {"baseline": True, "candidate": True, "intent": True, "candidate_record": True, "inverse": True, "first_failure": False, "completion": False}, "inverse stage")
    require(ordinary["post_reopen"]["synthetic_accepted_value"] is False and ordinary["post_reopen"]["synthetic_accepted_false_is_owner_adoption_test"] is False, "synthetic receipt boundary")
    owner = summary["actual_owner"]
    require(owner["qualified"] is True and owner["fixed_preselected_cases"] == 1, "single actual case")
    require(owner["state_count"] == owner["baseline_encode_attempts"] == owner["baseline_encode_completions"] == 929, "actual capture count")
    require(owner["candidate_encode_calls"] == 0 and owner["native_constructions"] == owner["independent_native_proofs"] == 1, "native construct/proof counts")
    require(owner["tool_calls"] == 1 and owner["rpc_calls"] == 2 and owner["checks_failed"] == [], "actual request scope")
    require(owner["whole_artifact_inverse_verified"] is True and owner["first_result_durable"] is True, "actual durable transaction")
    require(owner["fresh_holdout_experiment"] is False and owner["new_draws"] == 0, "integration scope")
    require(owner["cleanup"]["exit_code"] == -9 and owner["cleanup"]["graceful_eof_claimed"] is False, "actual cleanup scope")
    require(summary["history"]["original_results_replaced"] is False, "historical refusals retained")
    require(summary["independent_retained_audit"]["status"] == "PASS", "independent retained audit required")
    require(summary["retained_evidence"]["offhost_complete"] is True, "complete preservation required")
    require(summary["ci"]["new_ci_qualified"] is False and summary["ci"]["old_branch_ci_inherited"] is False, "new CI separate")
    ci = (root / ".github/workflows/ci.yml").read_bytes()
    branch = b"      - 'review/wsp-native-global-constructor-owner-20261205-119312d02645'\n"
    pr = ci.split(b"  pull_request:\n", 1)[1].split(b"  workflow_dispatch:\n", 1)[0]
    require(pr.count(branch) == 1, "exact stack base trigger")
    require(digest(ci) == "10722fae705cce260037372462b89137f17a045ea958ec69f62fcaedb663408e", "workflow trigger-only bytes")
    for path in manifest["historical_private_paths_absent"]:
        require(not (root / path).exists(), "private historical inventory absent")
    print(json.dumps({"status": "PASS", "checks": CHECKS, "public_file_bindings": len(paths),
                      "compiled_global_identity": global_id, "inherited_policy_identity": inherited,
                      "rust_calls": 0, "model_calls": 0, "owner_calls": 0, "new_dp_calls": 0,
                      "private_evidence_reverified": False, "new_ci_qualified": False}, sort_keys=True))

if __name__ == "__main__":
    main()
