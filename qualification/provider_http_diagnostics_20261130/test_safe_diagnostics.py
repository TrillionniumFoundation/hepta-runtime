# SPDX-License-Identifier: Apache-2.0
"""Source-only manufactured adapter diagnostics; no credentials or network."""
import ast
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time
from types import SimpleNamespace

def require(value, message):
    if not value:
        raise AssertionError(message)

def check():
    start_cpu, start_wall = time.process_time(), time.monotonic()
    root = Path(__file__).resolve().parent
    original = (root / "hepta_compute_base.original.py").read_text()
    patched = (root / "hepta_compute_base.patched.py").read_text()
    original_tree, tree = ast.parse(original), ast.parse(patched)
    def methods(t):
        result = {}
        for n in t.body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                result[n.name] = n
            elif isinstance(n, ast.ClassDef):
                for f in n.body:
                    if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        result[n.name + "." + f.name] = f
        return result
    before, after = methods(original_tree), methods(tree)
    changed = sorted(k for k in before if ast.dump(before[k], include_attributes=False) != ast.dump(after[k], include_attributes=False))
    require(changed == ["Launcher.call", "Router.effect", "Router.observe_locked"], "only diagnostic-bearing methods changed")
    require(sorted(set(after) - set(before)) == ["safe_provider_error_details"], "one diagnostic helper only")
    selected = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name in ("Launcher", "RouterError")]
    selected += [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "safe_provider_error_details"]
    payloads, invocations = [], []
    def fake_run(argv, **kwargs):
        invocations.append((argv, kwargs))
        return SimpleNamespace(stdout=json.dumps(payloads.pop(0)).encode(), stderr=b"", returncode=1)
    fake_subprocess = SimpleNamespace(run=fake_run, PIPE=subprocess.PIPE, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired)
    namespace = {"Path": Path, "json": json, "re": re, "subprocess": fake_subprocess}
    exec(compile(ast.Module(body=selected, type_ignores=[]), "<isolated-real-launcher-source>", "exec"), namespace)
    helper, error_type = namespace["safe_provider_error_details"], namespace["RouterError"]
    launcher = namespace["Launcher"]("/manufactured-no-filesystem-access")
    checks = []
    def add(name, condition):
        require(condition, name)
        checks.append({"name": name, "passed": True})
    actual_403 = {"rpc_action": "get", "api_error_code": 403, "api_error_status": "PERMISSION_DENIED", "denied_permission": "kernels.get", "http_status": 403, "remote_effect_unknown": False}
    payloads.append({"ok": False, "error": {"code": "HTTP_ERROR", "message": "upstream text excluded", "details": actual_403}})
    try:
        launcher.call("kaggle", "manufactured", ["batch", "resume", "--request-id", "public-control"])
        raise AssertionError("expected typed HTTP error")
    except error_type as error:
        add("full_real_launcher_preserves_allowlisted_403", error.code == "HTTP_ERROR" and error.details == actual_403)
    add("launcher_invokes_same_single_command", len(invocations) == 1 and invocations[0][0][-4:] == ["batch", "resume", "--request-id", "public-control"])
    hostile = {**actual_403, "message": "SECRET_TOKEN", "headers": {"Authorization": "SECRET_TOKEN"}, "url": "https://secret.invalid/?token=SECRET_TOKEN", "body": {"token": "SECRET_TOKEN"}, "nested": actual_403}
    clean = helper(hostile)
    add("raw_body_headers_urls_nested_fields_dropped", clean == actual_403 and "SECRET_TOKEN" not in json.dumps(clean))
    add("unknown_permission_not_an_exfiltration_channel", helper({"denied_permission": "SECRET_TOKEN", "required_permission": "SECRET_TOKEN"}) == {})
    add("permission_vocabulary_retains_session_denial", helper({"required_permission": "kernelSessions.get"}) == {"required_permission": "kernelSessions.get"})
    add("booleans_not_HTTP_integer_codes", helper({"http_status": True, "api_error_code": False}) == {})
    add("out_of_range_HTTP_codes_rejected", helper({"http_status": 600, "api_error_code": 99}) == {})
    add("unknown_action_and_status_dropped", helper({"rpc_action": "SECRET_TOKEN", "api_error_status": "SECRET_TOKEN"}) == {})
    add("malformed_unhashable_details_rejected", helper({"rpc_action": [], "api_error_status": {}, "denied_permission": []}) == {})
    add("nonobject_details_rejected", all(helper(x) == {} for x in (None, [], "SECRET_TOKEN", 403, True)))
    add("transport_unknown_preserved_without_invented_class", helper({"http_status": None, "remote_effect_unknown": True}) == {"http_status": None, "remote_effect_unknown": True})
    add("no_coercion_of_error_field_types", helper({"rpc_action": 1, "http_status": "403", "api_error_code": 403.0, "remote_effect_unknown": 1}) == {})
    payloads.append({"ok": False, "error": {"code": "LOG_REPLACED", "details": {"next_cursor": "archive-1:0", **actual_403}}})
    try:
        launcher.call("kaggle", "manufactured", ["batch", "logs"])
        raise AssertionError("expected LOG_REPLACED")
    except error_type as error:
        add("existing_valid_log_cursor_contract_preserved", error.code == "LOG_REPLACED" and error.details == {**actual_403, "next_cursor": "archive-1:0"})
    payloads.append({"ok": False, "error": {"code": "LOG_REPLACED", "details": {"next_cursor": "https://secret.invalid/?token=SECRET_TOKEN"}}})
    try:
        launcher.call("kaggle", "manufactured", ["batch", "logs"])
        raise AssertionError("expected LOG_REPLACED")
    except error_type as error:
        add("unsafe_log_cursor_still_dropped", error.details == {})
    payloads.append({"ok": True, "result": {"manufactured": True}})
    add("success_data_behavior_unchanged", launcher.call("kaggle", "manufactured", ["batch", "status"]) == {"manufactured": True})
    observe = copy.deepcopy(after["Router.observe_locked"])
    observe.decorator_list = []
    effect = copy.deepcopy(after["Router.effect"])
    effect.decorator_list = []
    namespace.update({"KAGGLE_TERMINAL": {"COMPLETE", "ERROR"}, "COLAB_TERMINAL": set(), "safe_receipt": lambda x: dict(x), "now": lambda: "manufactured-time"})
    exec(compile(ast.Module(body=[observe, effect], type_ignores=[]), "<isolated-real-observation-source>", "exec"), namespace)
    saved = []
    def save(record, event):
        saved.append(copy.deepcopy((record, event)))
    def failing_call(record, args, timeout=90):
        raise error_type("HTTP_ERROR", actual_403)
    fake = SimpleNamespace(call=failing_call, store=SimpleNamespace(save=save))
    record = {"provider": "kaggle", "effects": {"submit": {"status": "unknown", "at": "original"}}, "receipts": {}, "provider_request_id": "public-control", "state": "RECONCILIATION_REQUIRED"}
    original_effects = copy.deepcopy(record["effects"])
    result = namespace["observe_locked"](fake, record)
    add("read_403_does_not_clear_unknown_submit", result["effects"] == original_effects and result["state"] == "RECONCILIATION_REQUIRED" and result["receipts"] == {})
    add("observation_safe_details_retained", result["observation_error"] == "HTTP_ERROR" and result["observation_error_details"] == actual_403)
    record2 = {"provider": "kaggle", "effects": {}, "receipts": {}, "state": "PREPARING"}
    try:
        namespace["effect"](fake, record2, "submit", ["batch", "submit"], timeout=90)
        raise AssertionError("expected failed effect")
    except error_type:
        add("failed_effect_remains_unknown_with_typed_metadata", record2["state"] == "RECONCILIATION_REQUIRED" and record2["effects"]["submit"]["status"] == "unknown" and record2["effects"]["submit"]["error_details"] == actual_403)
    success_fake = SimpleNamespace(call=lambda record, args: {"submission_state": "ACCEPTED", "identity_verified": True, "remote_effect_unknown": False, "remote_state": "RUNNING"}, store=SimpleNamespace(save=save))
    result = namespace["observe_locked"](success_fake, record)
    add("later_actual_success_clears_only_stale_observation_error_fields", "observation_error" not in result and "observation_error_details" not in result and result["state"] == "RUNNING" and result["effects"]["submit"]["status"] == "confirmed")
    add("all_stubs_consumed_no_network_or_real_subprocess", not payloads and len(invocations) == 4)
    report = {"schema": "hepta-safe-provider-error-metadata-controls-v1", "status": "PASS", "checks": checks, "changed_methods": changed,
              "original_source_sha256": hashlib.sha256(original.encode()).hexdigest(), "patched_source_sha256": hashlib.sha256(patched.encode()).hexdigest(),
              "actual_network_calls": 0, "actual_subprocesses": 0, "credential_reads": 0, "model_calls": 0, "CPU_seconds": time.process_time() - start_cpu, "wall_seconds": time.monotonic() - start_wall,
              "scope": "Only isolated source/typed-metadata behavior; does not grant kernels.get, repair a live account, recover an unknown submission, or change existing receipts."}
    require(report["CPU_seconds"] <= 5 and report["wall_seconds"] <= 15, "qualification budget")
    output = root / "CONTROL_RESULT.json"
    with output.open("x") as stream:
        json.dump(report, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")
    print(json.dumps(report, sort_keys=True))
    return report

if __name__ == "__main__":
    check()
