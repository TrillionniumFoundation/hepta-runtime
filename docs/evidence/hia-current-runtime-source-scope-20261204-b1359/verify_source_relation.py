"""Pure bytes/AST proof of this explicit source-reading change; no target runs."""
from pathlib import Path
import ast
import hashlib
import json

ROOT = Path(__file__).resolve().parent
relation = json.loads((ROOT / "SOURCE-RELATION.json").read_bytes())


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def functions(raw):
    text = raw.decode()
    return {item.name: ast.get_source_segment(text, item)
            for item in ast.parse(text).body if isinstance(item, (ast.FunctionDef, ast.ClassDef))}


result = {"schema": "hepta.runtime.current-source-scope-byte-proof.v1", "base": relation["base"], "files": {},
          "native_executed": False, "whole_runtime_physical_inventory": False}
for name, row in relation["files"].items():
    old = (ROOT / "original/tests" / name).read_bytes()
    new = (ROOT / "source/tests" / name).read_bytes()
    assert pin(old) == row["before"] and pin(new) == row["after"]
    forward = old.decode()
    for change in row["edits"]:
        assert forward.count(change["before"]) == change["count"]
        forward = forward.replace(change["before"], change["after"])
    inverse = new.decode()
    for change in reversed(row["edits"]):
        assert inverse.count(change["after"]) == change["count"]
        inverse = inverse.replace(change["after"], change["before"])
    assert forward.encode() == new and inverse.encode() == old
    left, right = functions(old), functions(new)
    unchanged = sorted(key for key in left.keys() & right.keys() if left[key] == right[key])
    old_tree, new_tree = ast.parse(old), ast.parse(new)
    primary_calls = {"capture_owned", "consumer.capture_owned", "run", "module_command", "native_control",
                     "MCPStdio", "Session", "ToolClient", "subprocess.Popen"}
    def calls(tree):
        return sorted(ast.dump(node, include_attributes=False) for node in ast.walk(tree)
                      if isinstance(node, ast.Call) and ast.unparse(node.func) in primary_calls)
    assert calls(old_tree) == calls(new_tree), (name, "native argv or consumer call changed")
    def arguments(tree):
        return sorted(ast.dump(node, include_attributes=False) for node in ast.walk(tree)
                      if isinstance(node, ast.Call) and ast.unparse(node.func).endswith((".add_argument", ".add_mutually_exclusive_group")))
    assert arguments(old_tree) == arguments(new_tree), (name, "CLI changed")
    def constants(tree):
        return {ast.unparse(node.targets[0]): ast.dump(node.value, include_attributes=False)
                for node in tree.body if isinstance(node, ast.Assign) and len(node.targets) == 1}
    old_constants, new_constants = constants(old_tree), constants(new_tree)
    changed_constants = {key: [value, new_constants.get(key)] for key, value in old_constants.items()
                         if new_constants.get(key) != value}
    assert not changed_constants or (name == "hia_current_rust_native_acceptance.py" and set(changed_constants) == {"SCHEMA"})
    result["files"][name] = {"before": row["before"], "after": row["after"],
        "complete_forward_and_inverse_equal": True, "unchanged_complete_functions": unchanged,
        "native_and_consumer_calls_unchanged": len(calls(old_tree)), "cli_calls_unchanged": len(arguments(old_tree)),
        "changed_top_level_constants": changed_constants}
for name in ("hia_native_helper_mcp_integration.py", "hia_installed_public_jobs_integration.py"):
    assert (ROOT / "original/tests" / name).read_bytes() == (ROOT / "source/tests" / name).read_bytes()
result["legacy_modules_unchanged"] = True
old_outer = functions((ROOT / "original/tests/hia_current_rust_native_campaign.py").read_bytes())
new_outer = functions((ROOT / "source/tests/hia_current_rust_native_campaign.py").read_bytes())
assert old_outer["rust_result"] == new_outer["rust_result"]
result["original_v1_rust_result_reader_complete_body_unchanged"] = True
old_distribution = functions((ROOT / "original/tests/hia_current_bootstrap_distribution.py").read_bytes())
new_distribution = functions((ROOT / "source/tests/hia_current_bootstrap_distribution.py").read_bytes())
assert old_distribution["source_identity"] == new_distribution["source_identity"]
result["original_hepta_source_identity_body_unchanged"] = True
assert (ROOT / "original/tests/test_hia_current_bootstrap_distribution.py").read_bytes() == (ROOT / "source/tests/test_hia_current_bootstrap_distribution.py").read_bytes()
result["original_45_test_source_whole_bytes_unchanged"] = True
(ROOT / "SOURCE-PROOF.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
print(json.dumps({"passed": True, "files": len(result["files"]), "original_45_unchanged": True,
                  "native_argv_and_cli_unchanged": True, "native_executed": False}))
