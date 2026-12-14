"""Compare the proposal with its exact repository source, without executing it."""
import ast
import argparse
import hashlib
import json
from pathlib import Path

parser = argparse.ArgumentParser(description="Verify the exact baseline dispatcher guard is retained")
parser.add_argument("baseline", type=Path)
parser.add_argument("proposal", type=Path)
args = parser.parse_args()
OLD, NEW = args.baseline, args.proposal
EXPECTED = "0eeba60aa2e67edda47cf6cf1f6645848b0d399acb70cb3b1264ab4aeb0ceb99"
assert hashlib.sha256(OLD.read_bytes()).hexdigest() == EXPECTED
old = ast.parse(OLD.read_text())
new = ast.parse(NEW.read_text())
old_defs = {n.name: n for n in old.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
new_defs = {n.name: n for n in new.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
assert set(old_defs) <= set(new_defs)
same = lambda a, b: ast.dump(a, include_attributes=False) == ast.dump(b, include_attributes=False)
old_other = [n for n in old.body if not isinstance(n, (ast.FunctionDef, ast.ClassDef))]
new_other = [n for n in new.body if not isinstance(n, (ast.FunctionDef, ast.ClassDef))]
assert len(old_other) == len(new_other)
assert all(same(a, b) for a, b in zip(old_other, new_other))
modified = sorted(name for name in old_defs if not same(old_defs[name], new_defs[name]))
added = sorted(set(new_defs) - set(old_defs))
assert modified == ["_ledger_runner", "main"], modified
assert added == ["LedgerReadError", "_ledger_sqlite_failure"], added
allowed_stages = {"open", "file_guards", "connect", "transaction", "schema",
    "quick_check", "unique_indices", "row_invariants", "identity_lookup",
    "inode_check", "identity_validation"}

class RemoveStageLabels(ast.NodeTransformer):
    def visit_Assign(self, node):
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "stage":
            assert isinstance(node.value, ast.Constant) and node.value.value in allowed_stages
            return None
        return self.generic_visit(node)

old_guard = old_defs["_ledger_runner"]
new_guard = RemoveStageLabels().visit(new_defs["_ledger_runner"])
assert same(old_guard.args, new_guard.args)
assert len(old_guard.body) == len(new_guard.body)
old_try, new_try = old_guard.body[-1], new_guard.body[-1]
assert isinstance(old_try, ast.Try) and isinstance(new_try, ast.Try)
assert all(same(a, b) for a, b in zip(old_guard.body[:-1], new_guard.body[:-1]))
assert len(old_try.body) == len(new_try.body)
assert all(same(a, b) for a, b in zip(old_try.body, new_try.body))
assert old_try.orelse == new_try.orelse == []
assert old_try.finalbody == new_try.finalbody == []
result = {
    "schema": "hepta-ledger-guard-ast-preservation-v1",
    "original_sha256": EXPECTED,
    "proposal_sha256": hashlib.sha256(NEW.read_bytes()).hexdigest(),
    "modified_existing_definitions": modified,
    "added_definitions": added,
    "unchanged_existing_definitions": sorted(set(old_defs) - set(modified)),
    "ledger_normal_read_path_ast_equal_after_removing_fixed_stage_labels": True,
    "guard_signature_and_prelude_unchanged": True,
    "imports_constants_and_entrypoint_ast_unchanged": True,
    "all_existing_sql_and_file_checks_unchanged": True,
    "scope": "Static AST comparison of the normal read/guard path and all other existing definitions; error handlers and diagnostic output intentionally differ.",
    "live_execution_or_deployment": False,
}
print(json.dumps(result))
