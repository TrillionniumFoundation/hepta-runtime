#!/usr/bin/env python3
"""Author an exact workflow relation; execute no workflow or qualification."""
from pathlib import Path
import ast
import difflib
import hashlib
import json

BASE = Path(__file__).resolve().parent
WORKFLOW = ".github/workflows/hia-current-rust-native-campaign.yml"
RELATION = ".github/scripts/hia_current_rust_native_workflow_relation.json"
TEST = "tests/test_hia_current_rust_native_campaign.py"

def whole(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()

old = (BASE / "original-modern.yml").read_bytes()
current = (BASE / "current-modern.yml").read_bytes()
test = (BASE / "original-test.py").read_bytes()
assert whole(old)["blob"] == "77b80e389fefd3a8d42ce5b31e6eb79415cee80d"
assert whole(current)["blob"] == "049890f4ed04793dfa6c613b71a743cbac9f7ddc"
lines_before, lines_after = old.decode().splitlines(True), current.decode().splitlines(True)
groups = list(difflib.SequenceMatcher(None, lines_before, lines_after, autojunk=False).get_grouped_opcodes(2))
edits = []
for group in groups:
    i1, i2 = group[0][1], group[-1][2]
    j1, j2 = group[0][3], group[-1][4]
    before, after = "".join(lines_before[i1:i2]), "".join(lines_after[j1:j2])
    assert before and after and old.decode().count(before) == current.decode().count(after) == 1
    edits.append({"before": before, "after": after, "count": 1})
forward = old.decode()
for edit in edits:
    assert forward.count(edit["before"]) == edit["count"]
    forward = forward.replace(edit["before"], edit["after"])
assert forward.encode() == current
inverse = current.decode()
for edit in reversed(edits):
    assert inverse.count(edit["after"]) == edit["count"]
    inverse = inverse.replace(edit["after"], edit["before"])
assert inverse.encode() == old
relation = {"schema": "hepta.runtime.current-rust-native-workflow-relation.v1",
            "path": WORKFLOW, "original": whole(old), "current": whole(current), "edits": edits,
            "scope": {"source_relation_only": True, "workflow_executed": False,
                      "original_assertions_preserved": True,
                      "private_release_job_minutes": 90, "installed_job_minutes": 360,
                      "current_campaign_minutes": 330}}
needle = '        current = (ROOT / ".github/workflows/hia-current-rust-native-campaign.yml").read_text()\n'
assert test.decode().count(needle) == 1
prefix = '''        # The current workflow has an explicit caller source and F/D admission.
        # Check its complete fixed relation before running every original
        # release/native assertion against the exact retained endpoint.
        relation = json.loads((ROOT / ".github/scripts/hia_current_rust_native_workflow_relation.json").read_bytes())
        self.assertEqual(relation["schema"],
                         "hepta.runtime.current-rust-native-workflow-relation.v1")
        self.assertEqual(relation["path"], ".github/workflows/hia-current-rust-native-campaign.yml")
        self.assertEqual(relation["original"], ORIGINAL_PIN)
        self.assertEqual(relation["current"], CURRENT_PIN)
        raw = current.encode()
        self.assertEqual(campaign.pin(raw), {key: relation["current"][key] for key in ("bytes", "sha256")})
        retained = current
        for edit in reversed(relation["edits"]):
            self.assertEqual(retained.count(edit["after"]), edit["count"])
            retained = retained.replace(edit["after"], edit["before"])
        self.assertEqual(campaign.pin(retained.encode()),
                         {key: relation["original"][key] for key in ("bytes", "sha256")})
        forward = retained
        for edit in relation["edits"]:
            self.assertEqual(forward.count(edit["before"]), edit["count"])
            forward = forward.replace(edit["before"], edit["after"])
        self.assertEqual(forward.encode(), raw)
        current = retained
'''.replace("ORIGINAL_PIN", repr(whole(old))).replace("CURRENT_PIN", repr(whole(current)))
updated = test.decode().replace(needle, needle + prefix).encode()
assert updated.decode().replace(prefix, "").encode() == test
before_tree, after_tree = ast.parse(test), ast.parse(updated)
before_methods = {n.name: ast.get_source_segment(test.decode(), n)
                  for n in ast.walk(before_tree) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")}
after_methods = {n.name: ast.get_source_segment(updated.decode(), n)
                 for n in ast.walk(after_tree) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")}
assert before_methods.keys() == after_methods.keys() and len(before_methods) == 14
target = "test_complete_original_private_release_job_is_an_unchanged_prefix"
assert all(before_methods[n] == after_methods[n] for n in before_methods if n != target)
old_asserts = [ast.dump(n, include_attributes=False) for n in ast.walk(before_tree)
              if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
              and n.func.attr.startswith("assert")]
new_asserts = [ast.dump(n, include_attributes=False) for n in ast.walk(after_tree)
              if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
              and n.func.attr.startswith("assert")]
cursor = iter(new_asserts)
assert all(any(candidate == assertion for candidate in cursor) for assertion in old_asserts)
for name, raw in ((RELATION, encoded(relation)), (TEST, updated)):
    p = BASE / "source" / name
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with p.open("xb") as stream:
        stream.write(raw)
    p.chmod(0o644)
proof = {"schema": "hepta.runtime.workflow-gate-repair-source-relation.v1",
         "base": "bcb6149756c63ee8bafa62caff228f3d6ac756c9",
         "original_ci": {"run": 47467817812, "job": 145515926398,
                         "status": "FAILED", "failed_methods": 1,
                         "business_mcp_workspace45_artifact26_executed": False},
         "workflow": {"old": whole(old), "current": whole(current), "groups": len(edits),
                      "complete_forward_equal": True, "complete_inverse_equal": True},
         "test": {"path": TEST, "old": whole(test), "current": whole(updated),
                  "edits": [{"before": needle, "after": needle + prefix, "count": 1}],
                  "methods_unchanged": 14, "other_methods_byte_unchanged": 13,
                  "all_original_assertion_asts_preserved_in_order": True},
         "relation": {"path": RELATION, **whole(encoded(relation))},
         "production_workflow_changed": False, "actual_controls_executed": False}
(BASE / "SOURCE-RELATION.json").write_bytes(encoded(proof))
print(json.dumps({"status": "SOURCE_RELATION_CONSTRUCTED", "relation": proof["relation"],
                  "test": whole(updated), "proof": whole(encoded(proof)), "groups": len(edits)}, sort_keys=True))
