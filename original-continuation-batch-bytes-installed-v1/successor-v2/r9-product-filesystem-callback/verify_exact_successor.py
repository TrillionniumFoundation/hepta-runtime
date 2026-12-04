import ast, hashlib, json, pathlib
ROOT = pathlib.Path(__file__).resolve().parent
def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
before = (ROOT / "before/hia_native_observer_pipeline.py").read_bytes()
after = (ROOT / "after/hia_native_observer_pipeline.py").read_bytes()
edit_raw = (ROOT / "exact-edits.json").read_bytes()
edits = json.loads(edit_raw)["edits"]
assert pin(before)["git_blob"] == "25353f4a07bb128bebae114eaf3c439e1f255487"
assert pin(after)["git_blob"] == "18fb5b4dd3a0ceb05c2e2982eb63c441a583fb2d"
assert len(before) == 30793 and len(after) == 33404 and len(edits) == 3
forward = before
counts = []
for item in edits:
    old, new = item["before"].encode(), item["after"].encode()
    assert forward.count(old) == 1
    forward = forward.replace(old, new, 1)
    counts.append({"before_occurrences": 1, "old_bytes": len(old), "new_bytes": len(new)})
assert forward == after
inverse = after
for item in reversed(edits):
    old, new = item["before"].encode(), item["after"].encode()
    assert inverse.count(new) == 1
    inverse = inverse.replace(new, old, 1)
assert inverse == before
def definitions(raw):
    text = raw.decode()
    tree = ast.parse(text)
    out = {}
    def descend(nodes, prefix=""):
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = prefix + node.name
                out[name] = ast.get_source_segment(text, node)
                if isinstance(node, ast.ClassDef):
                    descend(node.body, name + ".")
    descend(tree.body)
    return out
old, new = definitions(before), definitions(after)
added = sorted(set(new) - set(old))
removed = sorted(set(old) - set(new))
changed = sorted(key for key in set(old) & set(new) if old[key] != new[key])
assert added == ["bind_filesystem_original_callback"]
assert not removed
assert changed == ["FilesystemBinding", "FilesystemBinding.activate"]
assert b"original_continuation" not in before and b"original_continuation" not in after
assert b"r8_original_successor" not in before and b"r8_original_successor" not in after
report = {"schema": "hepta.runtime.r9-filesystem-view-callback-mechanical-review.v1",
 "status": "COMPLETE_EXACT_SOURCE_SUCCESSOR_ONLY",
 "before": pin(before), "after": pin(after), "exact_edits": pin(edit_raw),
 "forward_full_equal": True, "inverse_full_equal": True, "edit_counts": counts,
 "new_definitions": added, "removed_definitions": removed,
 "changed_definitions": changed,
 "unchanged_complete_definition_count": sum(old[key] == new[key] for key in set(old) & set(new)),
 "ast_parse_only_no_product_execution": True,
 "continuation_hooks_not_added": True,
 "original_FS_view_sources_unchanged": True,
 "new_product_source_controls_executed": False,
 "native_or_installed_qualification": False}
handoff = json.loads((ROOT / "handoff-seed.json").read_bytes())
handoff["source_role"] = "Native/original acceptance pipeline callback composition; not Rust MCP public file-route implementation"
handoff["baseline"]["complete_pin"] = pin(before)
handoff["candidate"] = pin(after)
handoff["complete_source_text"] = {"before": before.decode(), "after": after.decode()}
handoff["exact_edits"] = edits
handoff["mechanical_review"] = report
handoff["existing_actual_source_controls"]["inference_boundary"] = "Prior external dispatcher controls establish that implementation in its original tested closure, not fresh product whole-source qualification."
for name, value in [("mechanical-review.json", report), ("HANDOFF.json", handoff)]:
    (ROOT / name).write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
print(json.dumps({"report": pin((ROOT / "mechanical-review.json").read_bytes()),
 "handoff": pin((ROOT / "HANDOFF.json").read_bytes()), "before": pin(before), "after": pin(after),
 "changed": changed, "added": added}, sort_keys=True))
