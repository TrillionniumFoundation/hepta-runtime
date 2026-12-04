from __future__ import annotations

import ast
import difflib
import hashlib
import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def pin(raw: bytes) -> dict:
    return {"bytes": len(raw), "git_blob": hashlib.sha1(
        b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
        "sha256": hashlib.sha256(raw).hexdigest()}


def exactly(text: str, old: str, new: str, count: int = 1) -> str:
    if text.count(old) != count:
        raise ValueError(("exact replacement count differs", old, count, text.count(old)))
    return text.replace(old, new)


def main() -> None:
    old_author = (ROOT / "generate_r9_final_source_relation_v1.py.template").read_bytes()
    if pin(old_author)["git_blob"] != "ca67c923b34864230c63969fe7b1723d23b5a758":
        raise ValueError("reviewed pending author differs")
    source = old_author.decode()
    author_edits = [
        ("D20", "qualified successor", 3),
        ("r9-d20-final", "r9-final", 3),
    ]
    for old, new, count in author_edits:
        source = exactly(source, old, new, count)
    recovered = source
    for old, new, count in reversed(author_edits):
        recovered = exactly(recovered, new, old, count)
    if recovered.encode() != old_author:
        raise ValueError("complete author metadata inverse differs")
    ast.parse(source)
    if not any(isinstance(n, ast.Assign) and len(n.targets) == 1
               and isinstance(n.targets[0], ast.Name) and n.targets[0].id == "INPUT"
               and isinstance(n.value, ast.Constant) and n.value.value is None
               for n in ast.parse(source).body):
        raise ValueError("template unexpectedly executable")
    author_path = "generate_r9_qualified_source_relation_v1.py.template"
    (ROOT / author_path).write_bytes(source.encode())

    pending = json.loads((ROOT / "r9-pending-input-template.json").read_bytes())
    if pending.pop("pending_exact_D20_and_product_binding") is not True:
        raise ValueError("old pending source input differs")
    pending["pending_exact_qualified_successor_and_product_binding"] = True
    pending["schema"] = "hepta.runtime.r9-final-relation-author-input.v1"
    if any(pending[k] is not None for k in (
            "current_tuple", "product_commit", "product_tree", "overlay", "native_comparison")):
        raise ValueError("unexpectedly bound final product")
    pending_path = "r9-qualified-pending-input-template.json"
    (ROOT / pending_path).write_text(json.dumps(pending, sort_keys=True, indent=2) + "\n")

    original = (ROOT / "original-195-workflow.yml").read_bytes()
    if pin(original)["git_blob"] != "a851c09331432fe16b4f4ff2fcc88ff0f2d8a7d6":
        raise ValueError("original successful 195 workflow differs")
    workflow = original.decode()
    product_marker = "          ref: '4274432adce2458e2f232a825019ecd1071f1f9f'\n"
    start = workflow.index(product_marker)
    product_sparse_start = workflow.index("          sparse-checkout: |\n", start)
    product_sparse_end = workflow.index("      - uses: actions/setup-python@", product_sparse_start)
    original_product_block = workflow[product_sparse_start:product_sparse_end]
    old_paths = re.findall(r"^            /(.*)$", original_product_block, re.M)
    staged = json.loads((ROOT / "staged-source-pins.json").read_bytes())
    additions = [row["path"] for row in staged["files"]]
    if len(old_paths) != 18 or len(set(old_paths)) != 18 or len(additions) != 9:
        raise ValueError("product source count differs")
    if set(old_paths) & set(additions) or len(set(additions)) != 9:
        raise ValueError("product source domains overlap")
    new_paths = sorted(old_paths + additions)
    if len(new_paths) != 27:
        raise ValueError("product source overlay is incomplete")
    new_product_block = "          sparse-checkout: |\n" + "".join(
        "            /" + p + "\n" for p in new_paths)
    base_start = workflow.index("          path: base\n")
    base_block = workflow[base_start:start]
    base_paths = re.findall(r"^            /(.*)$", base_block, re.M)
    if base_paths != pending["base_names"] or len(base_paths) != 147:
        raise ValueError("original 147-member base set differs")
    edits = [
        ("Complete R8 shell and rebuild Runtime source relation controls", "Complete R9 qualified Runtime source relation controls", 1),
        ("evidence/hia-r8-shell-rebuild-relation-20261203-a0c846c577cc-v1", "evidence/hia-r9-qualified-source-relation-20261204-a0c846c577cc-v1", 1),
        ("  group: r8-shell-rebuild-next-r-relation-${{ github.ref }}", "  group: r9-qualified-source-relation-${{ github.ref }}", 1),
        ("generate_r8_shell_rebuild_relation_v6.py", "generate_r9_qualified_source_relation_v1.py", 2),
        (product_marker, "          ref: '__R9_PRODUCT_COMMIT_REQUIRED__'\n", 1),
        (original_product_block, new_product_block, 1),
        ("r8-shell-rebuild-v6-final-r-relation", "r9-qualified-final-source-relation", 6),
        ("r8-shell-rebuild-v6-final-source-relation-", "r9-qualified-final-source-relation-", 1),
    ]
    for old, new, count in edits:
        workflow = exactly(workflow, old, new, count)
    recovered_workflow = workflow
    for old, new, count in reversed(edits):
        recovered_workflow = exactly(recovered_workflow, new, old, count)
    if recovered_workflow.encode() != original or base_block not in workflow:
        raise ValueError("whole workflow inverse or original base differs")
    if "timeout-minutes: 10" not in workflow or "python-version: '3.12.16'" not in workflow:
        raise ValueError("original executor profile differs")
    workflow_path = "hia-r9-qualified-source-relation.yml.template"
    (ROOT / workflow_path).write_text(workflow)
    for name, left, right in [
        ("qualified-author-metadata", old_author.decode(), source),
        ("qualified-workflow", original.decode(), workflow),
    ]:
        for direction, a, b in [("forward", left, right), ("inverse", right, left)]:
            patch = "".join(difflib.unified_diff(a.splitlines(True), b.splitlines(True),
                fromfile="a/" + name, tofile="b/" + name))
            (ROOT / (name + "." + direction + ".patch")).write_text(patch)
    report = {
        "schema": "hepta.runtime.r9-qualified-source-observer-template.v1",
        "status": "PREPARATION_ONLY",
        "actual_original_195_executed": False,
        "final_product_commit": None,
        "final_source_tuple": None,
        "observer_is_separate_from_product": True,
        "original_source_observer": pin(old_author),
        "qualified_source_observer_template": pin(source.encode()),
        "author_metadata_changes": author_edits,
        "author_complete_inverse_equal": True,
        "original_workflow": pin(original),
        "workflow_template": pin(workflow.encode()),
        "workflow_complete_inverse_equal": True,
        "workflow_changes": edits,
        "base_paths": base_paths,
        "product_paths": new_paths,
        "base_member_count": 147,
        "product_overlay_count": 27,
        "outer_observer_seconds": 300,
        "module_seconds": 60,
        "job_minutes": 10,
        "python": "3.12.16",
        "original_control_counts": [42, 16, 42, 16, 12, 21, 12, 26, 8],
        "final_binding_required": [
            "qualified Hepta source and complete derived 13-file identity tuple",
            "full exact Runtime product Git commit/tree with 27 overlays",
            "full exact 136-row native/current path comparison",
            "author INPUT bound to that complete frozen input",
            "workflow product checkout bound to that same product commit",
            "new observer-only ref checked absent, created once and freshly read back",
        ],
    }
    (ROOT / "qualified-workflow-preparation.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in (
        "status", "qualified_source_observer_template", "workflow_template",
        "base_member_count", "product_overlay_count", "actual_original_195_executed")}, indent=2))


if __name__ == "__main__":
    main()
