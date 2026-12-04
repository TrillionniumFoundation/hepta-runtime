"""Prepare an unpublished fixed-corpus AB successor; no workflow/ref or gate is run."""
from __future__ import annotations
import ast
import difflib
import hashlib
import json
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
BASE = SOURCE.parent / "service-boundary-v4"
OUT = SOURCE.parent / "parent-overlap-ab-v5"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def replace(raw, edits):
    selected = raw.decode()
    for old, new in edits:
        assert selected.count(old) == 1, old[:120]
        selected = selected.replace(old, new, 1)
    inverse = selected
    for old, new in reversed(edits):
        assert inverse.count(new) == 1
        inverse = inverse.replace(new, old, 1)
    assert inverse.encode() == raw
    return selected.encode()


def main():
    OUT.mkdir(mode=0o700, exist_ok=True)
    names = ("parallel_reader.py", "test_parallel_reader.py", "prepare.py", "frozen_compare.py",
             "frozen_qualifier.py", "frozen_pipeline.py", "plan.json", "dispatcher.py",
             "frozen_rust_pipeline.py", "reader_profile.py", "observe_ab.py", "test_reader_profile.py", "all_tests.py",
             "plan-original-v1.json", "derive_plan_v2.py", "frozen_batch_recipe.py",
             "plan-parent-materialization-v2.json", "derive_plan_v3.py",
             "frozen_hia_native_build.py", "frozen_hia_native_service_pipeline.py",
             "frozen_hia_native_directory_service_build.py", "frozen_hia_native_workdir_service_build.py",
             "phase_probe.py", "restore_probe.py", "ab-manifest.json", "reader_ab_workflow.yml", "run_controls_all.py")
    for name in names:
        (OUT / name).write_bytes((BASE / name).read_bytes())
    for name in ("parallel_reader.py", "test_parent_overlap.py"):
        (OUT / name).write_bytes((SOURCE / name).read_bytes())
    edits = {
        "reader_profile.py": [
            ("    def __init__(self, entry, arguments, source, preparation, plan_raw, evidence, deadline, mode):\n",
             "    def __init__(self, entry, arguments, source, preparation, plan_raw, evidence, deadline, mode, *, parent_overlap=False):\n"),
            ("        self.deadline, self.mode, self.calls = deadline, mode, 0\n",
             "        self.deadline, self.mode, self.calls = deadline, mode, 0\n"
             "        readers.require(type(parent_overlap) is bool and (not parent_overlap or mode == \"parallel\"),\n"
             "                        \"parent overlap requires the explicit two-reader mode\")\n"
             "        self.parent_overlap = parent_overlap\n"),
            ("                    self.preparation.Owner, self.owner_raw, mode=self.mode)\n",
             "                    self.preparation.Owner, self.owner_raw, mode=self.mode,\n"
             "                    **({\"parent_overlap\": True} if self.parent_overlap else {}))\n"),
            ("def selected_main(module, original_source, plan_raw, directory, evidence, deadline, mode):\n",
             "def selected_main(module, original_source, plan_raw, directory, evidence, deadline, mode, *, parent_overlap=False):\n"),
            ("    raw, transformation = transformed_main(original_source)\n",
             "    readers.require(type(parent_overlap) is bool and (not parent_overlap or mode == \"parallel\"),\n"
             "                    \"parent overlap requires the explicit two-reader mode\")\n"
             "    raw, transformation = transformed_main(original_source)\n"
             "    transformation[\"parent_materialization_overlap\"] = parent_overlap\n"),
            ("        binding = Binding(entry, arguments, source, preparation, plan_raw, evidence, deadline, mode)\n",
             "        binding = Binding(entry, arguments, source, preparation, plan_raw, evidence, deadline, mode,\n"
             "                          parent_overlap=parent_overlap)\n"),
        ],
        "observe_ab.py": [
            ("    parser.add_argument(\"--evidence\", type=Path, required=True)\n",
             "    parser.add_argument(\"--parent-overlap\", action=\"store_true\")\n"
             "    parser.add_argument(\"--evidence\", type=Path, required=True)\n"),
            ("    args = parser.parse_args()\n",
             "    args = parser.parse_args()\n"
             "    require(not args.parent_overlap or args.mode == \"parallel\",\n"
             "            \"parent overlap requires the explicit parallel diagnostic arm\")\n"),
            ("              \"mode\": args.mode, \"diagnostic_seconds\": SECONDS, \"cleanup_seconds\": 3,\n",
             "              \"mode\": args.mode, \"parent_materialization_overlap\": args.parent_overlap,\n"
             "              \"diagnostic_seconds\": SECONDS, \"cleanup_seconds\": 3,\n"),
            ("                        and previous[\"mode\"] == \"serial\" and previous[\"selected_entry_returncode\"] == 0\n",
             "                        and previous[\"mode\"] == \"serial\" and previous[\"selected_entry_returncode\"] == 0\n"
             "                        and previous[\"parent_materialization_overlap\"] is False\n"),
            ("            evidence.path / \"reader-execution\", deadline, args.mode)\n",
             "            evidence.path / \"reader-execution\", deadline, args.mode,\n"
             "            parent_overlap=args.parent_overlap)\n"),
        ],
        "all_tests.py": [
            ('("test_parallel_reader", "test_reader_profile")',
             '("test_parallel_reader", "test_reader_profile", "test_parent_overlap", "test_parent_overlap_profile")'),
        ],
        "run_controls_all.py": [
            ('         "frozen_hia_native_directory_service_build.py", "frozen_hia_native_workdir_service_build.py")',
             '         "frozen_hia_native_directory_service_build.py", "frozen_hia_native_workdir_service_build.py",\n'
             '         "test_parent_overlap.py", "test_parent_overlap_profile.py")'),
            ('("test_parallel_reader.py", "test_reader_profile.py")]',
             '("test_parallel_reader.py", "test_reader_profile.py", "test_parent_overlap.py", "test_parent_overlap_profile.py")]'),
        ],
    }
    changes = {}
    for name, operations in edits.items():
        raw = (BASE / name).read_bytes()
        selected = replace(raw, operations)
        (OUT / name).write_bytes(selected)
        ast.parse(selected)
        changes[name] = {"before": pin(raw), "after": pin(selected),
                         "edits": [{"before": a, "after": b} for a, b in operations]}
    manifest = json.loads((BASE / "ab-manifest.json").read_bytes())
    manifest["files"] = {name: pin((OUT / name).read_bytes()) for name in manifest["files"]}
    manifest["scope"] = "same fixed corpus diagnostic only; serial admission then explicit parent22/readonly-reader overlap in the parallel arm; original collector900 remains cancelled"
    manifest_raw = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    (OUT / "ab-manifest.json").write_bytes(manifest_raw)
    old_manifest = hashlib.sha256((BASE / "ab-manifest.json").read_bytes()).hexdigest()
    new_manifest = pin(manifest_raw)["sha256"]
    workflow = (BASE / "reader_ab_workflow.yml").read_bytes()
    work_edits = [
        ("evidence/hia-r8-original-reader-pair-ab-20261204-a0c846c577cc-v4",
         "evidence/hia-r8-original-reader-pair-ab-20261204-a0c846c577cc-v5"),
        ('--mode parallel --evidence "$RUNNER_TEMP/hia-r8-reader-parallel"',
         '--mode parallel --parent-overlap --evidence "$RUNNER_TEMP/hia-r8-reader-parallel"'),
        ('--manifest-sha256 ' + old_manifest + '\n      - name: Execute the same complete readers',
         '--manifest-sha256 ' + new_manifest + '\n      - name: Execute the same complete readers'),
        ('--manifest-sha256 ' + old_manifest + '\n      - name: Retain complete values',
         '--manifest-sha256 ' + new_manifest + '\n      - name: Retain complete values'),
    ]
    selected = replace(workflow, work_edits)
    (OUT / "reader_ab_workflow.yml").write_bytes(selected)
    changes["reader_ab_workflow.yml"] = {"before": pin(workflow), "after": pin(selected),
        "edits": [{"before": a, "after": b} for a, b in work_edits]}
    changes["ab-manifest.json"] = {"before": pin((BASE / "ab-manifest.json").read_bytes()),
                                    "after": pin(manifest_raw)}
    report = {"schema": "runtime.r8-reader-parent-overlap-ab-source.v1", "status": "NOT_RUN_NOT_PUBLISHED",
              "base_candidate": "2ed60e86a4b3c8c3808422c76d9bcfd10cfede7f", "files": changes,
              "helper": pin((OUT / "parallel_reader.py").read_bytes()),
              "helper_whole_inverse": pin((SOURCE / "source-transformation.json").read_bytes()),
              "original52_tests_unchanged": all((OUT / n).read_bytes() == (BASE / n).read_bytes()
                    for n in ("test_parallel_reader.py", "test_reader_profile.py")),
              "plan_and_owner_unchanged": all((OUT / n).read_bytes() == (BASE / n).read_bytes()
                    for n in ("plan.json", "prepare.py")),
              "budgets": {"serial": 600, "parallel": 600, "single_shared_cleanup": 3,
                          "job_minutes": 45, "one_result_bytes": 64 << 20, "total_result_bytes": 128 << 20},
              "original900_qualified": False, "r9_owner_qualified": False}
    (OUT / "source-transformation.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"directory": str(OUT), "helper": report["helper"], "manifest": pin(manifest_raw),
                      "workflow": pin(selected), "source_only": True}))


if __name__ == "__main__":
    main()
