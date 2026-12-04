"""Mechanically add the explicit reader observer to the unchanged continuation.

Copyright (c) 2026 Muvon Un Limited.
This author creates reviewable source only. It publishes no ref and executes no
native, artifact, collector or installed gate. Every original job stays present.
"""
from __future__ import annotations
import ast
import difflib
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).absolute().parent
SOURCE = ROOT / "source"
PROFILE = "hepta.runtime.original-reader-pair.r8-job900.v1"
BRANCH = "evidence/hia-r8-original-reader-job900-20261204-a0c846c577cc-v1"
FILES = ("gate.py", "gate_contract.py", "parallel_reader.py", "reader_profile.py", "plan.json")


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def main():
    manifest = {"schema": "hepta.runtime.r8-original-reader-job900.implementation.v1", "profile": PROFILE,
                "runtime": "6f91f697f1025281f428267b1a871d46bc71fdec",
                "runtime_tree": "16636b86ff8632d18444d9ff1b61c54b88cd8726",
                "compiler": "d3e2c90173cf733e42b299d0c4274df4b593a12f", "invocation": "47239181793-1",
                "original_job_seconds": 900, "cleanup_seconds": 3, "current_F23_R9_qualified": False,
                "files": {name: pin((SOURCE / name).read_bytes()) for name in FILES}}
    manifest_raw = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    (SOURCE / "manifest.json").write_bytes(manifest_raw)
    manifest_sha = pin(manifest_raw)["sha256"]
    original = (ROOT / "original-continuation.yml").read_text()
    edits = []
    def change(text, before, after, label):
        assert text.count(before) == 1, (label, text.count(before))
        result = text.replace(before, after, 1)
        assert result.count(after) == 1 and result.replace(after, before, 1) == text, label
        edits.append({"label": label, "before": before, "after": after})
        return result
    current = change(original,
        "name: R8 original artifact continuation with unchanged native gates",
        "name: R8 original collector with explicit job-bound reader pair", "observer name")
    current = change(current,
        "      - evidence/hia-r8-original-artifact-continuation-20261204-a0c846c577cc-v1\n",
        "      - " + BRANCH + "\n", "only private trigger")
    current = change(current, "  group: hia-r8-original-continuation-${{ github.run_id }}-${{ github.run_attempt }}",
        "  group: hia-r8-original-reader-job900-${{ github.run_id }}-${{ github.run_attempt }}", "separate concurrency")
    start, end = current.index("  native_collect:\n"), current.index("  original_bytes:\n")
    prefix, collector, tail = current[:start], current[start:end], current[end:]
    observer_checkout = '''      - name: Checkout exact approved reader observer separately from R8 product
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          path: observer
          ref: ${{ github.sha }}
          persist-credentials: false
          sparse-checkout: .github/scripts/r8_reader_gate
      - name: Bind complete observer source before the original seal entry
        run: |
          printf '%s\\n' \\
            'MANIFEST_SHA  observer/.github/scripts/r8_reader_gate/manifest.json' \\
            'GATE_SHA  observer/.github/scripts/r8_reader_gate/gate.py' \\
            | sha256sum --check --strict

'''.replace("MANIFEST_SHA", manifest_sha).replace("GATE_SHA", manifest["files"]["gate.py"]["sha256"])
    seal_anchor = "      - name: Seal unchanged full native evidence for original groups\n"
    collector = change(collector, seal_anchor, observer_checkout + seal_anchor, "separate observer checkout and full pin")
    old_seal = '''        id: original_inputs
        run: |
          python3 -I -B runtime/.github/scripts/hia_native_observer_pipeline.py \\
'''
    new_seal = '''        id: original_inputs
        env:
          GITHUB_TOKEN: ${{ github.token }}
        run: |
          python3 -I -B observer/.github/scripts/r8_reader_gate/gate.py \\
            --profile PROFILE --phase seal \\
            --manifest-sha256 MANIFEST_SHA -- \\
            runtime/.github/scripts/hia_native_observer_pipeline.py \\
'''.replace("PROFILE", PROFILE).replace("MANIFEST_SHA", manifest_sha)
    collector = change(collector, old_seal, new_seal, "explicit seal launcher, original remainder unchanged")
    old_transport = '''        id: transport
        run: |
          python3 -I -B runtime/.github/scripts/hia_native_collector_transport.py pack \\
'''
    new_transport = '''        id: transport
        env:
          READER_CLOCK_SHA256: ${{ steps.original_inputs.outputs.reader_clock_sha256 }}
          READER_SEAL_REPORT_SHA256: ${{ steps.original_inputs.outputs.reader_seal_report_sha256 }}
          ORIGINAL_NATIVE_SHA256: ${{ steps.original_inputs.outputs.native_sha256 }}
        run: |
          python3 -I -B observer/.github/scripts/r8_reader_gate/gate.py \\
            --profile PROFILE --phase transport \\
            --manifest-sha256 MANIFEST_SHA -- \\
            runtime/.github/scripts/hia_native_collector_transport.py pack \\
'''.replace("PROFILE", PROFILE).replace("MANIFEST_SHA", manifest_sha)
    collector = change(collector, old_transport, new_transport, "same clock transport launcher, original remainder unchanged")
    suffix = '''      - name: Retain complete selected-reader values, original Owner and job clock
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: hia-r8-original-reader-job900-${{ github.sha }}-${{ github.run_id }}-${{ github.run_attempt }}
          path: ${{ runner.temp }}/hia-r8-original-reader-job/
          include-hidden-files: true
          if-no-files-found: error
          retention-days: 14
          compression-level: 1

      - name: Require completion before the same original collector job deadline
        if: success()
        env:
          READER_CLOCK_SHA256: ${{ steps.original_inputs.outputs.reader_clock_sha256 }}
          READER_SEAL_REPORT_SHA256: ${{ steps.original_inputs.outputs.reader_seal_report_sha256 }}
          READER_TRANSPORT_REPORT_SHA256: ${{ steps.transport.outputs.reader_transport_report_sha256 }}
        run: |
          python3 -I -B observer/.github/scripts/r8_reader_gate/gate.py \\
            --profile PROFILE --phase final \\
            --manifest-sha256 MANIFEST_SHA

'''.replace("PROFILE", PROFILE).replace("MANIFEST_SHA", manifest_sha)
    # A unique next-job boundary makes the full appended step range reversible.
    current = prefix + collector + tail
    current = change(current, "  original_bytes:\n", suffix + "  original_bytes:\n",
                     "complete observer upload then final same-clock check")
    restored = current
    for row in reversed(edits):
        assert restored.count(row["after"]) == 1, row["label"]
        restored = restored.replace(row["after"], row["before"], 1)
    assert restored == original
    # Every complete following job, including all eight recipe groups and
    # installed14/16, retains precisely its prior source and original command.
    old_tail = original[original.index("  original_bytes:\n"):]
    new_tail = current[current.index("  original_bytes:\n"):]
    assert old_tail == new_tail
    original_budgets = [line for line in original.splitlines() if "timeout-minutes:" in line]
    current_budgets = [line for line in current.splitlines() if "timeout-minutes:" in line]
    assert original_budgets == current_budgets
    assert "    timeout-minutes: 15\n" in collector
    before_clock = (ROOT / "clock-v2-original.py").read_bytes()
    after_clock = (SOURCE / "gate_contract.py").read_bytes()
    old = b'JOB_NAME = ("Original Runtime native and eight full original groups / "\n            "Admit every native partition and seal original inputs")'
    new = b'JOB_NAME = "Admit every native partition and seal original inputs"'
    assert before_clock.count(old) == 1 and after_clock.count(new) == 1
    assert before_clock.replace(old, new) == after_clock and after_clock.replace(new, old) == before_clock
    for name in ("parallel_reader.py", "reader_profile.py", "plan.json"):
        assert manifest["files"][name]["git_blob"] == {
            "parallel_reader.py": "b555432dd472c77e385b5acd8cad28bc50cee978",
            "reader_profile.py": "22a823122a8cb0589d624fa3ee82ae235cf62349",
            "plan.json": "fe70609007ce198d24ba023a87e72f9f96fb04d8"}[name]
    for name in ("gate.py", "gate_contract.py", "parallel_reader.py", "reader_profile.py", "test_gate.py"):
        ast.parse((SOURCE / name).read_bytes())
    (ROOT / "candidate-workflow.yml").write_text(current)
    (ROOT / "candidate-workflow.patch").write_text("".join(difflib.unified_diff(
        original.splitlines(keepends=True), current.splitlines(keepends=True),
        fromfile="before/.github/workflows/r8-original-artifact-continuation.yml",
        tofile="after/.github/workflows/r8-original-artifact-continuation.yml")))
    proof = {"schema": "hepta.runtime.r8-original900.exact-workflow-successor.v1", "status": "SOURCE_ONLY_NOT_RUN",
             "branch": BRANCH, "base_commit": "855cae987c8d8938091a353a11d08e9dd827341f",
             "workflow_path": ".github/workflows/r8-original-artifact-continuation.yml",
             "before": pin(original.encode()), "after": pin(current.encode()), "edits": edits,
             "whole_forward_inverse_equal": True, "all_following_jobs_byte_equal": True,
             "original_timeout_lines": original_budgets, "new_timeout_lines": current_budgets,
             "clock_before": pin(before_clock), "clock_after": pin(after_clock),
             "clock_only_difference": {"before": old.decode(), "after": new.decode()},
             "manifest": pin(manifest_raw), "implementation": manifest,
             "ab_v5_actual_data_head": "ddf2a3c9150ccfb507c86361d17e5513cc45de9b",
             "ab_v5_qualification_inherited": False, "F23_R9_qualification_claimed": False}
    (ROOT / "workflow-successor.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"edits": len(edits), "whole_inverse": True, "budgets_unchanged": True,
                      "workflow": proof["after"], "manifest": proof["manifest"]}, sort_keys=True))


if __name__ == "__main__":
    main()
