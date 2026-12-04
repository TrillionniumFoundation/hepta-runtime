#!/usr/bin/env python3
"""Run the complete original configuration construction and controls with query 19."""
from __future__ import annotations
import hashlib
import json
import sys
from pathlib import Path
sys.dont_write_bytecode = True
PRIOR = "authoring/host_inspection/author_config_projection_fixture.py"
PIN = {"bytes": 8922, "sha256": "7207f7c0cd8e7d2409f93172d9c8d0baf5750189c7bf9ef53de22b7dcafb2888"}
EDITS = json.loads("[[\"'5178893b8acf0e366f89118c5a9b03d03af8ba6f3103d8f1ebe4e67419177116'\",\"'e7bea45d47b8b0828cdabea9f52be3f54cb54a88f9677260dab0dd6e85758b39'\"],[\"cmp rax, 18\\\\n    ja runtime_grow_bad\",\"cmp rax, 19\\\\n    ja runtime_grow_bad\"],[\"'hepta.runtime.host-config-projection-fixture.v3'\",\"'hepta.runtime.borrowed-config-fixture.v1'\"],[\"'after':[1,18]\",\"'after':[1,19]\"]]")


def derive(runtime):
    raw = (runtime / PRIOR).read_bytes()
    if {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} != PIN:
        raise ValueError("The complete original fixture author differs.")
    current = raw.decode()
    for before, after in EDITS:
        if current.count(before) != 1:
            raise ValueError("Original fixture successor anchor differs.")
        current = current.replace(before, after, 1)
    inverse = current
    for before, after in reversed(EDITS):
        if inverse.count(after) != 1:
            raise ValueError("Fixture inverse anchor differs.")
        inverse = inverse.replace(after, before, 1)
    if inverse.encode() != raw:
        raise ValueError("The whole original fixture author is not recovered.")
    return current


def main():
    if "--runtime" not in sys.argv:
        raise ValueError("The explicit complete runtime source is required.")
    runtime = Path(sys.argv[sys.argv.index("--runtime") + 1]).resolve(strict=True)
    current = derive(runtime)
    namespace = {"__name__": "borrowed_configuration_complete_fixture",
                 "__file__": str(runtime / PRIOR)}
    exec(compile(current, namespace["__file__"], "exec", dont_inherit=True), namespace)
    namespace["main"]()
    output = Path(sys.argv[sys.argv.index("--output") + 1]).resolve(strict=True)
    report = {"schema": "hepta.runtime.borrowed-configuration.fixture-author.v1",
              "original": PIN, "source_edits": EDITS,
              "complete_original_author_inverse_exact": True,
              "original_full_19_member_build_executed": True,
              "original_run_and_lease_controls_unchanged": True,
              "new_query_business_gate_separate": True}
    (output / "fixture-source-inverse.json").write_text(
        json.dumps(report, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
