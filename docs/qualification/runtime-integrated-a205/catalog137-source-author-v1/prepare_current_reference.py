#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Create an explicit operator reference; retain the complete original CI recipe."""
import hashlib
import json
from pathlib import Path
import types

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent / "repository"
OLD = REPOSITORY / "hia/tests/hia_native/catalog_policy_ci/source/reference"
OUT = HERE / "reference"
OUT.mkdir(exist_ok=False)
module = types.ModuleType("_current137_author_relation")
module.__file__ = str(HERE / "author_policy.py")
exec(compile((HERE / "author_policy.py").read_bytes(), module.__file__, "exec", dont_inherit=True), module.__dict__)
commit, tree = module.TARGET["commit"], module.TARGET["tree"]
original = (OLD / "capture.py").read_bytes()
edits = [
    ('"""Fresh CI-only reference for complete current router metadata and handlers."""',
     '"""Explicit operator current137 reference; original CI recipe remains unchanged."""'),
    ('TARGET = "d3d75c30719db966b004756f610007a7c723729e"', 'TARGET = "' + commit + '"'),
    ('TREE = "612e145513961556ac8844b5cc978f9b5175e4d4"', 'TREE = "' + tree + '"'),
    ('SERVER = {"bytes": 193936, "sha256": "0957f7d7d56ad76540a42ba82b33fc29a625bb186cece2a207a764ea8c5beb6f"}',
     'SERVER = {"bytes": 192431, "sha256": "7165f644f031227cc10880d45140191d6c60f1c19b98415dc8eca742504b73a2"}'),
    ('    a = p.parse_args()\n    require(os.environ.get("GITHUB_ACTIONS") == "true", "fresh Rust reference is CI-only")',
     '    p.add_argument("--execution-profile", choices=("operator-current137-v1",), required=True)\n'
     '    a = p.parse_args()\n    require(a.execution_profile == "operator-current137-v1", "explicit operator reference required")'),
    ('"schema": "hepta.runtime.current-catalog-reference.v1", "status": "RUNNING",',
     '"schema": "hepta.runtime.current137-catalog-reference.v2", "status": "RUNNING",\n'
     '              "execution_profile": a.execution_profile, "original_CI_qualification_transferred": False,'),
    ('        env = os.environ.copy()\n', '        env = os.environ.copy()\n        env["PATH"] = "/home/qq/.cargo/bin:" + env.get("PATH", "/usr/bin:/bin")\n'),
    ('        require(len(baseline["raw_tool_wires"]) == 136, "complete current 136-tool router")',
     '        require(len(baseline["raw_tool_wires"]) == 137, "complete current 137-tool router")'),
    ('        fixture_root = Path(tempfile.mkdtemp(prefix="hcat-"))',
     '        fixture_root = Path(tempfile.mkdtemp(prefix="hcat-current137-", dir=output))'),
    ('        report.update(status="REFERENCE_EXECUTION_COMPLETE", raw_tools=136, configured_profiles=8,',
     '        report.update(status="REFERENCE_EXECUTION_COMPLETE", raw_tools=137, configured_profiles=8,'),
]
capture, capture_relation = module.transform(original, edits)
observer_raw = (OLD / "observer.rs").read_bytes()
observer, observer_relation = module.transform(observer_raw, [
    ('"target_commit": "d3d75c30719db966b004756f610007a7c723729e",',
     '"target_commit": "' + commit + '",'),
])
main = (OLD / "main.rs").read_bytes()
files = {"capture_current137.py": capture, "observer.rs": observer, "main.rs": main}
for name, raw in files.items(): (OUT / name).write_bytes(raw)
(OUT / "source_manifest.json").write_bytes(module.encode({name: module.pin(raw) for name, raw in files.items()}))
relation = {"schema": "hepta.runtime.current137-catalog-reference-source-successor.v1",
    "capture": capture_relation, "observer": observer_relation, "unchanged_main": module.pin(main),
    "old_CI_environment_guard_and_recipe_unchanged": True, "current_explicit_operator_profile": True,
    "original_1800_build_120_each_profile_budgets_unchanged": True,
    "original_216_list_calls_9_info_calls_9_profiles_unchanged": True,
    "worker_dispatch_or_tool_body_calls": 0, "native_execution_already_qualified": False}
(HERE / "CURRENT_REFERENCE_SOURCE_INVERSE.json").write_bytes(module.encode(relation))
compile(capture, "capture_current137.py", "exec", dont_inherit=True)
print(json.dumps({"files": {name: module.pin(raw) for name, raw in files.items()},
                  "capture_changes": len(edits), "whole_original_source_inverse_exact": True}, sort_keys=True))
