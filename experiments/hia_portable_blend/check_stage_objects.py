# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check each new supplied ARM64 leaf against its own Core. No code is loaded."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy


PINS = {
    "stages.py": "9c4762194d503491cf6cd7b8fd28f9037697796585e3144d57ff9f586816f7d6",
    "check_objects.py": "96882b01fe21d3a59a3581c9d221f3e7bb8ff45de9cb0f0334e62229b2a6b52e",
}


def need(ok, message):
    if not ok:
        raise AssertionError(message)


def digest(raw):
    return sha256(raw).hexdigest()


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--hepta", type=Path, required=True)
    root = args.parse_args().hepta.resolve(strict=True)
    modules = {}
    for file, pin in PINS.items():
        path = Path(__file__).resolve().with_name(file)
        need(not path.is_symlink() and digest(path.read_bytes()) == pin, "experiment source changed")
        modules[file] = runpy.run_path(str(path))
    original = modules["check_objects.py"]
    for file, pin in original["CHECKERS"].items():
        path = root / file
        need(not path.is_symlink() and digest(path.read_bytes()) == pin, "validation source changed")
    stages = modules["stages.py"]["Stages"](root)
    from hepta.hia_arm64_object_validation import validate_arm64_scalar_object
    from hepta.hia_arm64_object_format import TARGETS
    need(set(TARGETS) == {"aarch64-linux-android", "arm64-apple-macos13"}, "targets")
    rows = []
    for target, _, _, _, emit in stages.api["routes"]():
        if target not in TARGETS:
            continue
        for key, core in stages.cores.items():
            obj = emit(core, target=target).object_bytes
            expected = stages.objects[target]["objects"][key]
            need(digest(obj) == expected["object_sha256"], "object identity")
            report = validate_arm64_scalar_object(core.canonical_bytes, obj, target=target)
            need(report["ok"] and report["status"] == "smt_validated_not_executed",
                 (target, key, report["status"], report.get("error", {}).get("type")))
            binding = report["object_binding"]
            need(binding["supplied_object_consumed"] and binding["entry_symbol"] == key and
                 binding["target"] == target and binding["object_sha256"] == expected["object_sha256"]
                 and binding["text_sha256"] == expected["text_sha256"] and
                 report["core_sha256"] == core.sha256 == expected["core_sha256"] and
                 not binding["imports"] and not binding["relocations"], "object binding")
            queries = report["obligations"]
            need(tuple(q["name"] for q in queries) == original["GOALS"] and
                 [q["result"] for q in queries] == ["sat"] + ["unsat"]*4 and
                 all(digest(q["smt2"].encode()) == q["smt2_sha256"] for q in queries) and
                 len(report["claims"]) == 5 and all(report["claims"].values()), "obligations")
            need(report["scope"]["supplied_object_only"] and
                 not any(v for k, v in report["scope"].items() if k != "supplied_object_only"),
                 "unexpected scope")
            rows.append(dict(target=target, function=key, **expected, claims=report["claims"],
                             checker_sha256=report["checker_before"]["sha256"],
                             solver_identity_sha256=stages.identity(report["solver_before"]),
                             queries=[dict(name=q["name"], result=q["result"],
                                           smt2_sha256=q["smt2_sha256"]) for q in queries]))
    need(len(rows) == 4, "stage count")
    return dict(schema="hepta.runtime.gray-stage-object-check.v1", rows=rows,
                manifest_sha256=stages.manifest, solver_version="4.15.4",
                scope="four separate supplied objects under Hepta's ARM64 integer and stack model",
                native_execution=False, full_abi_proved=False, inter_stage_wiring_proved=False,
                linked_image_checked=False, deployment_authorized=False)


if __name__ == "__main__":
    print(json.dumps(main(), indent=2, sort_keys=True))
