#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check all four fresh paired-author outputs and exact-custody refusals.

Inputs must be from the current clean Runtime source. This gate qualifies
source-output admission only; native execution and public behavior have their
own complete gates.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def qualify(runtime, generated, report):
    runtime = runtime.resolve(strict=True)
    generated = generated.resolve(strict=True)
    report = report.absolute()
    if runtime in report.parents or report.exists():
        raise ValueError("qualification output must be new and outside the source")
    report.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(runtime / "scripts"))
    public = load("_paired_outputs_public", runtime / "scripts/public_nine_build.py")
    before = public.source_check(runtime)
    builder = load("_paired_outputs_builder", runtime / "scripts/public_hia_service_external.py")
    helper = public.audit_intent_module(runtime)
    source = builder.runtime_git_identity(runtime)
    receipt_raw = helper.read_regular(generated / "CURRENT-SOURCE-RELATION.json")
    receipt = json.loads(receipt_raw, object_pairs_hook=builder.unique)
    builder.require(receipt["runtime_source"] == source,
                    "fresh paired receipt belongs to another runtime source")
    outputs = builder.verify_paired_author_outputs(runtime, generated, receipt, helper)
    builder.require(len(outputs) == 4, "complete four-output positive control differs")
    controls = []

    def reject(label, change, *, selected_root=runtime):
        folder = report / ("control-" + str(len(controls)).zfill(2))
        folder.mkdir()
        for name in outputs:
            shutil.copyfile(generated / name, folder / name)
            (folder / name).chmod(0o644)
        candidate = copy.deepcopy(receipt)
        change(folder, candidate)
        try:
            builder.verify_paired_author_outputs(selected_root, folder, candidate, helper)
        except (ValueError, FileNotFoundError) as error:
            controls.append({"name": label, "refused": True,
                             "exception": type(error).__name__, "reason": str(error)})
        else:
            raise AssertionError("invalid complete paired output accepted: " + label)

    for name in outputs:
        reject("missing-receipt-member:" + name,
               lambda folder, value, name=name: value["outputs"].pop(name))
    reject("unreviewed-receipt-member",
           lambda folder, value: value["outputs"].update({"unreviewed.py": pin(b"unreviewed")}))
    reject("only-two-native-role-members",
           lambda folder, value: value.update(outputs={
               name: expected for name, expected in value["outputs"].items()
               if name.endswith(".hepta")}))
    for name in outputs:
        def wrong_pin(folder, value, name=name):
            value["outputs"][name]["bytes"] += 1
        reject("changed-receipt-pin:" + name, wrong_pin)
    for name in outputs:
        def corrupt(folder, value, name=name):
            path = folder / name
            raw = bytearray(path.read_bytes())
            raw[len(raw) // 2] ^= 1
            path.write_bytes(raw)
        reject("changed-physical-output:" + name, corrupt)
        def resigned(folder, value, name=name):
            corrupt(folder, value, name)
            value["outputs"][name] = pin((folder / name).read_bytes())
        reject("resigned-physical-output:" + name, resigned)
        reject("missing-physical-output:" + name,
               lambda folder, value, name=name: (folder / name).unlink())
    author = "generate_hia_mcp_job_bridge_audit.py"
    def symlink(folder, value):
        path = folder / author
        path.unlink()
        path.symlink_to(generated / author)
    reject("symlink-author-output", symlink)
    def hardlink(folder, value):
        os.link(folder / author, folder / "second-author-link.py")
    reject("hardlink-author-output", hardlink)
    reject("writable-by-others-author-output",
           lambda folder, value: (folder / author).chmod(0o666))
    poisoned = report / "poisoned-profile"
    profile = poisoned / builder.PAIR_PROFILE
    profile.parent.mkdir(parents=True)
    raw = bytearray(helper.read_regular(runtime / builder.PAIR_PROFILE))
    raw[0] ^= 1
    profile.write_bytes(raw)
    profile.chmod(0o644)
    reject("changed-frozen-original-profile", lambda folder, value: None,
           selected_root=poisoned)
    builder.require(len(controls) == 26 and all(row["refused"] for row in controls),
                    "complete refusal-control domain differs")
    builder.require(helper.read_regular(generated / "CURRENT-SOURCE-RELATION.json") == receipt_raw,
                    "fresh original receipt changed during controls")
    builder.require(builder.verify_paired_author_outputs(runtime, generated, receipt, helper) == outputs,
                    "fresh original outputs changed during controls")
    after = public.source_check(runtime)
    builder.require(before == after and builder.runtime_git_identity(runtime) == source,
                    "complete runtime source changed during controls")
    result = {
        "schema": "hepta.runtime.paired-author-output-admission-qualification.v1",
        "status": "PASS", "runtime_source": source,
        "producer_receipt": {"path": str(generated / "CURRENT-SOURCE-RELATION.json"),
                             **pin(receipt_raw)},
        "positive_output_count": len(outputs), "positive_outputs": outputs,
        "refusal_control_count": len(controls), "refusal_controls": controls,
        "source_binding_sha256": before["manifest_sha256"],
        "complete_original_profile_retained": True,
        "native_execution_qualified": False, "public_behavior_qualified": False,
        "whole_runtime_replaced": False, "old_stack_removal_qualified": False,
    }
    (report / "REPORT.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--generated", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(qualify(args.runtime, args.generated, args.output), sort_keys=True))
