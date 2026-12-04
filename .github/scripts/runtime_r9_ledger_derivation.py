#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# Licensed under the Apache License, Version 2.0.
"""Derive one new REA ledger with its unchanged original Python projector.

This private data-only preflight runs the original 29 ledger controls and the
old canonical-path mapping command, retaining its expected stale-pin refusal.
It never executes a native product, provider, compiler, or original Rust gate.
The candidate is compared byte-for-byte to a separately retained proposal.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import time
import traceback

PRODUCT = "7e85dbfa7aff2c99fad1c2cb31ea9f7c9ee9d9d7"
PRODUCT_TREE = "56ba60340e704d531c0dda8851136f31e9100d14"
ORIGINAL_CI = "1f6e824c442b818510f96676ec9050b3fd629298"
EXPECTED_PROPOSAL_BLOB = "3b9b39a8e9a60f7fc154160fa33cb30e88696633"
EXPECTED_PROPOSAL_SHA256 = "ec56344da0dd1b4fbd0339550c370ebbf5b7e30aab966d10f8ea93ed2899144a"
EXPECTED_MANIFEST = "4469fdd0b8efa39997305ba71a1eb889677621f6ea9a769291bcd2e3ddfb00b5"
PINS = {
    "scripts/rea_compatibility_ledger.py": "de03a8cde67595b6f99c505c01540b61da6cf052",
    "tests/rea_compatibility_ledger_tests.py": "290d8c8b2287f2407fa1b81154e5973b2f67de42",
    "docs/rea-native/compatibility/REA_6_8_0_CAPABILITY_MAP.json": "9a8f2b679a2330967838f230af425baf88bc518b",
    "docs/rea-native/compatibility/REA_6_8_0_ENVIRONMENT.json": "92a68922ba2689d084c33e32f9e6a7164a494455",
    "docs/rea-native/compatibility/REA_6_8_0_INPUTS.json": "44ece1a58ce1eafd8e0bdfda5c42c4265f36c03f",
    "docs/rea-native/compatibility/REA_6_8_0_LEDGER.json": "76c58a01cf0698b87a0616cee1f2d5cca7c3ed14",
    ".github/workflows/ci.yml": ORIGINAL_CI,
}
EXPECTED_CHANGED = {
    "src/mcp/runtime/jobs.rs": {
        "before": {"bytes": 264008, "sha256": "35927d0cfeefc5e153f08a5ccd1a257bcfae535b7f1e5b5ad576ce82b1f7626f"},
        "after": {"bytes": 267711, "sha256": "9420e6833d1b29b354512662251817f52501e6d9d871a5def1e0663ec1cb4af5"},
    },
    "src/mcp/server.rs": {
        "before": {"bytes": 199253, "sha256": "0746de43608c95b1b9c0b8bebc360f56ea441e7f39d7287b6cba3194c6f6efe6"},
        "after": {"bytes": 199432, "sha256": "3ce6b92fc80cec812a0cc5088332cdc3bd42cd3dc2caa2b20adf6b92bea4f10e"},
    },
}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def save(path, value):
    raw = (json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True, indent=2) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)


def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.PIPE)


def read_sources(root):
    result = {}
    rows = git(root, "ls-tree", "-r", "-z", "HEAD", "--", "src", "Cargo.toml", "Cargo.lock", "rustfmt.toml").split(b"\0")
    for row in rows:
        if not row:
            continue
        metadata, path_raw = row.split(b"\t", 1)
        mode, kind, object_id = metadata.decode().split()
        path = path_raw.decode("utf-8", "strict")
        require(mode in {"100644", "100755"} and kind == "blob", "ordinary complete src entry required")
        target = root / path
        require(target.resolve(strict=True) == target, "source alias refused")
        descriptor = os.open(target, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            first = os.fstat(stream.fileno())
            require(stat.S_ISREG(first.st_mode), "regular complete source required")
            raw = stream.read()
            last = os.fstat(stream.fileno())
        current = target.stat()
        stamp = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        actual = pin(raw)
        require(stamp(first) == stamp(last) == stamp(current)
                and stat.S_IMODE(first.st_mode) == int(mode, 8) & 0o777
                and actual["git_blob"] == object_id, "physical source differs from exact checked-out Git")
        result[path] = {**actual, "mode": stat.S_IMODE(first.st_mode)}
    require(len(result) == 515, "complete race-fix source extent changed")
    return dict(sorted(result.items()))


def original_commands(raw, expected):
    text = raw.decode("utf-8", "strict")
    section = text.split("  runtime-head-ci:\n", 1)[1].split("\n  runtime-merge-ci:\n", 1)[0]
    rows = []
    for chunk in section.split("\n      - name: ")[1:]:
        lines = chunk.splitlines()
        positions = [index for index, line in enumerate(lines) if line.startswith("        run: ")]
        if not positions:
            continue
        require(len(positions) == 1, "ambiguous original run block")
        index = positions[0]
        inline = lines[index][len("        run: "):]
        if inline == "|":
            body = []
            for line in lines[index + 1:]:
                if not line.strip():
                    body.append("")
                elif line.startswith("          "):
                    body.append(line[10:])
                else:
                    break
            command = "\n".join(body).rstrip("\n") + "\n"
        else:
            command = inline
        rows.append({"name": lines[0], "run": command,
                     "sha256": hashlib.sha256(command.encode()).hexdigest()})
    require(len(rows) == expected["original_runs_count"] == 23, "complete original command count differs")
    require(all(actual["name"] == declared["name"] and actual["sha256"] == declared["sha256"]
                for actual, declared in zip(rows, expected["rows"], strict=True)),
            "original command bytes/order differ")
    require("CARGO_INCREMENTAL: '0'" in text and "CARGO_BUILD_JOBS: '1'" in text
            and "timeout-minutes: 150" in text, "original budget/environment text differs")
    return rows


def capture(root, output, name, command, expected_returncode):
    started = time.monotonic_ns()
    stdout, stderr = output / (name + ".stdout.raw"), output / (name + ".stderr.raw")
    with stdout.open("xb") as out, stderr.open("xb") as err:
        result = subprocess.run(command, cwd=root, stdout=out, stderr=err, timeout=60, check=False)
    record = {"argv": command, "returncode": result.returncode, "expected_returncode": expected_returncode,
              "elapsed_ns": time.monotonic_ns() - started, "scope": "data-only preflight, not full Runtime CI",
              "stdout": pin(stdout.read_bytes()), "stderr": pin(stderr.read_bytes())}
    save(output / (name + ".result.json"), record)
    print("COMMAND_RESULT " + json.dumps(record, sort_keys=True), flush=True)
    for label, path in (("STDOUT", stdout), ("STDERR", stderr)):
        print(name + " " + label + "_BEGIN", flush=True)
        print(path.read_text(), end="", flush=True)
        print(name + " " + label + "_END", flush=True)
    require(result.returncode == expected_returncode, "actual original data command returned another result")
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--proposal", type=Path, required=True)
    parser.add_argument("--command-identities", type=Path, required=True)
    args = parser.parse_args()
    root, output = args.repo.resolve(strict=True), args.output.absolute()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    report = {"schema": "hepta.runtime.r9-ledger-projection-preflight.v1",
              "status": "INCOMPLETE", "product": PRODUCT, "product_tree": PRODUCT_TREE,
              "original_runtime_19_gates_qualified": False, "installed_image_qualified": False,
              "upstream_behavior_parity_claimed": False, "production_activated": False}
    try:
        require(git(root, "rev-parse", "HEAD").decode().strip() == PRODUCT
                and git(root, "rev-parse", "HEAD^{tree}").decode().strip() == PRODUCT_TREE,
                "exact pinned source tree required")
        require(git(root, "status", "--porcelain", "--untracked-files=all") == b"", "product checkout is not clean")
        before = read_sources(root)
        save(output / "complete-src-before.json", before)
        consumed = {}
        for name, blob in PINS.items():
            raw = (root / name).read_bytes()
            require(pin(raw)["git_blob"] == blob, "original projection input changed: " + name)
            consumed[name] = pin(raw)
        proposal = args.proposal.read_bytes()
        require(pin(proposal)["git_blob"] == EXPECTED_PROPOSAL_BLOB
                and pin(proposal)["sha256"] == EXPECTED_PROPOSAL_SHA256, "separate candidate bytes differ")
        identities = args.command_identities.read_bytes()
        require(pin(identities)["git_blob"] == "fcee756216a681af1e49f43c05a129e3cb4f3bce",
                "original 23-command proof changed")
        ci = (root / ".github/workflows/ci.yml").read_bytes()
        rows = original_commands(ci, json.loads(identities))
        (output / "original-ci.yml").write_bytes(ci)
        (output / "original-command-identities.json").write_bytes(identities)
        save(output / "original-23-command-bytes.json", rows)
        report["original_23_command_bytes_order_equal"] = True
        report["original_ci"] = pin(ci)
        report["complete_src_files"] = len(before)
        report["unit_controls"] = capture(root, output, "original-unit29",
            ["/usr/bin/python3", "-B", "tests/rea_compatibility_ledger_tests.py", "-v"], 0)
        report["old_ledger_refusal"] = capture(root, output, "original-old-check-mapping",
            ["/usr/bin/python3", "-B", "scripts/rea_compatibility_ledger.py", "check-mapping"], 2)
        refusal = json.loads((output / "original-old-check-mapping.stderr.raw").read_bytes())
        require(refusal == {"inventory_check": "FAIL",
            "error": "stored ledger differs from current repository mapping/source projection"},
            "the old ledger failed for another reason")
        module_path = root / "scripts/rea_compatibility_ledger.py"
        spec = importlib.util.spec_from_file_location("r9_original_ledger", module_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        inputs = module.read_json(root / module.INPUTS_PATH)
        mapping = module.read_json(root / module.MAP_PATH)
        environment = module.read_json(root / module.ENVIRONMENT_PATH)
        stored = module.read_json(root / module.LEDGER_PATH)
        snapshots = module.snapshot_rows(stored["tools"])
        require(module.digest_json(snapshots) == inputs["catalog_snapshot_sha256"],
                "original immutable catalog snapshot differs")
        candidate = module.assemble_ledger(root, module.published_pin(root, inputs),
            inputs, mapping, environment, snapshots)
        target = output / "REA_6_8_0_LEDGER_R9_CANDIDATE.json"
        module.write_json(target, candidate)
        actual = target.read_bytes()
        require(actual == proposal, "original Python projection differs from complete separate proposal bytes")
        roundtrip = module.read_json(target)
        require(module.check_mapping(root, inputs, mapping, environment, roundtrip) == candidate,
                "original complete mapping reader rejected the derived candidate")
        before_rows = {row["path"]: row for row in stored["runtime"]["source_files"]}
        after_rows = {row["path"]: row for row in candidate["runtime"]["source_files"]}
        require(set(before_rows) == set(after_rows) and len(before_rows) == 373,
                "mapped physical source extent changed")
        changes = {name: {"before": {k: v for k, v in before_rows[name].items() if k != "path"},
                          "after": {k: v for k, v in after_rows[name].items() if k != "path"}}
                   for name in before_rows if before_rows[name] != after_rows[name]}
        require(changes == EXPECTED_CHANGED, "projection changes extend beyond exact two changed source pins")
        preserved = json.loads(json.dumps(candidate))
        preserved["runtime"]["source_files"] = stored["runtime"]["source_files"]
        preserved["runtime"]["source_manifest_sha256"] = stored["runtime"]["source_manifest_sha256"]
        require(preserved == stored, "projection altered historical observations, source baseline, scope or qualification")
        require(candidate["runtime"]["source_manifest_sha256"] == EXPECTED_MANIFEST
                and candidate["summary"]["published_tools"] == candidate["summary"]["open_tools"] == 229
                and candidate["summary"]["qualified_tools"] == 0
                and candidate["runtime"]["interface_count"] == 37, "inventory or qualification scope changed")
        report.update(status="DATA_PROJECTION_PASS", mapped_source_files=373,
            source_changes=changes, candidate_ledger=pin(actual),
            previous_ledger=consumed[module.LEDGER_PATH],
            previous_source_manifest=stored["runtime"]["source_manifest_sha256"],
            candidate_source_manifest=candidate["runtime"]["source_manifest_sha256"],
            all_other_ledger_fields_unchanged=True,
            original_assembler_and_check_mapping_executed=True,
            original_script_tests_mapping_inputs_environment_unmodified=True)
        (output / "previous-ledger.json").write_bytes((root / module.LEDGER_PATH).read_bytes())
        save(output / "complete-projection-input-pins.json", consumed)
    except BaseException:
        report["status"] = "FAIL"
        report["failure"] = traceback.format_exc()
        raise
    finally:
        try:
            after = read_sources(root)
            save(output / "complete-src-after.json", after)
            report["complete_src_before_after_equal"] = "before" in locals() and before == after
            require(report["complete_src_before_after_equal"], "complete source bytes or modes changed")
            require(git(root, "status", "--porcelain", "--untracked-files=all") == b"",
                    "preflight changed the product checkout")
        finally:
            save(output / "REPORT.json", report)
            print("FINAL_REPORT " + json.dumps(report, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
