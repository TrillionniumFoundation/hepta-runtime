#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe the fixed Hepta source merge using unchanged generator and gates."""
from __future__ import annotations

import argparse
import importlib.metadata
import json
from pathlib import Path
import re
import sys

import validate_rea_source_projection_candidate as observation

SOURCE = "6573519673094c1db3004ba5b16dd785a15f2a82"
TREE = "9de5e5ad6019fc3398d12eb2695d37c17118ddb2"
SUPPORT = "docs/HIA_SELFHOST_CORE_SUPPORT.json"
PRIOR_SUPPORT = (388403, "55871f0fa1ec8f6c2c3e102f9a8a4716ea9b0ca7d56aaf7b83053c5ad458cb6d")
STORE_SELECTORS = (
    "tests.test_hia_native_store_source",
    "tests.test_hia_store_v95_compiler",
    "tests.test_hia_native_store_ast_contract",
)
SELECTION = "tests.test_hia_core_backend_support_result.BackendSupportSelectionSourceTests"
require = observation.require
git = observation.git
identity = observation.identity
durable_json = observation.durable_json
run = observation.run


def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        observation.os.fsync(stream.fileno())
    require(path.read_bytes() == raw, "full support copy changed")


def observe(root, output):
    root = root.resolve(strict=True)
    output = output.absolute()
    require(not output.exists(), "fresh merge evidence directory required")
    output.mkdir(parents=True, mode=0o700)
    record = {
        "schema": "hepta.current-merge-source-observation.v1",
        "status": "STARTING", "requested_source": SOURCE, "requested_tree": TREE,
        "native_execution_qualified": False, "whole_compiler_qualified": False,
        "cold_replayed": False, "product_qualified": False,
    }
    durable_json(output / "RUN.json", record)
    try:
        require(sys.version_info[:3] == (3, 14, 10), "exact Python 3.14.10 required")
        require(importlib.metadata.version("jsonschema") == "4.26.0",
                "exact jsonschema 4.26.0 required")
        require(git(root, "rev-parse", "HEAD") == SOURCE
                and git(root, "rev-parse", "HEAD^{tree}") == TREE,
                "fixed repaired merge identity differs")
        require(not git(root, "status", "--porcelain", "--untracked-files=all"),
                "merged source view must start clean")
        prior = (root / SUPPORT).read_bytes()
        require(observation.pin_matches(prior, PRIOR_SUPPORT),
                "merge must retain the original 4b support before actual generation")
        save(output / "before" / SUPPORT, prior)
        record.update(
            status="RUNNING", python=sys.version, jsonschema="4.26.0",
            runtime_observer_commit=git(observation.ROOT, "rev-parse", "HEAD"),
            observer_source=identity(Path(__file__).read_bytes()),
            source_commit=SOURCE, source_tree_before_generation=TREE,
            original_support=identity(prior))
        durable_json(output / "RUN.json", record)

        py = sys.executable
        run(output, "original-generator",
            [py, "-B", "tools/generate_hia_selfhost_contract.py"], root)
        generated = (root / SUPPORT).read_bytes()
        save(output / "generated" / SUPPORT, generated)
        durable_json(output / "GENERATED_SUPPORT.json",
                     {"path": SUPPORT, **identity(generated)})
        require(git(root, "diff", "--name-only").splitlines() == [SUPPORT]
                and not git(root, "ls-files", "--others", "--exclude-standard"),
                "generator changed files beyond its one support output")

        run(output, "original-make-source", ["make", "source", "PYTHON=python"], root)
        run(output, "original-store-source-controls",
            [py, "-B", "tools/run_hia_unittest_gate.py", *STORE_SELECTORS], root)
        observation.assert_test_count(output, "original-store-source-controls", 31)
        run(output, "original-backend-selection-controls",
            [py, "-B", "tools/run_hia_unittest_gate.py", SELECTION], root)
        observation.assert_test_count(output, "original-backend-selection-controls", 13)

        require((root / SUPPORT).read_bytes() == generated, "support changed after generation")
        require(git(root, "diff", "--name-only").splitlines() == [SUPPORT]
                and not git(root, "ls-files", "--others", "--exclude-standard"),
                "source gates changed files beyond generated support")
        run(output, "stage-generated-support", ["git", "add", "--", SUPPORT], root)
        require(git(root, "diff", "--cached", "--name-only").splitlines() == [SUPPORT]
                and not git(root, "diff", "--name-only"),
                "staged tree changed files beyond generated support")
        run(output, "observe-generated-tree", ["git", "write-tree"], root)
        tree = (output / "observe-generated-tree.stdout").read_text().strip()
        require(re.fullmatch(r"[0-9a-f]{40}", tree) is not None,
                "generated Git tree observation is invalid")
        require(git(root, "rev-parse", "HEAD") == SOURCE
                and (root / SUPPORT).read_bytes() == generated
                and git(root, "diff", "--cached", "--name-only").splitlines() == [SUPPORT]
                and not git(root, "diff", "--name-only")
                and not git(root, "ls-files", "--others", "--exclude-standard"),
                "source, staged domain or generated support changed after tree observation")

        # JSON strings escape every newline/control character. The complete
        # generated file can be recovered from logs without executing text.
        text = generated.decode("utf-8")
        chunks = [text[index:index + 4000] for index in range(0, len(text), 4000)]
        require("".join(chunks).encode() == generated, "support transport changed bytes")
        print(json.dumps({"kind": "hepta_support_begin", "path": SUPPORT,
                          **identity(generated), "chunks": len(chunks)}), flush=True)
        for index, chunk in enumerate(chunks):
            print(json.dumps({"kind": "hepta_support_chunk", "index": index, "text": chunk},
                             ensure_ascii=True, allow_nan=False), flush=True)
        print(json.dumps({"kind": "hepta_support_end", "path": SUPPORT,
                          **identity(generated), "chunks": len(chunks),
                          "generated_tree": tree}), flush=True)
        record.update(
            status="SOURCE_OBSERVATION_COMPLETE",
            source_gate_passed=True, store_source_tests=31, backend_selection_tests=13,
            generated_support={"path": SUPPORT, **identity(generated)},
            observed_generated_tree=tree, source_head_unchanged=True,
            only_generated_support_staged=True)
        durable_json(output / "RUN.json", record)
        print(json.dumps(record, sort_keys=True), flush=True)
        return 0
    except BaseException as error:
        record.update(status="FAIL", error=repr(error))
        durable_json(output / "RUN.json", record)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    return observe(args.root, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
