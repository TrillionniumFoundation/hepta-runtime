#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Verify and optionally extract the complete original source-bound CI reports."""
import argparse
import gzip
import hashlib
import json
import lzma
from pathlib import Path, PurePosixPath


def identity(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def require(value, message):
    if not value:
        raise ValueError(message)


def relative(root, name):
    part = PurePosixPath(name)
    require(not part.is_absolute() and ".." not in part.parts and str(part) == name, "unsafe file name")
    path = root.joinpath(*part.parts)
    require(path.resolve().is_relative_to(root.resolve()), "file escapes package")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--extract", type=Path, help="new directory for losslessly reconstructed JSON")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    manifest = json.loads((root / "MANIFEST.json").read_bytes())
    for name, expected in manifest["files"].items():
        require(identity(relative(root, name).read_bytes()) == expected, "file changed: " + name)
    index = json.loads((root / "REPORTS.json").read_bytes())
    summary_raw = (root / "SUMMARY.json").read_bytes()
    require(identity(summary_raw) == index["summary"], "summary identity")
    summary = json.loads(summary_raw)
    if args.extract is not None:
        args.extract.mkdir(parents=True, exist_ok=False)
    verified = {}
    for name, record in index["reports"].items():
        chunks = []
        for file_name, expected in record["parts"].items():
            chunk = relative(root, file_name).read_bytes()
            require(identity(chunk) == expected, "compressed part identity")
            chunks.append(chunk)
        packed = b"".join(chunks)
        require(identity(packed) == record["compressed"], "complete compressed identity")
        if record["encoding"] == "xz":
            raw = lzma.decompress(packed)
        elif record["encoding"] == "gzip":
            raw = gzip.decompress(packed)
        else:
            raise ValueError("unknown compression")
        require(identity(raw) == record["raw"], "complete original report identity")
        report = json.loads(raw)
        if name == "native-integration":
            require(report["status"] == "PASS", "native report not passing")
            require(len(report["checks"]) == 117 and all(v is True for v in report["checks"].values()), "original checks")
            for key in ("status", "checks", "sources", "sources_after", "scope", "cleanup_errors"):
                require(report[key] == summary[key], "summary disagrees with complete report: " + key)
            require(report["sources"] == report["sources_after"], "execution source drift")
            require(report["sources"]["runtime"] == {"commit": index["qualified_runtime_commit"], "tree": index["qualified_runtime_tree"]}, "runtime source")
            require(report["sources"]["hepta"] == {"commit": index["actual_hepta_producer_commit"], "tree": index["actual_hepta_producer_tree"]}, "Hepta source")
            require(not report["scope"]["whole_worker_native"] and not report["scope"]["production_deployed"], "scope changed")
            require(report["cleanup_errors"] == [], "cleanup errors")
        if args.extract is not None:
            relative(args.extract, name + ".json").write_bytes(raw)
        verified[name] = identity(raw)
    print(json.dumps({"status": "PASS", "verified_original_reports": verified,
                      "original_native_checks": 117, "new_native_calls": 0,
                      "qualified_commit": index["qualified_runtime_commit"],
                      "whole_stack_replacement_qualified": False}, sort_keys=True))


if __name__ == "__main__":
    main()
