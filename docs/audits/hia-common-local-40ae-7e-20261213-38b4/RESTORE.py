#!/usr/bin/env python3
"""Restore and verify this immutable evidence bundle; does not execute artifacts."""
from pathlib import Path
import argparse
import gzip
import hashlib
import json

def checked_file(root, item):
    candidate = root / item["name"]
    path = candidate.resolve()
    if candidate.is_symlink() or not path.is_relative_to(root):
        raise ValueError("unexpected evidence path")
    data = path.read_bytes()
    if len(data) != item["bytes"] or hashlib.sha256(data).hexdigest() != item["sha256"]:
        raise ValueError("evidence digest mismatch: " + item["name"])
    return data

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new output directory with adequate free space")
    parser.add_argument("--report", action="store_true", help="also expand and verify the 122,123,242-byte original JSON report")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    manifest = json.loads((root / "PUBLIC_MANIFEST.json").read_text())
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    for item in manifest["small_files"]:
        checked_file(root, item)
    for archive in manifest["archives"]:
        parts = sorted((p for p in manifest["parts"] if p["archive"] == archive["name"]), key=lambda p: p["part_index"])
        if not parts:
            raise ValueError("missing archive parts")
        digest = hashlib.sha256()
        count = 0
        with (output / archive["name"]).open("xb") as stream:
            for index, part in enumerate(parts):
                if part["part_index"] != index or part["offset"] != count:
                    raise ValueError("part sequence differs")
                data = checked_file(root, part)
                stream.write(data)
                digest.update(data)
                count += len(data)
        if count != archive["bytes"] or digest.hexdigest() != archive["sha256"]:
            raise ValueError("archive digest mismatch: " + archive["name"])
        print(archive["name"], count, digest.hexdigest())
    if args.report:
        expected = manifest["original_report"]
        count = 0
        digest = hashlib.sha256()
        with gzip.open(output / "original-report.json.gz", "rb") as source, (output / "original-report.json").open("xb") as target:
            while data := source.read(1024 * 1024):
                count += len(data)
                if count > expected["bytes"]:
                    raise ValueError("expanded report exceeds recorded size")
                digest.update(data)
                target.write(data)
        if count != expected["bytes"] or digest.hexdigest() != expected["sha256"]:
            raise ValueError("expanded original report identity differs")
        print("original-report.json", count, digest.hexdigest())
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
