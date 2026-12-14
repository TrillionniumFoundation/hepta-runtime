#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Append a admission visibility bridge and reuse the pinned original oracle build recipe."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,
            "run python3 -I -B without optimization")
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("recipe", "runtime", "cargo", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--cargo-home", type=Path)
    a = p.parse_args()
    recipe = a.recipe.resolve(strict=True)
    here = Path(__file__).resolve().parent
    manifest_raw = (recipe / "publication-manifest.json").read_bytes()
    manifest = json.loads(manifest_raw)
    require(PIN(manifest_raw)["sha256"] == "8a0b362c54f188e815ed3e352cc5ae24899da5ebd86e7f1d6fa8188a8a2c08f0",
            "base oracle recipe publication differs")
    inputs = {}
    for name, expected in manifest["files"].items():
        raw = (recipe / name).read_bytes()
        require(PIN(raw) == expected, "base oracle publication changed: " + name)
        inputs[name] = raw
    a.output.mkdir(parents=True, exist_ok=False)
    copied = a.output / "recipe"
    copied.mkdir()
    for name, raw in inputs.items():
        path = copied / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    parser_extension = (here / "oracle-admission-parser.rs.append").read_bytes()
    parent_extension = (here / "oracle-admission-parent.rs.append").read_bytes()
    (copied / "adapter/parser-visibility.rs.append").write_bytes(
        inputs["adapter/parser-visibility.rs.append"] + parser_extension)
    (copied / "adapter/parent-visibility.rs.append").write_bytes(
        inputs["adapter/parent-visibility.rs.append"] + parent_extension)
    original_entry = b'Ok(input) => mcp::rea_source_map::oracle_entry(&input),'
    admission_entry = b'''Ok(input) => {
                if input.get("op").and_then(serde_json::Value::as_str) == Some("admission") {
                    mcp::rea_source_map::oracle_admission_entry(&input)
                } else {
                    mcp::rea_source_map::oracle_entry(&input)
                }
            },'''
    require(inputs["adapter/main.rs"].count(original_entry) == 1, "base main adapter changed")
    (copied / "adapter/main.rs").write_bytes(inputs["adapter/main.rs"].replace(original_entry, admission_entry))
    extension = {"schema": "hepta.runtime.source-map-admission.oracle-extension.v1",
                 "base_publication": PIN(manifest_raw), "parser_extension": PIN(parser_extension),
                 "parent_extension": PIN(parent_extension), "build_admission_oracle": PIN(Path(__file__).read_bytes()),
                 "original_functions_changed": False, "original_assertions_changed": False}
    (copied / "admission-extension.json").write_text(json.dumps(extension, sort_keys=True, indent=2) + "\n")
    manifest["files"] = {str(path.relative_to(copied)): PIN(path.read_bytes())
                         for path in sorted(copied.rglob("*")) if path.is_file()}
    (copied / "publication-manifest.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")
    command = [sys.executable, "-I", "-B", str(copied / "build_oracle.py"),
               "--runtime", str(a.runtime.absolute()), "--cargo", str(a.cargo.absolute()),
               "--output", str(a.output.absolute() / "build")]
    if a.cargo_home:
        command += ["--cargo-home", str(a.cargo_home.absolute())]
    result = subprocess.run(command, capture_output=True, check=False, timeout=900)
    (a.output / "build.stdout").write_bytes(result.stdout)
    (a.output / "build.stderr").write_bytes(result.stderr)
    require(result.returncode == 0, "admission oracle build failed; inspect complete build stderr")
    report = json.loads((a.output / "build/BUILD.json").read_bytes())
    require(report["status"] == "PASS" and report["original_tests_passed"] == 23,
            "admission visibility extension did not preserve the original test gate")
    print(json.dumps({"status": "PASS", "manifest_path": str(a.output / "build/BUILD.json"),
                      "binary": report["binary"], "binary_path": report["binary_path"],
                      "original_tests_passed": 23}, sort_keys=True))


if __name__ == "__main__":
    main()
