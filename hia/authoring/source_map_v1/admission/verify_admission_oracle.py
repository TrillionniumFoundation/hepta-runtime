#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check actual source, adapter, dependency and test artifacts for a rebuilt admission oracle."""
import hashlib
import json
from pathlib import Path
import re
import tomllib

PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(manifest_path, base_recipe):
    here = Path(__file__).resolve().parent
    manifest_path = Path(manifest_path).resolve(strict=True)
    root = manifest_path.parent
    base_recipe = Path(base_recipe).resolve(strict=True)
    pinned = {}
    def read(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        pinned[path] = raw
        return raw
    base_raw = read(base_recipe / "publication-manifest.json")
    require(PIN(base_raw)["sha256"] == "8a0b362c54f188e815ed3e352cc5ae24899da5ebd86e7f1d6fa8188a8a2c08f0",
            "base original-oracle publication differs")
    base_manifest = json.loads(base_raw)
    original_assets = {}
    for name, expected in base_manifest["files"].items():
        original_assets[name] = read(base_recipe / name)
        require(PIN(original_assets[name]) == expected, "original oracle publication drift: " + name)
    report = json.loads(read(manifest_path))
    require(report["schema"] == "hepta.runtime.source-map-oracle.build.v1" and report["status"] == "PASS",
            "admission oracle build is not complete")
    require(report["toolchain"] == "1.95.0" and report["original_tests_passed"] == 23,
            "admission oracle toolchain or original test count differs")
    recipe = root.parent / "recipe"
    copied_manifest = json.loads(read(recipe / "publication-manifest.json"))
    require(copied_manifest["files"] == report["package_inputs"], "admission recipe manifest differs from build")
    actual_assets = {}
    for name, expected in report["package_inputs"].items():
        actual_assets[name] = read(recipe / name)
        require(PIN(actual_assets[name]) == expected, "admission oracle build input drift: " + name)
    require(set(actual_assets) == set(original_assets) | {"admission-extension.json"},
            "admission recipe added unexpected files")
    modified = {"adapter/main.rs", "adapter/parser-visibility.rs.append", "adapter/parent-visibility.rs.append"}
    for name, raw in original_assets.items():
        if name not in modified:
            require(actual_assets[name] == raw, "original recipe asset was edited: " + name)
    parser_extension = read(here / "oracle-admission-parser.rs.append")
    parent_extension = read(here / "oracle-admission-parent.rs.append")
    require(actual_assets["adapter/parser-visibility.rs.append"] ==
            original_assets["adapter/parser-visibility.rs.append"] + parser_extension,
            "admission parser bridge differs")
    require(actual_assets["adapter/parent-visibility.rs.append"] ==
            original_assets["adapter/parent-visibility.rs.append"] + parent_extension,
            "admission parent bridge differs")
    before = b'Ok(input) => mcp::rea_source_map::oracle_entry(&input),'
    after = b'''Ok(input) => {
                if input.get("op").and_then(serde_json::Value::as_str) == Some("admission") {
                    mcp::rea_source_map::oracle_admission_entry(&input)
                } else {
                    mcp::rea_source_map::oracle_entry(&input)
                }
            },'''
    require(actual_assets["adapter/main.rs"] == original_assets["adapter/main.rs"].replace(before, after),
            "admission dispatch adapter differs")
    extension = json.loads(actual_assets["admission-extension.json"])
    require(extension["base_publication"] == PIN(base_raw) and
            extension["parser_extension"] == PIN(parser_extension) and
            extension["parent_extension"] == PIN(parent_extension) and
            extension["build_admission_oracle"] == PIN(read(here / "build_admission_oracle.py")),
            "admission extension receipt differs from actual extension sources")
    source_pins = json.loads(original_assets["source-pins.json"])["files"]
    require(report["source_files"] == source_pins, "original source pins differ")
    for name, expected in source_pins.items():
        raw = read(root / "original" / name)
        require(PIN(raw) == expected, "original Rust source or fixture drift: " + name)
        if name.startswith("src/"):
            added = {"src/mcp/rea_source_map_parser.rs": "adapter/parser-visibility.rs.append",
                     "src/mcp/rea_source_map.rs": "adapter/parent-visibility.rs.append"}.get(name)
            require(read(root / "project" / name) == raw + (actual_assets[added] if added else b""),
                    "original Rust function or assertion was modified: " + name)
    for name, asset in {"Cargo.toml": "adapter/Cargo.toml", "src/main.rs": "adapter/main.rs",
                        "src/mcp/mod.rs": "adapter/mcp-mod.rs"}.items():
        require(read(root / "project" / name) == actual_assets[asset], "built adapter source drift")
    lock = read(root / "project/Cargo.lock")
    require(lock == actual_assets["oracle.Cargo.lock"], "resolved oracle lock differs")
    original_lock = read(root / "original/Cargo.lock")
    package_id = lambda p: tuple(p.get(key) for key in ("name", "version", "source", "checksum"))
    baseline = {package_id(p) for p in tomllib.loads(original_lock.decode())["package"]}
    packages = [p for p in tomllib.loads(lock.decode())["package"] if p["name"] != "hia-source-map-oracle"]
    require(len(packages) == 110 and all(package_id(p) in baseline for p in packages),
            "admission oracle dependency closure differs from the original 110 packages")
    lock_receipt = json.loads(read(root / "receipts/dependency-lock-subset.json"))
    require(lock_receipt == report["dependency_lock"] and lock_receipt["original_lock"] == PIN(original_lock)
            and lock_receipt["resolved_lock"] == PIN(lock) and lock_receipt["resolved_dependencies"] == 110,
            "dependency receipt differs from actual locks")
    tests = read(root / "receipts/test-original-source-map.stdout")
    names = lambda raw: sorted(re.findall(r"^test (mcp::rea_source_map[^ ]+) \.\.\. ok$", raw.decode(), re.MULTILINE))
    expected_names = names(original_assets["reference/test-original-source-map.stdout"])
    require(len(expected_names) == 23 and names(tests) == expected_names == report["test_names"],
            "original 23-test set differs")
    require(b"23 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out" in tests,
            "original test summary is incomplete")
    for label in ("build-original", "test-original-source-map"):
        receipt = json.loads(read(root / "receipts" / (label + ".json")))
        require(receipt["returncode"] == 0, "original Rust gate failed")
        for stream in ("stdout", "stderr"):
            require(PIN(read(root / "receipts" / (label + "." + stream))) == receipt[stream],
                    "original Rust gate log differs")
    binary = Path(report["binary_path"]).resolve(strict=True)
    require(binary == (root / "frozen/hia-source-map-oracle").resolve(strict=True), "oracle binary leaves build")
    require(PIN(read(binary)) == report["binary"], "frozen admission oracle binary changed")
    return binary, pinned, {"manifest": PIN(read(manifest_path)), "binary": report["binary"],
                            "original_tests_passed": 23, "exact_original_dependencies": 110,
                            "base_publication": PIN(base_raw), "source_files": source_pins,
                            "admission_extension": extension, "original_test_log": PIN(tests)}
