#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Proposed single-attempt owner entry. Not executed during source preparation."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import zipfile

OWNER_SHA256 = "a52e44f79911b7e3f0f855e5224c689857e6e24fe4ebdda2163db1b94471a5ce"
PUBLIC_WALL_SECONDS = 180
ROOT = Path(__file__).resolve().parents[1]


def make_public_export(out, terminal, fixture):
    """Export only sanitized native views, diagnostics and original-stream pins."""
    files = {"TERMINAL.json": (out / "TERMINAL.json").read_bytes()}
    name = "original-public-local-scope"
    for suffix in ("started.json", "progress.json", "json"):
        path = out / (name + "." + suffix)
        if path.is_file():
            files[path.name] = path.read_bytes()
    if fixture is not None:
        files["public-fixture/RESULT.json"] = (out / "public-fixture/RESULT.json").read_bytes()
        for record in fixture.get("logs", []):
            relative = record["export_view"]
            if relative != "sanitized-logs/" + record["name"] or Path(record["name"]).name != record["name"]:
                raise RuntimeError("invalid sanitized export path")
            raw = (out / "public-fixture" / relative).read_bytes()
            if {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} != record["retained_pin"]:
                raise RuntimeError("sanitized log view changed before export")
            files["public-fixture/" + relative] = raw
    pins = {"complete_originals_retained_locally_only": True,
            "native_logs": [] if fixture is None else [
                {"name": row["name"], "original_pin": row["original_pin"]}
                for row in fixture.get("logs", [])],
            "owner_streams": {stream: terminal["owner"][stream] for stream in ("stdout", "stderr")}}
    files["RESTRICTED_ORIGINAL_PINS.json"] = (json.dumps(pins, sort_keys=True, indent=2) + "\n").encode()
    manifest = {name: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
                for name, raw in files.items()}
    files["PUBLIC_EXPORT_MANIFEST.json"] = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    path = out / "PUBLIC_EVIDENCE.zip"
    with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in files.items():
            archive.writestr(name, raw)
    os.chmod(path, 0o600)
    return path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--build-binding", type=Path, required=True)
    parser.add_argument("--expected-build-binding-sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    if out.exists():
        raise RuntimeError("one new attempt only; never reuse an output or replay UNKNOWN")
    owner_path = ROOT / "tests/fixtures/request_history_v2_public_owner.py"
    raw = owner_path.read_bytes()
    if len(raw) != 8296 or hashlib.sha256(raw).hexdigest() != OWNER_SHA256:
        raise RuntimeError("original owner bytes differ")
    spec = importlib.util.spec_from_file_location("original_source_owner_for_new_public_gate", owner_path)
    owner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(owner)
    if owner.CLEANUP_SECONDS != 3:
        raise RuntimeError("original cleanup bound differs")
    out.mkdir(mode=0o700, parents=True)
    os.chmod(out, 0o700)
    argv = [sys.executable, "-I", "-B", str(ROOT / "tests/request_history_v2_public_acceptance.py"),
            "--binary", str(args.binary.resolve(strict=True)),
            "--source-root", str(args.source_root.resolve(strict=True)),
            "--build-binding", str(args.build_binding.resolve(strict=True)),
            "--expected-build-binding-sha256", args.expected_build_binding_sha256,
            "--out", str(out / "public-fixture")]
    result = owner.run(out, "original-public-local-scope", argv, PUBLIC_WALL_SECONDS,
                       cwd=ROOT, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"})
    fixture_path = out / "public-fixture/RESULT.json"
    fixture = json.loads(fixture_path.read_bytes()) if fixture_path.is_file() else None
    passed = result["passed"] is True and isinstance(fixture, dict) and fixture.get("passed") is True
    terminal = {"schema": "runtime.request-history-v2.public-owned-terminal.v1", "passed": passed,
                "new_public_gate_budget_seconds": PUBLIC_WALL_SECONDS, "cleanup_seconds": 3,
                "new_budget_is_not_original_v9_qualification": True, "owner": result,
                "fixture": None if fixture is None else {"passed": fixture.get("passed"),
                    "bytes": fixture_path.stat().st_size, "sha256": hashlib.sha256(fixture_path.read_bytes()).hexdigest()},
                "worker_execution": False, "ssh_execution": False, "h_execution": False,
                "whole_runtime_qualified": False, "qualification_transferred": False}
    owner.save(out / "TERMINAL.json", terminal)
    for suffix in ("stdout", "stderr"):
        os.chmod(out / ("original-public-local-scope." + suffix), 0o600)
    export = make_public_export(out, terminal, fixture)
    owner.save(out / "PUBLIC_EXPORT.json", {"path": str(export), "bytes": export.stat().st_size,
        "sha256": hashlib.sha256(export.read_bytes()).hexdigest(),
        "restricted_originals_exported": False})
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
