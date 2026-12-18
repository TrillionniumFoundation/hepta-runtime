#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile the complete retained MCP reply owner in an explicit development profile."""
from __future__ import annotations
import argparse, hashlib, json, os
from pathlib import Path
import sys, time, traceback

SOURCE_SHA = "296fb8b66990908845e8ca1d55937579ebf3077c14876b68c7abaf7305804781"
COMPILER_SHA = "515c38463d19e40c88f136b70386902d5dfc9b6cc7ca8ddd2f18bee7a702aa3a"

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("hepta", "runtime", "bootstrap", "output"):
        p.add_argument("--" + key, type=Path, required=True)
    a = p.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
    assert not any(k.startswith("HEPTA_HIA_") for k in os.environ)
    root, runtime, bootstrap = [getattr(a, n).resolve(strict=True) for n in ("hepta", "runtime", "bootstrap")]
    out = a.output.resolve(); out.mkdir(mode=0o700, parents=True, exist_ok=False)
    sys.path.insert(0, str(root))
    from tools import qualify_hia_selfhost as compiler
    sources = compiler.source_manifest()
    key = "examples/hia_bootstrap/mcp_service_reply.hepta"
    raw = (runtime / "authoring/public_hia_service_upstream" / key).read_bytes()
    manifest = json.loads((runtime / "native/public_hia_service_external_sources.json").read_bytes())
    assert pin(raw) == {"bytes": 170892, "sha256": SOURCE_SHA}
    assert pin(raw) == {k: manifest["files"][key][k] for k in ("bytes", "sha256")}
    assert pin((bootstrap / "B3.image.bin").read_bytes())["sha256"] == COMPILER_SHA
    source = out / "source.hepta"; source.write_bytes(raw)
    started = time.monotonic()
    report = {"schema": "hepta.runtime.development-mcp-reply-compile.v1", "status": "HOLD",
        "source": pin(raw), "source_manifest": sources, "compiler_image_sha256": COMPILER_SHA,
        "target_executed": False, "cold_qualified": False, "ordinary_selector_changed": False,
        "original_native_20_10_3_limits_unchanged": True}
    try:
        image, receipt = compiler.compile_stage(out, "reply", bootstrap / "B3.image.bin", raw)
        assert source.read_bytes() == raw and compiler.source_manifest() == sources
        report.update(status="DEVELOPMENT_COMPILED_UNEXECUTED", image={"source": str(source),
            "source_sha256": SOURCE_SHA, "image": str(image), "image_sha256": pin(image.read_bytes())["sha256"],
            "compile_receipt": str(out / "reply.receipt.json")}, receipt=receipt)
    except BaseException as error:
        report.update(status="FAIL", error={"type": type(error).__name__, "message": str(error),
            "traceback": traceback.format_exc()})
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        (out / "REPORT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        print(json.dumps(report, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
