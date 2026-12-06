#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Normally construct the fixed 6056 raw receipt product for status-owner tests."""
import argparse
import ast
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import sys
import time
import traceback
from types import ModuleType

SUPPORT = Path("/home/qq/hia-rewrite-20261205-2c241863-status-helpers-native-v1/source-prepared-v2/status_helpers_native_support.py")
SUPPORT_SHA = "834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
CATALOG_SHA = "5d6bb742affa9b24599234d7d78c7737110448ca5d3d1d96c6111d0c60746521"
PACKER_AUTHOR_SHA = "4bbf995056dcace9957a0cac6258bd86a8944f1e4b3c8a45d9200e1631179a11"

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    a = parser.parse_args()
    a.runtime, a.hepta, a.cold = (p.resolve(strict=True) for p in (a.runtime, a.hepta, a.cold))
    a.output = a.output.absolute()
    a.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    started = time.monotonic()
    report = dict(schema="hepta.runtime.status-owner-real-products.v1", status="FAIL",
                  public_route_qualified=False, full_status_qualified=False)
    support_raw = SUPPORT.read_bytes()
    assert hashlib.sha256(support_raw).hexdigest() == SUPPORT_SHA
    support = ModuleType("status_owner_product_support")
    support.__file__ = str(SUPPORT)
    exec(compile(support_raw, str(SUPPORT), "exec", dont_inherit=True), support.__dict__)
    guard = support.Guard()
    commands = support.Commands(a.output, guard)
    images = {}
    try:
        guard.capture(SUPPORT, dict(bytes=len(support_raw), sha256=SUPPORT_SHA))
        guard.capture(Path(__file__))
        guard.capture(Path(sys.executable).resolve(strict=True))
        catalog = guard.capture(a.hepta / "examples/hia_bootstrap/release_member_sources.tsv")
        assert support.pin(catalog)["sha256"] == CATALOG_SHA
        row, = [s for s in catalog.decode().splitlines() if s.startswith("hia-agent-job-terminal-receipt\t")]
        assert row.split("\t") == ["hia-agent-job-terminal-receipt", "mcp_stdio_packer.hepta",
                                  "hia-agent-job-terminal-receipt.hepta=job_terminal_receipt.hepta"]
        pack_author = guard.capture(a.hepta / "tools/generate_hia_mcp_stdio_packer.py")
        assert support.pin(pack_author)["sha256"] == PACKER_AUTHOR_SHA
        node, = [n for n in ast.parse(pack_author).body if isinstance(n, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == "MODES" for t in n.targets)]
        assert isinstance(node.value, ast.Dict)
        mode, = [ast.literal_eval(v) for k, v in zip(node.value.keys, node.value.values)
                  if isinstance(k, ast.Constant) and k.value == "job-terminal-receipt"]
        assert type(mode) is int and mode == 1
        guard.capture(a.hepta / "tools/generate_hia_job_terminal_receipt.py")
        compiler_path = a.runtime / "scripts/public_hia_service_compiler.py"
        cm = support.module("status_owner_product_compiler", compiler_path, guard.capture(compiler_path))
        compiler = cm.CurrentServiceCompiler(a.runtime, a.hepta, a.cold, a.output)
        guard.capture(a.runtime / "native/public_hia_service_compiler.json")
        guard.capture(a.runtime / "scripts/hia_native_loader.py")
        guard.capture(a.output / "COMPILER_ADMISSION.json")
        components = {}
        for name in ("mcp_stdio_packer", "job_terminal_receipt"):
            path = a.hepta / ("examples/hia_bootstrap/" + name + ".hepta")
            raw = guard.capture(path)
            manifest = compiler.compile(name, path)
            metadata = json.loads(guard.capture(manifest))
            assert guard.capture(manifest.parent / metadata["source"]) == raw
            image = guard.capture(manifest.parent / metadata["image"])
            assert metadata["source_sha256"] == support.pin(raw)["sha256"]
            assert metadata["image_sha256"] == support.pin(image)["sha256"]
            assert json.loads(guard.capture(manifest.parent / "build.json"))["compiler_dependency"] == compiler.identity
            guard.tree(manifest.parent)
            components[name] = dict(source=support.pin(raw), source_path=str(path),
                manifest=str(manifest.relative_to(a.output)), manifest_identity=support.pin(guard.capture(manifest)),
                image_identity=support.pin(image))
        compiler._recheck()
        construction = dict(status="PASS", public_route_qualified=False, components=components,
            compiler_admission=support.pin(guard.capture(a.output / "COMPILER_ADMISSION.json")))
        support.write(a.output / "CONSTRUCTION.json", construction)
        guard.capture(a.output / "CONSTRUCTION.json")
        loader, proof = support.loader(a.runtime, guard)
        images = loader.load_images(a.runtime, a.output)
        reader_path = a.runtime / "tests/hia_native/public_process_observation/qualify_controller_startup.py"
        reader_raw = guard.capture(reader_path)
        selected = support.selected_source(reader_raw.decode(), ("Guarded", "native_call"))
        reader = support.module("status_owner_product_native_call", reader_path, selected,
                                dict(ctypes=ctypes, mmap=mmap))
        actual = {}
        for name, image in images.items():
            actual[name] = ctypes.string_at(image._address, image._size)
            assert support.pin(actual[name]) == components[name]["image_identity"]
        wire = b"HIAMCPK1" + struct.pack("<Q", mode) + actual["job_terminal_receipt"]
        commands.evidence("original-native-packer.request", wire)
        products = []
        for index in range(2):
            with reader.Guarded(2 << 20) as out, reader.Guarded(8) as work:
                count = reader.native_call(images["mcp_stdio_packer"], wire, out, work)
                assert 176 <= count <= out.size
                raw = out.read(count)
            assert raw[:5] == b"\x7fELF\x02"
            products.append(raw)
        assert products[0] == products[1]
        product = a.output / "hia-agent-job-terminal-receipt"
        with product.open("xb") as stream:
            stream.write(products[0])
        product.chmod(0o500)
        product_raw = guard.capture(product)
        report.update(product=dict(path=str(product), **support.pin(product_raw)),
            actual_catalog_row=row, mode=mode, normal_packer_executed_twice_same_bytes=True,
            packer_request=support.pin(wire), construction=support.pin(guard.capture(a.output / "CONSTRUCTION.json")),
            loader=proof, exact_original_guarded_call=support.pin(selected.encode()))
        support.write(a.output / "COMMANDS.json", commands.rows)
        guard.capture(a.output / "COMMANDS.json")
        assert json.loads((a.output / "COMMANDS.json").read_bytes()) == commands.rows
        compiler._recheck()
        for name, image in images.items():
            assert ctypes.string_at(image._address, image._size) == actual[name]
        guard.recheck()
        report.update(status="PASS", inputs=guard.identities(), terminal_inputs_rechecked=True,
                      actual_images_rechecked=True, complete_original_cold_admission=True)
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        for image in images.values():
            image.close()
        report["elapsed_seconds"] = time.monotonic() - started
        support.write(a.output / "RESULT.json", report)
        print(json.dumps({k: report[k] for k in ("status", "product", "elapsed_seconds") if k in report}, sort_keys=True), flush=True)

if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
