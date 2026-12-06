#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile the complete current 17-member installed configuration selection."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import traceback
from types import ModuleType

SUPPORT = "834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
SELECTION = "48c42906828d3814b58814a21db80223f29a98439e4c457b01ba3d56bd3ef7d0"
PUBLIC = "09215d3d09f151f5161cc4aa3cb00b367c8dd0c950dd5c8f13e310d087297987"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "support", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    a = parser.parse_args()
    for name in ("runtime", "hepta", "cold", "support"):
        setattr(a, name, getattr(a, name).resolve(strict=True))
    a.output = a.output.absolute()
    a.output.mkdir(mode=0o700)
    os.umask(0o022)
    temporary = a.output / "tmp"
    temporary.mkdir(mode=0o700)
    os.environ["TMPDIR"] = str(temporary)
    raw = a.support.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SUPPORT
    support = ModuleType("pool_current_config_custody")
    support.__file__ = str(a.support)
    exec(compile(raw, str(a.support), "exec", dont_inherit=True), support.__dict__)
    guard = support.Guard()
    started = time.monotonic()
    result = dict(schema="hepta.runtime.pool-current-config-construction.v1", status="FAIL",
        full_profile_behavior_qualified=False, installed_query_qualified=False, public_pool_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support)
        guard.capture(Path(__file__))
        guard.capture(Path(sys.executable).resolve(strict=True))
        path = a.runtime / "tests/hia_native/public_process_observation/build_observation_preflight.py"
        raw = guard.capture(path)
        assert support.pin(raw)["sha256"] == SELECTION
        public = guard.capture(a.runtime / "scripts/public_nine_build.py")
        assert support.pin(public)["sha256"] == PUBLIC
        text = raw.decode()
        functions = []
        for name in ("identity", "selected_config"):
            nodes = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef) and n.name == name]
            assert len(nodes) == 1
            node = nodes[0]
            functions.append("".join(text.splitlines(keepends=True)[node.lineno - 1:node.end_lineno]))
        selected_text = "\n".join(functions)
        selected = support.module("pool_current_original_selection", path, selected_text.encode(),
            dict(ast=ast, hashlib=hashlib))
        rows, symbols, public_identity = selected.selected_config(a.runtime)
        assert public_identity == support.pin(public) and len(rows) == len(symbols) == 17
        compiler_path = a.runtime / "scripts/public_hia_service_compiler.py"
        module = support.module("pool_current_config_compiler", compiler_path, guard.capture(compiler_path))
        compiler = module.CurrentServiceCompiler(a.runtime, a.hepta, a.cold, a.output)
        components = {}
        for (name, stem, profile), symbol in zip(rows, symbols, strict=True):
            source = a.runtime / ("native/" + stem + ".hepta")
            raw = guard.capture(source)
            manifest = compiler.compile("pool-current-config-" + name.replace("_", "-"), source,
                buffer_profile=profile)
            metadata = json.loads(guard.capture(manifest))
            assert guard.capture(manifest.parent / metadata["source"]) == raw
            image = manifest.parent / metadata["image"]
            encoded = guard.capture(image)
            assert metadata["source_sha256"] == support.pin(raw)["sha256"]
            assert metadata["image_sha256"] == support.pin(encoded)["sha256"]
            assert json.loads(guard.capture(manifest.parent / "build.json"))["compiler_dependency"] == compiler.identity
            guard.tree(manifest.parent)
            components[name] = dict(source=str(source), source_identity=support.pin(raw), symbol=symbol,
                manifest=str(manifest), manifest_identity=support.pin(guard.capture(manifest)),
                image=str(image), image_identity=support.pin(encoded), buffer_profile=profile)
        for name in ("config_json_span_native_jobs_composition.json", "config_identity_native_jobs_composition.json",
                     "config_validation_span_native_jobs_current_catalog_composition.json"):
            guard.capture(a.runtime / "native" / name)
        assert len(components) == 17
        compiler._recheck()
        for item in tuple(sys.modules.values()):
            filename = getattr(item, "__file__", None)
            if filename and Path(filename).is_file():
                path = Path(filename).resolve(strict=True)
                if path.is_relative_to(a.runtime) or path.is_relative_to(a.hepta):
                    guard.capture(path)
        guard.capture(a.output / "COMPILER_ADMISSION.json")
        assert selected.selected_config(a.runtime) == (rows, symbols, public_identity)
        guard.recheck()
        result.update(status="PASS", components=components, rows=rows, symbols=symbols,
            original_selection_source=support.pin(guard.capture(a.runtime / "tests/hia_native/public_process_observation/build_observation_preflight.py")),
            original_selected_functions=support.pin(selected_text.encode()),
            current_public_selection=public_identity,
            compiler_admission=support.pin(guard.capture(a.output / "COMPILER_ADMISSION.json")),
            complete_current_config_members=17, inputs=guard.identities(), all_inputs_terminal_reread=True)
    except BaseException:
        result["traceback"] = traceback.format_exc()
        raise
    finally:
        result["elapsed_seconds"] = time.monotonic() - started
        support.write(a.output / "RESULT.json", result)
        print(json.dumps(dict(status=result["status"], elapsed=result["elapsed_seconds"])), flush=True)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
