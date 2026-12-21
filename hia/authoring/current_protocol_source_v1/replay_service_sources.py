#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce the complete selected service source domain with the original author.

This entry executes the original CurrentPublicCompiler.check_runtime source
reader, then the original prepare_current_service_sources.prepare. It does not
construct a compiler or admit any cold, G3, service, installed or public result.
The named compiler profile remains a separately bound producer input.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

HERE = "authoring/current_protocol_source_v1/"
AUTHOR = HERE + "integrate_source.py"
MEMBER = "scripts/public_current_member_compiler.py"
MEMBER_PIN = {"bytes": 36528,
    "sha256": "17ec1f2a41cf84082b406bf93d4130a59a97c25e6eaed4b1c9b033d74ff7bc9f"}
PREPARE = "scripts/prepare_current_service_sources.py"
PREPARE_PIN = {"bytes": 16973,
    "sha256": "2ab732d235067ccc2c4d6a7fb83fe08ef4f673af22da374d4715d530e3d0f094"}
BINDING = "native/runtime_mcp_sources.json"


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON member: " + key)
        result[key] = value
    return result


def read(path):
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1, "canonical single-link source required")
    stamp = lambda st: (st.st_dev, st.st_ino, st.st_mode, st.st_nlink,
                        st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stamp(os.fstat(fd)) == stamp(before), "source changed before open")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(before.st_size + 1)
        require(len(raw) == before.st_size and stamp(os.fstat(fd)) == stamp(before)
                == stamp(path.lstat()), "source changed during read")
        return raw
    finally:
        os.close(fd)


def module(name, path, raw):
    value = types.ModuleType(name)
    value.__file__ = str(path)
    sys.modules[name] = value
    exec(compile(raw, str(path), "exec", dont_inherit=True), value.__dict__)
    return value


def source_reader(runtime, commit, tree):
    require(all(type(value) is str and re.fullmatch("[0-9a-f]{40}", value)
                for value in (commit, tree)), "complete Runtime Git tuple required")
    raw = read(runtime / MEMBER)
    require(pin(raw) == MEMBER_PIN, "original CurrentPublicCompiler source differs")
    owner = module("_current_service_source_original_member_reader", runtime / MEMBER, raw)
    binding_raw = read(runtime / BINDING)
    binding = json.loads(binding_raw, object_pairs_hook=unique)
    require(binding.get("schema") == "hepta.runtime.public-source-closure.v2"
            and type(binding.get("sources")) is dict
            and {AUTHOR, MEMBER, PREPARE, HERE + "replay_service_sources.py"}
                <= binding["sources"].keys(), "complete source reader inputs are unbound")
    # Only the original source reader is called. The remaining constructor
    # performs native producer admission and is deliberately a separate gate.
    view = types.SimpleNamespace(runtime=runtime, expected_runtime={"commit": commit, "tree": tree},
                                 binding_raw=binding_raw, binding=binding)
    identity = owner.CurrentPublicCompiler.check_runtime(view)
    require(read(runtime / MEMBER) == raw, "original member reader changed")
    return owner, view, identity


def reproduce(runtime, hepta, output, *, expected_runtime_commit, expected_runtime_tree):
    runtime, hepta, output = (Path(value).absolute() for value in (runtime, hepta, output))
    require(runtime.resolve(strict=True) == runtime and hepta.resolve(strict=True) == hepta
            and output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_relative_to(runtime) and not output.is_relative_to(hepta),
            "canonical sources and fresh independent output required")
    owner, view, runtime_identity = source_reader(runtime, expected_runtime_commit,
                                                expected_runtime_tree)
    author_raw = read(runtime / AUTHOR)
    require(pin(author_raw) == view.binding["sources"][AUTHOR], "bound source author differs")
    author = module("_complete_current_service_source_author", runtime / AUTHOR, author_raw)
    api = author.api_at(runtime)
    capture = author.Capture(runtime, api)
    for name in sorted(set(view.binding["sources"]) | {BINDING}):
        capture.take(name)
    initial = author.generate(runtime)
    old = author.retained(runtime, api, capture)
    reviewed = author.inputs(runtime, api, capture, old)
    selected = reviewed["service_source_identity"]
    prepare_raw = capture.take(PREPARE)
    require(pin(prepare_raw) == PREPARE_PIN == view.binding["sources"][PREPARE],
            "complete original preparation author differs")
    prepare = module("_complete_current_service_original_preparation", runtime / PREPARE, prepare_raw)
    output.mkdir(mode=0o700)
    prepared = output / "prepared"
    manifest = prepare.prepare(runtime, hepta, prepared, selected["commit"], selected["tree"])
    raw = read(prepared / prepare.MANIFEST)
    require(raw == capture.take(author.SERVICE_MANIFEST),
            "complete selected current source manifest did not reproduce")
    require(manifest["reviewed_source"] == selected["commit"]
            and manifest["reviewed_source_tree"] == selected["tree"]
            and manifest["source_file_count"] == len(manifest["files"]) == 221
            and len(manifest["runtime_files"]) == 7,
            "complete selected current source domain differs")
    prefix = manifest["retained_prefix"]
    require(api.inventory(runtime / prefix) == set(manifest["files"]),
            "complete retained current author file inventory differs")
    checked = {}
    for domain, rows in ((prefix + "/", manifest["files"]), ("", manifest["runtime_files"])):
        for relative, expected in rows.items():
            name = domain + relative
            require(name in view.binding["sources"], "prepared source is outside Runtime binding")
            actual = capture.record(name)
            require({key: actual[key] for key in ("bytes", "sha256", "mode")} == expected
                    and capture.take(name) == read(prepared / name),
                    "complete current author source replay differs: " + name)
            checked[name] = actual
    compiler_raw = capture.take(author.SERVICE_COMPILER_PROFILE)
    compiler = json.loads(compiler_raw, object_pairs_hook=unique)
    require(compiler["schema"] == "hepta.runtime.public-hia-service-compiler.v2"
            and {"commit": compiler["source_commit"], "tree": compiler["source_tree"]} == selected,
            "named compiler source tuple differs from complete current service source")
    require(author.generate(runtime) == initial, "source closure changed during replay")
    require(owner.CurrentPublicCompiler.check_runtime(view) == runtime_identity,
            "complete Runtime Git source tuple changed during replay")
    capture.recheck()
    result = {"schema": "hepta.runtime.complete-current-service-source-replay.v1",
        "status": "COMPLETE_CURRENT_SERVICE_SOURCE_REPLAY_PASS",
        "runtime_source": runtime_identity, "hepta_source": selected,
        "current_runtime_source_count": len(view.binding["sources"]),
        "current_author_source_count": 221, "runtime_adapter_source_count": 7,
        "checked_sources": checked, "service_manifest": pin(raw),
        "selected_compiler_profile": {"path": author.SERVICE_COMPILER_PROFILE, **pin(compiler_raw)},
        "original_member_source_reader": MEMBER_PIN, "original_preparation_author": PREPARE_PIN,
        "complete_runtime_git_reader_passed": True, "complete_author_sources_reproduced": True,
        "complete_physical_custody_rechecked": True,
        "compiler_producer_admission_performed": False,
        "native_execution_qualified": False, "ordinary_dispatch_qualified": False,
        "installed_qualified": False, "production_activated": False}
    report = output / "REPORT.json"
    with report.open("x") as stream:
        json.dump(result, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
    report.chmod(0o644)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--expected-runtime-commit", required=True)
    parser.add_argument("--expected-runtime-tree", required=True)
    args = parser.parse_args()
    result = reproduce(args.runtime, args.hepta, args.output,
        expected_runtime_commit=args.expected_runtime_commit,
        expected_runtime_tree=args.expected_runtime_tree)
    print(json.dumps({key: value for key, value in result.items() if key != "checked_sources"},
                     sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
