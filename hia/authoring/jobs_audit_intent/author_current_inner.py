#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reproduce the original paired audit roles from an exact current Hepta source.

The four upstream role inputs and all historical output pins remain unchanged.
Only the enclosing Git commit/tree admission changes to the caller's locked
current source. This author does not compile, install or qualify either writer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

ORIGINAL_AUTHOR = {
    "bytes": 7877,
    "sha256": "ae4dfcac1125a242c8308082b186902d2b3a36d05fdb5e1ba017a7514f7f77e0",
}
ORIGINAL_PROFILE = {
    "bytes": 4803,
    "sha256": "3301415a79c1a0c7048f2c496521b5700cf745b70c1b456e021e694426e0d1d8",
}
OLD_ADMISSION = (
    'for obj, kind in ((profile["hepta_commit"], "HEAD"), '
    '(profile["hepta_tree"], "HEAD^{tree}")):'
)
NEW_ADMISSION = (
    'for obj, kind in ((CURRENT_HEPTA_COMMIT, "HEAD"), '
    '(CURRENT_HEPTA_TREE, "HEAD^{tree}")):'
)

def require(condition, message):
    if not condition:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON member: " + key)
        result[key] = value
    return result

def read_source(path):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "source is not a private regular file: " + str(path))
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink",
              "st_size", "st_mtime_ns", "st_ctime_ns")
    stamp = lambda value: tuple(getattr(value, name) for name in fields)
    try:
        require(stamp(os.fstat(descriptor)) == stamp(before),
                "source changed before descriptor read")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read()
        require(stamp(os.fstat(descriptor)) == stamp(before) ==
                stamp(path.lstat()), "source changed during descriptor read")
    finally:
        os.close(descriptor)
    return raw

def git(root, *arguments):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), *arguments],
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0",
             "GIT_TERMINAL_PROMPT": "0"}, timeout=30)

def source_identity(root, expected_commit, expected_tree):
    require(root.is_absolute() and root.resolve(strict=True) == root,
            "source root must be absolute and unaliased")
    for value in (expected_commit, expected_tree):
        require(re.fullmatch("[0-9a-f]{40}", value) is not None,
                "source identity is malformed")
    commit = git(root, "rev-parse", "HEAD").decode().strip()
    tree = git(root, "rev-parse", "HEAD^{tree}").decode().strip()
    require(commit == expected_commit and tree == expected_tree,
            "current source commit/tree differs from locked input")
    require(not git(root, "status", "--porcelain=v1", "--untracked-files=all"),
            "current source must be clean")
    return {"commit": commit, "tree": tree}

def no_bytecode(root):
    for package in ("hepta", "tools"):
        folder = root / package
        for directory, names, files in os.walk(folder, followlinks=False):
            require("__pycache__" not in names and
                    not any(name.endswith((".pyc", ".pyo")) for name in files),
                    "current author source contains a bytecode cache: " + directory)

def adapt_author(raw):
    require(identity(raw) == ORIGINAL_AUTHOR, "complete original inner author differs")
    text = raw.decode("utf-8")
    require(text.count(OLD_ADMISSION) == 1, "original Git admission is ambiguous")
    changed = text.replace(OLD_ADMISSION, NEW_ADMISSION, 1)
    require(changed.count(NEW_ADMISSION) == 1 and
            changed.replace(NEW_ADMISSION, OLD_ADMISSION, 1).encode() == raw,
            "complete original inner author inverse differs")
    compile(changed, "current-inner-author", "exec")
    return changed

def reproduce(runtime, hepta, output, *, runtime_commit, runtime_tree,
              hepta_commit, hepta_tree):
    require(sys.flags.optimize == 0, "original author assertions must be enabled")
    sys.dont_write_bytecode = True
    runtime_before = source_identity(runtime, runtime_commit, runtime_tree)
    hepta_before = source_identity(hepta, hepta_commit, hepta_tree)
    no_bytecode(hepta)
    require(output.is_absolute() and not output.exists(),
            "author output must be a new absolute path")
    require(output.parent.resolve(strict=True) == output.parent,
            "author output parent is aliased")
    require(not output.is_relative_to(runtime) and not output.is_relative_to(hepta),
            "author output must be outside both source trees")
    here = runtime / "authoring/jobs_audit_intent"
    author_path, profile_path = here / "author_inner.py", here / "PROFILE.json"
    captured = {author_path: read_source(author_path),
                profile_path: read_source(profile_path)}
    require(identity(captured[profile_path]) == ORIGINAL_PROFILE,
            "complete original intent profile differs")
    profile = json.loads(captured[profile_path], object_pairs_hook=unique)
    require(profile["schema"] == "hepta.runtime.jobs-audit-intent-candidate.v1",
            "original intent profile schema differs")
    require(set(profile["hepta_original"]) == {
        "examples/hia_bootstrap/mcp_job_bridge_audit.hepta",
        "examples/hia_bootstrap/mcp_job_bridge_registry.hepta",
        "tools/generate_hia_mcp_job_bridge_audit.py",
        "tools/generate_hia_mcp_job_bridge_registry.py",
    }, "original upstream role domain differs")
    for base, entries in ((hepta, profile["hepta_original"]),
                          (here, profile["local_inner"])):
        for name, expected in entries.items():
            path = base / name
            captured[path] = read_source(path)
            require(identity(captured[path]) == expected,
                    "original role input differs: " + name)
    changed = adapt_author(captured[author_path])
    argv_before = sys.argv
    path_before = list(sys.path)
    modules_before = set(sys.modules)
    scope = {"__name__": "__current_inner_author__", "__file__": str(author_path),
             "CURRENT_HEPTA_COMMIT": hepta_commit, "CURRENT_HEPTA_TREE": hepta_tree}
    try:
        sys.argv = [str(author_path), "--hepta", str(hepta), "--output", str(output)]
        exec(compile(changed, str(author_path), "exec", dont_inherit=True), scope)
    finally:
        sys.argv = argv_before
        sys.path[:] = path_before
    imported = {}
    for name in sorted(set(sys.modules) - modules_before):
        value = getattr(sys.modules[name], "__file__", None)
        if value is None:
            continue
        path = Path(value)
        if path.is_relative_to(hepta):
            require(path.suffix == ".py" and path.resolve(strict=True) == path,
                    "loaded author input is not canonical source")
            raw = read_source(path)
            relative = str(path.relative_to(hepta))
            expected = git(hepta, "rev-parse", "HEAD:" + relative).decode().strip()
            observed = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            require(observed == expected, "loaded author input differs from current Git source")
            imported[relative] = identity(raw)
            captured[path] = raw
    outputs = {}
    for name, expected in profile["hepta_output"].items():
        raw = read_source(output / name)
        require(identity(raw) == expected, "original native role output differs: " + name)
        outputs[name] = identity(raw)
    for path, raw in captured.items():
        require(read_source(path) == raw, "author input changed: " + str(path))
    require(source_identity(runtime, runtime_commit, runtime_tree) == runtime_before,
            "runtime source changed during authoring")
    require(source_identity(hepta, hepta_commit, hepta_tree) == hepta_before,
            "Hepta source changed during authoring")
    no_bytecode(hepta)
    report = {
        "schema": "hepta.runtime.current-source-audit-intent-inner-author.v1",
        "runtime_source": runtime_before, "hepta_source": hepta_before,
        "historical_hepta_source": {"commit": profile["hepta_commit"],
                                    "tree": profile["hepta_tree"]},
        "original_author": ORIGINAL_AUTHOR, "original_profile": ORIGINAL_PROFILE,
        "source_transition": {"before": OLD_ADMISSION, "after": NEW_ADMISSION},
        "complete_original_author_inverse_exact": True,
        "all_original_role_inputs_unchanged": True,
        "all_original_native_role_outputs_byte_exact": True,
        "role_count": 2, "upstream_role_input_count": 4,
        "loaded_author_inputs": imported, "outputs": outputs,
        "outer_pair_required": True, "paired_native_execution_qualified": False,
        "service_image_built": False, "production_activated": False,
        "whole_runtime_replaced": False, "old_stack_removed": False,
    }
    raw = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    with (output / "CURRENT-SOURCE-RELATION.json").open("xb") as stream:
        stream.write(raw)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("runtime", "hepta", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    for key in ("runtime", "hepta"):
        parser.add_argument("--expected-" + key + "-commit", required=True)
        parser.add_argument("--expected-" + key + "-tree", required=True)
    args = parser.parse_args()
    report = reproduce(args.runtime, args.hepta, args.output,
        runtime_commit=args.expected_runtime_commit, runtime_tree=args.expected_runtime_tree,
        hepta_commit=args.expected_hepta_commit, hepta_tree=args.expected_hepta_tree)
    print(json.dumps({"schema": report["schema"], "role_count": report["role_count"],
        "loaded_author_inputs": len(report["loaded_author_inputs"]),
        "all_original_native_role_outputs_byte_exact": True,
        "paired_native_execution_qualified": False}, sort_keys=True))

if __name__ == "__main__":
    main()
