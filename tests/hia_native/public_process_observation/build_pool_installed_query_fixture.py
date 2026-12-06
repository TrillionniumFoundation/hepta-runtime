#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fresh complete original fixture graph for the private pool config query."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import time
import traceback
from types import ModuleType

SUPPORT = "834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
BASELINE = "f9d1fb0977017266585b77a24dbd6d96ccdc885a48a1d5a5367981c12650d67f"
BUILDER = "f89a8688a935dee3376a5e23494d8b79b7af48574b3340b78d202e5baaf162e2"

def graph(root, guard):
    """Bind every physical input and lexical link in a complete input tree."""
    nodes = {}
    visited = set()
    def visit(path):
        path = Path(path).absolute()
        before = path.lstat()
        row = {name: getattr(before, name) for name in (
            "st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")}
        if stat.S_ISLNK(before.st_mode):
            row["link"] = os.readlink(path)
            resolved = path.resolve(strict=True)
            row["resolved"] = str(resolved)
            nodes[str(path)] = row
            visit(resolved)
        elif stat.S_ISREG(before.st_mode):
            guard.capture(path)
            nodes[str(path)] = row
        else:
            assert stat.S_ISDIR(before.st_mode), path
            names = sorted(p.name for p in path.iterdir())
            row["children"] = names
            nodes[str(path)] = row
            if path not in visited:
                visited.add(path)
                for name in names:
                    visit(path / name)
        after = path.lstat()
        assert all(getattr(after, name) == row[name] for name in (
            "st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")), path
    visit(root)
    return nodes

def tracked(root, guard, commands, label):
    raw = commands.run(label + "-tracked-tree", ["git", "-C", root, "ls-tree", "-rz", "HEAD"], timeout=60)
    head = commands.run(label + "-head", ["git", "-C", root, "rev-parse", "HEAD", "HEAD^{tree}"], timeout=30)
    names = []
    for record in raw.split(b"\0"):
        if not record:
            continue
        metadata, relative = record.split(b"\t", 1)
        mode, kind, digest = metadata.split()
        assert kind == b"blob" and mode in (b"100644", b"100755")
        name = relative.decode()
        path = root / name
        data = guard.capture(path)
        assert hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest().encode() == digest, path
        assert bool(path.stat().st_mode & 0o111) == (mode == b"100755"), path
        names.append(name)
    return dict(root=str(root), head=head.decode().splitlines(), files=names, complete_git_tree=hashlib.sha256(raw).hexdigest())

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "baseline", "support", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    a = parser.parse_args()
    for name in ("runtime", "hepta", "baseline", "support"):
        setattr(a, name, getattr(a, name).resolve(strict=True))
    a.output = a.output.absolute()
    a.output.mkdir(mode=0o700)
    os.umask(0o022)
    temporary = a.output / "tmp"
    temporary.mkdir(mode=0o700)
    os.environ["TMPDIR"] = str(temporary)
    support_raw = a.support.read_bytes()
    assert hashlib.sha256(support_raw).hexdigest() == SUPPORT
    support = ModuleType("pool_query_fixture_custody")
    support.__file__ = str(a.support)
    exec(compile(support_raw, str(a.support), "exec", dont_inherit=True), support.__dict__)
    guard = support.Guard()
    commands = support.Commands(a.output, guard)
    started = time.monotonic()
    result = dict(schema="hepta.runtime.pool-query-complete-fixture-build.v1", status="FAIL",
        new_query_bridge_qualified=False, complete_profile_qualified=False, public_pool_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(a.support)
        guard.capture(Path(__file__))
        guard.capture(Path(sys.executable).resolve(strict=True))
        for tool in ("git", "as", "ld", "objcopy", "nm", "readelf"):
            commands.run("tool-" + tool, [Path(shutil.which(tool)).resolve(strict=True), "--version"], timeout=30)
        for name in ("public_hia_service_build.py", "public_nine_build.py", "hia_native_build.py"):
            raw = guard.capture(a.runtime / "scripts" / name)
            if name == "public_hia_service_build.py":
                assert hashlib.sha256(raw).hexdigest() == BUILDER
        baseline = guard.capture(a.baseline / "BUILD.json")
        assert hashlib.sha256(baseline).hexdigest() == BASELINE
        prior = json.loads(baseline)
        manifest = Path(prior["manifest"])
        assert hashlib.sha256(guard.capture(manifest)).hexdigest() == prior["manifest_sha256"]
        assert hashlib.sha256(guard.capture(Path(prior["elf"]))).hexdigest() == prior["elf_sha256"]
        source = tracked(a.runtime, guard, commands, "runtime")
        compiler = tracked(a.hepta, guard, commands, "compiler")
        dependencies = {name: graph(a.baseline / name, guard) for name in ("worker", "port")}
        output = a.output / "build"
        command = [sys.executable, "-I", "-S", "-B", a.runtime / "scripts/public_nine_build.py",
            "--hepta", a.hepta, "--build", output, "--name", "pool-query-original-fixture",
            "--bellman-port-build", a.baseline / "port" / "build-v3", "--bellman-port-package", a.runtime / "runtime_support/bellman_port",
            "--bellman-worker-build", a.baseline / "worker", "--private-filesystem-fixture"]
        commands.run("complete-original-fixture-builder", command, cwd=a.runtime, timeout=7200)
        built = output / "pool-query-original-fixture"
        receipt = json.loads(guard.capture(built / "RETAINED_FIXTURE_SOURCE.json"))
        assert receipt["complete_prior_source_count"] == 1554
        assert receipt["complete_original_fixture_builder_executed"] is True
        assert receipt["isolated_interpreter"] is True and receipt["parent_module_cache_reused"] is False
        assert receipt["process"]["returncode"] == 0 and receipt["process"]["timed_out"] is False
        guard.tree(output)
        for name, before in dependencies.items():
            assert graph(a.baseline / name, guard) == before, name
        assert tracked(a.runtime, guard, commands, "runtime-terminal") == source
        assert tracked(a.hepta, guard, commands, "compiler-terminal") == compiler
        support.write(a.output / "COMMANDS.json", commands.rows)
        assert json.loads(guard.capture(a.output / "COMMANDS.json")) == commands.rows
        guard.recheck()
        result.update(status="PASS", runtime_source=source, compiler_source=compiler,
            complete_original_fixture=receipt, original_fixture_manifest=str(built / "manifest.json"),
            dependency_input_trees=dependencies, inputs=guard.identities(), all_inputs_terminal_reread=True)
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
