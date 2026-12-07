#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the retained service package from one explicitly locked Hepta Git tree.

This author replays the original 64 component roles, all three original packers,
the sealed configuration adapter and the unchanged inherited-state adapter.
It never compiles a native image or admits a compiler/cold receipt.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback
import types

UPSTREAM = "authoring/public_hia_service_upstream"
MANIFEST = "native/public_hia_service_external_sources.json"
BUILDER = "scripts/public_hia_service_external.py"
SEALED_AUTHOR = "tools/generate_hia_mcp_service_sealed_config.py"
ADAPTERS = {
    "docs/HIA_MCP_SEALED_CONFIG_BOOTSTRAP_V1.json",
    "examples/hia_bootstrap/mcp_service_sealed_config_bootstrap_v1.hepta",
    SEALED_AUTHOR,
}
ABSENT = ["hepta/_data/native/default/full_cost/pin.json"]

def require(ok, why):
    if not ok:
        raise ValueError(why)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON member: " + key)
        result[key] = value
    return result

def read(path):
    path = Path(path)
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1, "ordinary canonical source required: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    require(all(getattr(before, key) == getattr(after, key) for key in
                ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size",
                 "st_mtime_ns", "st_ctime_ns")), "source changed during read")
    return raw

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()

def write(path, raw, mode=0o644):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)

def git(root, *arguments):
    return subprocess.check_output(["/usr/bin/git", "--no-replace-objects",
        "-C", str(root), *arguments], env=dict(os.environ, GIT_NO_LAZY_FETCH="1",
        GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0"), timeout=30)

def source_identity(root, commit, tree):
    require(root.resolve(strict=True) == root, "canonical source root required")
    require(all(re.fullmatch("[0-9a-f]{40}", value) for value in (commit, tree)),
            "exact source commit/tree required")
    actual = {"commit": git(root, "rev-parse", "HEAD").decode().strip(),
              "tree": git(root, "rev-parse", "HEAD^{tree}").decode().strip()}
    require(actual == {"commit": commit, "tree": tree}, "source Git tuple differs")
    require(not git(root, "status", "--porcelain=v1", "--untracked-files=all"),
            "source tree must be clean")
    return actual

def capture(root, names):
    names = sorted(set(names))
    for name in names:
        path = Path(name)
        require(not path.is_absolute() and ".." not in path.parts and str(path) == name,
                "source name is not canonical")
    result = {}
    tree = git(root, "ls-tree", "-rz", "HEAD", "--",
               *(":(literal)" + name for name in names))
    for row in tree.split(b"\0"):
        if not row:
            continue
        metadata, path_raw = row.split(b"\t", 1)
        mode, kind, oid = metadata.split()
        name = path_raw.decode()
        require(kind == b"blob" and mode in (b"100644", b"100755") and name in names,
                "unsupported or unrequested source entry")
        raw = read(root / name)
        permission = 0o755 if mode == b"100755" else 0o644
        require(stat.S_IMODE((root / name).stat().st_mode) == permission,
                "source permission differs from Git: " + name)
        require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
                == oid.decode(), "physical source differs from Git: " + name)
        result[name] = {"raw": raw, "pin": identity(raw), "mode": permission,
                        "git_blob": oid.decode()}
    require(set(result) == set(names), "the source tree omits required original files")
    return result

def load_builder(root):
    path = root / BUILDER
    module = types.ModuleType("_current_service_original_builder")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(read(path), str(path), "exec", dont_inherit=True), module.__dict__)
    return module

def derive_sealed(candidate, output):
    candidate, output = Path(candidate).absolute(), Path(output).absolute()
    require(not output.exists(), "fresh sealed source output required")
    module = load_builder(candidate)
    manifest = json.loads(read(candidate / MANIFEST), object_pairs_hook=unique)
    before = module.admit(candidate, manifest)
    importer = module.CapturedAuthors(candidate / UPSTREAM, before, ABSENT)
    importer.install()
    sys.dont_write_bytecode = True
    from tools import generate_hia_mcp_service_sealed_config as sealed
    generated = sealed.outputs(candidate / UPSTREAM)
    require(set(generated) == ADAPTERS - {SEALED_AUTHOR},
            "sealed adapter output domain changed")
    output.mkdir(mode=0o700)
    for name, raw in generated.items():
        write(output / name, raw)
    require(module.admit(candidate, manifest) == before,
            "sealed author input changed during derivation")
    receipt = {"schema": "hepta.runtime.current-service-sealed-author.v1",
        "outputs": {name: identity(raw) for name, raw in generated.items()},
        "opened_inputs": sorted(importer.opened_inputs),
        "source_bytes_executed_directly": True, "native_executed": False}
    write(output / "DERIVE.json", encoded(receipt))
    print(json.dumps(receipt, sort_keys=True))

def rebase_adapter(raw, original_commit, current_commit, source_inputs):
    text = raw.decode("utf-8")
    old = 'BASE_SOURCE = "' + original_commit + '"'
    new = 'BASE_SOURCE = "' + current_commit + '"'
    require(text.count(old) == 1, "the original sealed source admission differs")
    changed = text.replace(old, new, 1)
    require(changed.count(new) == 1 and changed.replace(new, old, 1).encode() == raw,
            "complete sealed author inverse differs")
    assignment = next(node for node in ast.parse(text).body
                      if isinstance(node, ast.Assign) and
                      any(isinstance(t, ast.Name) and t.id == "PINS" for t in node.targets))
    pins = ast.literal_eval(assignment.value)
    require(len(pins) == 6, "sealed original input domain changed")
    for name, (size, digest) in pins.items():
        require(name in source_inputs and source_inputs[name]["pin"] ==
                {"bytes": size, "sha256": digest},
                "sealed adapter needs a reviewed semantic source change: " + name)
    return changed.encode(), {"before": old, "after": new,
        "complete_original_author_inverse_exact": True,
        "all_original_six_source_pins_unchanged": True}

def derive(runtime, hepta, output, expected_runtime, expected_hepta):
    started = time.monotonic()
    require(sys.flags.optimize == 0, "author assertions must remain enabled")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_relative_to(runtime) and not output.is_relative_to(hepta),
            "fresh output must be outside both canonical source trees")
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-service-source-package-author.v1",
        "status": "INCOMPLETE", "native_executed": False,
        "current_compiler_admitted": False, "public_behavior_qualified": False,
        "production_activated": False, "commands": [],
        "python": {"version": sys.version, "executable": str(Path(sys.executable).resolve(strict=True)),
                   "binary": identity(read(Path(sys.executable).resolve(strict=True)))}}
    try:
        runtime_identity = source_identity(runtime, **expected_runtime)
        hepta_identity = source_identity(hepta, **expected_hepta)
        original_manifest = capture(runtime, [MANIFEST])[MANIFEST]["raw"]
        manifest = json.loads(original_manifest, object_pairs_hook=unique)
        require(manifest["schema"] == "hepta.runtime.public-hia-service-external-sources.v1"
                and len(manifest["files"]) == 215
                and set(manifest["runtime_adapters"]) == ADAPTERS
                and manifest["absent_inputs"] == ABSENT,
                "complete admitted service package domain differs")
        original_names = set(manifest["files"]) - ADAPTERS
        pending = manifest.get("pending_upstream_correction", {})
        upstream = capture(hepta, original_names | set(pending))
        for name, expected in pending.items():
            require(upstream[name]["pin"] == expected,
                    "an unpublished correction is absent from current Git: " + name)
        runtime_names = {MANIFEST, BUILDER, *manifest["runtime_files"]}
        runtime_names.update(UPSTREAM + "/" + name for name in ADAPTERS)
        captured_runtime = capture(runtime, runtime_names)
        builder = load_builder(runtime)
        for name in ABSENT:
            builder.require_absent(hepta / name)
        candidate = output / "candidate-runtime"
        candidate.mkdir(mode=0o700)
        files = {}
        for name in sorted(original_names):
            row = upstream[name]
            write(candidate / UPSTREAM / name, row["raw"], row["mode"])
            files[name] = {**row["pin"], "mode": row["mode"]}
        for name in sorted(ADAPTERS):
            row = captured_runtime[UPSTREAM + "/" + name]
            raw = row["raw"]
            if name == SEALED_AUTHOR:
                raw, adapter_proof = rebase_adapter(raw, manifest["reviewed_source"],
                                                    expected_hepta["commit"], upstream)
            write(candidate / UPSTREAM / name, raw, row["mode"])
            files[name] = {**identity(raw), "mode": row["mode"]}
        for name in sorted({BUILDER, *manifest["runtime_files"]}):
            row = captured_runtime[name]
            write(candidate / name, row["raw"], row["mode"])
        current = copy.deepcopy(manifest)
        current.update(reviewed_source=expected_hepta["commit"],
            reviewed_source_tree=expected_hepta["tree"], files=files,
            source_file_count=len(files), pending_upstream_correction={},
            current_source_status="CANONICAL_SOURCE_AUTHORS_REPRODUCED")
        current["author_closure"]["observed_original_sources_reproduced"] = True
        current["author_closure"]["files"] = sorted(files)
        write(candidate / MANIFEST, encoded(current))
        self_path = Path(__file__).absolute()
        self_raw = read(self_path)
        def run(label, arguments, limit):
            before, cpu_before = time.monotonic(), os.times()
            print(json.dumps({"phase": label, "state": "STARTED"}, sort_keys=True), flush=True)
            result, failure = None, None
            try:
                with (output / (label + ".stdout")).open("xb") as stdout, \
                        (output / (label + ".stderr")).open("xb") as stderr:
                    result = subprocess.run(arguments, stdin=subprocess.DEVNULL,
                        stdout=stdout, stderr=stderr, timeout=limit, check=False)
            except BaseException as exc:
                failure = exc
            cpu_after = os.times()
            receipt = {"command": arguments, "returncode": None if result is None else result.returncode,
                "timeout_seconds": limit, "elapsed_seconds": time.monotonic() - before,
                "timed_out": isinstance(failure, subprocess.TimeoutExpired),
                "child_user_seconds": cpu_after.children_user - cpu_before.children_user,
                "child_system_seconds": cpu_after.children_system - cpu_before.children_system}
            for stream in ("stdout", "stderr"):
                receipt[stream] = identity(read(output / (label + "." + stream)))
            report["commands"].append(receipt)
            print(json.dumps({"phase": label, **receipt}, sort_keys=True), flush=True)
            if failure is not None:
                raise failure
            require(result.returncode == 0 and receipt["stderr"]["bytes"] == 0,
                    "original source author failed: " + label)
        sealed_output = output / "sealed-authored"
        run("sealed-author", [sys.executable, "-I", "-S", "-B", str(self_path),
            "--derive-sealed", str(candidate), str(sealed_output)], 120)
        sealed_receipt = json.loads(read(sealed_output / "DERIVE.json"), object_pairs_hook=unique)
        require(sealed_receipt["source_bytes_executed_directly"] is True
                and set(sealed_receipt["outputs"]) == ADAPTERS - {SEALED_AUTHOR},
                "sealed original source receipt differs")
        for name, expected in sealed_receipt["outputs"].items():
            raw = read(sealed_output / name)
            require(identity(raw) == expected, "sealed output changed")
            path = candidate / UPSTREAM / name
            path.unlink()
            write(path, raw)
            current["files"][name] = {**identity(raw), "mode": 0o644}
        (candidate / MANIFEST).unlink()
        write(candidate / MANIFEST, encoded(current))
        run("all-original-authors", [sys.executable, "-I", "-B",
            str(candidate / BUILDER), "--admit-authors", str(candidate),
            str(output / "authors")], 120)
        authored_raw = read(output / "authors/authors.json")
        authored = json.loads(authored_raw, object_pairs_hook=unique)
        require(authored["status"] == "COMPLETE_ORIGINAL_AUTHORS_REPRODUCED"
            and authored["source_manifest"] == identity(read(candidate / MANIFEST))
            and len(authored["original_component_roles"]) == 64
            and len(authored["original_components"]) == 62
            and all(authored[key] is True for key in (
                "sealed_bootstrap_inverse_exact", "inherited_state_inverse_exact",
                "all_three_original_packers_exact", "all_64_original_component_authors_exact",
                "source_bytes_executed_directly")),
            "complete original author qualification differs")
        require(capture(runtime, runtime_names) == captured_runtime
                and capture(hepta, original_names | set(pending)) == upstream
                and source_identity(runtime, **expected_runtime) == runtime_identity
                and source_identity(hepta, **expected_hepta) == hepta_identity
                and read(self_path) == self_raw, "source producer input custody changed")
        for name in ABSENT:
            builder.require_absent(hepta / name)
        before = builder.admit(candidate, current)
        compiler_view = types.SimpleNamespace(
            identity=expected_hepta,
            sources={name: {**row["pin"], "mode": row["mode"],
                            "git_blob": row["git_blob"]} for name, row in upstream.items()})
        same_source = builder.admit_same_compiler_source(current, before, compiler_view)
        products = {UPSTREAM + "/" + name: {
            **identity(read(candidate / UPSTREAM / name)), "mode": current["files"][name]["mode"]}
            for name in sorted(current["files"])}
        products[MANIFEST] = {**identity(read(candidate / MANIFEST)), "mode": 0o644}
        report.update(status="COMPLETE_CURRENT_SERVICE_SOURCE_PACKAGE_REPRODUCED",
            runtime_source=runtime_identity, hepta_source=hepta_identity,
            source_producer=identity(self_raw), original_manifest=identity(original_manifest),
            original_source_count=len(original_names), runtime_adapter_count=len(ADAPTERS),
            all_original_sources_from_current_git=True,
            current_manifest=identity(read(candidate / MANIFEST)),
            original_author_receipt=identity(authored_raw),
            original_component_roles=64, unique_component_sources=62,
            loaded_original_authors=len(authored["loaded_sources"]),
            same_source_relation=same_source, sealed_author_transition=adapter_proof,
            sealed_author_receipt=identity(read(sealed_output / "DERIVE.json")),
            required_absent_inputs=ABSENT, closed_original_pending_corrections=sorted(pending),
            output_root=str(candidate), products=products)
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        write(output / "SOURCE_AUTHOR.json", encoded(report))
        print(json.dumps({key: report[key] for key in ("status", "native_executed",
                                                   "elapsed_seconds")}, sort_keys=True))
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--derive-sealed", nargs=2, metavar=("CANDIDATE", "OUTPUT"))
    for key in ("runtime", "hepta", "output"):
        parser.add_argument("--" + key, type=Path)
    for key in ("runtime", "hepta"):
        parser.add_argument("--expected-" + key + "-commit")
        parser.add_argument("--expected-" + key + "-tree")
    args = parser.parse_args()
    sys.dont_write_bytecode = True
    old_mask = os.umask(0o022)
    try:
        if args.derive_sealed:
            require(not any((args.runtime, args.hepta, args.output)), "conflicting author modes")
            derive_sealed(*args.derive_sealed)
            return
        values = vars(args)
        require(all(values[name] is not None for name in values if name != "derive_sealed"),
                "all source paths and expected tuples are required")
        expected = {key: {"commit": values["expected_" + key + "_commit"],
                          "tree": values["expected_" + key + "_tree"]}
                    for key in ("runtime", "hepta")}
        derive(args.runtime.absolute(), args.hepta.absolute(), args.output.absolute(),
               expected["runtime"], expected["hepta"])
    finally:
        os.umask(old_mask)

if __name__ == "__main__":
    main()
