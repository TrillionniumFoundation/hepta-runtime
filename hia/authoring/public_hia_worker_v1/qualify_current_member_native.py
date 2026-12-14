#!/usr/bin/env python3
"""Compare one real current-compiler image to the unchanged public member pin."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import traceback
import types

def require(ok, why):
    if not ok:
        raise ValueError(why)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def read(path):
    path = Path(path)
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1, "ordinary canonical input required: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    require(all(getattr(before, key) == getattr(after, key) for key in
                ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size",
                 "st_mtime_ns", "st_ctime_ns")), "input changed during read")
    return raw

def git(root, *args):
    return subprocess.check_output(["/usr/bin/git", "--no-replace-objects", "-C",
        str(root), *args], env=dict(os.environ, GIT_NO_LAZY_FETCH="1",
        GIT_OPTIONAL_LOCKS="0"), timeout=30)

def source_module(name, path, expected):
    raw = read(path)
    require(pin(raw) == expected, "bound build author differs: " + str(path))
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-commit", "expected-runtime-tree",
                 "expected-hepta-commit", "expected-hepta-tree"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    runtime, hepta, cold, output = (getattr(args, name).absolute()
                                   for name in ("runtime", "hepta", "cold", "output"))
    require(all(path.resolve(strict=True) == path for path in (runtime, hepta, cold))
            and output.parent.resolve(strict=True) == output.parent
            and not output.exists(), "fresh canonical comparison paths required")
    require(not output.is_relative_to(runtime) and not output.is_relative_to(hepta),
            "comparison outputs must be outside both source trees")
    output.mkdir(mode=0o700)
    started = time.monotonic()
    report = {"schema": "hepta.runtime.current-compiler-original-member-comparison.v1",
        "status": "INCOMPLETE", "native_compilation_executed": False,
        "all_158_current_compiled": False, "whole_public_runtime_qualified": False,
        "production_activated": False}
    try:
        expected_runtime = {"commit": args.expected_runtime_commit,
                            "tree": args.expected_runtime_tree}
        expected_hepta = {"commit": args.expected_hepta_commit,
                          "tree": args.expected_hepta_tree}
        def source_identity(root):
            require(not git(root, "status", "--porcelain=v1", "--untracked-files=all"),
                    "source checkout must be clean")
            return {"commit": git(root, "rev-parse", "HEAD").decode().strip(),
                    "tree": git(root, "rev-parse", "HEAD^{tree}").decode().strip()}
        require(source_identity(runtime) == expected_runtime, "Runtime source tuple differs")
        require(source_identity(hepta) == expected_hepta, "Hepta source tuple differs")
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(runtime / "scripts"))
        binding_raw = read(runtime / "native/runtime_mcp_sources.json")
        binding = json.loads(binding_raw)
        public = source_module("current_member_public_source_author",
            runtime / "scripts/public_nine_build.py",
            binding["sources"]["scripts/public_nine_build.py"])
        admitted_binding = public.source_check(runtime)
        require(admitted_binding["manifest_sha256"] == pin(binding_raw)["sha256"]
                and admitted_binding["files"] == binding["sources"],
                "complete original public source check differs")
        compiler_source = source_module("current_member_cold_compiler",
            runtime / "scripts/public_hia_service_compiler.py",
            binding["sources"]["scripts/public_hia_service_compiler.py"])
        profile_raw = read(runtime / compiler_source.PROFILE)
        profile = json.loads(profile_raw)
        require({key: profile["source_" + key] for key in ("commit", "tree")} == expected_hepta,
                "canonical current compiler profile differs")
        authority_raw = read(runtime / "native/caller_owner_export_profile.json")
        authority = json.loads(authority_raw)
        original = next(row for row in authority["members"] if row["name"] == "binary-codec")
        require(original["source"] == "native/binary_codec.hepta",
                "original binary codec source changed")
        source_path = runtime / original["source"]
        source_raw = read(source_path)
        require(pin(source_raw)["sha256"] == original["source_sha256"],
                "current Runtime source differs from the original fixed member")
        area = output / "cold-admission"
        area.mkdir(mode=0o700)
        native = compiler_source.CurrentServiceCompiler(runtime, hepta, cold, area)
        require({key: native.identity[key] for key in ("commit", "tree")} == expected_hepta,
                "actual admitted compiler tuple differs")
        manifest_path = native.compile("current-binary-codec", source_path,
                                        standalone=None, buffer_profile="history.v1")
        manifest_raw = read(manifest_path)
        manifest = json.loads(manifest_raw)
        image_raw = read(manifest_path.parent / manifest["image"])
        require(read(manifest_path.parent / manifest["source"]) == source_raw
                and manifest["source_sha256"] == original["source_sha256"]
                and manifest["image_sha256"] == pin(image_raw)["sha256"]
                and manifest["abi"] == "hepta.runtime.borrowed-bytes.linux-x86_64.v1"
                and manifest["compiler_commit"] == expected_hepta["commit"]
                and manifest["compiler_sha256"] == profile["compiler"]["sha256"],
                "actual compiler source/image/ABI tuple differs")
        original_image = {"bytes": original["image_bytes"],
                          "sha256": original["image_sha256"]}
        actual = pin(image_raw)
        native._recheck()
        require(source_identity(runtime) == expected_runtime
                and source_identity(hepta) == expected_hepta
                and read(runtime / "native/runtime_mcp_sources.json") == binding_raw
                and public.source_check(runtime) == admitted_binding
                and read(source_path) == source_raw
                and read(runtime / compiler_source.PROFILE) == profile_raw
                and read(runtime / "native/caller_owner_export_profile.json") == authority_raw,
                "complete comparison inputs changed")
        report.update(status=("CURRENT_COMPILER_ORIGINAL_MEMBER_IMAGE_BYTE_EXACT"
                      if actual == original_image else "CURRENT_COMPILER_ORIGINAL_MEMBER_IMAGE_DIFFERS"),
            runtime_source=expected_runtime, hepta_source=expected_hepta,
            runtime_source_binding=pin(binding_raw), current_compiler_profile=pin(profile_raw),
            compiler=native.identity, current_compiler_image=profile["compiler"],
            original_profile=pin(authority_raw), original_compiler_commit=authority["compiler_commit"],
            original_compiler_sha256=authority["compiler_sha256"], original_image=original_image,
            actual_image=actual, actual_manifest={"path": str(manifest_path), **pin(manifest_raw)},
            source={"path": str(source_path), **pin(source_raw)}, same_original_source=True,
            same_borrowed_buffer_abi=True, native_compilation_executed=True,
            exact_original_image_match=(actual == original_image),
            diagnostic_buffer_profile="history.v1", original_public_buffer_profile="standard",
            compiler_admission={"path": str(area / "COMPILER_ADMISSION.json"),
                                **pin(read(area / "COMPILER_ADMISSION.json"))})
        require(actual == original_image, "current compiler changed original fixed member image")
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        with (output / "COMPARISON.json").open("x") as stream:
            json.dump(report, stream, sort_keys=True, indent=2)
            stream.write("\n")
        print(json.dumps({key: report[key] for key in
            ("status", "native_compilation_executed", "elapsed_seconds")}, sort_keys=True))

if __name__ == "__main__":
    main()
