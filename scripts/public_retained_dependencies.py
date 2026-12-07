# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the retained public dependencies in their own compiler interpreter.

This intermediate graph keeps every original dependency constructor and pin.
Its receipt identifies that compiler separately from the selected current public
members. No retained dependency is relabelled as current or reused as a binary.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

SELF = "scripts/public_retained_dependencies.py"
SCHEMA = "hepta.runtime.isolated-retained-public-dependencies.v1"


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(path):
    raw = Path(path).read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def write(path, value):
    with Path(path).open("x") as stream:
        stream.write(json.dumps(value, indent=2, sort_keys=True) + "\n")


def produce(runtime, hepta, build_root, folder):
    """Run the complete original constructors with their original NativeBuild."""
    runtime = Path(runtime).resolve(strict=True)
    hepta = Path(hepta).resolve(strict=True)
    build_root = Path(build_root).resolve(strict=True)
    folder = Path(folder).absolute()
    require(folder.parent.resolve(strict=True) == folder.parent and not folder.exists(),
            "fresh canonical retained dependency directory required")
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(runtime / "scripts"))
    from public_nine_build import (
        NativeBuild, source_check, build_prior_public_dependencies,
        build_prior_catalog_dependencies, read_build_images, verify_public_base,
        verify_current_catalog, build_catalog_image)
    from public_hia_service_build import build_linux_helper

    binding = source_check(runtime)
    require(SELF in binding["files"], "retained dependency constructor is not source-bound")
    folder.mkdir(mode=0o700)
    build = NativeBuild(hepta, build_root)
    compiler = build.bootstrap()
    images, read_build = build_prior_public_dependencies(
        runtime, build, folder, lambda old, native, area: build_prior_catalog_dependencies(
            old, native, area, read_build_images, verify_public_base), verify_current_catalog)
    images["catalog"], catalog_build = build_catalog_image(runtime, build, folder, images["catalog"])
    helper, helper_build = build_linux_helper(runtime, build, folder)
    build._recheck()
    require(source_check(runtime) == binding, "retained dependency source graph changed")
    result = {"schema": SCHEMA, "status": "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS",
        "runtime": str(runtime), "hepta": str(hepta), "build_root": str(build_root),
        "source_binding_sha256": binding["manifest_sha256"],
        "compiler_dependency": build.identity, "compiler_image": pin(compiler),
        "images": {name: {"path": str(path), **pin(path)} for name, path in images.items()},
        "read": read_build, "catalog": catalog_build,
        "service_helper": {"path": str(helper), **pin(helper)},
        "service_helper_build": helper_build,
        "all_original_dependency_constructors_executed": True,
        "compiler_interpreter_isolated": True, "current_compiler_modules_reused": False,
        "historical_compiler_identity_changed": False, "reused_native_images": 0,
        "whole_public_graph_current": False, "public_behavior_qualified": False}
    write(folder / "RETAINED_DEPENDENCIES.json", result)
    return result


def build_retained_dependencies(runtime, hepta, build_root, folder):
    """Read an actual isolated build, checking every returned executable byte."""
    runtime = Path(runtime).resolve(strict=True)
    hepta = Path(hepta).resolve(strict=True)
    build_root = Path(build_root).resolve(strict=True)
    folder = Path(folder).resolve(strict=True)
    output = folder / "retained-compiler-dependencies"
    driver = runtime / SELF
    driver_pin = pin(driver)
    command = [sys.executable, "-I", "-B", str(driver), "--runtime", str(runtime),
               "--hepta", str(hepta), "--build-root", str(build_root), "--output", str(output)]
    process = {"command": command, "status": "RUNNING",
               "compiler_interpreter_isolated": True, "source": driver_pin}
    started = time.monotonic()
    try:
        # Each unchanged constructor retains its own native/observer deadlines.
        # The enclosing public build retains its original overall CI deadline.
        with (folder / "retained-dependencies.stdout").open("xb") as stdout, \
                (folder / "retained-dependencies.stderr").open("xb") as stderr:
            completed = subprocess.run(command, cwd=runtime, stdin=subprocess.DEVNULL,
                                       stdout=stdout, stderr=stderr, check=False)
        process.update(returncode=completed.returncode,
                       status="PASS" if completed.returncode == 0 else "FAIL")
        require(completed.returncode == 0, "complete isolated retained dependency build failed")
        require(pin(driver) == driver_pin, "retained dependency constructor changed")
        receipt = output / "RETAINED_DEPENDENCIES.json"
        raw = receipt.read_bytes()
        report = json.loads(raw)
        from hia_native_build import HEPTA_COMMIT, HEPTA_TREE, HEPTA_GENERATION_SHA256
        require(report["schema"] == SCHEMA and report["status"] == "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS"
                and report["runtime"] == str(runtime) and report["hepta"] == str(hepta)
                and report["build_root"] == str(build_root)
                and report["compiler_dependency"]["commit"] == HEPTA_COMMIT
                and report["compiler_dependency"]["tree"] == HEPTA_TREE
                and report["compiler_image"]["sha256"] == HEPTA_GENERATION_SHA256
                and report["all_original_dependency_constructors_executed"] is True
                and report["compiler_interpreter_isolated"] is True
                and report["current_compiler_modules_reused"] is False
                and report["historical_compiler_identity_changed"] is False
                and report["reused_native_images"] == 0
                and report["whole_public_graph_current"] is False,
                "retained dependency compiler ownership differs")

        def image(row):
            path = Path(row["path"])
            require(path.resolve(strict=True) == path and path.is_relative_to(output)
                    and pin(path) == {key: row[key] for key in ("bytes", "sha256")},
                    "retained dependency output escaped or changed")
            return path

        images = {name: image(row) for name, row in report["images"].items()}
        helper = image(report["service_helper"])
        require(pin(receipt) == {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
                "retained dependency receipt changed")
        report["receipt"] = {"path": str(receipt), **pin(receipt)}
        return images, (helper, report["service_helper_build"]), report
    finally:
        process["elapsed_seconds"] = time.monotonic() - started
        for stream in ("stdout", "stderr"):
            path = folder / ("retained-dependencies." + stream)
            if path.exists():
                process[stream] = pin(path)
        write(folder / "retained-dependencies.process.json", process)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "build-root", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    arguments = parser.parse_args()
    result = produce(arguments.runtime, arguments.hepta, arguments.build_root, arguments.output)
    print(json.dumps({"status": result["status"], "whole_public_graph_current": False}), flush=True)
