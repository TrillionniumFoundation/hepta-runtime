#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the native pool file/profile components through the admitted compiler."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def load_author(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(command, cwd, stem):
    start = time.monotonic_ns()
    with stem.with_suffix(".stdout").open("xb") as out, stem.with_suffix(".stderr").open("xb") as err:
        result = subprocess.run(command, cwd=cwd, stdin=subprocess.DEVNULL,
                                stdout=out, stderr=err, check=False)
    row = {"argv": list(map(str, command)), "cwd": str(cwd),
           "exit_code": result.returncode, "elapsed_ns": time.monotonic_ns() - start,
           "stdout": pin(stem.with_suffix(".stdout").read_bytes()),
           "stderr": pin(stem.with_suffix(".stderr").read_bytes())}
    write_json(stem.with_suffix(".json"), row)
    if result.returncode != 0:
        raise RuntimeError("Build command failed: " + str(stem))
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--cc", default="cc")
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    hepta = args.hepta.resolve(strict=True)
    cold = args.cold.resolve(strict=True)
    output = args.output.absolute()
    assert output.parent.resolve(strict=True) == output.parent and not output.exists()
    output.mkdir(mode=0o700)
    authored = output / "authored"
    authored.mkdir(mode=0o700)
    source_paths = [
        "authoring/public_process_v1/author_pool_profile_policy.py",
        "authoring/public_process_v1/pool_profile_policy.pseudo",
        "authoring/public_process_v1/author_pool_profile_file.py",
        "authoring/public_process_v1/pool_profile_file.pseudo",
        "authoring/public_process_v1/pool_profile_file_carrier.h",
        "authoring/public_process_v1/pool_profile_file_carrier.c",
        "tests/hia_native/public_process_observation/build_pool_profile.py",
    ]
    inputs = {name: (runtime / name).read_bytes() for name in source_paths}
    members, authors = {}, {}
    for name in ("policy", "file"):
        module = load_author(runtime / ("authoring/public_process_v1/author_pool_profile_" + name + ".py"),
                             "pool_profile_" + name + "_construction")
        raw, proof = module.derive(runtime, hepta)
        stem = "public_process_pool_profile_" + name + "_v1"
        path = authored / (stem + ".hepta")
        path.write_bytes(raw)
        receipt = authored / (stem + "_composition.json")
        receipt.write_bytes(proof)
        committed = runtime / "authoring/public_process_v1/staged" / path.name
        committed_proof = committed.with_name(stem + "_composition.json")
        if committed.exists() or committed_proof.exists():
            assert committed.read_bytes() == raw and committed_proof.read_bytes() == proof
        members["pool_profile_" + name] = path
        authors[name] = {"source": pin(raw), "composition": pin(proof),
                         "committed_staged_source_equal": committed.exists()}
    members["pool_profile_sha_stream"] = hepta / "examples/hia_bootstrap/cold_sha256_stream.hepta"
    members["pool_profile_error_text"] = runtime / "native/public_process_original_errno_v1.hepta"
    sys.path.insert(0, str(runtime / "scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    compiler = CurrentServiceCompiler(runtime, hepta, cold, output)
    components = {}
    for name, path in members.items():
        manifest_path = compiler.compile(name, path)
        document = json.loads(manifest_path.read_bytes())
        image = manifest_path.parent / document["image"]
        components[name] = {
            "manifest": str(manifest_path.relative_to(output)),
            "manifest_identity": pin(manifest_path.read_bytes()),
            "source": pin(path.read_bytes()),
            "image_identity": pin(image.read_bytes()),
        }
    compiler._recheck()
    cc_name = shutil.which(args.cc)
    assert cc_name, "C compiler unavailable"
    cc = Path(cc_name).resolve(strict=True)
    carrier = runtime / "authoring/public_process_v1/pool_profile_file_carrier.c"
    common = [str(cc), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
              "-shared", "-fPIC", "-Wl,-z,relro,-z,now,-z,noexecstack"]
    carrier_commands, libraries = {}, {}
    for label, extra in (("production", []), ("observed", ["-DHIA_POOL_PROFILE_TEST"])):
        target = output / ("pool_profile_file_" + label + ".so")
        carrier_commands[label] = run(common + extra + [str(carrier), "-o", str(target)],
                                      runtime, output / ("carrier-" + label))
        libraries[label] = {"path": target.name, **pin(target.read_bytes())}
    assert all((runtime / name).read_bytes() == raw for name, raw in inputs.items())
    compiler._recheck()
    report = {
        "schema": "hepta.runtime.pool-profile-construction.v1",
        "status": "PASS", "public_route_qualified": False,
        "compiler_admission": pin((output / "COMPILER_ADMISSION.json").read_bytes()),
        "components": components, "authors": authors,
        "source_inputs": {name: pin(raw) for name, raw in inputs.items()},
        "carrier_libraries": libraries, "carrier_commands": carrier_commands,
        "carrier_compiler": {"path": str(cc), **pin(cc.read_bytes())},
        "scope": "native profile decisions and descriptor/full-file verifier components",
    }
    write_json(output / "CONSTRUCTION.json", report)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
