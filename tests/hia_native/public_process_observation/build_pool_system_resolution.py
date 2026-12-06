#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Construct the HIA fixed system resolver with the admitted native compiler."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--cc", default="cc")
    args = parser.parse_args()
    runtime, hepta, cold = [getattr(args, n).resolve(strict=True) for n in ("runtime", "hepta", "cold")]
    output = args.output.absolute()
    assert output.parent.resolve(strict=True) == output.parent and not output.exists()
    output.mkdir(mode=0o700)
    paths = ["authoring/public_process_v1/" + name for name in (
        "author_pool_system_resolution.py", "pool_system_resolution.pseudo",
        "pool_system_resolution_carrier.c", "pool_system_resolution_carrier.h")]
    paths.append("tests/hia_native/public_process_observation/build_pool_system_resolution.py")
    policy = "authoring/public_process_v1/staged/public_process_pool_profile_policy_v1.hepta"
    error = "native/public_process_original_errno_v1.hepta"
    metadata = "authoring/public_process_v1/staged/public_process_statx_metadata_v1.hepta"
    metadata_proof = metadata.removesuffix(".hepta") + "_composition.json"
    shared = ["authoring/public_process_v1/" + name for name in (
        "borrowed_bytes_carrier.h", "statx_metadata.pseudo", "author_statx_metadata.py",
        "statx_metadata_carrier.c", "statx_metadata_carrier.h",
        "statx_availability_carrier.c", "statx_availability_carrier.h")]
    paths.extend((policy, error, metadata, metadata_proof, *shared))
    inputs = {name: (runtime / name).read_bytes() for name in paths}
    author_path = runtime / paths[0]
    spec = importlib.util.spec_from_file_location("pool_system_resolution_author", author_path)
    author = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(author)
    raw, proof = author.derive(runtime, hepta)
    meta_spec = importlib.util.spec_from_file_location("pool_statx_metadata_author", runtime / shared[2])
    meta_author = importlib.util.module_from_spec(meta_spec)
    meta_spec.loader.exec_module(meta_author)
    meta_raw, meta_proof = meta_author.derive(runtime, hepta)
    assert meta_raw == inputs[metadata] and meta_proof == inputs[metadata_proof]
    stem = "public_process_pool_system_resolution_v1"
    source = output / (stem + ".hepta")
    source.write_bytes(raw)
    (output / (stem + "_composition.json")).write_bytes(proof)
    staged = runtime / "authoring/public_process_v1/staged" / source.name
    staged_proof = staged.with_name(stem + "_composition.json")
    if staged.exists() or staged_proof.exists():
        assert staged.read_bytes() == raw and staged_proof.read_bytes() == proof
    sys.path.insert(0, str(runtime / "scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    compiler = CurrentServiceCompiler(runtime, hepta, cold, output)
    components = {}
    for name, path in (("pool_system_resolution", source), ("pool_profile_policy", runtime / policy),
                       ("pool_profile_error_text", runtime / error),
                       ("pool_statx_metadata", runtime / metadata)):
        before = path.read_bytes()
        manifest = compiler.compile(name, path)
        document = json.loads(manifest.read_bytes())
        image = manifest.parent / document["image"]
        assert path.read_bytes() == before
        components[name] = {"manifest": str(manifest.relative_to(output)),
            "manifest_identity": pin(manifest.read_bytes()), "source": pin(before),
            "image_identity": pin(image.read_bytes())}
    compiler._recheck()
    cc_name = shutil.which(args.cc)
    assert cc_name
    cc = Path(cc_name).resolve(strict=True)
    common = [str(cc), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
              "-Wl,-z,relro,-z,now,-z,noexecstack"]
    commands, libraries = {}, {}
    common_identity = hashlib.sha256(b"".join(inputs[n] for n in shared) + cc.read_bytes()).hexdigest()
    common_name = "pool_statx_common_" + common_identity + ".so"
    for label, extra in (("metadata_common", []), ("production", []), ("observed", ["-DHIA_POOL_SYSTEM_TEST"])):
        target = output / (common_name if label == "metadata_common" else "pool_system_resolution_" + label + ".so")
        if label == "metadata_common":
            argv = common + [str(runtime / shared[5]), str(runtime / shared[3]),
                             "-Wl,-soname," + common_name, "-o", str(target)]
        else:
            argv = common + extra + [str(runtime / paths[2]), "-L", str(output),
                "-l:" + common_name, "-Wl,-rpath,$ORIGIN", "-o", str(target)]
        started = time.monotonic_ns()
        out_path, err_path = output / (label + ".stdout"), output / (label + ".stderr")
        with out_path.open("xb") as out, err_path.open("xb") as err:
            result = subprocess.run(argv, cwd=runtime, stdin=subprocess.DEVNULL,
                stdout=out, stderr=err, check=False)
        row = {"argv": argv, "cwd": str(runtime), "exit_code": result.returncode,
            "elapsed_ns": time.monotonic_ns() - started,
            "stdout": pin(out_path.read_bytes()), "stderr": pin(err_path.read_bytes())}
        commands[label] = row
        write_json(output / (label + ".json"), row)
        assert result.returncode == 0, str(err_path)
        if label == "metadata_common":
            metadata_library = {"path": target.name, **pin(target.read_bytes())}
        else:
            libraries[label] = {"path": target.name, **pin(target.read_bytes())}
    compiler._recheck()
    assert all((runtime / name).read_bytes() == before for name, before in inputs.items())
    report = {"schema": "hepta.runtime.pool-system-resolution-construction.v1", "status": "PASS",
        "public_route_qualified": False,
        "compiler_admission": pin((output / "COMPILER_ADMISSION.json").read_bytes()),
        "components": components, "source_inputs": {name: pin(before) for name, before in inputs.items()},
        "composition": pin(proof), "committed_staged_source_equal": staged.exists(),
        "carrier_libraries": libraries, "carrier_commands": commands,
        "metadata_common_library": metadata_library,
        "same_process_atomic_cell_linked_once": True,
        "carrier_compiler": {"path": str(cc), **pin(cc.read_bytes())},
        "scope": "original fixed Shell/Refusal descriptor resolution only"}
    write_json(output / "CONSTRUCTION.json", report)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
