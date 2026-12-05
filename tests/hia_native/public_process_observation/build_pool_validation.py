#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the HIA retained-worker owner and its mechanical thread executor."""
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
    runtime = args.runtime.resolve(strict=True)
    hepta = args.hepta.resolve(strict=True)
    cold = args.cold.resolve(strict=True)
    output = args.output.absolute()
    assert output.parent.resolve(strict=True) == output.parent and not output.exists()
    output.mkdir(mode=0o700)
    paths = ["authoring/public_process_v1/" + name for name in
             ("author_pool_validation.py", "pool_validation.pseudo", "pool_validation_carrier.c",
              "pool_validation_carrier.h", "pool_profile_file_carrier.h")]
    paths.append("tests/hia_native/public_process_observation/build_pool_validation.py")
    source_inputs = {name: (runtime / name).read_bytes() for name in paths}
    author_path = runtime / paths[0]
    spec = importlib.util.spec_from_file_location("pool_validation_author", author_path)
    author = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(author)
    raw, proof = author.derive(runtime, hepta)
    stem = "public_process_pool_validation_v1"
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
    manifest = compiler.compile("pool_validation", source)
    document = json.loads(manifest.read_bytes())
    image = manifest.parent / document["image"]
    compiler._recheck()
    cc_name = shutil.which(args.cc)
    assert cc_name
    cc = Path(cc_name).resolve(strict=True)
    common = [str(cc), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-pthread",
              "-Wl,-z,relro,-z,now,-z,noexecstack"]
    commands, libraries = {}, {}
    for label, extra in (("production", []), ("observed", ["-DHIA_POOL_VALIDATION_TEST"])):
        target = output / ("pool_validation_" + label + ".so")
        argv = common + extra + [str(runtime / paths[2]), "-o", str(target)]
        started = time.monotonic_ns()
        out_path, err_path = output / (label + ".stdout"), output / (label + ".stderr")
        with out_path.open("xb") as out, err_path.open("xb") as err:
            result = subprocess.run(argv, cwd=runtime, stdin=subprocess.DEVNULL, stdout=out, stderr=err, check=False)
        row = {"argv": argv, "cwd": str(runtime), "exit_code": result.returncode,
               "elapsed_ns": time.monotonic_ns() - started, "stdout": pin(out_path.read_bytes()),
               "stderr": pin(err_path.read_bytes())}
        commands[label] = row
        write_json(output / (label + ".json"), row)
        assert result.returncode == 0, str(err_path)
        libraries[label] = {"path": target.name, **pin(target.read_bytes())}
    compiler._recheck()
    assert all((runtime / name).read_bytes() == blob for name, blob in source_inputs.items())
    report = {"schema": "hepta.runtime.pool-validation-construction.v1", "status": "PASS",
              "public_route_qualified": False, "compiler_admission": pin((output / "COMPILER_ADMISSION.json").read_bytes()),
              "components": {"pool_validation": {"manifest": str(manifest.relative_to(output)),
                  "manifest_identity": pin(manifest.read_bytes()), "source": pin(raw), "image_identity": pin(image.read_bytes())}},
              "source_inputs": {name: pin(blob) for name, blob in source_inputs.items()},
              "composition": pin(proof), "committed_staged_source_equal": staged.exists(),
              "carrier_libraries": libraries, "carrier_commands": commands,
              "carrier_compiler": {"path": str(cc), **pin(cc.read_bytes())},
              "scope": "retained worker, owner-ticket and Core file-acceptance continuation components"}
    write_json(output / "CONSTRUCTION.json", report)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
