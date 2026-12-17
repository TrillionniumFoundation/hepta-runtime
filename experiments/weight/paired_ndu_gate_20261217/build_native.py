"""Compile the HIA integer gate to real x86-64 machine code and compare it.

Python is the explicit authoring/build/test driver. Hepta's direct backend emits
the object; GNU ld only links it. This does not claim a self-hosted compiler run
or the complete HeptaRuntime public MCP handler.
"""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import subprocess
import sys
import time


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.hepta.resolve(strict=True)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(root))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    from paired_ndu import gate_integer
    source_path = Path(__file__).with_name("ndu_gate.hepta")
    source = source_path.read_bytes()
    before = time.monotonic()
    checked = assemble_program(source)
    machine = emit_program_machine(checked)
    artifact = output / "ndu_gate.so"
    receipt = compile_program_machine(machine, program=checked, output=artifact,
                                      linker="ld", timeout_seconds=30)
    library = ctypes.CDLL(str(artifact))
    gate = library.ndu_gate
    gate.argtypes = [ctypes.c_uint64] * 6
    gate.restype = ctypes.c_uint64
    rng = random.Random(77015844)
    cases = [(0, 0, 0, 0, 1, 1), (1, 0, 0, 0, 1, 1),
             (16384, 67108864, 0, 0, 4096, 1),
             (16384, 67108864, 0, 4096, 4096, 64),
             (16384, 67108864, 67108864, 0, 4096, 1),
             (16385, 0, 0, 0, 4096, 1),
             (1024, 1024000, 0, 0, 2048, 6)]
    for _ in range(10000):
        n = rng.randint(1, 16384)
        bound = rng.randint(1, 4096)
        pos = rng.randrange(n * bound + 1)
        neg = rng.randrange(n * bound - pos + 1)
        cases.append((n, pos, neg, rng.randint(0, 4096), bound, rng.randint(1, 64)))
    for _ in range(1000):
        cases.append(tuple(rng.getrandbits(64) for _ in range(6)))
    records = []
    for case in cases:
        expected = gate_integer(*case)
        actual = int(gate(*case))
        records.append({"input": list(case), "reference": expected, "native": actual})
        if expected != actual:
            raise RuntimeError("native/reference mismatch: " + repr(records[-1]))
    loaded_sources = {}
    for name, module in tuple(sys.modules.items()):
        path = getattr(module, "__file__", None)
        if path and (name == "hepta" or name.startswith("hepta.")):
            path = Path(path).resolve()
            loaded_sources[str(path.relative_to(root))] = digest(path.read_bytes())
    git = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                         capture_output=True, text=True, timeout=5)
    raw = (json.dumps(records, sort_keys=True, separators=(",", ":")) + "\n").encode()
    (output / "native_cases.json").write_bytes(raw)
    result = {"schema": "hepta.weight.ndu-native-gate.qualification.v1", "ok": True,
              "native_cases": len(records), "case_sha256": digest(raw),
              "source_sha256": digest(source), "compiler_git_head_observed": git.stdout.strip(),
              "reference_sha256": digest(Path(__file__).with_name("paired_ndu.py").read_bytes()),
              "driver_sha256": digest(Path(__file__).read_bytes()),
              "compiler_loaded_sources": loaded_sources, "build_receipt": receipt,
              "wall_seconds": time.monotonic() - before,
              "claims": {"HIA_source_executed_as_native_machine_code": True,
                         "self_hosted_compiler_executed": False,
                         "public_MCP_handler_implemented": False,
                         "real_checkpoint_quality_tested": False}}
    (output / "qualification.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"ok": True, "native_cases": len(records),
                      "artifact_sha256": receipt["artifact_sha256"],
                      "wall_seconds": result["wall_seconds"]}))


if __name__ == "__main__":
    main()
