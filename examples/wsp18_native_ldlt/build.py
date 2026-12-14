"""Generate and directly emit the scoped seven-dimensional HIA SPD solver."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from author_support import compile_new, tools

HERE = Path(__file__).resolve().parent
HEPTA_COMMIT = "4eb5d1242f49745f5bceb2134e2db5f189952478"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hepta", type=Path)
    parser.add_argument("--out", type=Path, default=HERE / "target")
    args = parser.parse_args()
    hepta = args.hepta.resolve(strict=True)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=hepta, text=True).strip()
    if commit != HEPTA_COMMIT:
        raise ValueError("unexpected compiler commit")
    subprocess.run(["git", "diff", "--exit-code", "HEAD", "--", "hepta", "tools", "docs", "pyproject.toml"],
                   cwd=hepta, check=True, stdout=subprocess.DEVNULL)
    for record in json.loads((HERE / "upstream/provenance.json").read_text())["files"]:
        if digest((HERE / record["path"]).read_bytes()) != record["sha256"]:
            raise ValueError("upstream source changed: " + record["path"])
    aliases = {"load": "f1", "get": "f2", "put": "f3", "finite": "f4",
               "compare": "f5", "add": "f8", "sub": "f9", "mul": "f13", "div": "f14"}
    api = tools(hepta)
    source, names, proof = compile_new(
        api, (HERE / "upstream/finite_binary64.hepta").read_bytes(), aliases,
        (HERE / "solver.pseudo").read_text(),
        {"INVALID": 0xffffffff, "NOT_POSITIVE": 0xfffffffe, "ARITHMETIC": 0xfffffffc,
         "ONE": 0x3ff0000000000000, "QNAN": 0x7ff8000000000000},
        "wsp18_binary64_ldlt7")
    # Separate static HIA objects must not export the generic f0/f1 names used
    # by other modules. This is only an invertible identifier transformation.
    prior = api[3](source).as_dict()
    document = copy.deepcopy(prior)
    rename = {fn["name"]: "wsp18_" + fn["name"] for fn in document["functions"]}
    for fn in document["functions"]:
        fn["name"] = rename[fn["name"]]
        for block in fn["blocks"]:
            for op in block["ops"]:
                if op["op"] == "call":
                    op["attrs"]["function"] = rename[op["attrs"]["function"]]
    source = api[4](document).encode()
    if api[3](source).as_dict() != document:
        raise ValueError("namespaced HIA assembly changed the Core")
    restored = copy.deepcopy(document)
    reverse = {new: old for old, new in rename.items()}
    for fn in restored["functions"]:
        fn["name"] = reverse[fn["name"]]
        for block in fn["blocks"]:
            for op in block["ops"]:
                if op["op"] == "call":
                    op["attrs"]["function"] = reverse[op["attrs"]["function"]]
    if restored != prior:
        raise ValueError("namespace inverse changed the generated or imported Core")
    proof["pre_namespace_source"] = proof.pop("source")
    proof["namespace_mapping"] = rename
    proof["namespace_inverse_ast_exact"] = True
    proof["source"] = {"bytes": len(source), "sha256": digest(source)}
    names = {name: rename[function] for name, function in names.items()}
    generated = HERE / "solver.hepta"
    if generated.exists() and generated.read_bytes() != source:
        raise ValueError("generated source differs; regenerate intentionally before qualification")
    generated.write_bytes(source)
    args.out.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import build_program_machine
    artifact = args.out / "solver.so"
    receipt = build_program_machine(assemble_program(source), artifact, kind="shared",
                                   foreign_buffer_exports=((names["entry"], 1 << 20),))
    object_receipt = build_program_machine(assemble_program(source), args.out / "solver.o", kind="object",
                                          foreign_buffer_exports=((names["entry"], 1 << 20),))
    if not receipt["claims"]["direct_machine_code"] or receipt["claims"]["fallback_used"]:
        raise RuntimeError("HIA direct emission is required")
    if receipt["artifact_sha256"] != digest(artifact.read_bytes()):
        raise RuntimeError("artifact mismatch")
    record = {"compiler_commit": commit, "entry": names["entry"], "names": names,
              "source": digest(source), "authoring_proof": proof, "build": receipt,
              "object_build": object_receipt,
              "scope": "HIA integer-only software binary64 LDLT solve; no training or model adoption"}
    (args.out / "build.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"source": record["source"], "artifact": receipt["artifact_sha256"],
                      "entry": names["entry"], "claims": receipt["claims"]}, sort_keys=True))


if __name__ == "__main__":
    main()
