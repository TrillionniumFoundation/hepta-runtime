"""Direct HIA emission of a fixed 9x9, ten-right-hand-side LDLT solver."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from contract import CONSTANTS

HERE = Path(__file__).resolve().parent
SUPPORT = HERE.with_name("wsp18_native_ldlt")
sys.path.insert(0, str(SUPPORT))
from author_support import compile_new, tools

COMPILER_COMMIT = "4eb5d1242f49745f5bceb2134e2db5f189952478"
PRIOR_QUALIFICATION_SHA256 = "e1e24137ce78dbf2155f5c5599e7e3fea3335b49984131d2410234f284d6fb65"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hepta", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    hepta = args.hepta.resolve(strict=True)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=hepta, text=True).strip()
    if commit != COMPILER_COMMIT:
        raise ValueError("unexpected compiler commit")
    subprocess.run(["git", "diff", "--exit-code", "HEAD", "--", "hepta", "tools", "docs", "pyproject.toml"],
                   cwd=hepta, check=True, stdout=subprocess.DEVNULL)
    for record in json.loads((SUPPORT / "upstream/provenance.json").read_text())["files"]:
        if sha((SUPPORT / record["path"]).read_bytes()) != record["sha256"]:
            raise ValueError("source-pinned shared HIA source changed")
    prior = SUPPORT / "evidence/qualification.json"
    if sha(prior.read_bytes()) != PRIOR_QUALIFICATION_SHA256:
        raise ValueError("retained scalar qualification changed")
    if args.out.exists():
        raise ValueError("native output must be a fresh directory")
    api = tools(hepta)
    aliases = {"load": "f1", "get": "f2", "put": "f3", "finite": "f4",
               "compare": "f5", "add": "f8", "sub": "f9", "mul": "f13", "div": "f14"}
    source, names, proof = compile_new(api,
        (SUPPORT / "upstream/finite_binary64.hepta").read_bytes(), aliases,
        (HERE / "solver.pseudo").read_text(), CONSTANTS,
        "wsp24_binary64_ldlt9_ten_rhs")
    original = api[3](source).as_dict()
    document = copy.deepcopy(original)
    rename = {fn["name"]: "wsp24_ldlt_" + fn["name"] for fn in document["functions"]}
    for fn in document["functions"]:
        fn["name"] = rename[fn["name"]]
        for block in fn["blocks"]:
            for op in block["ops"]:
                if op["op"] == "call":
                    op["attrs"]["function"] = rename[op["attrs"]["function"]]
    source = api[4](document).encode()
    if api[3](source).as_dict() != document:
        raise ValueError("namespaced source does not preserve the Core")
    inverse = {new: old for old, new in rename.items()}
    restored = copy.deepcopy(document)
    for fn in restored["functions"]:
        fn["name"] = inverse[fn["name"]]
        for block in fn["blocks"]:
            for op in block["ops"]:
                if op["op"] == "call":
                    op["attrs"]["function"] = inverse[op["attrs"]["function"]]
    if restored != original:
        raise ValueError("inverse namespace changed generated or imported instructions")
    proof["pre_namespace_source"] = proof.pop("source")
    proof["namespace_mapping"] = rename
    proof["namespace_inverse_ast_exact"] = True
    proof["source"] = {"bytes": len(source), "sha256": sha(source)}
    names = {alias: rename[name] for alias, name in names.items()}
    generated = HERE / "solver.hepta"
    if generated.exists() and generated.read_bytes() != source:
        raise ValueError("generated source differs; regenerate intentionally before qualification")
    generated.write_bytes(source)
    args.out.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import build_program_machine
    program = assemble_program(source)
    exports = ((names["entry"], 4096),)
    shared = build_program_machine(program, args.out / "solver.so", kind="shared", foreign_buffer_exports=exports)
    obj = build_program_machine(program, args.out / "solver.o", kind="object", foreign_buffer_exports=exports)
    for result in (shared, obj):
        if not result["claims"]["direct_machine_code"] or result["claims"]["fallback_used"]:
            raise RuntimeError("native HIA emission without a fallback is required")
    if shared["artifact_sha256"] != sha((args.out / "solver.so").read_bytes()):
        raise RuntimeError("emitted native image hash differs")
    record = dict(compiler_commit=commit, entry=names["entry"], source_sha256=sha(source),
        authoring_proof=proof, build=shared, object_build=obj, constants=CONSTANTS,
        shared_support_sha256={str(x.relative_to(SUPPORT)): sha(x.read_bytes()) for x in
            (SUPPORT / "author_support.py", SUPPORT / "upstream/finite_binary64.hepta")},
        scalar_qualification_reuse=dict(path="../wsp18_native_ldlt/evidence/qualification.json",
            sha256=PRIOR_QUALIFICATION_SHA256, previously_observed_scalar_comparisons=75080,
            new_scalar_rerun=False, scope="Unchanged imported function ASTs, not a claim of formal correctness"),
        scope="HIA software binary64 factorization of one supplied symmetric 9x9 A and ten RHS; no implicit ridge, folding, training or adoption")
    (args.out / "build.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps(dict(source_sha256=sha(source), image_sha256=shared["artifact_sha256"],
        entry=names["entry"], direct_machine_code=True, fallback_used=False,
        functions=proof["functions"], operations=proof["operations"]), sort_keys=True))


if __name__ == "__main__":
    main()
