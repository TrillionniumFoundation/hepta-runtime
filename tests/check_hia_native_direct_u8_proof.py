# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind direct-agent objects and final ELF images to a single u8 specification.

All inputs are fixed fixtures. Requires the approved project checker and
its pinned z3-solver. Runs no generated library. No selection or service.
Run beside check_hia_native_direct_u8.py with the same two arguments.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def main(root, agent):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 only")
    os.umask(0o077)
    script = Path(__file__).with_name("check_hia_native_direct_u8.py")
    need(digest(script.read_bytes()) ==
         "15de73e3c11d8b755672df513f043dbdea66dcfeb216db03084540ec91de3909", "direct fixture changed")
    direct = runpy.run_path(str(script))
    need(digest(agent.read_bytes()) == direct["AGENT"], "different G3 ELF profile")
    need(digest((root/"tools/hia_agent_native_qualification.py").read_bytes()) == direct["QUALIFICATION"],
         "different qualification source")
    checker_pins = {
        "hia_safe_core.py": "fbe0eaafdbfb7a7e17d0460105d8db07f55dbeb7d594a320dcb6b824f9e51b78",
        "hia_safe_core_x64.py": "dc28de7fed8e351147e6d976f93faebb14ac105b585b81ee96094a907a0058d9",
        "hia_safe_core_selfhost_elf.py": "77ee378ef0ae40c5e92c9dea59692625683eb34be9e40f23894069262822c0a9",
        "hia_safe_core_leaf_elf.py": "57e177e703756efbe72d02f197c74625d28ac50347e04e29b90a5a59226ea657",
    }
    for name, pin in checker_pins.items():
        need(digest((root/"hepta"/name).read_bytes()) == pin, "checker drift " + name)
    sys.path.insert(0, str(root))
    from tools.hia_agent_native_qualification import add_assembly_v2, add_program
    from hepta.hia_program import verify_program
    from hepta.hia_safe_core import (
        ARTIFACT_OBLIGATIONS, SELFHOST_SCALAR_ARTIFACT_PROFILE, SELFHOST_SCALAR_LAYOUT,
        SafeCoreRejected, validate_safe_core_artifact,
    )

    # The short independent Core specification is common to all three
    # supplied-byte checks. It does not ask the verifier to admit a large
    # redundant source AST or rely on its compilation being correct.
    def specification(amount):
        return dict(add_program(optimized=True, increment=amount), schema="hepta.hia.program.v8")

    simple = add_assembly_v2(optimized=True)
    texts = {"baseline": add_assembly_v2(redundant_additions=128), "rewrite": simple,
             "counterexample": simple.replace("const 7", "const 8")}
    expected = list(ARTIFACT_OBLIGATIONS)
    need(len(expected) == 5 and expected[-1] ==
         ("core_to_final_image_return_abort_and_caller_bytes", "unsat"), "proof contract")
    identities, results = {}, {}

    def check(directory, key, obj, final, amount, refute):
        target = specification(amount)
        queries = directory/(key + "-queries")
        witness = None
        try:
            report = validate_safe_core_artifact(target, obj, final, timeout_ms=15000,
                artifact_layout=SELFHOST_SCALAR_LAYOUT, query_directory=queries)
        except SafeCoreRejected as exc:
            if not refute or not exc.validation or not exc.counterexample:
                raise
            report = exc.validation
            need(exc.counterexample["obligation"] == expected[-1][0], "unexpected counterexample")
            x = exc.counterexample["abi_words"][0] & 255
            witness = {"input": x, "specified": (x + 7) & 255, "alternative": (x + 8) & 255}
        need(report["status"] == ("refuted" if refute else "smt_validated")
             and report["ok"] is (not refute) and report["complete"] is (not refute)
             and report["profile"] == SELFHOST_SCALAR_ARTIFACT_PROFILE
             and report["checker"]["producer_reemission_used"] is False, "unexpected proof status")
        subject = report["subject"]
        need(subject["core_sha256"] == verify_program(target).sha256
             and subject["object_sha256"] == digest(obj) and subject["final_image_sha256"] == digest(final)
             and subject["entry_symbol"] == "transform"
             and subject["artifact_layout"] == SELFHOST_SCALAR_LAYOUT, "proof subject mismatch")
        actual = [(r["name"], r["result"]) for r in report["obligations"]]
        outcomes = expected[:-1] + [(expected[-1][0], "sat")] if refute else expected
        need(actual == outcomes, "solver result mismatch")
        if refute:
            need(witness is not None and not report["claims"], "unqualified rejection")
        else:
            need(all(report["claims"][name] for name in (
                "all_input_refinement_in_independent_model", "exact_final_image_and_relocations_bound",
                "stack_accesses_checked_in_independent_model",
                "full_rax_result_normalized_for_arbitrary_argument_high_bits")), "claim mismatch")
        for name in ("source_identity", "solver", "assumptions"):
            need(identities.setdefault(name, report[name]) == report[name], "identity changed")
        rows = []
        for row in report["obligations"]:
            need(digest((queries/row["query_file"]).read_bytes()) == row["query_sha256"],
                 "query digest mismatch")
            rows.append({k: row[k] for k in ("name", "expected", "result", "query_sha256")})
        results[key] = {"subject": subject, "status": report["status"], "increment": amount,
                        "model_counts": report["model_counts"], "obligations": rows,
                        "counterexample": witness}

    with TemporaryDirectory(prefix="direct-proof-") as workspace:
        directory = Path(workspace)
        for name, text in texts.items():
            source = text.replace("\n#", "\nexports(transform)\n#", 1).encode("ascii")
            source_pin, object_pin, size, text_size, _ = direct["PINS"][name]
            need(digest(source) == source_pin, "source drift")
            obj = direct["command"](agent, "assemble", source)
            need(len(obj) == size and digest(obj) == object_pin
                 and len(direct["object_code"](obj)) == text_size, "different supplied object")
            path, linked = directory/(name + ".o"), directory/(name + ".so")
            path.write_bytes(obj)
            subprocess.run(["/usr/bin/ld", "-shared", "--no-undefined", "--hash-style=both",
                            "--build-id=none", "-z", "relro", "-z", "now", "-z", "noexecstack",
                            "-z", "separate-code", "-o", linked, path], check=True, timeout=20, env={})
            final = linked.read_bytes()
            check(directory, name, obj, final, 7, name == "counterexample")
            if name == "counterexample":
                check(directory, "alternative_specification", obj, final, 8, False)

    need(len({results[k]["subject"]["core_sha256"] for k in texts}) == 1,
         "different reference programs")
    return {"schema": "hepta.audit.native_direct_u8_proof.v1",
            "agent_sha256": direct["AGENT"], **identities, "results": results,
            "libraries_loaded": False, "slot_activated": False,
            "scope": "Exact supplied artifact pairs against compact Core v8 specifications. "
                     "No claim about the original long source AST, actual loader or entire language."}


if __name__ == "__main__":
    need(len(sys.argv) == 3, "supply ROOT G3_ELF")
    print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])), sort_keys=True))
