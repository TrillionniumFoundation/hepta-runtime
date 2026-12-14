"""One direct HIA build after source sealing; it does not invoke the kernel."""
import argparse
import ast
import copy
import json
import os
from pathlib import Path
import platform
import resource
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from integrity import sha, verify_sources


def write_new(path, value):
    with path.open("x", encoding="utf-8") as f:
        json.dump(value, f, indent=2, sort_keys=True, allow_nan=False)
        f.write("\n")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("hepta", type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--source-protocol", required=True, type=Path)
    p.add_argument("--protocol-sha256", required=True)
    args = p.parse_args()
    protocol = verify_sources(args.source_protocol, args.protocol_sha256)
    if "contract" in sys.modules:
        raise ValueError("contract module collision")
    import contract as c
    if protocol["integer_contract"] != c.HIA_CONSTANTS or protocol["support_sha256"] != c.SUPPORT_PINS:
        raise ValueError("source integer/support contract differs")
    hepta = args.hepta.resolve(strict=True)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=hepta, text=True).strip()
    if commit != c.COMPILER_COMMIT or commit != protocol["compiler_commit"]:
        raise ValueError("compiler commit differs")
    dirty = subprocess.check_output(
        ["git", "status", "--porcelain", "--untracked-files=all", "--",
         "hepta", "tools", "docs", "pyproject.toml"], cwd=hepta)
    if dirty:
        raise ValueError("compiler paths are modified or contain untracked files")
    args.out.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    emission_attempts = 0
    try:
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
        resource.setrlimit(resource.RLIMIT_AS, (1024**3, 1024**3))
        resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
        write_new(args.out/"BUILD_STARTED.json", {
            "schema": "wsp-ndu-q32-build-start-v1",
            "source_protocol_sha256": args.protocol_sha256,
            "compiler_commit": commit, "emission_attempts_before_start": 0,
            "cpu_affinity": sorted(os.sched_getaffinity(0)),
            "kernel_invocations_by_this_script": 0, "no_retry": True})
        support = HERE.with_name("wsp18_native_ldlt")
        if "author_support" in sys.modules:
            raise ValueError("author_support module collision")
        sys.path.insert(0, str(support))
        from author_support import compile_new, tools
        pseudo = (HERE/"q32_path.pseudo").read_text()
        previous = (HERE.with_name("wsp28_native_affine_margin")/"affine_margin.pseudo").read_text()
        get_signed = lambda source: next(n for n in ast.parse(source).body
                                         if isinstance(n, ast.FunctionDef) and n.name == "signed_less")
        if ast.dump(get_signed(pseudo), include_attributes=False) != ast.dump(get_signed(previous), include_attributes=False):
            raise ValueError("WSP28 signed comparison AST changed")
        author = tools(hepta)
        raw, names, proof = compile_new(
            author, (support/"upstream/finite_binary64.hepta").read_bytes(),
            {"load": "f1", "put": "f3"}, pseudo, c.HIA_CONSTANTS,
            "wsp_ndu_q32_path")
        original = author[3](raw).as_dict()
        document = copy.deepcopy(original)
        rename = {fn["name"]: "wspndu_q32_" + fn["name"] for fn in document["functions"]}
        for fn in document["functions"]:
            fn["name"] = rename[fn["name"]]
            for block in fn["blocks"]:
                for op in block["ops"]:
                    if op["op"] == "call":
                        op["attrs"]["function"] = rename[op["attrs"]["function"]]
        raw = author[4](document).encode()
        if author[3](raw).as_dict() != document:
            raise ValueError("generated assembly roundtrip differs")
        inverse = {new: old for old, new in rename.items()}
        restored = copy.deepcopy(document)
        for fn in restored["functions"]:
            fn["name"] = inverse[fn["name"]]
            for block in fn["blocks"]:
                for op in block["ops"]:
                    if op["op"] == "call":
                        op["attrs"]["function"] = inverse[op["attrs"]["function"]]
        if restored != original:
            raise ValueError("inverse namespace changes instructions")
        proof["pre_namespace_source"] = proof.pop("source")
        proof["namespace_mapping"] = rename
        proof["namespace_inverse_ast_exact"] = True
        proof["signed_comparison_ast_matches_WSP28"] = True
        proof["source"] = {"bytes": len(raw), "sha256": sha(raw)}
        entry = rename[names["entry"]]
        with (args.out/"q32_path.hepta").open("xb") as f:
            f.write(raw)

        if time.monotonic() - started > 120:
            raise TimeoutError("build cooperative result deadline before emission")
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import build_program_machine
        program = assemble_program(raw)
        write_new(args.out/"EMISSION_INTENT.json", {
            "emission_upper_bound_after_intent": 1,
            "kernel_invocations": 0, "shared_images_allowed": 1,
            "object_emissions_allowed": 0})
        emission_attempts = 1
        shared = build_program_machine(
            program, args.out/"q32_path.so", kind="shared",
            foreign_buffer_exports=((entry, c.FOREIGN_MAX_EXTENT),))
        image_raw = (args.out/"q32_path.so").read_bytes()
        if (not shared["claims"]["direct_machine_code"]
                or shared["claims"]["fallback_used"]
                or shared["artifact_sha256"] != sha(image_raw)
                or [list(x) for x in shared["foreign_buffer_exports"]] != [[entry, c.FOREIGN_MAX_EXTENT]]):
            raise ValueError("direct shared-image identity/ABI differs")
        elapsed = time.monotonic() - started
        if elapsed > 120:
            raise TimeoutError("build cooperative result deadline exceeded")
        record = {
            "schema": "wsp-ndu-q32-build-v1", "compiler_commit": commit,
            "source_protocol_sha256": args.protocol_sha256,
            "entry": entry, "source_sha256": sha(raw),
            "authoring_proof": proof, "build": shared,
            "integer_contract": c.HIA_CONSTANTS,
            "support_sha256": c.SUPPORT_PINS,
            "python": platform.python_version(),
            "cpu_affinity": sorted(os.sched_getaffinity(0)),
            "cpu_limit_seconds": 120, "address_space_limit_bytes": 1024**3,
            "cooperative_result_deadline_seconds": 120,
            "external_operator_timeout_is_separate": True,
            "build_wall_seconds": elapsed, "shared_emissions": emission_attempts,
            "object_emissions": 0, "kernel_invocations": 0,
            "model_calls": 0, "solver_calls": 0,
            "scope": "numeric Q32 clipped path recursion; outer layer owns objective, event identity, sequence, and policy evaluation"}
        write_new(args.out/"build.json", record)
        files = {}
        for name in ("q32_path.hepta", "q32_path.so", "build.json"):
            value = (args.out/name).read_bytes()
            files[name] = {"bytes": len(value), "sha256": sha(value)}
        binding = {
            "schema": "wsp-ndu-q32-build-binding-v1",
            "source_protocol_sha256": args.protocol_sha256,
            "compiler_commit": commit, "entry": entry,
            "native_image_sha256": sha(image_raw), "files": files,
            "qualification_started": False, "kernel_invocations": 0}
        write_new(args.out/"BUILD_BINDING.json", binding)
        print(json.dumps({"status": "BUILD_COMPLETE_NOT_QUALIFIED",
            "source_protocol_sha256": args.protocol_sha256,
            "build_binding_sha256": sha((args.out/"BUILD_BINDING.json").read_bytes()),
            "image_sha256": sha(image_raw), "entry": entry,
            "shared_emissions": emission_attempts, "kernel_invocations": 0},
            sort_keys=True))
    except BaseException as exc:
        failure = {"schema": "wsp-ndu-q32-build-failure-v1",
            "source_protocol_sha256": args.protocol_sha256,
            "error_type": type(exc).__name__, "error": str(exc)[:4096],
            "shared_emission_attempt_upper_bound": emission_attempts,
            "kernel_invocations": 0, "no_retry": True,
            "wall_seconds": time.monotonic() - started}
        try:
            write_new(args.out/"BUILD_FAILURE.json", failure)
        except BaseException:
            pass
        raise


if __name__ == "__main__":
    main()
