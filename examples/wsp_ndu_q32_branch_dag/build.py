"""One sealed direct HIA build, zero kernel or reference calls."""
import argparse
import ast
import copy
from datetime import datetime, timezone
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
from durable import new_directory, sha, write_bytes, write_json
from integrity import bound, verify_sources


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("hepta", type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--source-protocol", required=True, type=Path)
    p.add_argument("--protocol-sha256", required=True)
    args = p.parse_args()
    out = new_directory(args.out)
    started = time.monotonic()
    authoring_intents = build_intents = build_returned = 0
    try:
        write_json(out/"ATTEMPT.json", {
            "schema": "wsp-ndu-q32-branch-dag-build-attempt-v1",
            "started_utc": datetime.now(timezone.utc).isoformat(),
            "source_protocol_sha256": args.protocol_sha256,
            "build_api_call_intent_upper_bound": 0,
            "kernel_calls": 0, "reference_dp_calls": 0, "no_retry": True})
        protocol = verify_sources(args.source_protocol, args.protocol_sha256)
        if "contract" in sys.modules:
            raise ValueError("contract module collision")
        import contract as c
        if (protocol["integer_contract"] != c.HIA_CONSTANTS
                or protocol["support_sha256"] != c.SUPPORT_PINS
                or protocol["compiler_source_sha256"] != c.COMPILER_PINS
                or protocol["compiler_repository"] != c.COMPILER_REPOSITORY
                or protocol["compiler_commit"] != c.COMPILER_COMMIT
                or protocol["build_budget"] != c.BUILD_BUDGET
                or protocol["qualification_budget"] != c.QUALIFICATION_BUDGET):
            raise ValueError("frozen integer/dependency/budget contract differs")
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
        resource.setrlimit(resource.RLIMIT_AS, (c.BUILD_BUDGET["address_space_bytes"],)*2)
        resource.setrlimit(resource.RLIMIT_CPU, (c.BUILD_BUDGET["cpu_seconds"],)*2)

        def deadline():
            if time.monotonic() - started > c.BUILD_BUDGET["cooperative_acceptance_seconds"]:
                raise TimeoutError("build cooperative acceptance deadline exceeded")

        if args.hepta.is_symlink():
            raise ValueError("compiler root must not be a symlink")
        hepta = args.hepta.resolve(strict=True)
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=hepta, text=True).strip()
        if commit != c.COMPILER_COMMIT:
            raise ValueError("compiler commit differs")
        dirty = subprocess.check_output(
            ["git", "status", "--porcelain", "--untracked-files=all", "--",
             "hepta", "tools", "docs", "pyproject.toml"], cwd=hepta)
        if dirty:
            raise ValueError("compiler paths modified or contain untracked files")
        for path, expected in c.COMPILER_PINS.items():
            bound(hepta/path, expected, 262144)
        if "author_support" in sys.modules:
            raise ValueError("author_support module collision")
        support = HERE.with_name("wsp18_native_ldlt")
        sys.path.insert(0, str(support))
        from author_support import compile_new, tools
        pseudo = (HERE/"q32_branch_dag.pseudo").read_text(encoding="utf-8")
        previous = (HERE.with_name("wsp_ndu_q32_native")/"q32_path.pseudo").read_text(encoding="utf-8")
        nodes = {n.name: n for n in ast.parse(pseudo).body if isinstance(n, ast.FunctionDef)}
        old_nodes = {n.name: n for n in ast.parse(previous).body if isinstance(n, ast.FunctionDef)}
        retained = ["signed_less", "q32_product"]
        for name in retained:
            if ast.dump(nodes[name], include_attributes=False) != ast.dump(old_nodes[name], include_attributes=False):
                raise ValueError("retained Q32 function AST differs: " + name)
        deadline()
        authoring_intents = 1
        write_json(out/"AUTHORING_INTENT.json", {
            "authoring_attempt_upper_bound": 1, "build_api_call_intent_upper_bound": 0,
            "kernel_calls": 0, "reference_dp_calls": 0})
        author = tools(hepta)
        raw, names, proof = compile_new(
            author, (support/"upstream/finite_binary64.hepta").read_bytes(),
            {"load": "f1", "put": "f3"}, pseudo, c.HIA_CONSTANTS, "wsp_ndu_q32_branch_dag")
        original = author[3](raw).as_dict()
        document = copy.deepcopy(original)
        rename = {fn["name"]: "wspndu_q32dag_" + fn["name"] for fn in document["functions"]}
        for fn in document["functions"]:
            fn["name"] = rename[fn["name"]]
            for block in fn["blocks"]:
                for op in block["ops"]:
                    if op["op"] == "call":
                        op["attrs"]["function"] = rename[op["attrs"]["function"]]
        raw = author[4](document).encode("utf-8")
        if author[3](raw).as_dict() != document:
            raise ValueError("generated HIA roundtrip differs")
        inverse = {new: old for old, new in rename.items()}
        restored = copy.deepcopy(document)
        for fn in restored["functions"]:
            fn["name"] = inverse[fn["name"]]
            for block in fn["blocks"]:
                for op in block["ops"]:
                    if op["op"] == "call":
                        op["attrs"]["function"] = inverse[op["attrs"]["function"]]
        if restored != original:
            raise ValueError("namespace inverse changes instructions")
        proof["pre_namespace_source"] = proof.pop("source")
        proof["namespace_mapping"] = rename
        proof["namespace_inverse_ast_exact"] = True
        proof["retained_q32_function_asts_equal"] = retained
        proof["source"] = {"bytes": len(raw), "sha256": sha(raw)}
        entry = rename[names["entry"]]
        write_bytes(out/"q32_branch_dag.hepta", raw)
        deadline()
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import build_program_machine
        program = assemble_program(raw)
        build_intents = 1
        write_json(out/"BUILD_API_INTENT.json", {
            "build_api_call_intent_upper_bound": 1, "shared_artifacts_maximum": 1,
            "object_artifacts": 0, "kernel_calls": 0, "reference_dp_calls": 0,
            "compiler_internal_reverification_not_counted_as_additional_api_invocation": True})
        shared = build_program_machine(
            program, out/"q32_branch_dag.so", kind="shared",
            foreign_buffer_exports=((entry, c.FOREIGN_MAX_EXTENT),))
        build_returned = 1
        deadline()
        image_raw = (out/"q32_branch_dag.so").read_bytes()
        with (out/"q32_branch_dag.so").open("rb") as image_stream:
            os.fsync(image_stream.fileno())
        if (not shared["claims"]["direct_machine_code"] or shared["claims"]["fallback_used"]
                or shared["artifact_sha256"] != sha(image_raw)
                or [list(x) for x in shared["foreign_buffer_exports"]] != [[entry, c.FOREIGN_MAX_EXTENT]]):
            raise ValueError("direct shared image identity or ABI differs")
        record = {
            "schema": "wsp-ndu-q32-branch-dag-build-v1",
            "status": "BUILT_NOT_QUALIFIED",
            "source_protocol_sha256": args.protocol_sha256,
            "compiler_repository": c.COMPILER_REPOSITORY, "compiler_commit": commit,
            "compiler_source_sha256": c.COMPILER_PINS, "support_sha256": c.SUPPORT_PINS,
            "integer_contract": c.HIA_CONSTANTS, "entry": entry,
            "source_sha256": sha(raw), "authoring_proof": proof, "build": shared,
            "python": platform.python_version(), "platform": platform.platform(),
            "cpu_affinity": sorted(os.sched_getaffinity(0)), "budget": c.BUILD_BUDGET,
            "authoring_attempts": authoring_intents,
            "build_api_call_intents": build_intents, "build_api_calls_returned": build_returned,
            "shared_artifacts": 1, "object_artifacts": 0, "native_calls": 0,
            "reference_dp_calls": 0, "model_calls": 0, "solver_calls": 0,
            "checkpoint_reads": 0, "wall_seconds": time.monotonic()-started,
            "scope": "fixed stored substochastic Q32 DAG arithmetic; not real-law or model validation"}
        write_json(out/"BUILD.json", record)
        files = {}
        for name in ("q32_branch_dag.hepta", "q32_branch_dag.so", "BUILD.json"):
            value = (out/name).read_bytes()
            files[name] = {"bytes": len(value), "sha256": sha(value)}
        deadline()
        write_json(out/"BUILD_BINDING.json", {
            "schema": "wsp-ndu-q32-branch-dag-build-binding-v1",
            "source_protocol_sha256": args.protocol_sha256,
            "compiler_commit": commit, "entry": entry,
            "native_image_sha256": sha(image_raw), "files": files,
            "qualification_started": False, "native_calls": 0})
        print(json.dumps({
            "status": "BUILD_COMPLETE_NOT_QUALIFIED",
            "build_binding_sha256": sha((out/"BUILD_BINDING.json").read_bytes()),
            "native_image_sha256": sha(image_raw), "entry": entry,
            "build_api_calls_returned": build_returned, "kernel_calls": 0}, sort_keys=True))
    except BaseException as exc:
        failure = {
            "schema": "wsp-ndu-q32-branch-dag-build-failure-v1",
            "source_protocol_sha256": args.protocol_sha256,
            "error_type": type(exc).__name__, "error": str(exc)[:4096],
            "authoring_attempt_upper_bound": authoring_intents,
            "build_api_call_intent_upper_bound": build_intents,
            "build_api_calls_returned": build_returned,
            "native_calls": 0, "reference_dp_calls": 0,
            "model_calls": 0, "solver_calls": 0, "checkpoint_reads": 0,
            "wall_seconds": time.monotonic()-started, "no_retry": True}
        try:
            write_json(out/"FAILURE.json", failure)
        except BaseException:
            pass
        raise


if __name__ == "__main__":
    main()
