# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bridge two HIA Worker snapshots to the explicit, separate pair8 reference CLI."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from hia_agent_native_qualification import Session
from hia_offline_scalar_returns import checks, read_behavior, require


SOURCE = "benchmarks/hia_checked_plan/minimum.hepta"
SOURCE_SHA = "755a2602898569c2a483a1e1832434520118285b6afe16e99a9faeb9a8ee903b"
TEXT = bytes.fromhex("89f039f70f42c7c3")
OBLIGATIONS = (
    ("caller_contract_nonvacuous", "sat"),
    ("machine_memory_access_bounds", "unsat"),
    ("sysv_stack_alignment_and_preservation", "unsat"),
    ("all_inputs_reach_a_terminal_model_outcome", "unsat"),
    ("core_to_final_image_return_abort_and_caller_bytes", "unsat"),
)


def digest(data):
    return sha256(data).hexdigest()


def fingerprint(value):
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())


def worker_snapshots(client, profile, checkout):
    source = (checkout / SOURCE).read_bytes()
    require(digest(source) == SOURCE_SHA, "unexpected v9 minimum fixture")
    candidate = source.decode()
    original = candidate.replace("compare.lt(x,y)", "compare.gt(y,x)")
    session = Session(client, prefix="offline-pair8")
    require(session.manifest["installation"] == {k: profile[k] for k in
            ("worker_sha256", "backend_sha256", "catalog_sha256")}, "discovery identity")
    session.freeze({"schema": "hepta.hia.agent.workload.v1", "warmup_iterations": 0,
                    "repetitions": 1, "cases": [{"function": "calculate", "arguments": [1, 2]}]})
    a = session.import_program(original, format="hia-asm.v2")
    b = session.import_program(candidate, format="hia-asm.v2")
    claims = ["core_admission", "behavior_equivalence"]
    proof = session.verify(b, base=a, claims=claims)
    checks(proof, dict.fromkeys(claims, "proved"))
    evidence = read_behavior(session, proof, a, b)
    # Read the issued Core references directly, never round-trip through an AST.
    before, after = session.read(a), session.read(b)
    require(before != after and (digest(before), digest(after)) == (a["sha256"], b["sha256"]),
            "candidate bytes differ from the issued Core references")
    require(evidence["status"] == "verified" and evidence["solver"]["version"] == "4.15.4"
            and evidence["claims"]["backend_refinement_proved"] is False, "unexpected Worker proof")
    require(not any(row["tool"] in ("hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback")
                    for row in client.records), "the Worker must not publish the local image")
    return before, after, evidence


def invoke(checkout, work, command, base, candidate, *args, error=None):
    # Recheck has a separate process and an empty executable search path.
    env = {"HOME": str(work), "TMPDIR": str(work), "LC_ALL": "C.UTF-8",
           "PATH": "/usr/bin:/bin" if command == "build-pair8" else str(work / "empty")}
    result = subprocess.run([sys.executable, "-B", "-E", "-s", "-m", "tools.hia_core_reference",
                             command, base, "--candidate", candidate, "--route", "standalone-hia", *args],
                            cwd=checkout, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=90)
    require(result.returncode == (2 if error else 0) and not result.stderr,
            f"{command} unexpected exit {result.returncode}, {result.stderr[:256]!r}, {result.stdout[:256]!r}")
    out = json.loads(result.stdout)
    if error:
        row, = out["diagnostics"]
        require(out["ok"] is False and out["status"] == "error" and row["code"] == "E_DRIVER"
                and row["message"].startswith(error), "different refusal reason")
        return row["message"]
    return out


def validate(report, hashes, evidence):
    binding, checked = report["binding"], report["verification"]
    machine = report["machine_validation"]
    require(fingerprint(binding) == report["binding_sha256"]
            and fingerprint(machine) == binding["machine_validation_sha256"]
            and binding["verification_sha256"] == checked["verification_sha256"]
            == fingerprint({k: v for k, v in checked.items() if k != "verification_sha256"}),
            "invalid local report digests")
    require(checked["status"] == "verified" and checked["profile"] == evidence["profile"]
            and checked["checker_sha256"] == evidence["checker_sha256"]
            and checked["obligations"] == evidence["obligations"]
            and checked["solver"] == evidence["solver"], "local and Worker Core proofs differ")
    for name in ("base", "candidate"):
        key = name + "_sha256"
        require(checked[key] == evidence[key] == hashes[name] == binding[name + "_core_sha256"]
                == binding[name + "_input_sha256"], "Core binding changed")
    require(binding["instruction_profile"] == "u32-pair-select8.v1" and binding["request"] == [2, 0]
            and binding["target"] == "x86_64-unknown-linux-gnu" and binding["text_sha256"] == digest(TEXT)
            and binding["object_sha256"] == hashes["object"] and binding["artifact_sha256"] == hashes["image"],
            "wrong selector, layout or ELF inputs")
    require(machine["subject"] == dict(core_sha256=hashes["candidate"], input_sha256=hashes["candidate"],
                object_sha256=hashes["object"], final_image_sha256=hashes["image"], entry_symbol="calculate",
                foreign_buffer_exports=[], artifact_layout="hia.safe-core.u32-pair-select8.elf.x86_64.v1")
            and machine["ok"] is True and machine["complete"] is True and machine["status"] == "smt_validated"
            and machine["validation_mode"] == "independent_supplied_bytes"
            and machine["checker"]["producer_reemission_used"] is False
            and machine["model_counts"]["decoded_instructions"] == 4
            and machine["image_binding"]["linked_text_sha256"] == digest(TEXT)
            and [(r["name"], r["expected"], r["result"]) for r in machine["obligations"]]
            == [(name, answer, answer) for name, answer in OBLIGATIONS], "wrong machine proof")
    require(report["claims"]["deployment_authority"] is False
            and report["claims"]["loaded_bytes_bound"] is False, "excess claim")
    return [(r["name"], r["query_sha256"]) for r in machine["obligations"]]


def replay_queries(directory, queries):
    import z3
    require(z3.get_version_string() == "4.15.4", "unexpected solver version")
    results = []
    for index, ((name, expected), (_, sha)) in enumerate(zip(OBLIGATIONS, queries, strict=True)):
        raw = (directory / f"{index:02}-{name}.smt2").read_bytes()
        require(digest(raw) == sha, "machine query bytes changed")
        solver = z3.Solver()
        solver.set(timeout=5000)
        solver.from_string(raw.decode())
        answer = str(solver.check())
        require(answer == expected, f"unexpected {name} result {answer}")
        results.append(dict(name=name, query_sha256=sha, result=answer))
    return results


def mutations(checkout, work, before, after, obj, image):
    def altered(path, old, new, prefix):
        data = path.read_bytes()
        require(data.count(old) == 1 and old != new, "wrong mutation site")
        target = work / (prefix + path.name)
        target.write_bytes(data.replace(old, new))
        return target

    # cmovb -> cmovae changes min to max. cmovbe is equivalent for equal inputs,
    # yet differs from the requested literal. Never load any of these images.
    wrong = TEXT[:5] + b"\x43" + TEXT[6:]
    equivalent = TEXT[:5] + b"\x46" + TEXT[6:]
    wrong_obj = altered(obj, TEXT, wrong, "wrong-")
    wrong_image = altered(image, TEXT, wrong, "wrong-")
    eq_obj = altered(obj, TEXT, equivalent, "equivalent-")
    eq_image = altered(image, TEXT, equivalent, "equivalent-")
    bad_base = altered(before, b'"compare.gt"', b'"compare.lt"', "wrong-")
    eq_candidate = altered(after, b'"compare.lt"', b'"compare.le"', "equivalent-")
    mismatch = "E_HIA_OPT_DIRECT_PROOF: E_HIA_SAFE_CORE_ELF: leaf object and final text must match"
    binding = "E_HIA_OPT_DIRECT_BINDING: compact pair differs from the requested literal"
    refuted = "E_HIA_OPT_NOT_VERIFIED: rejected: a scalar/effect/trap counterexample exists"
    sat = "E_HIA_OPT_DIRECT_PROOF: E_HIA_SAFE_CORE: core_to_final_image_return_abort_and_caller_bytes: sat"
    refusals = {}
    for name, a, b, o, i, why in (
        ("object_only", before, after, wrong_obj, image, mismatch),
        ("image_only", before, after, obj, wrong_image, mismatch),
        ("object_and_image", before, after, wrong_obj, wrong_image, sat),
        ("equivalent_instruction", before, after, eq_obj, eq_image, binding),
        ("different_base", bad_base, after, obj, image, refuted),
        ("equivalent_candidate", before, eq_candidate, obj, image, binding),
    ):
        refusals[name] = invoke(checkout, work, "recheck-pair8", a, b, "--object", o, "--image", i,
                                error=why)
    return refusals


def trial(client, profile):
    checkout = Path(profile["working_directory"])
    original, candidate, evidence = worker_snapshots(client, profile, checkout)
    with tempfile.TemporaryDirectory(prefix="hia-offline-pair8-") as private:
        work = Path(private)
        (work / "empty").mkdir()
        before, after, obj, image = (work / n for n in ("base.hepta", "candidate.hepta", "pair.o", "pair.so"))
        before.write_bytes(original)
        after.write_bytes(candidate)
        build = invoke(checkout, work, "build-pair8", before, after, "-o", image)
        native, claims = build["native"], build["claims"]
        obj.write_bytes(bytes.fromhex(native["object_bytes_hex"]))
        hashes = dict(base=digest(original), candidate=digest(candidate),
                      object=digest(obj.read_bytes()), image=digest(image.read_bytes()))
        require(build["status"] == "verified_core_direct_native_bound"
                and native["encoder"] == "bounded-hia-core-vm" and native["object_writer"] == "hosted"
                and native["object_sha256"] == hashes["object"] and native["artifact_sha256"] == hashes["image"]
                and native["toolchain"]["sha256"] == build["binding"]["linker_sha256"]
                == digest(Path("/usr/bin/ld").read_bytes()) and native["text_bytes"] == len(TEXT)
                and claims["direct_machine_code"] is True and claims["final_artifact_bound"] is True
                and claims["independent_final_image_refinement_checked"] is True
                and all(claims[k] is False for k in ("assembler_used", "llvm_codegen_used", "fallback_used",
                        "performance_qualified", "whole_language_soundness_proved", "native_execution_qualified")),
                "unexpected pair8 producer")
        queries = validate(build, hashes, evidence)
        # Supply only raw inputs to a new process, with no producer receipt.
        directory = work / "queries"
        replay = invoke(checkout, work, "recheck-pair8", before, after, "--object", obj, "--image", image,
                        "--query-directory", directory)
        require(replay["status"] == "verified" and replay["claims"]["artifact_executed"] is False
                and replay["claims"]["producer_reemission_used"] is False
                and replay["claims"]["fresh_core_equivalence_checked"] is True
                and replay["claims"]["fresh_final_image_checked"] is True, "unexpected pair8 recheck")
        require(validate(replay, hashes, evidence) == queries, "machine obligations changed on recheck")
        results = replay_queries(directory, queries)
        refusals = mutations(checkout, work, before, after, obj, image)
        for name, path in (("base", before), ("candidate", after), ("object", obj), ("image", image)):
            require(digest(path.read_bytes()) == hashes[name], f"{name} input changed")
    return dict(calls=len(client.records), source_sha256=SOURCE_SHA, sha256=hashes,
                worker=dict(core_equivalence=evidence["status"], checker_sha256=evidence["checker_sha256"],
                            solver=evidence["solver"]["version"], pair8_emitted=False),
                local_cli=dict(build=build["status"], encoder=native["encoder"], object_writer=native["object_writer"],
                               linker_sha256=native["toolchain"]["sha256"], target=native["target"],
                               text_hex=TEXT.hex(), recheck=replay["status"], recheck_claims=replay["claims"],
                               fresh_solver_results=results, refused=refusals))
