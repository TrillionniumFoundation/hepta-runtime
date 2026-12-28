# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise HIA scalar proofs with the local Rust provider."""
from hashlib import sha256
import json
from pathlib import Path

from hia_agent_native_qualification import Session


OBS = "experiments/hia_pair_select8/live_mcp/observation.json"
OBS_SHA = "a699ce483354d7fea56411c695cfb5572104076a51fd5cf6e385adcc0389b02b"
CLAIMS = ["core_admission", "behavior_equivalence", "encoding_check"]


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def checks(report, expected):
    rows = report["checks"]
    actual = {r["claim"]: r["status"] for r in rows}
    require(len(rows) == len(expected) and actual == expected,
            f"unexpected verification results {actual!r}, expected {expected!r}")
    require(all(r["global_safety_proved"] is False and r["execution_authority_granted"] is False
                for r in rows), "a proof exceeded its authority")


def read_behavior(session, report, base, candidate):
    row, = (r for r in report["checks"] if r["claim"] == "behavior_equivalence")
    evidence = session.read_json(row["evidence_artifact"])
    require(evidence["base_sha256"] == base["sha256"] and evidence["candidate_sha256"] == candidate["sha256"],
            "behavior evidence refers to another pair")
    return evidence


def trial(client, profile):
    data = (Path(profile["working_directory"]) / OBS).read_bytes()
    require(sha256(data).hexdigest() == OBS_SHA, "the recorded HIA assembly workload changed")
    recorded = json.loads(data)
    cases = recorded["workload"]["cases"]
    original, revised = (recorded["programs"][k] for k in ("source", "alternative"))
    s = Session(client, prefix="offline-scalar/returns")
    require(s.manifest["installation"] == {k: profile[k] for k in
            ("worker_sha256", "backend_sha256", "catalog_sha256")}, "discovery identity")
    s.freeze(recorded["workload"])
    a = s.import_program(original["assembly"], format="hia-asm.v1")
    objective = dict(recorded["objective"], required_claims=CLAIMS)
    context = s.freeze(recorded["workload"], baseline=a, objective=objective)
    manifest = s.read_json(context["manifest"])
    require(manifest["baseline_program"] == a and s.read_json(manifest["objective"]) == objective,
            "the frozen proof requirements differ")
    b = s.import_program(revised["assembly"], format="hia-asm.v1")
    require((a["sha256"], b["sha256"]) == (original["core"], revised["core"]), "different Core subjects")
    wrong = s.import_program(revised["assembly"].replace("ret(x)", "ret(y)"), format="hia-asm.v1")
    bad = s.verify(wrong, base=a, claims=CLAIMS[:2])
    checks(bad, {"core_admission": "proved", "behavior_equivalence": "refuted"})
    bad_proof = read_behavior(s, bad, a, wrong)
    require(bad_proof["obligations"][-1]["result"] == "sat", "missing negative query")
    pa, pb = s.verify(a), s.verify(b)
    for admission in (pa, pb):
        checks(admission, {"core_admission": "proved"})
    proof = s.verify(b, base=a, claims=CLAIMS[:2])
    checks(proof, dict.fromkeys(CLAIMS[:2], "proved"))
    evidence = read_behavior(s, proof, a, b)
    item, = evidence["obligations"]
    require(evidence["solver"]["version"] == "4.15.4" and evidence["status"] == "verified"
            and item["result"] == "unsat" and item["observed"] == ["result"]
            and item["candidate_observed"] == ["x"]
            and item["smt2_sha256"] == sha256(item["smt2"].encode()).hexdigest(), "return obligation")
    left = s.emit(a, receipts=[pa["verification_receipt"]])
    right = s.emit(b, receipts=[proof["verification_receipt"]])
    encoding = s.encoding(b, right)
    checks(encoding, {"encoding_check": "proved"})
    missing = client.call("hia_evaluate", s.arguments(
        baseline_artifact=left["native_artifact"], candidate_artifact=right["native_artifact"],
        build_receipt=right["build_receipt"], verification_receipts=[
            pb["verification_receipt"], encoding["verification_receipt"]]), expected_status="rejected")
    require(missing["error"]["code"] == "E_HIA_CLAIM_REQUIRED"
            and "behavior_equivalence" in missing["error"]["message"], "wrong missing-proof refusal")
    evaluation = s.evaluate(left, right, receipts=[proof["verification_receipt"], encoding["verification_receipt"]])
    require(all(evaluation[k] is True for k in ("report_complete", "planned_workload_complete",
            "termination_confirmed")) and evaluation["adopted"] is False, "incomplete evaluation")
    m = s.read_json(evaluation["measurements"])
    require(len(m["observations"]) == len(cases) == m["planned_cases"] == 8
            and m["metric"] == "artifact_bytes" and m["baseline_artifact"] == left["native_artifact"]
            and m["candidate_artifact"] == right["native_artifact"]
            and m["universal_equivalence_or_native_refinement_proved"] is False, "wrong evaluation subjects")
    for i, (row, case) in enumerate(zip(m["observations"], cases, strict=True)):
        require((row["index"], row["function"], row["arguments"]) == (i, case["function"], case["arguments"]),
                "workload case differs")
        for path in ("baseline_vm", "candidate_vm", "baseline_native", "candidate_native"):
            require(row[path]["status"] == "returned" and row[path]["values"] == [case["arguments"][0]], path)
    before, after = int(m["baseline_value"]), int(m["candidate_value"])
    require(before == after > 0 and evaluation["outcome"] == m["outcome"] == "unchanged",
            "this size fixture no longer has an unchanged decision")
    return dict(calls=len(client.records), observation_sha256=OBS_SHA, base=a["sha256"], candidate=b["sha256"],
                checker=evidence["checker_sha256"], solver=evidence["solver"]["version"],
                verified_return="x", refuted_return="y", missing=missing["error"]["code"],
                return_obligation={k: v for k, v in item.items() if k != "smt2"}, cases=len(cases),
                checked_results=4 * len(cases), outcome=evaluation["outcome"], baseline_bytes=before,
                candidate_bytes=after, adopted=False, independent_machine_refinement=False)


PAIR = """hia-asm.v1 hepta.hia.program.v9 mixed
exports(one,pair)
fn one(x:u8) -> (u8) effects() entry(start)
block start(x:u8)
  ret(x)
end
fn pair(x:u8,y:u8) -> (u8,u8) effects() entry(start)
block start(x:u8,y:u8)
  ret(x,y)
end
"""

CALL = """hia-asm.v1 hepta.hia.program.v9 knowncall
exports(calculate)
fn calculate(x:u32,y:u32) -> (u32) effects() entry(start)
block start(x:u32,y:u32)
  called:u32 = call(x,y) {"function":"inner"}
  ret(called)
end
fn inner(x:u32,y:u32) -> (u32) effects() entry(start)
block start(x:u32,y:u32)
  ret(x)
end
"""

FINITE = PAIR.replace("x:u8,y:u8", "x:bool,y:bool").replace("(u8,u8)", "(bool,bool)")
BOOL_ALIAS = """inv:bool = bool.not(x)
  same:bool = bool.not(inv)
  ret(same,y)"""


def coverage(client):
    """Check complete finite domains, real differences and abstract call results."""
    s = Session(client, prefix="offline-scalar/coverage")
    results = {}
    for version in (8, 9):
        for subject, text, source, target, fn, args, expected in (
            ("multi", PAIR, "ret(x,y)", "ret(y,x)", "one", [0], "refuted"),
            ("call", CALL, "ret(called)", "ret(x)", "calculate", [1, 2], "unknown"),
            ("finite", FINITE, "ret(x,y)", BOOL_ALIAS, "one", [0], "proved"),
        ):
            if version == 8:
                lines = text.splitlines(keepends=True)
                text = lines[0].replace("program.v9", "program.v8") + "".join(lines[2:])
            s.freeze({"schema": "hepta.hia.agent.workload.v1", "cases": [{"function": fn, "arguments": args}],
                      "warmup_iterations": 0, "repetitions": 1})
            a = s.import_program(text, format="hia-asm.v1")
            b = s.import_program(text.replace(source, target), format="hia-asm.v1")
            require(a["sha256"] != b["sha256"], "control did not change the Core")
            p = s.verify(b, base=a, claims=["behavior_equivalence"])
            checks(p, {"behavior_equivalence": expected})
            evidence = read_behavior(s, p, a, b)
            record = dict(status=expected, method=p["checks"][0]["checker"]["method"],
                          base=a["sha256"], candidate=b["sha256"])
            if subject == "finite":
                require(record["method"] == "finite_domain" and evidence["entry_cases"] == {"one": 256, "pair": 4}
                        and evidence["required"] == evidence["checked"] == 260 and evidence["complete"] is True,
                        "incomplete finite enumeration")
                record["entry_cases"] = evidence["entry_cases"]
            else:
                require(record["method"] == "compositional_scalar_effect"
                        and evidence["obligations"][-1]["result"] == "sat", "missing local distinction")
                record["query"] = evidence["obligations"][-1]["smt2_sha256"]
                if subject == "multi":
                    replay = evidence["vm_counterexample"]
                    x, y = replay["case"]["arguments"]
                    require(replay["case"]["function"] == "pair" and x != y
                            and replay["before"]["status"] == replay["after"]["status"] == "returned"
                            and replay["before"]["values"] == [x, y] and replay["after"]["values"] == [y, x],
                            "the public VM witness did not show a pair swap")
                    record["vm_counterexample"] = replay
                else:
                    require("vm_counterexample" not in evidence, "a shared call result became an input")
            results[f"v{version}_{subject}"] = record
    return dict(calls=len(client.records), results=results)
