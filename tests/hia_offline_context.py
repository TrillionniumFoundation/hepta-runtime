"""Test a tool-only client against paired, predeclared size objectives.

The fixture was chosen after inspecting a local size measurement. This is
a decision-contract regression, not an estimate of generalization.
"""
from hia_agent_native_qualification import (
    Session, add_assembly_v2, campaign_binding, exhaustive_u8_workload,
)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def fold(block):
    """Infer one affine u8 expression from the readback. Reject unfamiliar shapes."""
    require(block["params"] == [{"name": "x", "type": "u8"}], "only single x:u8")
    values = {"x": (1, 0)}
    for op in block["ops"]:
        out, = op["out"]
        name = out["name"]
        require(out["type"] == "u8" and name not in values, "wrong output type or duplicate definition")
        if op["op"] == "const":
            n = op["attrs"]["value"]
            require(type(n) is int and 0 <= n < 256 and not op["args"], "invalid u8 literal")
            values[name] = (0, n)
        elif op["op"] == "int.add.wrap":
            a, b = (values[x] for x in op["args"])
            values[name] = ((a[0] + b[0]) % 256, (a[1] + b[1]) % 256)
        else:
            raise ValueError("outside the add-only client policy")
    require(block["term"]["op"] == "ret", "not a return")
    result, = block["term"]["values"]
    coefficient, offset = values[result]
    require(coefficient == 1, "outside the single-increment policy")
    return offset


def check_measurements(m, baseline, candidate, offset, threshold):
    require(m["metric"] == "artifact_bytes" and m["planned_cases"] == len(m["observations"]) == 256
            and m["planned_workload_complete"] is True and m["universal_equivalence_or_native_refinement_proved"] is False
            and m["baseline_artifact"] == baseline and m["candidate_artifact"] == candidate,
            "measurement subject or scope mismatch")
    for x, row in enumerate(m["observations"]):
        require((row["index"], row["function"], row["arguments"]) == (x, "transform", [x]),
                "workload sequence differs")
        for label in ("baseline_vm", "candidate_vm", "baseline_native", "candidate_native"):
            obs = row[label]
            require(obs["status"] == "returned" and obs["values"] == [(x + offset) % 256],
                    f"{label} differs at {x}")
    before, after = int(m["baseline_value"]), int(m["candidate_value"])
    require(before > after > 0, "fixture did not shrink the shared file")
    ratio = (before - after) / before
    return before, after, ratio >= threshold


def scenario(client, name, threshold, other=None):
    campaign = campaign_binding(name)
    slot = campaign["target_slot"]
    s = Session(client, prefix=campaign["request_prefix"])
    # Fixed workload author and independently reconstructed client simplification.
    workload = exhaustive_u8_workload(increment=197)
    s.freeze(workload)
    original = add_assembly_v2(redundant_additions=128).replace("left:u8 = const 6", "left:u8 = const 196")
    require("left:u8 = const 196" in original, "unexpected fixture")
    baseline = s.import_program(original, format="hia-asm.v2")
    objective = {"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
                 "required_claims": ["core_admission", "behavior_equivalence", "encoding_check"],
                 "allow_unchanged": False, "min_improvement_ratio": threshold}
    context = s.freeze(workload, baseline=baseline, objective=objective)
    manifest = s.read_json(context["manifest"])
    pinned = s.read_json(manifest["objective"])
    require(pinned == objective and manifest["baseline_program"] == baseline, "changed frozen objective")
    view = client.result("hia_inspect", s.arguments(
        mutable=False, program=baseline, view="block", selector={"function": "transform", "block": "entry"}))
    require(view["program"] == baseline, "unbound block")
    block = s.read_json(view["view_artifact"])
    offset = fold(block)
    require(offset == 197, "incorrect inferred increment")
    source = add_assembly_v2(optimized=True).replace("increment:u8 = const 7", f"increment:u8 = const {offset}")
    candidate = s.import_program(source, format="hia-asm.v2")
    bproof = s.verify(baseline)
    cproof = s.verify(candidate, base=baseline, claims=["core_admission", "behavior_equivalence"])
    require(cproof["checks"] and all(c["status"] == "proved" for c in cproof["checks"]),
            "unproved simplification")
    b = s.emit(baseline, receipts=[bproof["verification_receipt"]])
    c = s.emit(candidate, receipts=[cproof["verification_receipt"]])
    encoded = s.encoding(candidate, c)
    receipts = [cproof["verification_receipt"], encoded["verification_receipt"]]
    evaluation = s.evaluate(b, c, receipts=receipts)
    require(evaluation["report_complete"] and evaluation["planned_workload_complete"]
            and evaluation["termination_confirmed"] and not evaluation["adopted"], "partial evaluation")
    m = s.read_json(evaluation["measurements"])
    before, after, adopt = check_measurements(
        m, b["native_artifact"], c["native_artifact"], offset, pinned["min_improvement_ratio"])
    require(evaluation["outcome"] == m["outcome"] == ("improved" if adopt else "unchanged"),
            "client calculation differs from worker outcome")
    zero = {"generation": "0", "epoch": "0"}
    proposal = dict(candidate_artifact=c["native_artifact"],
                    evaluation_receipt=evaluation["evaluation_receipt"], verification_receipts=receipts)
    evidence = dict(context_sha256=s.context["sha256"], threshold=threshold, inferred_increment=offset,
                    input_ops=len(block["ops"]), measured_cases=256, baseline_bytes=before, candidate_bytes=after,
                    baseline_sha256=b["native_artifact"]["sha256"], candidate_sha256=c["native_artifact"]["sha256"],
                    decision="adopt" if adopt else "no_update", outcome=evaluation["outcome"],
                    measurement_sha256=evaluation["measurements"]["sha256"])

    def args(fields):
        return s.arguments(target_slot=slot, expected_current=zero, **fields)

    def slot_status():
        return client.result("hia_slot_status", s.arguments(context=False, target_slot=slot))

    def refusal(fields, expected):
        response = client.call("hia_adopt", args(fields), expected_status="rejected")
        require(response["error"]["code"] == expected, "wrong adoption refusal")
        return expected

    if other is not None:
        evidence["other_context_refusal"] = refusal(other, "E_HIA_RECEIPT_BINDING")
    if adopt:
        ok = client.result("hia_adopt", args(proposal))
        active = slot_status()
        require(ok["current"] == active["current"] == {"generation": "1", "epoch": "1"}
                and active["active_artifact"] == c["native_artifact"], "candidate not active")
        rolled = client.result("hia_rollback", s.arguments(
            target_slot=slot, expected_current=active["current"], retained_generation="0",
            reason="restore synthetic baseline after context control"))
        current = slot_status()
        require(rolled["current"] == current["current"] == {"generation": "0", "epoch": "2"}
                and current["active_artifact"] == b["native_artifact"], "rollback mismatch")
    else:
        # A negative control explicitly requests adoption against the client decision.
        evidence["forced_adoption_refusal"] = refusal(proposal, "E_HIA_EVALUATION_REQUIRED")
        current = slot_status()
        require(not current["present"] and current["active_artifact"] is None
                and current["current"] == zero, "a refused trial changed its slot")
    evidence["after"] = current["current"]
    return evidence, proposal


def trial(client):
    # These objectives straddle the 22.99% shared-file size change observed
    # on the pinned Linux setup. Recheck the data instead of assuming it.
    accepted, proposal = scenario(client, "accept-size-win", 0.20)
    retained, _ = scenario(client, "require-larger-win", 0.25, proposal)
    require((accepted["decision"], retained["decision"]) == ("adopt", "no_update")
            and accepted["context_sha256"] != retained["context_sha256"], "wrong paired decision")
    for key in ("baseline_bytes", "candidate_bytes", "inferred_increment", "input_ops",
                "baseline_sha256", "candidate_sha256"):
        require(accepted[key] == retained[key], "different subjects for paired decision: " + key)
    return {"client": "deterministic tool-only u8 affine fold", "llm_exercised": False,
            "metric": "shared artifact bytes", "latency_claim": False,
            "calls": len(client.records), "adopt": accepted, "no_update": retained}
