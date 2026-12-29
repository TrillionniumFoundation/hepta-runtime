# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""A private cost experiment. This script never authorizes a public change.

Use -IB, the same inputs as check_hia_native_sdk_loop.py and a new
temporary root. Use --replay REPORT.json to recheck the decision arithmetic
offline. The projection concerns the median paired ctypes call savings
under this particular input mix. Forecast demand is hypothetical.
"""
from collections import Counter
from hashlib import sha256
import json
from math import comb
import os
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns


SCHEMA = "hepta.audit.native_sdk_decision.v1"
HISTORY = 19
BLOCKS = 12
RANK = 3
DEMAND = 1_000_000_000
INPUTS = (0, 1, 2, 127, 128, 248, 249, 255)
WARMUP = 16
REPETITIONS = 128
CALLS = REPETITIONS * len(INPUTS)
RESERVE_FACTOR = 2


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def positive(value):
    return type(value) is int and value > 0


def verdict(history, blocks, elapsed_ns, demand, known_costs):
    """Use exact integer arithmetic for the sign interval and gate."""
    def keep(reason):
        return {"signal": "keep_baseline", "reason": reason}

    if known_costs is not True or not positive(elapsed_ns):
        return keep("cost_unknown")
    if not positive(demand) or demand >= 1 << 64:
        return keep("demand_unknown_or_zero")
    if (len(history) != HISTORY or
            any(not positive(row.get(key)) for row in history for key in ("adopt_ns", "rollback_ns"))):
        return keep("history_incomplete")
    if len(blocks) != BLOCKS:
        return keep("timing_incomplete")
    forward, reverse, paired = [], [], []
    for index, block in enumerate(blocks):
        if (block.get("order") != ("ABBA" if index % 2 == 0 else "BAAB")
                or any(not positive(block.get(k)) for k in
                       ("ab_a_ns", "ab_b_ns", "ba_a_ns", "ba_b_ns"))):
            return keep("timing_incomplete")
        forward.append(block["ab_a_ns"] - block["ab_b_ns"])
        reverse.append(block["ba_a_ns"] - block["ba_b_ns"])
        paired.append(forward[-1] + reverse[-1])
    sorted_values = sorted(paired)
    lo, hi = sorted_values[RANK-1], sorted_values[-RANK]
    denominator = 2 * CALLS
    # Two-sided, distribution-free sign interval for a common median
    # assuming independent, identically distributed continuous blocks.
    # Ties can make coverage conservative. Serial dependence can invalidate it.
    tail_count = sum(comb(BLOCKS, i) for i in range(RANK))
    coverage_numerator = (1 << BLOCKS) - 2 * tail_count
    adopt_max = max(row["adopt_ns"] for row in history)
    rollback_max = max(row["rollback_ns"] for row in history)
    reserve = RESERVE_FACTOR * (adopt_max + rollback_max)
    charge = elapsed_ns + reserve
    result = {
        "demand": demand, "adopt_historical_max_ns": adopt_max,
        "rollback_historical_max_ns": rollback_max, "reserve_factor": RESERVE_FACTOR,
        "future_adopt_and_rollback_reserve_ns": reserve, "total_charge_ns": charge,
        "block_savings_ns": paired, "calls_per_pair": denominator,
        "nominal_median_interval_coverage": coverage_numerator / (1 << BLOCKS),
        "median_savings_per_call_interval_ns": [lo / denominator, hi / denominator],
        "projected_median_scenario_net_ns": [
            lo * demand // denominator - charge, -(-hi * demand // denominator) - charge],
        "first_strictly_positive_demand": (charge * denominator // lo + 1 if lo > 0 else None),
    }
    if lo <= 0:
        result.update(keep("nonpositive_interval_floor"))
    elif min(sorted(forward)[BLOCKS//2-1], sorted(reverse)[BLOCKS//2-1]) <= 0:
        result.update(keep("order_disagreement"))
    elif lo * demand <= charge * denominator:
        result.update(keep("cost_not_recovered"))
    else:
        result.update(signal="consider_rewrite", reason="positive_conditional_projection")
    return result


def controls():
    # Arithmetic-only fixtures. Never counted as timing observations.
    history = [{"adopt_ns": 30, "rollback_ns": 20}] * HISTORY
    rows = [{"order": "ABBA" if i % 2 == 0 else "BAAB",
             "ab_a_ns": 2 * CALLS, "ab_b_ns": CALLS,
             "ba_a_ns": 2 * CALLS, "ba_b_ns": CALLS} for i in range(BLOCKS)]
    def decision(values=rows, prior=history, demand=1001, known=True):
        return verdict(prior, values, 900, demand, known)
    need(decision()["signal"] == "consider_rewrite"
         and decision()["first_strictly_positive_demand"] == 1001, "positive control")
    need(decision(demand=1000)["reason"] == "cost_not_recovered", "exact break-even")
    need(decision(demand=None)["reason"] == "demand_unknown_or_zero", "missing demand")
    need(decision(known=False)["reason"] == "cost_unknown", "missing costs")
    need(decision(prior=history[:-1])["reason"] == "history_incomplete", "missing history")
    need(decision(values=rows[:-1])["reason"] == "timing_incomplete", "partial timing")
    need(decision(values=[dict(r, ba_b_ns=2*CALLS) for r in rows], demand=5000)["reason"]
         == "order_disagreement", "order control")
    need(decision(values=[dict(r, ab_b_ns=3*CALLS) for r in rows])["reason"]
         == "nonpositive_interval_floor", "flat timing")
    return 8


def derive(data):
    need(data["schema"] == SCHEMA and data["strict_refusal"] == "E_HIA_COST_INCOMPLETE"
         and data["restored_baseline"] is True and data["forecast_calls"] == DEMAND
         and data["inputs"] == list(INPUTS) and data["repetitions"] == REPETITIONS
         and data["warmup"] == WARMUP, "inconsistent experiment")
    history, blocks = data["history"], data["blocks"]
    measured = data["wall_through_cleanup_ns"]
    need(positive(measured) and measured >
         sum(r["adopt_ns"] + r["rollback_ns"] for r in history)
         + sum(sum(v for k, v in b.items() if k.endswith("_ns")) for b in blocks),
         "invalid nested timings")
    known = data["trial_model_calls"] == 0 and data["trial_cost_scope_complete"] is True
    return {"forecast": verdict(history, blocks, measured, DEMAND, known),
            "one_call": verdict(history, blocks, measured, 1, known),
            "no_forecast": verdict(history, blocks, measured, None, known),
            "unknown_cost": verdict(history, blocks, measured, DEMAND, False),
            "arithmetic_controls": controls(), "public_decision": "keep_baseline"}


def experiment(sdk, names, images, service):
    from tools.hia_agent_native_qualification import (
        Session, ToolClient, add_assembly_v2, exhaustive_u8_workload,
    )
    bridge = sdk["Local"](names, images, service.call)
    client = ToolClient(bridge.invoke)
    before = monotonic_ns()
    session = Session(client, prefix="decision")
    discovery = monotonic_ns() - before
    original = add_assembly_v2(redundant_additions=128)
    revised = add_assembly_v2(optimized=True)
    external = {"model_tokens": 0, "model_wall_ns": "0", "discovery_wall_ns": str(discovery)}
    workload = exhaustive_u8_workload()
    workload.update(cases=[workload["cases"][i] for i in INPUTS],
                    warmup_iterations=WARMUP, repetitions=REPETITIONS)

    def prepare(strict):
        policy = session.artifact({"schema": "hepta.hia.agent.cost-policy.v1",
            "external_costs": external, "external_costs_complete": True,
            "expected_invocations": str(DEMAND)})
        objective = {"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
            "required_claims": ["core_admission", "behavior_equivalence", "encoding_check"],
            "allow_unchanged": False, "min_improvement_ratio": 0.0, "require_net_benefit": strict}
        # An open baseline permits both orders in the same frozen context.
        # Every evaluation still requires a proof against that exact baseline.
        session.freeze(workload, baseline=None, objective=objective, budget={"cost_policy": policy})
        programs = [session.import_program(source, format="hia-asm.v2") for source in (original, revised)]
        builds, receipts = [], []
        for i, candidate in enumerate(programs):
            verified = session.verify(candidate, base=programs[1-i],
                claims=["core_admission", "behavior_equivalence"])
            checks = {r["claim"]: r for r in verified["checks"]}
            need(all(checks[k]["status"] == "proved" for k in ("core_admission", "behavior_equivalence")),
                 "missing semantic proof")
            proof = session.read_json(checks["behavior_equivalence"]["evidence_artifact"])
            need(proof["checked"] == 256 and proof["complete"], "incomplete semantic domain")
            semantic = verified["verification_receipt"]
            build = session.emit(candidate, receipts=[semantic])
            encoded = session.encoding(candidate, build)
            need(encoded["checks"][0]["status"] == "proved", "encoding")
            builds.append(build)
            receipts.append([semantic, encoded["verification_receipt"]])
        return builds, receipts

    def slot():
        return client.result("hia_slot_status", session.arguments(context=False, target_slot="history"))

    def adoption(current, ev):
        return session.arguments(target_slot="history", expected_current=current,
            candidate_artifact=builds[1]["native_artifact"], evaluation_receipt=ev["evaluation_receipt"],
            verification_receipts=receipts[1])

    builds, receipts = prepare(False)
    subjects = [build["native_artifact"]["sha256"] for build in builds]
    historical = session.evaluate(builds[0], builds[1], receipts=receipts[1])
    need(historical["outcome"] == "improved" and historical["planned_workload_complete"],
         "history qualification")
    current = slot()
    need(not current["present"], "slot must start empty")
    history = []
    for i in range(HISTORY + 1):
        args = adoption(current["current"], historical)
        start = monotonic_ns()
        adopted = client.result("hia_adopt", args)
        adopt_ns = monotonic_ns() - start
        need(adopted["active_artifact"] == builds[1]["native_artifact"], "history adoption")
        args = session.arguments(target_slot="history", expected_current=adopted["current"],
            retained_generation=adopted["previous"]["generation"], reason="restore trial baseline")
        start = monotonic_ns()
        restored = client.result("hia_rollback", args)
        rollback_ns = monotonic_ns() - start
        current = slot()
        need(current["current"] == restored["current"]
             and current["active_artifact"] == builds[0]["native_artifact"], "history rollback")
        row = {"adopt_ns": adopt_ns, "rollback_ns": rollback_ns}
        if i == 0:
            cold = row  # Creating an empty slot differs from replacing an existing generation.
        else:
            history.append(row)

    builds, receipts = prepare(True)
    need([build["native_artifact"]["sha256"] for build in builds] == subjects, "subject drift")
    blocks = []
    latest_forward = None
    for i in range(BLOCKS):
        row = {"order": "ABBA" if i % 2 == 0 else "BAAB"}
        for candidate in ((1, 0) if i % 2 == 0 else (0, 1)):
            ev = session.evaluate(builds[1-candidate], builds[candidate], receipts=receipts[candidate])
            need(ev["planned_workload_complete"] and ev["termination_confirmed"]
                 and ev["outcome"] == ("improved" if candidate else "regressed"), "incomplete evaluation")
            measurement = session.read_json(ev["measurements"])
            need(len(measurement["observations"]) == len(INPUTS), "workload length")
            for label, image in (("baseline", 1-candidate), ("candidate", candidate)):
                run = measurement["native_runs"][label]
                report = run["normal"]["report"]
                need(report["artifact_sha256"] == subjects[image] and report["measured_calls"] == CALLS
                     and report["completed_cases"] == len(INPUTS) and report["repetitions"] == REPETITIONS
                     and report["warmup"] == WARMUP and report["complete"]
                     and sum(int(r["elapsed_ns"]) for r in report["observations"])
                     == int(run["total_native_ns"]) > 0, "native sample binding")
                key = ("ab_" if candidate else "ba_") + ("b_ns" if image else "a_ns")
                row[key] = int(run["total_native_ns"])
            if candidate:
                latest_forward = ev
        blocks.append(row)
    ledger = session.read_json(latest_forward["full_cost_ledger"])
    need(ledger["external_costs"] == external and ledger["external_costs_complete"]
         and ledger["future_execution_count"] == str(DEMAND) and not ledger["entries_truncated"]
         and ledger["adoption_wall_ns"] is None and ledger["full_search_cost_complete"] is False
         and ledger["net_optimization_benefit_proved"] is False, "unsupported public net claim")
    denied = client.call("hia_adopt", adoption(current["current"], latest_forward),
                         expected_status="rejected")
    after = slot()
    need(denied["error"]["code"] == "E_HIA_COST_INCOMPLETE"
         and after["current"] == current["current"]
         and after["active_artifact"] == current["active_artifact"], "changed public behavior")
    return {"schema": SCHEMA, "images_sha256": subjects, "cold_slot": cold, "history": history,
            "blocks": blocks, "inputs": list(INPUTS), "repetitions": REPETITIONS, "warmup": WARMUP,
            "forecast_calls": DEMAND, "trial_model_calls": 0, "discovery_ns": discovery,
            "strict_refusal": denied["error"]["code"], "restored_baseline": True,
            "requests": len(client.records), "tools": Counter(row["tool"] for row in client.records),
            "native_calls": bridge.native, "server_started": False, "worker_started": False}


def main(root, direct, control):
    start = monotonic_ns()
    os.umask(0o077)
    path = Path(__file__).with_name("check_hia_native_sdk_loop.py")
    need(sha256(path.read_bytes()).hexdigest() ==
         "58ea1873785a0ec47bab14762c4be87303bf4ee3412a177545c5d49a10bd39f7", "different SDK adapters")
    sdk = runpy.run_path(str(path))
    names, images = sdk["inputs"](root, direct, control)
    from hepta.hia_agent_service import HIAAgentService
    with TemporaryDirectory(prefix="sdk-decision-") as directory:
        service = HIAAgentService(Path(directory)/"private")
        try:
            data = experiment(sdk, names, images, service)
        finally:
            service.close()
    data.update(wall_through_cleanup_ns=monotonic_ns()-start, trial_cost_scope_complete=True,
                scope="Measured main entry through private store cleanup. Includes calibration, "
                      "candidate generation, evaluation and the strict refusal. Excludes interpreter "
                      "startup, reporting, development and any future demand. Historical maxima "
                      "and the reserve multiplier do not bound future costs.")
    data["decision"] = derive(data)
    need(data["decision"]["one_call"]["signal"] == "keep_baseline", "short horizon")
    return data


if __name__ == "__main__":
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    if len(sys.argv) == 3 and sys.argv[1] == "--replay":
        report = json.loads(Path(sys.argv[2]).read_bytes())
        expected = derive(report)
        need(expected == report["decision"], "decision arithmetic differs")
        print(json.dumps(expected, sort_keys=True))
    else:
        need(len(sys.argv) == 4, "supply ROOT DIRECT CONTROLLER_FLAT or --replay REPORT.json")
        print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])), sort_keys=True))
