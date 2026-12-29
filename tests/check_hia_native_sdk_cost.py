# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reconcile independent client clocks with the hosted SDK cost ledger.

Only a deterministic fixture is generated here. No model request occurs
in this measured process. The test asks for a size improvement and makes
no decision from the single timing sample. Run with the same inputs as
check_hia_native_sdk_loop.py in a new private directory.
"""
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def trial(sdk, names, images, service, strict):
    from tools.hia_agent_native_qualification import (
        Session, ToolClient, add_assembly_v2, exhaustive_u8_workload,
    )
    native = sdk["Local"](names, images, service.call)
    client = ToolClient(native.invoke)
    start = monotonic_ns()
    session = Session(client, prefix="cost")
    discovery_ns = monotonic_ns() - start
    discovery_requests = len(client.records)
    need(discovery_ns > 0 and discovery_requests >= 2, "discovery clock")
    workload = exhaustive_u8_workload()
    count = len(workload["cases"])
    need(count == 256 and workload["repetitions"] == 1 and workload["warmup_iterations"] == 0,
         "unexpected measurement multiplicity")
    session.freeze(workload)
    baseline = session.import_program(add_assembly_v2(redundant_additions=128), format="hia-asm.v2")
    objective = {"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
                 "required_claims": ["core_admission", "behavior_equivalence", "encoding_check"],
                 "allow_unchanged": False, "min_improvement_ratio": 0.0,
                 "require_net_benefit": strict}
    external = {"model_tokens": 0, "model_wall_ns": "0", "discovery_wall_ns": str(discovery_ns)}

    def policy(values):
        return session.artifact({"schema": "hepta.hia.agent.cost-policy.v1",
            "external_costs": values, "external_costs_complete": True,
            "expected_invocations": str(count)})

    # Negative controls contain deliberately inconsistent declarations.
    # Neither may produce a context, even before a candidate is generated.
    refused = []
    for values, code in ((dict(external, discovery_wall_ns=None), "E_HIA_COST"),
                         (dict(external, model_tokens=1), "E_HIA_BUDGET")):
        response = client.call("hia_context", session.arguments(context=False,
            compiler_profile=session.profiles["compiler"], target_profile=session.profiles["target"],
            baseline_program=baseline, workload=session.artifact(workload),
            objective=session.artifact(objective),
            budget={"max_candidates": 128, "max_model_tokens": 0,
                    "max_total_wall_ms": 600000, "max_native_wall_ms": 10000,
                    "max_memory_bytes": "536870912", "cost_policy": policy(values)}),
            expected_status="rejected")
        need(response["error"]["code"] == code, "declaration control")
        refused.append(code)

    session.freeze(workload, baseline=baseline, objective=objective,
                   budget={"cost_policy": policy(external), "max_model_tokens": 0})
    check = session.verify(baseline)
    base = session.emit(baseline, receipts=[check["verification_receipt"]])
    before_generation = monotonic_ns()
    source = add_assembly_v2(optimized=True)
    generation_ns = monotonic_ns() - before_generation
    revised = session.import_program(source, format="hia-asm.v2")
    verified = session.verify(revised, base=baseline, claims=["core_admission", "behavior_equivalence"])
    need(all(row["status"] == "proved" for row in verified["checks"]), "verification")
    candidate = session.emit(revised, receipts=[verified["verification_receipt"]])
    encoded = session.encoding(revised, candidate)
    receipts = [verified["verification_receipt"], encoded["verification_receipt"]]
    prefix = list(client.records)
    ev = session.evaluate(base, candidate, receipts=receipts)
    need(ev["outcome"] == "improved" and ev["planned_workload_complete"], "size evaluation")
    ledger = session.read_json(ev["full_cost_ledger"])
    measurement = session.read_json(ev["measurements"])
    receipt = session.read_json(ev["evaluation_receipt"])
    need(ledger["context"] == session.context and receipt["context"] == session.context
         and receipt["full_cost_ledger"] == ev["full_cost_ledger"]
         and receipt["measurements"] == ev["measurements"], "receipt binding")
    need(ledger["external_costs"] == external and ledger["external_costs_complete"] is True
         and ledger["future_execution_count"] == str(count), "external report lost")
    need(ledger["adoption_wall_ns"] is None and ledger["full_search_cost_complete"] is False
         and ledger["net_optimization_benefit_proved"] is False
         and receipt["net_optimization_benefit_proved"] is False, "prefix promoted to proof")
    context_id = session.context["id"]
    entries = ledger["entries"]
    expected = [(r["tool"], r["response"]["request_id"], r["response"]["status"])
                for r in prefix if r["arguments"].get("context") in (None, session.context)]
    actual = [(r["tool"], r["request_id"], r["status"]) for r in entries]
    need(not ledger["entries_truncated"] and actual == expected, "ledger prefix mismatch")
    need([r["details"]["error"]["code"] for r in entries if r["status"] == "rejected"]
         == refused, "rejections omitted")
    for identity, field in ((context_id, "context_tool_wall_ns_before_evaluation"),
                            (None, "unattributed_discovery_artifact_read_wall_ns")):
        value = sum(int(r["wall_ns"]) for r in entries if r["context_id"] == identity)
        need(value > 0 and str(value) == ledger[field], "service subtotal")
    need(0 < int(ledger["native_child_wall_ns"]) <= int(ledger["evaluation_wall_ns_through_report"]),
         "nested timing")
    times = {label: int(measurement["native_runs"][label]["total_native_ns"])
             for label in ("baseline", "candidate")}
    need(min(times.values()) > 0 and len(measurement["observations"]) == count, "native timing")

    def slot():
        return client.result("hia_slot_status", session.arguments(context=False, target_slot="cost"))

    initial = slot()
    need(not initial["present"], "private slot not empty")
    arguments = session.arguments(target_slot="cost", expected_current=initial["current"],
        candidate_artifact=candidate["native_artifact"], evaluation_receipt=ev["evaluation_receipt"],
        verification_receipts=receipts)
    before_adoption = monotonic_ns()
    response = client.call("hia_adopt", arguments, expected_status="rejected" if strict else "completed")
    through_adoption = monotonic_ns()
    adoption_ns = through_adoption - before_adoption
    state = slot()
    rollback_ns = None
    if strict:
        need(response["error"]["code"] == "E_HIA_COST_INCOMPLETE" and not state["present"]
             and state["current"] == initial["current"], "strict adoption")
    else:
        need(state["active_artifact"] == candidate["native_artifact"], "adoption")
        before_rollback = monotonic_ns()
        restored = client.result("hia_rollback", session.arguments(target_slot="cost",
            expected_current=state["current"],
            retained_generation=response["result"]["previous"]["generation"],
            reason="restore benchmark baseline"))
        rollback_ns = monotonic_ns() - before_rollback
        old = slot()
        need(old["active_artifact"] == base["native_artifact"] and old["current"] == restored["current"],
             "rollback")
    need(session.read_json(ev["full_cost_ledger"]) == ledger, "original ledger changed")
    return {"require_net_benefit": strict, "external_costs": ledger["external_costs"],
        "external_cost_source": ledger["external_cost_source"],
        "external_costs_complete": True, "expected_invocations": count,
        "ledger": {key: ledger[key] for key in (
            "context_tool_wall_ns_before_evaluation", "unattributed_discovery_artifact_read_wall_ns",
            "evaluation_wall_ns_through_report", "native_child_wall_ns", "adoption_wall_ns",
            "full_search_cost_complete", "net_optimization_benefit_proved")},
        "ledger_rows_checked": len(entries), "retained_refusals": refused,
        "discovery_requests": discovery_requests, "reference_generation_wall_ns": generation_ns,
        "client_through_adopt_attempt_ns": through_adoption - start,
        "client_adopt_attempt_ns": adoption_ns, "client_rollback_ns": rollback_ns,
        "observed_call_times_ns_including_ffi": times, "cases": count,
        "baseline_bytes": int(measurement["baseline_value"]),
        "rewrite_bytes": int(measurement["candidate_value"]), "size_outcome": ev["outcome"],
        "adoption": response["status"], "refusal": response.get("error", {}).get("code"),
        "rolled_back": rollback_ns is not None, "requests": len(client.records),
        "tools": Counter(row["tool"] for row in client.records), "native_calls": native.native}


def main(root, direct, control):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    path = Path(__file__).with_name("check_hia_native_sdk_loop.py")
    need(sha256(path.read_bytes()).hexdigest() ==
         "58ea1873785a0ec47bab14762c4be87303bf4ee3412a177545c5d49a10bd39f7", "different SDK adapters")
    sdk = runpy.run_path(str(path))
    names, images = sdk["inputs"](root, direct, control)
    from hepta.hia_agent_service import HIAAgentService
    results = {}
    for strict in (False, True):
        with TemporaryDirectory(prefix="sdk-cost-") as directory:
            service = HIAAgentService(Path(directory)/"private")
            try:
                results["strict" if strict else "size"] = trial(sdk, names, images, service, strict)
            finally:
                service.close()
    return {"schema": "hepta.audit.native_sdk_cost.v1", "trials": results,
        "model_calls_in_trial": 0, "worker_started": False, "server_started": False,
        "scope": "Two independent private runs. Expected invocations are a scenario assumption. "
                 "Discovery, client, service and native intervals overlap. Do not add them."}


if __name__ == "__main__":
    need(len(sys.argv) == 4, "supply ROOT DIRECT CONTROLLER_FLAT")
    print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])), sort_keys=True))
