# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Measure actual SDK consumer calls across private updates and clean reopens.

The private trial is intentionally more expensive than a bare FFI timing.
A preserved lease pins an exact retained generation through a rollback.
No forecast, active installation, public cost-policy change or Worker.
"""
from collections import Counter
from contextlib import contextmanager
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


def exercise(sdk, names, images, path):
    from hepta.hia_agent_service import HIAAgentService
    from hepta.hia_agent_store import AgentRejected
    from tools.hia_agent_native_qualification import (
        Session, ToolClient, add_assembly_v2, exhaustive_u8_workload,
    )
    calls, native, tools = [], Counter(), Counter()
    reopens = []
    target = "private-consumer"

    @contextmanager
    def fresh(prefix, context=None):
        instance = HIAAgentService(path)
        try:
            adapter = sdk["Local"](names, images, instance.call)
            client = ToolClient(adapter.invoke)
            session = Session(client, prefix=prefix)
            session.context = context
            reopens.append(prefix)
            yield instance, session
            native.update(adapter.native)
            tools.update(r["tool"] for r in client.records)
        finally:
            instance.close()

    def slot(session):
        return session.client.result("hia_slot_status", session.arguments(context=False, target_slot=target))

    def adopt(session, before):
        args = session.arguments(target_slot=target, expected_current=before["current"],
            candidate_artifact=rewrite["native_artifact"], evaluation_receipt=ev["evaluation_receipt"],
            verification_receipts=receipts)
        start = monotonic_ns()
        changed = session.client.result("hia_adopt", args)
        duration = monotonic_ns() - start
        state = slot(session)
        need(changed["current"] == state["current"] and state["active_artifact"] == rewrite["native_artifact"],
             "wrong private adoption")
        return changed, duration

    def restore(session, changed):
        args = session.arguments(target_slot=target, expected_current=changed["current"],
            retained_generation=changed["previous"]["generation"], reason="finish private lease comparison")
        start = monotonic_ns()
        restored = session.client.result("hia_rollback", args)
        duration = monotonic_ns() - start
        state = slot(session)
        need(state["current"] == restored["current"] and state["active_artifact"] == base["native_artifact"],
             "wrong restored image")
        return state, duration

    def invoke(service, handle, x):
        start = monotonic_ns()
        result = service.invoke_lease(handle, "transform", [x])
        elapsed = monotonic_ns() - start
        need(result["status"] == "returned" and result["termination_confirmed"] and elapsed > 0
             and result["generation"] == handle["generation"] and result["artifact"] == handle["artifact"]
             and result["values"] == [(x + 7) & 255], "consumer mismatch")
        return elapsed

    def measure(service, phase, xs):
        for i, x in enumerate(xs):
            order = "ABBA" if i % 2 == 0 else "BAAB"
            durations = [invoke(service, retained[k], x) for k in order]
            calls.append({"phase": phase, "x": x, "order": order, "wall_ns": durations})

    def release(service, handle):
        status = service.release_slot(handle)
        need(status["released"] and status["generation"] == handle["generation"], "release")

    with fresh("baseline") as (service, session):
        workload = exhaustive_u8_workload()
        session.freeze(workload)
        original = session.import_program(add_assembly_v2(redundant_additions=128), format="hia-asm.v2")
        objective = {"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
            "required_claims": ["core_admission", "behavior_equivalence", "encoding_check"],
            "allow_unchanged": False, "min_improvement_ratio": 0.0, "require_net_benefit": False}
        session.freeze(workload, baseline=original, objective=objective)
        context = session.context
        base = session.emit(original, receipts=[session.verify(original)["verification_receipt"]])
        replacement = session.import_program(add_assembly_v2(optimized=True), format="hia-asm.v2")
        proof = session.verify(replacement, base=original, claims=["core_admission", "behavior_equivalence"])
        checked = {r["claim"]: r for r in proof["checks"]}
        evidence = session.read_json(checked["behavior_equivalence"]["evidence_artifact"])
        need(evidence["complete"] and evidence["checked"] == 256, "missing semantic proof")
        rewrite = session.emit(replacement, receipts=[proof["verification_receipt"]])
        receipts = [proof["verification_receipt"], session.encoding(replacement, rewrite)["verification_receipt"]]
        ev = session.evaluate(base, rewrite, receipts=receipts)
        need(ev["planned_workload_complete"] and ev["outcome"] == "improved", "size eligibility")
        before = slot(session)
        need(not before["present"], "slot already in use")
        installed, cold_adopt = adopt(session, before)
        baseline, cold_rollback = restore(session, installed)
        retained = {"A": service.acquire_slot(target)}
        need(retained["A"]["artifact"] == base["native_artifact"], "baseline identity")

    with fresh("rewrite", context) as (service, session):
        before = slot(session)
        need(before["current"] == baseline["current"] and before["active_artifact"] == retained["A"]["artifact"],
             "baseline changed on reopen")
        selected, update_ns = adopt(session, before)
        retained["B"] = service.acquire_slot(target)
        need(retained["B"]["artifact"] == rewrite["native_artifact"] and
             retained["A"]["generation"] != retained["B"]["generation"], "new generation identity")
        measure(service, "rewrite_active", [0, 1, 127, 128, 248, 249, 254, 255])
        restored, restore_ns = restore(session, selected)

    with fresh("restored", context) as (service, session):
        current = slot(session)
        need(current["current"] == restored["current"] and current["active_artifact"] == retained["A"]["artifact"],
             "rollback changed on reopen")
        new = service.acquire_slot(target)
        need(new["generation"] == retained["A"]["generation"] and new["artifact"] == retained["A"]["artifact"],
             "new consumer observed an obsolete generation")
        observed_ns = invoke(service, new, 255)
        release(service, new)
        measure(service, "baseline_restored", [255, 254, 249, 248, 128, 127, 1, 0])
        for handle in retained.values():
            release(service, handle)

    refused = []
    with fresh("closed", context) as (service, session):
        for handle in retained.values():
            try:
                service.invoke_lease(handle, "transform", [0])
            except AgentRejected as exc:
                need(exc.code == "E_HIA_LEASE", "unexpected release refusal")
                refused.append(exc.code)
            else:
                raise ValueError("a released lease survived reopening")
        current = slot(session)
        need(current["current"] == restored["current"]
             and current["active_artifact"] == base["native_artifact"], "final baseline drift")

    return {"schema": "hepta.audit.private_sdk_consumers.v1", "reopens": len(reopens)-1,
        "release_refusals": refused, "baseline_restored": True, "calls": calls,
        "observed_restored_consumer_ns": observed_ns,
        "empty_slot_adoption_ns": cold_adopt, "initial_restore_ns": cold_rollback,
        "update_ns": update_ns, "rollback_ns": restore_ns,
        "artifact_sha256": {k: v["artifact"]["sha256"] for k, v in retained.items()},
        "requests": sum(tools.values()), "tools": tools, "native_calls": native,
        "public_cost_authorization": False, "worker_started": False, "server_started": False}


def reconcile(data):
    totals = Counter()
    for row in data["calls"]:
        need(row["order"] in {"ABBA", "BAAB"} and len(row["wall_ns"]) == 4, "unbalanced trial")
        for label, duration in zip(row["order"], row["wall_ns"]):
            totals[label] += duration
    remaining = data["wall_through_cleanup_ns"] - totals["A"] - totals["B"]
    need(remaining > data["update_ns"] + data["rollback_ns"], "timing hierarchy")
    return {"paired_uses_per_image": 2*len(data["calls"]), "original_call_ns": totals["A"],
            "rewrite_call_ns": totals["B"], "other_trial_wall_ns": remaining,
            "observed_difference_ns": totals["A"] - totals["B"],
            "difference_after_other_trial_time_ns": totals["A"] - totals["B"] - remaining}


def main(root, direct, control):
    started = monotonic_ns()
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    harness = Path(__file__).with_name("check_hia_native_sdk_loop.py")
    need(sha256(harness.read_bytes()).hexdigest() ==
         "58ea1873785a0ec47bab14762c4be87303bf4ee3412a177545c5d49a10bd39f7", "different SDK adapters")
    sdk = runpy.run_path(str(harness))
    names, images = sdk["inputs"](root, direct, control)
    with TemporaryDirectory(prefix="private-consumer-") as directory:
        data = exercise(sdk, names, images, Path(directory)/"state")
    data["wall_through_cleanup_ns"] = monotonic_ns() - started
    data["accounting"] = reconcile(data)
    data["scope"] = ("Paired local invoke_lease wall time includes consumer API, child startup and FFI. "
                     "The remaining trial wall time includes setup, validation, update, rollback, "
                     "a fresh consumer check and cleanup. No extrapolation or future benefit claim.")
    return data


if __name__ == "__main__":
    need(len(sys.argv) == 4, "supply ROOT DIRECT CONTROLLER_FLAT")
    print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])), sort_keys=True))
