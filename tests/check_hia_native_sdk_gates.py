# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise three caller-authored variants under three frozen SDK objectives.

Run beside check_hia_native_sdk_loop.py using the same three inputs. Every
slot lives in the private temporary store. No active profile is selected.
"""
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def main(root,direct,control):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,"use python3 -IB")
    os.umask(0o077)
    path = Path(__file__).with_name("check_hia_native_sdk_loop.py")
    need(sha256(path.read_bytes()).hexdigest() ==
         "58ea1873785a0ec47bab14762c4be87303bf4ee3412a177545c5d49a10bd39f7","different SDK adapters")
    sdk = runpy.run_path(str(path))
    names,images = sdk["inputs"](root,direct,control)
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session,ToolClient,add_assembly_v2,exhaustive_u8_workload
    with TemporaryDirectory(prefix="sdk-gates-") as directory:
        service = HIAAgentService(Path(directory)/"private")
        try:
            native = sdk["Local"](names,images,service.call)
            client = ToolClient(native.invoke)
            session = Session(client,prefix="gates")
            workload = exhaustive_u8_workload()
            session.freeze(workload)
            original = add_assembly_v2(redundant_additions=128)
            replacement = add_assembly_v2(optimized=True)
            need(replacement.count("const 7") == 1,"fixture changed")
            incorrect = replacement.replace("const 7","const 8")
            baseline = session.import_program(original,format="hia-asm.v2")
            contexts = []
            variants = {"baseline":baseline["sha256"]}

            def proof(candidate,status):
                checked = session.verify(candidate,base=baseline,
                    claims=["core_admission","behavior_equivalence"])
                rows = {c["claim"]:c for c in checked["checks"]}
                need(rows["core_admission"]["status"] == "proved" and
                     rows["behavior_equivalence"]["status"] == status,"semantic verdict")
                evidence = session.read_json(rows["behavior_equivalence"]["evidence_artifact"])
                need(evidence["method"] == "finite_domain" and evidence["required"] == 256,
                     "unexpected proof domain")
                return checked["verification_receipt"],evidence

            def encoding(candidate,build):
                checked = session.encoding(candidate,build)
                need(checked["checks"][0]["status"] == "proved","encoding check")
                return checked["verification_receipt"]

            def slot(name):
                return client.result("hia_slot_status",session.arguments(
                    context=False,target_slot=name))

            def freeze(minimum,require_cost):
                objective = {"schema":"hepta.hia.agent.objective.v1","metric":"artifact_bytes",
                    "required_claims":["core_admission","behavior_equivalence","encoding_check"],
                    "allow_unchanged":False,"min_improvement_ratio":minimum,
                    "require_net_benefit":require_cost}
                session.freeze(workload,baseline=baseline,objective=objective)
                need(session.context not in contexts,"unfrozen policy change")
                contexts.append(session.context)
                check = session.verify(baseline)
                return session.emit(baseline,receipts=[check["verification_receipt"]])

            def reject_wrong(base):
                wrong = session.import_program(incorrect,format="hia-asm.v2")
                variants["different"] = wrong["sha256"]
                receipt,evidence = proof(wrong,"refuted")
                need(evidence["checked"] == 1 and evidence["before"]["values"] == [7]
                     and evidence["after"]["values"] == [8],"wrong counterexample")
                # The output can be faithful to an incorrect source. Require
                # the separate semantic claim before evaluation is admitted.
                emitted = session.emit(wrong)
                verified_bytes = encoding(wrong,emitted)
                rejected = client.call("hia_evaluate",session.arguments(
                    baseline_artifact=base["native_artifact"],candidate_artifact=emitted["native_artifact"],
                    build_receipt=emitted["build_receipt"],verification_receipts=[receipt,verified_bytes]),
                    expected_status="rejected")
                need(rejected["error"]["code"] == "E_HIA_CLAIM_REQUIRED","refutation did not block")
                return {"core_admission":"proved","behavior_equivalence":"refuted",
                        "encoding_check":"proved","counterexample":evidence["counterexample"],
                        "before":evidence["before"]["values"],"after":evidence["after"]["values"],
                        "evaluation_refusal":rejected["error"]["code"]}

            def gate(base,minimum,require_cost,target,expected_code):
                revised = session.import_program(replacement,format="hia-asm.v2")
                need(revised["sha256"] == variants.setdefault("rewrite",revised["sha256"]),
                     "rewrite drift")
                checked,evidence = proof(revised,"proved")
                need(evidence["checked"] == 256 and evidence["complete"] is True,"partial equivalence")
                candidate = session.emit(revised,receipts=[checked])
                receipts = [checked,encoding(revised,candidate)]
                ev = session.evaluate(base,candidate,receipts=receipts)
                need(ev["planned_workload_complete"] is True,"partial native evaluation")
                sizes = session.read_json(ev["measurements"])
                before,after = int(sizes["baseline_value"]),int(sizes["candidate_value"])
                need(before > after > 0 and sizes["planned_cases"] == 256
                     and len(sizes["observations"]) == 256,"incomplete or larger result")
                ratio = (before-after)/before
                expected = "improved" if ratio >= minimum else "unchanged"
                need(ev["outcome"] == expected and abs(sizes["improvement_ratio"]-ratio) < 1e-12,
                     "frozen metric mismatch")
                ledger = session.read_json(ev["full_cost_ledger"])
                need(ledger["external_costs_complete"] is False and
                     all(v is None for v in ledger["external_costs"].values()) and
                     ledger["net_optimization_benefit_proved"] is False and
                     ledger["full_search_cost_complete"] is False,"unsupported cost claim")
                start = slot(target)
                need(not start["present"],"new slot already in use")
                args = session.arguments(target_slot=target,expected_current=start["current"],
                    candidate_artifact=candidate["native_artifact"],evaluation_receipt=ev["evaluation_receipt"],
                    verification_receipts=receipts)
                response = client.call("hia_adopt",args,
                    expected_status="rejected" if expected_code else "completed")
                report = dict(minimum=minimum,require_net_benefit=require_cost,baseline_bytes=before,
                              rewrite_bytes=after,reduction=ratio,checked_inputs=evidence["checked"],
                              evaluation=ev["outcome"],adoption=response["status"],
                              measured_native_child_ns=ledger["native_child_wall_ns"],
                              measured_evaluation_ns=ledger["evaluation_wall_ns_through_report"],
                              external_costs=ledger["external_costs"],
                              net_optimization_benefit_proved=ledger["net_optimization_benefit_proved"])
                if expected_code:
                    after_refusal = slot(target)
                    need(response["error"]["code"] == expected_code and not after_refusal["present"]
                         and after_refusal["current"] == start["current"],"adoption refusal or state drift")
                    report.update(refusal=expected_code,slot_still_empty=True)
                else:
                    adopted = response["result"]
                    need(slot(target)["active_artifact"] == candidate["native_artifact"],"wrong adoption")
                    restored = client.result("hia_rollback",session.arguments(target_slot=target,
                        expected_current=adopted["current"],
                        retained_generation=adopted["previous"]["generation"],
                        reason="restore original reference image"))
                    observed = slot(target)
                    need(observed["current"] == restored["current"] and
                         observed["active_artifact"] == base["native_artifact"],"rollback failed")
                    report.update(rolled_back=True)
                return report

            base = freeze(0.0,False)
            failure = reject_wrong(base)
            size_policy = gate(base,0.0,False,"size-policy",None)
            # The earlier measurement determines a strictly higher target.
            # A separate frozen context and fresh measurements are mandatory.
            threshold = (1.0+size_policy["reduction"])/2
            strict_policy = gate(freeze(threshold,False),threshold,False,"size-threshold",
                                 "E_HIA_EVALUATION_REQUIRED")
            cost_policy = gate(freeze(0.0,True),0.0,True,"net-benefit","E_HIA_COST_INCOMPLETE")
            need(len(set(variants.values())) == 3,"three distinct programs required")
            return {"schema":"hepta.audit.native_sdk_gates.v1","programs":variants,
                    "wrong_rewrite":failure,"size_policy":size_policy,"strict_policy":strict_policy,
                    "cost_policy":cost_policy,"contexts":len(contexts),
                    "requests":len(client.records),"native_calls":native.native,
                    "tools":Counter(row["tool"] for row in client.records),
                    "worker_started":False,"server_started":False}
        finally:
            service.close()


if __name__ == "__main__":
    need(len(sys.argv)==4,"supply ROOT DIRECT CONTROLLER_FLAT")
    print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])),sort_keys=True))
