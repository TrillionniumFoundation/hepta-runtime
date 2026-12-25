# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read retained official evaluation evidence; never retry or change a slot."""
import argparse
import json
from pathlib import Path
import resource
import sys
import time
from exact_contract import canonical,pin


def main():
    parser=argparse.ArgumentParser()
    for key in ("compiler","compiler-identity","private-root","receipt-output"):
        parser.add_argument("--"+key,type=Path,required=True)
    args=parser.parse_args()
    wall,cpu=time.monotonic(),time.process_time()
    manifest=json.loads(args.compiler_identity.read_bytes())
    for name,expected in manifest["files"].items():
        assert pin((args.compiler/name).read_bytes())=={k:expected[k] for k in ("bytes","sha256")}
    sys.path.insert(0,str(args.compiler.resolve()))
    from hepta.hia_agent_service import HIAAgentService
    raw=(args.private_root/"worker-0015.stdout.json").read_bytes()
    reply=json.loads(raw)
    assert reply["complete"] is True
    result=reply["response"]["result"]
    assert result["outcome"]=="budget_exceeded" and result["planned_workload_complete"] is False
    assert result["report_complete"] is True and result["termination_confirmed"] is True
    from hepta.hia_agent_contract import installation_manifest
    for key,value in installation_manifest().items():
        assert reply[key]==value
    service=HIAAgentService(str(args.private_root/"hia-state"),artifact_roots=(str(args.private_root/"inputs"),))
    try:
        bodies={k:service.store.get(result[k])[0] for k in ("measurements","evaluation_receipt","full_cost_ledger")}
    finally:
        service.close()
    for key,body in bodies.items():
        assert pin(body)["sha256"]==result[key]["sha256"]
    measurement,evaluation,cost=(json.loads(bodies[k]) for k in ("measurements","evaluation_receipt","full_cost_ledger"))
    assert evaluation["termination_confirmed"] is True and evaluation["planned_workload_complete"] is False
    assert measurement["planned_workload_complete"] is False and measurement["observations"]==[]
    for label in ("baseline","candidate"):
        assert measurement["native_runs"][label]==dict(normal=None,total_native_ns="0",traps=[])
    assert cost["native_child_wall_ns"]=="0"
    reference=measurement["reference_runs"]["baseline"]
    assert reference["termination_confirmed"] is True
    observations=reference["report"]["observations"]
    assert len(observations)==2 and observations[-1]["status"]=="budget_exceeded"
    assert observations[-1]["budget_code"]=="steps"
    assert all(row["ledger"]["schema"]=="hepta.hia.program-execution.v1" for row in observations)
    output=dict(schema="hepta.risk53.exact512-readonly-failed-admission-reconciliation.v1",completed=True,
        worker_reply=pin(raw),retained_artifacts={k:pin(v) for k,v in bodies.items()},
        native_calls=0,reference_attempts=2,reference_returned_cases=1,reference_budget_exceeded_cases=1,
        reference_observed_steps=[x["ledger"]["steps"] for x in observations],
        reference_wall_ns=int(measurement["reference_wall_ns"]),planned_cases=3,
        termination_confirmed=True,planned_workload_complete=False,
        original_failed_record_not_modified=True,new_native_calls=0,new_Actor_calls=0,new_teacher_DPs=0,
        new_weights=0,new_worlds=0,gradient_steps=0,slot_mutations=0,production_applied=False,
        self_cpu_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-wall)
    args.receipt_output.write_bytes(canonical(output))
    print(json.dumps(output,sort_keys=True))


if __name__=="__main__":
    main()
