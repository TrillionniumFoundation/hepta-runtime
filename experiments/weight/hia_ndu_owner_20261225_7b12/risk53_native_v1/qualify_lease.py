# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Admit the native transform through the unchanged official HIA worker."""
import argparse
import json
from pathlib import Path
import resource
import struct
import sys
import time

from risk_contract import *
from generate_risk_hia import TARGET, source_text
from qualify_risk_native import synthetic_binding, row


def save(path, value):
    raw = value if type(value) is bytes else canonical(value)
    with Path(path).open("xb") as f:
        f.write(raw)
    return pin(raw)


def main():
    started, cpu = time.monotonic(), time.process_time()
    child0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    p = argparse.ArgumentParser()
    for name in ("compiler", "compiler-identity", "runtime-root", "owner-source-root", "private-output", "receipt-output"):
        p.add_argument("--"+name, type=Path, required=True)
    a = p.parse_args()
    a.private_output.mkdir(parents=True, exist_ok=False)
    a.receipt_output.mkdir(parents=True, exist_ok=False)
    save(a.receipt_output/"PRECHECK_INTENT.json", dict(completed=False, phase="source_precheck",
         runner=pin(Path(__file__).read_bytes()), profile_sha256=PROFILE_SHA,
         formal_worker_calls=0, native_calls=0, model_forward_calls=0, new_weights=0, gradient_steps=0))
    inputs = a.private_output/"inputs"
    inputs.mkdir()
    manifest = json.loads(a.compiler_identity.read_bytes())
    for name, expected in manifest["files"].items():
        assert pin((a.compiler/name).read_bytes()) == {k: expected[k] for k in ("bytes", "sha256")}, name
    dependency_paths = [a.owner_source_root/"owner"/name for name in ("service_worker.py", "wsp_parameter_owner.py")]
    dependencies = {str(path.relative_to(a.owner_source_root)): pin(path.read_bytes()) for path in dependency_paths}
    frozen = json.loads((a.runtime_root/"recursive_v1/REUSED_R2_SOURCES.json").read_bytes())
    assert all(record["sha256"] == frozen[name] for name, record in dependencies.items())
    sys.path[:0] = [str(a.compiler.resolve()), str(a.owner_source_root/"owner")]
    from service_worker import Worker
    from hepta.hia_agent_contract import installation_manifest
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session, ToolClient
    installation = installation_manifest()
    binding = synthetic_binding()
    teacher = pack("expected_next_absolute", (0, 0), binding, [row("lease-teacher", continuation=[(-24*Q, -24*Q), (0, 0), (Q, Q)])])
    student = pack("student_normalized", (Q, Q), binding, [row("lease-student", continuation=[(I64_MIN, I64_MIN), (I64_MAX, I64_MAX), (0, 0)])])
    invalid = bytearray(teacher)
    struct.pack_into("<Q", invalid, HEADER+16, 63)
    cases = [(teacher, HEADER+OUT_ROW, 0), (student, HEADER+OUT_ROW, 0), (bytes(invalid), HEADER+OUT_ROW, 3000)]
    source = source_text()
    record = dict(schema="hepta.risk53.official-lease-qualification.v1", completed=False,
                  installation=installation, compiler_manifest=pin(a.compiler_identity.read_bytes()),
                  source=pin(source.encode()), profile_sha256=PROFILE_SHA, dependencies=dependencies,
                  model_forward_calls=0, new_weights=0, gradient_steps=0, new_worlds=0,
                  production_applied=False, scientific_quality_evaluated=False)
    save(a.receipt_output/"INTENT.json", record)
    worker, service, lease = None, None, None
    try:
        worker = Worker(a.compiler.resolve(), a.private_output, inputs, installation)
        client = ToolClient(worker.call)
        session = Session(client, prefix="wsp-risk53-native-1225")
        session.freeze({"schema":"hepta.hia.agent.workload.v2",
            "foreign_buffer_exports":[{"function":TARGET, "max_buffer_bytes":HEADER+MAX_ROWS*OUT_ROW}],
            "cases":[{"function":TARGET,
                      "arguments":[{"bytes_hex":raw.hex()}, {"byte_length":extent, "fill_byte":165}],
                      "expected":{"status":"returned", "values":[status]}} for raw, extent, status in cases],
            "warmup_iterations":0, "repetitions":1})
        baseline = session.import_program(source, format="hia-asm.v1")
        candidate = session.import_program(source, format="hia-asm.v1")
        admitted = session.verify(candidate)
        base_build = session.emit(baseline)
        build = session.emit(candidate, receipts=[admitted["verification_receipt"]])
        encoded = session.encoding(candidate, build)
        assert encoded["checks"][0]["status"] == "proved"
        receipts = [admitted["verification_receipt"], encoded["verification_receipt"]]
        evaluated = session.evaluate(base_build, build, receipts=receipts)
        assert evaluated["outcome"] == "unchanged" and evaluated["planned_workload_complete"]
        slot = "wsp-risk53-20261225/62649/interval-transform-v1"
        adopted = client.result("hia_adopt", session.arguments(target_slot=slot,
            expected_current={"generation":"0", "epoch":"0"}, candidate_artifact=build["native_artifact"],
            evaluation_receipt=evaluated["evaluation_receipt"], verification_receipts=receipts))
        save(a.private_output/"ADMISSION.private.json", dict(evaluated=evaluated, adopted=adopted, encoded=encoded))
        service = HIAAgentService(str(worker.state), artifact_roots=(str(inputs),))
        lease = service.acquire_slot(slot)
        from hepta.hia_agent_store import AgentRejected
        modified = json.loads(canonical(lease))
        modified["generation"] = "999"
        try:
            service.invoke_lease(modified, TARGET, [{"bytes_hex":teacher.hex()}, {"byte_length":HEADER+OUT_ROW, "fill_byte":165}])
        except AgentRejected as exc:
            assert exc.code == "E_HIA_LEASE"
            record["modified_lease_refused_before_execution"] = True
        else:
            raise AssertionError("modified lease was accepted")
        observations = []
        for i, (raw, extent, status) in enumerate(cases):
            record["invoke_may_be_in_flight"] = True
            reply = service.invoke_lease(lease, TARGET,
                [{"bytes_hex":raw.hex()}, {"byte_length":extent, "fill_byte":165}])
            assert reply.get("termination_confirmed") is True
            record["invoke_may_be_in_flight"] = False
            assert reply["status"] == "returned" and reply["values"] == [status]
            assert reply["artifact"] == lease["artifact"] and reply["generation"] == lease["generation"]
            buffers = reply["buffers"]
            assert [x["argument"] for x in buffers] == [0, 1]
            assert [x["kind"] for x in buffers] == ["readbuf", "mutbuf"]
            bodies = [service.store.get(x["artifact"])[0] for x in buffers]
            assert all(pin(body)["sha256"] == x["artifact"]["sha256"] for body, x in zip(bodies, buffers))
            code, expected = reference(raw, extent)
            assert code == status and bodies == [raw, expected]
            observations.append(dict(input=pin(raw), output=pin(expected), status=code,
                                     invocation_pin=pin(canonical(reply))))
            save(a.private_output/("invocation-%02d.private.json" % i), reply)
        released = service.release_slot(lease)
        assert released["released"] is True
        record["lease_released"] = True
        try:
            service.invoke_lease(lease, TARGET, [{"bytes_hex":teacher.hex()}, {"byte_length":HEADER+OUT_ROW, "fill_byte":165}])
        except AgentRejected as exc:
            assert exc.code == "E_HIA_LEASE"
            record["released_lease_refused_before_execution"] = True
        else:
            raise AssertionError("released lease was accepted")
        save(a.private_output/"LEASE_CONTEXT.private.json", dict(slot=slot, state_root=str(worker.state),
             artifact_root=str(inputs), compiler=str(a.compiler.resolve()),
             compiler_identity=str(a.compiler_identity.resolve()), source=pin(source.encode()),
             profile_sha256=PROFILE_SHA, installation=installation, native_artifact=lease["artifact"]))
        record.update(completed=True, planned_admission_cases=len(cases),
                      admission_evaluation_receipt=evaluated["evaluation_receipt"],
                      admission_outcome=evaluated["outcome"], planned_workload_complete=True,
                      direct_lease_native_calls=len(observations), observations=observations,
                      native_artifact=lease["artifact"], generation=lease["generation"])
        lease = None
    except Exception as exc:
        record.update(error_type=type(exc).__name__, error_code=getattr(exc, "code", None), error=str(exc)[:2000])
    finally:
        if lease is not None and not record.get("invoke_may_be_in_flight", False):
            record["lease_released_after_error"] = service.release_slot(lease)["released"]
        if service is not None:
            service.close()
        child1 = resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(formal_worker_calls=0 if worker is None else worker.sequence,
                      self_cpu_seconds=time.process_time()-cpu, wall_seconds=time.monotonic()-started,
                      child_cpu_seconds=child1.ru_utime+child1.ru_stime-child0.ru_utime-child0.ru_stime)
        save(a.receipt_output/"RESULT.json", record)
        print(json.dumps(record, sort_keys=True))
    if not record["completed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
