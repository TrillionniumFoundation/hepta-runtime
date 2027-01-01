# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Two unchanged code subjects: four VM cases and four target native calls."""
import json,struct
from pathlib import Path
from sdk_route_common import need,sha,wire,create,StrictRecordedClient
SLOTS={"page":"pocket768-bd719729-isolated-sdk-v1/page",
       "transition":"pocket768-bd719729-isolated-sdk-v1/transition"}

def workloads(b):
    import f32_page
    root=Path(b.config["input_binding"]["path"]).parent/"inputs"
    raw=b.bytes(root/"CHILD.adapter.safetensors")
    need(len(raw)==9988 and sha(raw)=="94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0",
         "ACTUAL_SAVED_CHILD")
    a=raw[6912:9984]
    need(sha(a)=="0fd9497da3a574aad9b97d5527487f9d9a07f4339433961c24cff033657bd595","EXACT_CHILD_A_BYTES")
    words=struct.unpack("<768I",a)
    packet=f32_page.pack(words,words,[])  # Serialization only; no reference().
    need(len(packet)==6208,"EXACT_FIXED_PAGE_QUALIFICATION_WIRE")
    page={"schema":"hepta.hia.agent.workload.v2",
      "foreign_buffer_exports":[{"function":f32_page.TARGET,"max_buffer_bytes":24640}],
      "cases":[{"function":f32_page.TARGET,"arguments":[{"bytes_hex":packet.hex()},
        {"byte_length":3072,"fill_byte":165}],"expected":{"status":"returned","values":[0]}}],
      "warmup_iterations":0,"repetitions":1}
    transition={"schema":"hepta.hia.agent.workload.v1",
      "cases":[{"function":"wsp_transition","arguments":[0,1,0,0,1,1],
        "expected":{"status":"returned","values":[1]}}],"warmup_iterations":0,"repetitions":1}
    return (("page",page,b.bytes(b.owner_root/"upstream_runtime"/"f32_page.hepta").decode(),
      "hia-asm.v1",6,{"byte_length":3072,"sha256":sha(a)}),
      ("transition",transition,json.loads(b.bytes(b.owner_root/"upstream_runtime"/"transition.core.json")),
      "core-json",8,None))

def check_measurements(value,output_identity):
    need(value["outcome"]=="unchanged" and value["planned_workload_complete"] is True
         and value["planned_cases"]==1 and len(value["observations"])==1,"FIXED_UNCHANGED_CODE_QUALIFICATION")
    for label in ("baseline","candidate"):
        ref=value["reference_runs"][label];native=value["native_runs"][label]["normal"]
        need(ref["status"]=="returned" and ref["termination_confirmed"] is True
             and ref["report"]["complete"] is True and len(ref["report"]["observations"])==1,
             "ONE_ACTUAL_VM_REFERENCE_PER_ROLE")
        need(native["status"]=="returned" and native["termination_confirmed"] is True
             and native["report"]["complete"] is True and native["report"]["measured_calls"]==1
             and native["report"]["warmup"]==0 and native["report"]["repetitions"]==1
             and native["report"]["completed_cases"]==1,"ONE_CONFIRMED_NATIVE_CALL_PER_ROLE")
        need(value["native_runs"][label]["traps"]==[],"NO_EXTRA_TRAP_CALL")
        if output_identity is not None:
            matches=[x for x in native["report"]["observations"][0]["buffers"] if x["argument"]==1]
            need(len(matches)==1 and matches[0]["byte_length"]==output_identity["byte_length"]
                 and matches[0]["sha256"]==output_identity["sha256"],"FULL_CHILD_A_COPY_OUTPUT")
    return {"native_confirmed_calls":2,"VM_reference_confirmed_cases":2}

def run(b):
    b.activate_import_paths();service=b.make_service(fresh=True);b.compare_preflight()
    from hia_agent_native_qualification import Session
    client=StrictRecordedClient(b);subjects={}
    try:
        for label,workload,source,fmt,planned_calls,out_identity in workloads(b):
            b.due(8)
            session=Session(client,prefix="pocket768-bd719729-code-v1/"+label)
            cost={"schema":"hepta.hia.agent.cost-policy.v1",
              "external_costs":{"model_tokens":None,"model_wall_ns":None,"discovery_wall_ns":None},
              "external_costs_complete":False,"expected_invocations":str(planned_calls)}
            cost_ref=session.artifact(cost)
            session.freeze(workload,budget={"max_candidates":1,"max_model_tokens":0,
              "max_total_wall_ms":60000,"max_native_wall_ms":1000,
              "max_memory_bytes":"268435456","cost_policy":cost_ref})
            candidate=session.import_program(source,format=fmt)
            verified=session.verify(candidate)
            need(all(x["status"]=="proved" for x in verified["checks"]),"ORIGINAL_CORE_ADMISSION")
            built=session.emit(candidate,receipts=[verified["verification_receipt"]])
            encoded=session.encoding(candidate,built)
            need(all(x["status"]=="proved" for x in encoded["checks"]),"ORIGINAL_FULL_ENCODING_CHECK")
            receipts=[verified["verification_receipt"],encoded["verification_receipt"]]
            evaluated=session.evaluate(built,built,receipts=receipts)
            need(evaluated["report_complete"] is True and evaluated["planned_workload_complete"] is True
                 and evaluated["termination_confirmed"] is True and evaluated["outcome"]=="unchanged",
                 "ACTUAL_FIXED_SUBJECT_TERMINAL")
            counts=check_measurements(session.read_json(evaluated["measurements"]),out_identity)
            b.counts["target_native_confirmed_calls"]+=counts["native_confirmed_calls"]
            adopted=client.result("hia_adopt",session.arguments(target_slot=SLOTS[label],
              expected_current={"generation":"0","epoch":"0"},candidate_artifact=built["native_artifact"],
              evaluation_receipt=evaluated["evaluation_receipt"],verification_receipts=receipts))
            need(adopted["current"]=={"generation":"1","epoch":"1"},"NEW_PRIVATE_SLOT_CAS")
            lease=b.acquire(SLOTS[label])
            need(lease["artifact"]==built["native_artifact"] and lease["generation"]=="1",
                 "REAL_ORIGINAL_SQL_LEASE_IDENTITY")
            release=b.release(lease)
            receipt=service.store.json({"schema":"hepta.pocket768.sdk-subject-qualification.v1",
              "label":label,"candidate":candidate,"build":built,"core_admission":verified,
              "encoding":encoded,"evaluation":evaluated,"measurements":evaluated["measurements"],
              "adoption":adopted,"actual_acquired_then_released_lease":lease,
              "release":release,"counts":counts,"quality_improvement_claimed":False},
              "pocket768-sdk-subject-qualification")
            subject={"label":label,"context":session.context,"candidate":candidate,"build":built,
              "core_admission":verified,"encoding":encoded,"evaluation":evaluated,"adoption":adopted,
              "qualified_artifact":built["native_artifact"],"qualification_receipt":receipt,
              "slot":SLOTS[label],"released_qualification_lease":lease,"release_result":release,"counts":counts}
            create(b.out/(label+".QUALIFICATION.json"),wire(subject));subjects[label]=subject
        need(b.counts["compile_entries"]==4 and b.counts["native_runner_entries"]==4
             and b.counts["reference_runner_entries"]==4 and b.counts["target_native_confirmed_calls"]==4,
             "EXACT_NEW_CODE_QUALIFICATION_ACCOUNTING")
        need(service.store.db.execute("SELECT COUNT(*) FROM leases WHERE active=1").fetchone()[0]==0,
             "ALL_QUALIFICATION_LEASES_REALLY_RELEASED")
        return {"schema":"hepta.pocket768.sdk-code-qualification.v1",
          "status":"completed_isolated_code_qualification","private_service_root":str(b.service_root),
          "installation":b.installation(),"subjects":subjects,"counts":dict(b.counts),
          "all_qualification_leases_released":True,"prior_page_fixture_suite_repeated":False,
          "new_reference_cases":4,"new_target_native_calls":4,"new_emit_calls":2,
          "new_encoding_recompiles":2,"new_linker_calls_expected_from_original_source":4,
          "new_candidates_selected":0,"model_quality_or_return_improvement_claimed":False,
          "installed_service_modified":False,"production_adoption_count":0}
    finally:b.close_service()
