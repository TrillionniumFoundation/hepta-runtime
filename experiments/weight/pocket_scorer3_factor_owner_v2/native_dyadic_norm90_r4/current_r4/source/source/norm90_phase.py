# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualification of exactly the 90 saved public cases; no norm recomputation."""
from __future__ import annotations
import json,sys,time
from norm90_common import need,sha,wire,create,StrictRecordedClient

FIXTURE_REL="upstream_exact_norm/stdlib_actual_once_v1/FIXED_NATIVE_CASES.json"
FIXTURE_SHA="11d2668ac0aa1a3094ef1ecc61656bdd855ad66eecee69c758255ba34bbb247b"
FIXTURE_BYTES=176479
SUBJECTS=(
 {"label":"page","module":"dyadic_norm_page","entry":"dyadic_norm_page_v1",
  "cases":33,"source":"declaration_r3/dyadic_norm_page.hepta",
  "source_bytes":9848,"source_sha256":"78f49b62757bc8dd3d4c43d188ecb77aee22ac3b26f0130d9a7e840e18b8e68a",
  "max_buffer_bytes":8224,
  "workload_source":"page.WORKLOAD.canonical.json","workload_bytes":26320,
  "workload_sha256":"92e4f776e90403543b8ed70bd7e9c105a8a86cc39cebaa496bd64a866888850e"},
 {"label":"merge","module":"dyadic_norm_merge","entry":"dyadic_norm_merge_v1",
  "cases":57,"source":"declaration_r3/dyadic_norm_merge.hepta",
  "source_bytes":15868,"source_sha256":"cf9f524625f6781ab5f0a2b0130110817ef6f69af71dd847959e3edd6e90f2af",
  "max_buffer_bytes":92512,
  "workload_source":"merge.WORKLOAD.canonical.json","workload_bytes":97914,
  "workload_sha256":"66a46c4616cd2aa526a9b0c1530ad1a05003bfc6571f6eccd7a1b1c47aa31171"})
SLOT_PREFIX="future-exact-norm90-bd719729-sdk-r4"

def decode_hex(value,max_bytes):
    need(type(value) is str and len(value)%2==0 and len(value)<=2*max_bytes
         and all(c in "0123456789abcdef" for c in value),"FIXED_LOWERCASE_HEX")
    return bytes.fromhex(value)

def fixtures(b):
    raw=b.bytes(b.source_root/FIXTURE_REL)
    need(len(raw)==FIXTURE_BYTES and sha(raw)==FIXTURE_SHA,"UNCHANGED_90_CASES_FILE")
    document=json.loads(raw)
    need(document["schema"]=="hepta.future-exact-norm.fixed-native-cases.v1"
         and type(document["actual_native_executions"]) is int
         and document["actual_native_executions"]==0
         and len(document["cases"])==90,"ORIGINAL_STDLIB_FIXTURES_NOT_NATIVE_EVIDENCE")
    need(b.counts["fixture_records_loaded"]==0,"FIXTURE_LOADING_ONCE_PER_PHASE")
    grouped={x["label"]:[] for x in SUBJECTS};names=set();status_counts={str(i):0 for i in range(4)}
    for index,r in enumerate(document["cases"]):
        b.due()
        need(type(r) is dict and type(r["name"]) is str and r["name"] not in names,"UNIQUE_SAVED_CASE")
        names.add(r["name"])
        matches=[s for s in SUBJECTS if s["module"]==r["module"]]
        need(len(matches)==1,"ONLY_TWO_ORIGINAL_MODULES");spec=matches[0]
        need(type(r["expected_status"]) is int and 0<=r["expected_status"]<=3
             and type(r["output_must_be_unchanged"]) is bool
             and type(r["failure_output_must_be_discarded"]) is bool
             and r["actual_native_executed"] is False,"TYPED_CASE_CONTRACT")
        source_input=decode_hex(r["input_hex"],3232)
        initial_output=decode_hex(r["initial_output_hex"],384)
        b.counts["fixture_input_bytes_decoded"]+=len(source_input)
        b.counts["fixture_initial_output_bytes_decoded"]+=len(initial_output)
        expected_output=None
        if r["expected_output_hex"] is not None:
            expected_output=decode_hex(r["expected_output_hex"],384)
            b.counts["fixture_expected_output_bytes_decoded"]+=len(expected_output)
            need(len(expected_output)==len(initial_output),"EXACT_OUTPUT_EXTENT")
        if r["expected_status"]==0:
            need(expected_output is not None and not r["failure_output_must_be_discarded"],
                 "SUCCESS_FULL_OUTPUT_EXPECTATION")
        else:
            need(expected_output is None,"NO_NEW_FAILURE_SCRATCH_ORACLE")
            need(r["output_must_be_unchanged"] or r["failure_output_must_be_discarded"],
                 "ORIGINAL_FAILURE_OUTPUT_POLICY")
        if r["output_must_be_unchanged"]:
            # A rejected result is discarded even when its sentinel is unchanged.
            expected_output=initial_output
        input_identity={"argument":0,"kind":"readbuf","byte_length":len(source_input),"sha256":sha(source_input)}
        output_identity=(None if expected_output is None else
            {"argument":1,"kind":"mutbuf","byte_length":len(initial_output),"sha256":sha(expected_output)})
        expected={"status":"returned","values":[r["expected_status"]]}
        if output_identity is not None:expected["buffers"]=[input_identity,output_identity]
        case={"function":spec["entry"],
              "arguments":[{"bytes_hex":r["input_hex"]},{"bytes_hex":r["initial_output_hex"]}],
              "expected":expected}
        grouped[spec["label"]].append({"global_index":index,"name":r["name"],"case":case,
             "expected_status":r["expected_status"],"input":input_identity,
             "expected_output":output_identity,"output_bytes":len(initial_output),
             "unchanged":r["output_must_be_unchanged"],
             "discard":r["failure_output_must_be_discarded"],
             "kind":r["fixture_kind"]})
        b.counts["fixture_records_loaded"]+=1;status_counts[str(r["expected_status"])]+=1
    need(status_counts=={"0":63,"1":13,"2":12,"3":2},"ORIGINAL_CASE_STATUS_COUNTS")
    for s in SUBJECTS:need(len(grouped[s["label"]])==s["cases"],"ORIGINAL_33_57_SPLIT")
    return grouped

def workload(spec,rows):
    return {"schema":"hepta.hia.agent.workload.v2",
      "foreign_buffer_exports":[{"function":spec["entry"],"max_buffer_bytes":spec["max_buffer_bytes"]}],
      "cases":[r["case"] for r in rows],"warmup_iterations":0,"repetitions":1}


def fixed_workload_file(b,spec,w):
    # Session.artifact's original canonical bytes; only transport changes.
    from hia_agent_native_qualification import json_bytes
    b.counts["canonical_workload_serializations"]+=1
    raw=json_bytes(w)
    path=b.source_root/spec["workload_source"]
    frozen=b.bytes(path)
    need(len(raw)==spec["workload_bytes"] and sha(raw)==spec["workload_sha256"]
         and raw==frozen and len(raw)<=262144,"EXACT_FROZEN_CANONICAL_WORKLOAD")
    return {"path":str(path),"bytes":len(raw),"sha256":sha(raw)}

def file_workload_session(b,Session,client,label,w,descriptor):
    class FixedWorkloadSession(Session):
        workload_capture_attempts=0
        captured_workload=None
        def artifact(self,content):
            if content is not w:
                return super().artifact(content)
            need(self.workload_capture_attempts==0,"NO_WORKLOAD_ARTIFACT_RETRY")
            self.workload_capture_attempts+=1
            b.counts["workload_path_artifact_attempts"]+=1
            result=self.client.result("hia_artifact",self.arguments(context=False,
              artifact_profile=self.profiles["artifact"],
              source={"kind":"path","path":descriptor["path"],
                "expected_sha256":descriptor["sha256"],"max_bytes":descriptor["bytes"]}))
            b.counts["workload_path_artifact_returns"]+=1
            need(result["byte_length"]==str(descriptor["bytes"])
                 and result["artifact"]["sha256"]==descriptor["sha256"]
                 and result["content_admitted_as_program"] is False
                 and result["execution_authority_granted"] is False,
                 "ORIGINAL_PATH_CAPTURE_EXACT_BYTES_NO_EXECUTION_AUTHORITY")
            self.captured_workload=result
            b.counts["workload_path_artifacts_verified"]+=1
            return result["artifact"]
    return FixedWorkloadSession(client,prefix=SLOT_PREFIX+"/requests/"+label)

def metadata(b):
    def no_child(event,args):
        if event in {"subprocess.Popen","os.system","os.fork"}:
            raise PermissionError("METADATA_HAS_NO_COMPILER_OR_EXECUTION_CHILD")
    sys.addaudithook(no_child)
    b.activate_import_paths()
    grouped=fixtures(b);canonical_workloads={};workload_objects={}
    for s in SUBJECTS:
        source=b.bytes(b.source_root/s["source"])
        need(len(source)==s["source_bytes"] and sha(source)==s["source_sha256"],"REVIEWED_HIA_ASM_BYTES")
        w=workload(s,grouped[s["label"]]);b.counts["workload_serializations"]+=1
        create(b.out/(s["label"]+".WORKLOAD.json"),wire(w))
        canonical_workloads[s["label"]]=fixed_workload_file(b,s,w)
        workload_objects[s["label"]]=w
    service=b.make_service()
    installation=b.installation()
    # Preflight the normal file API and the narrow fd guard before any Core
    # subject admission.  No context, candidate, compiler, runner or lease.
    from hia_agent_native_qualification import Session
    client=StrictRecordedClient(b);captures={}
    for s in SUBJECTS:
        label=s["label"];w=workload_objects[label]
        session=file_workload_session(b,Session,client,label,w,canonical_workloads[label])
        artifact=session.artifact(w)
        need(session.context is None and session.workload_capture_attempts==1,
             "METADATA_PATH_CAPTURE_IS_NOT_EXECUTION_CONTEXT")
        captures[label]={"artifact":artifact,"capture":session.captured_workload}
    need(b.counts["workload_path_artifact_attempts"]==
         b.counts["workload_path_artifact_returns"]==
         b.counts["workload_path_artifacts_verified"]==2,"METADATA_TWO_PATH_CAPTURES")
    need(service.store.db.execute("SELECT COUNT(*) FROM leases WHERE active=1").fetchone()[0]==0,
         "METADATA_HAS_NO_LEASE")
    need(b.counts["compile_entries"]==b.counts["native_runner_entries"]==
         b.counts["reference_runner_entries"]==0,"ZERO_CORE_EMIT_VM_NATIVE_IN_METADATA")
    return {"schema":"hepta.future-exact-norm.sdk-metadata-result.v1",
      "status":"completed_source_environment_metadata",
      "source_freeze_sha256":b.config["source_freeze"]["sha256"],"installation":installation,
      "fixture_file_sha256":FIXTURE_SHA,"fixture_counts":{"page":33,"merge":57},
       "canonical_workload_files":canonical_workloads,"workload_transport":"official_path_capture",
       "metadata_path_capture_receipts":captures,
      "preparation_scope":"schema/bytes/source hashes, ordinary service profiles, two official frozen-file artifact captures; no subject Core or execution",
      "fixture_subject_Core_parse_verify_requested":False,
      "constructor_discovery_Core_parse_verify_may_occur":True,"lease_acquisitions":0,
      "SDK_source_modified":False,"Pocket_arrays_read":0,"model_calls":0,
      "qualification_may_execute_without_new_root_admission":False,
      "statistical_rng_calls_claimed_zero":False,
      "rng_scope_note":"No scientific samples/seeds; ordinary SDK UUID/OS entropy is not audited as zero."}

def check_value(row,case,*,native):
    need(row.get("status")=="returned" and row.get("values")==[case["expected_status"]],
         "EXACT_FIXED_RETURN_CODE")
    if native:need(row.get("mismatch") is False,"NO_NATIVE_VM_MISMATCH")
    buffers=row.get("buffers")
    need(type(buffers) is list and len(buffers)==2
         and buffers[0]==case["input"]
         and buffers[1].get("argument")==1 and buffers[1].get("kind")=="mutbuf"
         and buffers[1].get("byte_length")==case["output_bytes"],"FULL_BUFFER_EXTENT_AND_READONLY_INPUT")
    if case["expected_output"] is not None:
        need(buffers[1]==case["expected_output"],"EXACT_SUCCESS_OR_UNCHANGED_OUTPUT_HASH")
    return buffers[1]["sha256"]

def check_measurements(value,spec,rows):
    n=spec["cases"]
    need(value["outcome"]=="unchanged" and value["planned_workload_complete"] is True
         and value["planned_cases"]==n and len(value["observations"])==n,
         "EXACT_SAME_PROGRAM_QUALIFICATION_COMPLETE")
    records=[]
    for i,case in enumerate(rows):
        e=value["observations"][i]
        need(e["index"]==i and e["function"]==spec["entry"]
             and e["arguments"]==case["case"]["arguments"],"OBSERVATION_ORDER_AND_INPUT")
        hashes={}
        for role in ("baseline","candidate"):
            ref=value["reference_runs"][role];nat=value["native_runs"][role]
            normal=nat["normal"]
            need(ref["status"]=="returned" and ref["termination_confirmed"] is True
                 and ref["returncode"]==0 and ref["report"]["complete"] is True
                 and ref["report"]["completed_cases"]==n
                 and len(ref["report"]["observations"])==n,"FULL_ORIGINAL_VM_REPORT")
            need(normal["status"]=="returned" and normal["termination_confirmed"] is True
                 and normal["returncode"]==0 and normal["report"]["complete"] is True
                 and normal["report"]["warmup"]==0 and normal["report"]["repetitions"]==1
                 and normal["report"]["measured_calls"]==n
                 and normal["report"]["completed_cases"]==n
                 and len(normal["report"]["observations"])==n and nat["traps"]==[],
                 "EXACT_RETURNING_NATIVE_REPORT_NO_EXTRA_TRAPS")
            vm=ref["report"]["observations"][i];native=normal["report"]["observations"][i]
            need(vm==e[role+"_vm"] and native==e[role+"_native"],"RETAINED_AND_SUMMARIZED_REPORT_IDENTITY")
            hashes[role+"_VM"]=check_value(vm,case,native=False)
            hashes[role+"_native"]=check_value(native,case,native=True)
        need(len(set(hashes.values()))==1,"ALL_FOUR_RETAINED_OUTPUT_HASHES_EQUAL")
        records.append({"global_case_index":case["global_index"],"module":spec["label"],
          "module_case_index":i,"name":case["name"],"fixture_kind":case["kind"],
          "expected_status":case["expected_status"],"output_hashes":hashes,
          "full_expected_output_qualified":case["expected_output"] is not None,
          "original_output_unchanged_contract":case["unchanged"],
          "scratch_must_be_discarded":case["discard"],
          "scratch_numeric_value_has_no_mathematical_expectation":case["expected_output"] is None,
          "read_only_input_preserved_all_four":True,"qualified":True})
    return records

def qualification(b):
    b.activate_import_paths()
    rows_by=fixtures(b)
    service=b.make_service();b.compare_preflight()
    from hia_agent_native_qualification import Session
    client=StrictRecordedClient(b);subjects={};all_records=[]
    for spec in SUBJECTS:
        label=spec["label"];b.active_subject=label;b.due(15)
        source=b.bytes(b.source_root/spec["source"])
        need(len(source)==spec["source_bytes"] and sha(source)==spec["source_sha256"],
             "REVIEWED_ASM_EXACT_BYTES")
        rows=rows_by[label];w=workload(spec,rows);b.counts["workload_serializations"]+=1
        wd=create(b.out/(label+".WORKLOAD.json"),wire(w))
        canonical=fixed_workload_file(b,spec,w)
        need(b.preflight["canonical_workload_files"][label]==canonical,
             "METADATA_AND_QUALIFICATION_EXACT_SAME_FROZEN_WORKLOAD_PATH")
        session=file_workload_session(b,Session,client,label,w,canonical)
        cost={"schema":"hepta.hia.agent.cost-policy.v1",
              "external_costs":{"model_tokens":None,"model_wall_ns":None,"discovery_wall_ns":None},
              "external_costs_complete":False,"expected_invocations":"0"}
        cost_ref=session.artifact(cost)
        # Actual context duration never exceeds the remaining outer success budget.
        remaining_ms=(b.deadline_ns-time.monotonic_ns())//1_000_000-10000
        need(remaining_ms>20000,"RESERVE_FOR_REAL_CLEANUP_AND_FSYNC")
        session.freeze(w,budget={"max_candidates":1,"max_model_tokens":0,
           "max_total_wall_ms":min(180000,remaining_ms),"max_native_wall_ms":10000,
           "max_memory_bytes":"268435456","cost_policy":cost_ref})
        need(session.workload_capture_attempts==1 and session.captured_workload is not None,
             "ONE_COMPLETED_OFFICIAL_PATH_CAPTURE_FOR_THIS_CONTEXT")
        candidate=session.import_program(source.decode("utf-8"),format="hia-asm.v1")
        verified=session.verify(candidate)
        need(len(verified["checks"])==1 and verified["checks"][0]["claim"]=="core_admission"
             and verified["checks"][0]["status"]=="proved","ORIGINAL_WHOLE_CORE_ADMISSION")
        built=session.emit(candidate,receipts=[verified["verification_receipt"]])
        encoded=session.encoding(candidate,built)
        need(len(encoded["checks"])==1 and encoded["checks"][0]["claim"]=="encoding_check"
             and encoded["checks"][0]["status"]=="proved","ORIGINAL_REEMISSION_CHECK")
        receipts=[verified["verification_receipt"],encoded["verification_receipt"]]
        evaluated=session.evaluate(built,built,receipts=receipts)
        need(evaluated["report_complete"] is True and evaluated["planned_workload_complete"] is True
             and evaluated["termination_confirmed"] is True and evaluated["outcome"]=="unchanged",
             "ORIGINAL_EVALUATION_RETURNED_COMPLETE")
        measurements=session.read_json(evaluated["measurements"])
        md=create(b.out/(label+".MEASUREMENTS.private.json"),wire(measurements))
        records=check_measurements(measurements,spec,rows)
        cd=create(b.out/(label+".CASE_QUALIFICATION.json"),wire({
            "schema":"hepta.future-exact-norm.sdk-case-qualification.v1","module":label,
            "fixture_source_sha256":FIXTURE_SHA,"cases":records,
            "actual_VM_cases":2*spec["cases"],"actual_native_entries":2*spec["cases"]}))
        # Preserve qualification before any adoption or lease API.
        qd=create(b.out/(label+".CODE_CHECKS.private.json"),wire({
            "context":session.context,"candidate":candidate,"build":built,
            "core_admission":verified,"encoding":encoded,"evaluation":evaluated,
            "measurements":md,"case_qualification":cd,"workload":wd,
             "canonical_workload":canonical,"path_capture":session.captured_workload}))
        slot=SLOT_PREFIX+"/slot/"+label
        adopted=client.result("hia_adopt",session.arguments(target_slot=slot,
          expected_current={"generation":"0","epoch":"0"},candidate_artifact=built["native_artifact"],
          evaluation_receipt=evaluated["evaluation_receipt"],verification_receipts=receipts))
        need(adopted["current"]=={"generation":"1","epoch":"1"},"NEW_ISOLATED_SLOT_ONLY")
        lease=b.acquire(slot)
        need(lease["artifact"]==built["native_artifact"] and lease["generation"]=="1",
             "NEW_REAL_LEASE_OF_QUALIFIED_IMAGE")
        release=b.release(lease)
        subject={"label":label,"context":session.context,"candidate":candidate,"build":built,
           "core_admission":verified,"encoding":encoded,"evaluation":evaluated,
           "workload":wd,"canonical_workload":canonical,
            "path_capture":session.captured_workload,"measurements":md,
            "case_qualification":cd,"pre_adoption_checks":qd,
           "adoption":adopted,"qualification_lease":lease,"lease_release":release,
           "saved_fixtures":spec["cases"],"actual_VM_cases":2*spec["cases"],
           "actual_native_entries":2*spec["cases"],
           "fixed_mathematical_pass_is_model_admission":False}
        create(b.out/(label+".SUBJECT.private.json"),wire(subject))
        subjects[label]=subject;all_records.extend(records);b.counts["modules_completed"]+=1
        b.record({"event":"SUBJECT_COMPLETE","label":label,
                  "new_VM_cases":2*spec["cases"],"new_native_entries":2*spec["cases"]})
    b.active_subject=None
    need(sorted(r["global_case_index"] for r in all_records)==list(range(90)),
         "EXACT_ONCE_FIXED_CASE_COVERAGE_TWO_MODULES")
    expected={"compile_entries":4,"compile_returned_tuples":4,
      "native_runner_entries":4,"reference_runner_entries":4,
      "native_planned_cases_at_entry":180,"VM_planned_cases_at_entry":180,
      "native_runner_terminal_returns":4,"reference_runner_terminal_returns":4,
      "native_calls_reported":180,"VM_cases_reported":180,
      "native_full_success_cases":180,"VM_full_success_cases":180,
      "sdk_acquire_attempts":2,"sdk_acquire_completed":2,
      "sdk_release_attempts":2,"sdk_release_completed":2,"fixture_records_loaded":90,
      "workload_serializations":2,"canonical_workload_serializations":2,
       "workload_path_artifact_attempts":2,"workload_path_artifact_returns":2,
       "workload_path_artifacts_verified":2,"modules_completed":2}
    need(all(b.counts[k]==v for k,v in expected.items()) and not b.active_frames,
         "EXACT_SUCCESS_ROUTE_COUNTS")
    need(service.store.db.execute("SELECT COUNT(*) FROM leases WHERE active=1").fetchone()[0]==0,
         "ALL_NEW_QUALIFICATION_LEASES_RELEASED")
    return {"schema":"hepta.future-exact-norm.sdk-qualification-result.v1",
      "status":"completed_fixed_90_fixture_qualification","all_cases_qualified":True,
      "source_freeze_sha256":b.config["source_freeze"]["sha256"],"fixture_source_sha256":FIXTURE_SHA,
      "installation":b.installation(),"subjects":subjects,
      "unique_saved_cases":90,"VM_actual_completed_cases":180,"native_actual_completed_entries":180,
      "VM_batch_processes":4,"native_batch_processes":4,"core_emit_calls":2,
      "encoding_recompiles":2,"linker_calls_expected_from_unchanged_compile_source":4,
      "status_counts_per_unique_fixture":{"0":63,"1":13,"2":12,"3":2},
      "independent_expected_full_integer_outputs":63,"expected_unchanged_rejection_outputs":19,
      "rejected_discard_only_scratch_without_numeric_oracle":8,
      "baseline_candidate_are_same_fixed_program":True,
      "new_isolated_qualification_slots":2,"all_new_leases_released":True,
      "prior_four_qualification_cases_repeated":False,
      "prior_ten_candidate_transactions_repeated":False,
      "full_image_582_entry_step_executed":False,
      "model_or_original_Pocket_arrays_read":False,"production_adoption_count":0,
      "original_norm_report_gate_required_separately":True,"future_gate_only":True,
      "native_universal_refinement_proved":False,
      "same_original_parent_complete_image_custody_proved":False,
      "whole_A_actual_domain_qualified":False,
      "nested_matmul_forward_error_qualified":False,
      "Brier_ACT_NDU_profit_or_generalization_improvement_claimed":False,
      "scientific_random_samples_generated":0,
       "source_revision":4,"workload_transport":"official_path_capture",
       "previous_r3_failed_run_is_not_promoted":True,
       "previous_r3_page_cases_repeated_in_this_full_90_qualification":33}
