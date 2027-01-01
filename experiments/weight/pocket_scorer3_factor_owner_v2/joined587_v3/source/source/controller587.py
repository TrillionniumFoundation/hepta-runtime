"""One retained original owner transaction, never a positive-quality issuer.

The imported original owner, FixedPlan, lowerer, flow contract, image capture and
582 consumer stay byte-bound and unmodified. This module connects them in one
new Root-admitted scope. There is no import-time operation or replay entry.
"""
from __future__ import annotations
import json
import sys
from fullnorm_common import need, sha, wire, create
from lower_to_existing_stage import lower_ir, owner_wire
from always_restore_flow import drive_once
from existing_owner_controller import _ExistingOwnerPorts
from parameter_profile import ParameterProfile

PARAMETER_SLOTS = {"page":"pocket768-bd719729-isolated-sdk-v1/page",
                   "transition":"pocket768-bd719729-isolated-sdk-v1/transition"}

class SameImageFact:
    def __init__(self,b,torch,context,oracle,plan):
        self.b=b;self.torch=torch;self.context=context;self.oracle=oracle;self.plan=plan
        self.state="NOT_ENTERED";self.result=None

    def closed_for_restore(self):
        return self.state in ("NOT_ENTERED","PRIVATE_RESTORED_NO_NORM_STARTED",
                              "NORM_ALL_RETURNED_AND_RELEASED") and not self.b.parameter_profile.unknown

    def run(self, *, stage_context, native_container):
        from image_capture import capture_same_original_images,persist_capture
        from native_pages import run_complete
        need(self.state=="NOT_ENTERED" and native_container==self.plan.selected_adapter,
             "ONE_SAME_ACTUAL_NATIVE_COMPLETE_CONTAINER")
        need(self.b.service is None and sys.getprofile() is None and not self.b.unknown,
             "CAPTURE_BEFORE_NORM_SERVICE_WITH_EXCLUSIVE_PROFILE")
        self.b.due(65)
        self.state="PRIVATE_CAPTURE_OR_RESTORE_UNCONFIRMED"
        captured=capture_same_original_images(self.torch,self.context,self.oracle,self.plan,
          deadline=self.b.norm_deadline_ns/1e9,counters=self.b.capture_counts)
        self.state="PRIVATE_RESTORED_NO_NORM_STARTED"
        need(captured.plan_binding_json==self.plan.binding_json,"SAME_FULL_FIXED_PLAN")
        capture,desc=persist_capture(captured,self.b.out/"captured_images",deadline=self.b.norm_deadline_ns/1e9)
        self.b.counts["original_norm_calls"]=self.b.capture_counts["original_norm_returns"]
        self.b.counts["effective_F32_image_files"]=6
        prefix={"schema":"hepta.target-word.original-owner.same-image-fact.v2",
          "stage_context_sha256":sha(owner_wire(stage_context)),
          "native_complete_adapter_sha256":sha(native_container),
          "candidate_a_sha256":sha(self.plan.selected_a),
          "full_fixed_plan_binding_sha256":sha(self.plan.binding_json),
          "original_parent_snapshot_sha256":self.plan.binding["parent_snapshot_manifest_sha256"],
          "original_parent_effective_anchors":self.plan.binding["parent_effective_anchors"],
          "capture":desc,"original_norm_report":capture["original_norm_report"],
          "saved_selected_A_equals_actual_native_A":True,
          "capture_source_origin_label_rewritten":False,
          "private_A_and_all_original_state_restored_before_norm_native":True,
          "numeric_fact_is_acceptance_authority":False,"production_adoption_count":0}
        if not capture["original_cpu_gate_accepted"]:
            self.result=dict(prefix,original_cpu_gate_pass=False,exact_additional_gate_pass=None,
                             new_norm_native_calls=0,all_new_norm_leases_released=True)
            return self.result
        self.b.bound_open_guard.register_completed_capture(capture)
        # Baseline was taken before EITHER constructor. It is the current
        # post-582 state, not the old two-lease qualification snapshot.
        baseline=self.b.baselines.rows["norm"]["tables"]
        self.state="NORM_SERVICE_OR_NATIVE_SCOPE_UNCONFIRMED"
        self.b.deadline_ns=self.b.norm_deadline_ns
        sys.setprofile(self.b.profile)
        try:
            self.b.make_service()
            self.b.baselines.ensure_same_inode("norm",self.b.service.store.db)
            answer=run_complete(self.b,capture,baseline)
            self.b.baselines.check_sequences("norm",self.b.service.store.db)
            need(not self.b.unknown and not self.b.active_frames and self.b.active_native is None
                 and self.b.counts["native_runner_entries"]==self.b.counts["native_runner_terminal_returns"]==
                     self.b.counts["native_full_success_cases"]==582
                 and self.b.counts["sdk_acquire_completed"]==self.b.counts["sdk_release_completed"]==2,
                 "ALL_ORIGINAL_NORM_CALLS_AND_LEASES_CLOSED")
            self.state="NORM_ALL_RETURNED_AND_RELEASED"
            self.result=dict(prefix,original_cpu_gate_pass=True,
              exact_additional_gate_pass=answer["exact_additional_gate_pass"],
              new_norm_native_calls=582,all_new_norm_leases_released=True,original_complete_result=answer)
        except BaseException:
            self.state="UNKNOWN_NORM_NATIVE_OR_LEASE_SCOPE"
            raise
        finally:
            sys.setprofile(None)
            self.b.deadline_ns=self.b.success_deadline_ns
        return self.result

class OriginalPorts(_ExistingOwnerPorts):
    def stage(self):
        with self.numerics.b.parameter_profile.operation_scope("stage"):
            return super().stage()

    def always_restore(self,expected):
        with self.numerics.b.parameter_profile.operation_scope("restore"):
            return super().always_restore(expected)

    def observe_original_commit(self):
        with self.numerics.b.parameter_profile.operation_scope("postcommit"):
            return super().observe_original_commit()

def acquire_parameter_leases(b):
    q=b.parameter_qualification; service=b.parameter_service
    leases={};b.parameter_leases=leases
    for label in ("page","transition"):
        b.due(45);subject=q["subjects"][label]
        need(subject["slot"]==PARAMETER_SLOTS[label],"ORIGINAL_FIXED_PARAMETER_SLOT")
        old=subject["released_qualification_lease"]
        active=service.store.db.execute("SELECT active FROM leases WHERE id=?",(old["id"],)).fetchone()
        need(active is not None and active[0]==0,"QUALIFICATION_LEASE_RELEASED_NOT_REUSED")
        raw,_=service.store.get(subject["qualification_receipt"]);receipt=json.loads(raw)
        need(sha(raw)==subject["qualification_receipt"]["sha256"]
             and receipt["evaluation"]==subject["evaluation"] and receipt["release"]["released"] is True,
             "ORIGINAL_PARAMETER_QUALIFICATION_RECEIPT")
        code,metadata,_=service._native(subject["qualified_artifact"])
        context=service._context(metadata["context"])
        need(sha(code)==subject["qualified_artifact"]["sha256"]
             and metadata["context"]==subject["context"] and metadata["output_kind"]=="shared"
             and type(context["budget"]["max_native_wall_ms"]) is int
             and 0<context["budget"]["max_native_wall_ms"]<=10000
             and int(context["budget"]["max_memory_bytes"])<=268435456,
             "ORIGINAL_QUALIFIED_PARAMETER_CONTEXT_WITHIN_RESTORE_RESERVE")
        b.parameter_counts["acquire_attempts"]+=1
        b.record({"event":"PARAMETER_ACQUIRE_INTENT","slot":subject["slot"]})
        value=service.acquire_slot(subject["slot"])
        b.parameter_counts["acquire_completed"]+=1
        # Register returned leases before any later validation or logging can
        # fail; incomplete scopes are preserved, not silently reacquired.
        leases[label]=value
        b.record({"event":"PARAMETER_ACQUIRE_RETURN","label":label,"lease":value})
        old_ids={r["id"] for r in b.baselines.rows["parameter"]["tables"]["leases"]["rows"]}
        need(value["id"] not in old_ids and value["artifact"]==subject["qualified_artifact"]
             and value["generation"]=="1","FRESH_ACTUAL_PARAMETER_LEASE")
    need(len({x["id"] for x in leases.values()})==2,"TWO_DIFFERENT_FRESH_PARAMETER_LEASES")
    return leases

def run(b):
    # Import paths contain only the new finite controller, unchanged fullnorm
    # support, and the original input-bound owner/model source. No constructors
    # for a model/layer are called by the original norm receiver.
    import torch
    need(torch.__version__=="2.9.1+cpu","ORIGINAL_BOUND_TORCH_CPU")
    torch.set_num_threads(1);torch.set_num_interop_threads(1)
    need(torch.get_num_threads()==torch.get_num_interop_threads()==1,"ONE_TORCH_THREAD")
    from fullnorm_phase import original_modules,snapshots
    from pocket_scorer3_bytes import make_fixed_plan,PARSER_SHA
    from original_norm_receiver import make_original_norm_receiver
    from leased_backend import LeasedBackend
    from pocket_factor_owner import Scorer3AOwner,AlwaysRestoreIssuer,TransitionOnlyControl
    import importlib
    from pathlib import Path
    for name,expected_source in b.original_owner_sources.items():
        module=importlib.import_module(name[:-3]);path=str(Path(module.__file__).resolve())
        need(path==b.original_owner_paths[name] and path in b.frozen
             and b.frozen[path]["sha256"]==expected_source["sha256"]
             and b.frozen[path]["bytes"]==expected_source["bytes"],"EXACT_LOADED_ORIGINAL_OWNER_MODULE")
    model,resident,oracle,parser=original_modules(b);manifest,snap=snapshots(b)
    child=b.bytes(b.input_root/"CHILD.adapter.safetensors")
    selected=b.bytes(b.input_root/"DIRECT_RIDGE.adapter.safetensors")
    plan=make_fixed_plan(parser,child,selected,"DIRECT_RIDGE",manifest,parser_source_sha256=PARSER_SHA)
    context=make_original_norm_receiver(torch,model,resident,oracle,parser,plan,snap)
    need(b.baselines is not None and b.parameter_service is None and b.service is None,
         "THREE_CURRENT_BASELINES_PRECEDE_ANY_CONSTRUCTOR")
    b.make_parameter_service()
    b.baselines.ensure_same_inode("parameter",b.parameter_service.store.db)
    backend=LeasedBackend(b.parameter_service)
    need(type(backend) is LeasedBackend and backend.page_hook is None,"UNCHANGED_ORIGINAL_LEASED_BACKEND")
    leases=acquire_parameter_leases(b)
    before=b.baselines.rows["owner"]["head"]
    sealed=before["tensor_binding"]
    need(sealed["selected_adapter_sha256"]==plan.binding["selected_adapter_sha256"]
         and sealed["numeric_contract_sha256"]==b.config["original_numeric_contract"]["sha256"]
         and sealed["independent_admission_sha256"]==b.config["original_candidate_admission"]["sha256"],
         "ORIGINAL_OWNER_SEALED_BINDING_NOT_REWRITTEN")
    issuer=AlwaysRestoreIssuer(plan,sealed["numeric_contract_sha256"])
    control=TransitionOnlyControl(backend,transition_lease=leases["transition"],
       admission_receipt=b.parameter_qualification["subjects"]["transition"]["qualification_receipt"])
    owner=Scorer3AOwner(str(b.owner_db_path),backend,plan=plan,sealed_binding=sealed,
                       native_control=control,quality_issuer=issuer,recovery_issuer=None)
    b.owner=owner;b.baselines.ensure_same_inode("owner",owner.db)
    need(owner_wire(owner.inspect())==owner_wire(before),"FULL_CURRENT_TYPED_HEAD_BEFORE_STAGE")
    # There is deliberately no owner.initialize(), SQL rewrite, receiver
    # rebasing, positive acceptance capability or replacement recovery issuer.
    raw_ir=b.bytes(b.config["target_word_ir"]["path"])
    lowered=lower_ir(raw_ir,original_fixed_plan=plan,observed_ready_head=owner.inspect())
    stage_key=lowered["original_stage_arguments"]["key"]
    decision_key=b.config["decision_key"]
    need(type(decision_key) is str and decision_key!=stage_key and len(decision_key)<=200
         and stage_key==b.config["stage_key"],"EXACT_NEW_OPERATION_KEYS")
    need(not owner.db.execute("SELECT request_key FROM operations WHERE request_key IN (?,?)",
                              (stage_key,decision_key)).fetchall(),"NO_OLD_REQUEST_OR_UNKNOWN_REENTRY")
    policy=next(x for x in b.previous_transaction["case_results"]
                if x["selection"]=="DIRECT_RIDGE")["decision"]["decision_artifact"]
    need(owner.read(policy)==issuer.policy_bytes(),"EXACT_ORIGINAL_NEGATIVE_POLICY_ARTIFACT")
    b.parameter_profile=ParameterProfile(b)
    numeric=SameImageFact(b,torch,context,oracle,plan)
    ports=OriginalPorts(owner,lowered,leases["page"],decision_key,policy,numeric,
                        lambda e:b.record({"event":e}))
    result=drive_once(ports)
    create(b.out/"FLOW_RESULT.private.json",wire(result))
    need(result["pass"] is True and not result["unknown_preserved"],"ONE_CONFIRMED_ORIGINAL_RESTORED_FLOW")
    parameter_counts=b.parameter_profile.finalized()
    need(len(backend.log)==5 and all(r["native_calls"]==1 for r in backend.log),"FIVE_ORIGINAL_BACKEND_RETURNS")
    # All five calls and both restoration identities precede lease release.
    releases={}
    for label in ("page","transition"):
        b.due(5);b.parameter_counts["release_attempts"]+=1
        b.record({"event":"PARAMETER_RELEASE_INTENT","lease":leases[label]})
        value=b.parameter_service.release_slot(leases[label])
        b.parameter_counts["release_completed"]+=1;releases[label]=value
        need(value["released"] is True,"REAL_PARAMETER_RELEASE")
        b.record({"event":"PARAMETER_RELEASE_RETURN","lease":leases[label],"result":value})
    owner_after=b.baselines.compare_owner(owner,before,owner.inspect(),stage_key,decision_key)
    parameter_after,added=b.baselines.compare_parameter(b.parameter_service,leases)
    fact=numeric.result
    planned=582 if fact["original_cpu_gate_pass"] else 0
    need(b.counts["native_runner_entries"]==b.counts["native_runner_terminal_returns"]==
         b.counts["native_full_success_cases"]==planned,"EXACT_NEW_NORM_COUNTS")
    return {"schema":"hepta.target-word.original-owner587.result.v1",
      "status":"completed_always_restored_587" if planned else "completed_always_restored_original_gate_rejection",
      "flow":result,"numeric_fact":fact,"parameter_profile":parameter_counts,
      "parameter_backend_log":backend.log,"parameter_leases":leases,"parameter_releases":releases,
      "parameter_SQL_after":parameter_after,"parameter_SQL_added_rows":added,"owner_SQL_after":owner_after,
      "parameter_native_calls":5,"norm_native_calls":planned,"total_native_calls":5+planned,
      "original_norm_calls":1,"original_full_effective_calls":3,"complete_F32_word_pairs":591104 if planned else 0,
      "host_integer_page_references":578 if planned else 0,"host_integer_merge_references":4 if planned else 0,
      "new_parameter_leases":2,"new_norm_leases":2 if planned else 0,
      "all_new_leases_released":True,"all_original_adapter_bytes_restored":True,
      "private_receiver_state_restored":True,"new_owner_generation_delta":0,"new_owner_epoch_delta":2,
      "new_compiler_calls":0,"new_VM_cases":0,"native_acceptance_calls":0,
      "model_forward_calls":0,"training_steps":0,"new_candidate_selection":0,
      "live_model_tensor_pointer_patch_claimed":False,
      "native_parameter_artifact_and_private_budget_receiver_are_byte_joined":True,
      "production_adoption_count":0,"numeric_fact_is_acceptance_authority":False,
      "scientific_sampler_calls":0,"all_import_or_runtime_entropy_claimed_zero":False}
