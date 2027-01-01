# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Native artifact stage -> original norm -> inverse, for one saved candidate.
No CLI, environment factory, selection, features or quality rows. Root supplies
source-admitted objects, retained native leases and a bounded outer deadline.
"""
import time
from pocket_scorer3_bytes import need,digest
from pocket_factor_owner import Scorer3AOwner,AlwaysRestoreIssuer
from original_parent_budget import OriginalParentBudgetProbe

def qualify_one_saved_candidate(owner,probe,parameter_lease,*,key_prefix,deadline):
    need(type(owner) is Scorer3AOwner and type(probe) is OriginalParentBudgetProbe,
         "EXACT_REVIEWED_ADAPTERS_NO_REFERENCE_BACKEND")
    need(owner.plan==probe.plan and type(owner.issuer) is AlwaysRestoreIssuer,
         "SAME_FROZEN_CANDIDATE_AND_NEGATIVE_POLICY")
    need(type(key_prefix) is str and 1<=len(key_prefix)<=120,"BOUND_REQUEST_KEY")
    need(type(deadline) is float and time.monotonic()<deadline-5.0,
         "ROOT_TOTAL_DEADLINE_WITH_RESTORE_RESERVE")
    started=time.monotonic();before_records=len(owner.backend.log)
    initial=owner.inspect()
    need(initial["state"]=="ready" and initial["generation"]==0
         and initial["epoch"]==0 and initial["reservation"] is None,
         "NEW_ONCE_OWNER_STARTING_CHILD")
    need(owner.read(initial["artifact"])==owner.plan.before_a,"EXACT_INITIAL_A")
    stage_key=key_prefix+":stage";decision_key=key_prefix+":always-restore"
    # Not an automatic retry/reconciliation dispatcher. An unconfirmed call keeps
    # the original durable owner/lease and never starts a substitute operation.
    stage=owner.stage(stage_key,initial,parameter_lease,
                      [list(x) for x in owner.plan.edits],
                      candidate_sha256=digest(owner.plan.selected_a),mode="buffer")
    need(stage["status"]=="staged" and stage["active_parent_unchanged"] is True,
         "COMPLETE_NATIVE_STAGE")
    pending=stage["head"]
    adapter_artifact=None;budget=None;body_error=None
    try:
        need(time.monotonic()<deadline-5.0,"BODY_STOP_RESERVE_FOR_INVERSE")
        adapter_artifact=owner.retain_full_candidate(pending)
        native_a=owner.read(stage["candidate_artifact"])
        budget=probe.verify_native_a(native_a)
    except Exception as exc:
        body_error={"type":type(exc).__name__,"message":str(exc)}
    need(time.monotonic()<deadline-3.0,"NO_NEW_INVERSE_AFTER_ROOT_DEADLINE_RESERVE")
    policy=owner.issuer.policy_bytes()
    policy_artifact=owner.backend.put(policy,"pocket-native-always-restore-policy",
       {"selection":owner.plan.name,"quality_acceptance_authorized":False})
    decision=owner.decide(decision_key,pending,policy_artifact)
    need(decision["status"]=="quality_rejected_rolled_back"
         and decision["complete_parent_restored"] is True
         and decision["production_applied"] is False,"ORIGINAL_EXACT_NATIVE_INVERSE")
    restored_adapter=owner.retain_full_restoration(decision)
    need(time.monotonic()<deadline,"NO_LATE_TERMINAL_NATIVE_OBSERVATION")
    terminal=owner.observe_control(decision_key)
    final=owner.inspect()
    need(final["generation"]==0 and final["epoch"]==2
         and final["state"]=="ready" and final["reservation"] is None
         and owner.read(final["artifact"])==owner.plan.before_a,
         "ORIGINAL_ACTIVE_CHILD_ARTIFACT_UNCHANGED")
    need(owner.read(restored_adapter)==owner.plan.before_adapter,
         "COMPLETE_SAFETENSORS_ORIGINAL_BYTES_RESTORED")
    records=owner.backend.log[before_records:]
    # Successful scope: 2 parameter pages + stage/negative/terminal transitions.
    # Exceptions issue no fabricated attempts count; original lease owner records
    # remain authoritative even when this backend did not receive a response.
    need(len(records)==5 and all(r.get("native_calls")==1 for r in records),
         "EXACT_FIVE_RETURNED_NATIVE_OPERATIONS")
    need(time.monotonic()<deadline,"TOTAL_QUALIFICATION_DEADLINE")
    qualified=(body_error is None and budget is not None
               and budget["original_norm_report"]["within_profile"] is True
               and probe.last_restore_verified is True)
    return {
      "schema":"hepta.pocket.scorer3.native-roundtrip-result.v1",
      "status":"completed_native_byte_and_original_budget_qualification" if qualified
               else "completed_exact_restore_with_body_or_budget_rejection",
      "selection":owner.plan.name,
      "selected_adapter_sha256":owner.plan.binding["selected_adapter_sha256"],
      "changed_words":len(owner.plan.edits),"candidate_artifact":adapter_artifact,
      "restored_adapter_artifact":restored_adapter,
      "stage":stage,"decision":decision,"terminal_observation":terminal,
      "original_norm":budget,"known_body_error":body_error,
      "counts":{"native_parameter_page_calls":2,"native_transition_calls":3,
                "native_acceptance_calls":0,"confirmed_native_return_records":len(records),
                "original_norm":dict(probe.counts),"new_candidates_selected":0,
                "head_forward_calls":0,"training_steps":0,"holdout_rows_read":0},
      "elapsed_before_owner_receipt_fsync_seconds":time.monotonic()-started,
      "exact_native_adapter_artifact_bytes_restored":True,
      "private_budget_receiver_restored":probe.last_restore_verified is True,
      "production_applied":False,
      "model_quality_evaluated":False,"native_budget_computation":False,
      "native_live_tensor_pointer_patch_claimed":False,
      "old_profile_reuse_for_new_checkpoint_authorized":False,
      "unknown_auto_retry":False}


def prepare_and_qualify_case(*,database,backend,parameter_lease,transition_lease,
                            transition_qualification_receipt,torch,model_module,
                            resident_module,oracle_module,adapter_parser,plan,
                            snapshot_tensors,numeric_contract_raw,
                            independent_admission,expected_admission_sha256,
                            key_prefix,deadline):
    """Concrete connection point for the existing admitted Runtime owner.

    Every dependency is explicit. There is no fallback environment, generated
    candidate or fabricated lease. Root authenticates the admission digest,
    freezes the actual Runtime service/import closure and owns lease release.
    """
    from pathlib import Path
    from leased_backend import LeasedBackend
    from pocket_scorer3_bytes import bind_reviewed_contract
    from pocket_factor_owner import TransitionOnlyControl
    from original_norm_receiver import make_original_norm_receiver
    need(type(backend) is LeasedBackend,"REAL_ORIGINAL_RETAINED_HIA_BACKEND")
    need(time.monotonic()<deadline-5.0,"NO_DEADLINE_RESET_DURING_SETUP")
    path=Path(database)
    need(path.is_absolute() and path.resolve()==path and not path.exists()
         and path.parent.is_dir(),"NEW_PRIVATE_OWNER_DATABASE_ONLY")
    sealed=bind_reviewed_contract(plan,numeric_contract_raw,independent_admission,
                                  expected_admission_sha256=expected_admission_sha256)
    context=make_original_norm_receiver(torch,model_module,resident_module,
                                        oracle_module,adapter_parser,plan,snapshot_tensors)
    probe=OriginalParentBudgetProbe(torch,context,oracle_module,plan)
    issuer=AlwaysRestoreIssuer(plan,sealed["numeric_contract_sha256"])
    control=TransitionOnlyControl(backend,transition_lease=transition_lease,
                                  admission_receipt=transition_qualification_receipt)
    owner=Scorer3AOwner(str(path),backend,plan=plan,sealed_binding=sealed,
                       native_control=control,quality_issuer=issuer)
    try:
        initial=backend.put(plan.before_a,"pocket-original-child-scorer3-a",
                {"full_adapter_sha256":plan.binding["starting_child_adapter_sha256"],
                 "tensor_name":"model.scorer.3.A","source":"EXACT_FROZEN_CHILD_BYTES"})
        owner.initialize(initial,sealed)
        result=qualify_one_saved_candidate(owner,probe,parameter_lease,
                                           key_prefix=key_prefix,deadline=deadline)
        result["receiver_counts"]=dict(context["receiver_counts"])
        result["numeric_contract_sha256"]=sealed["numeric_contract_sha256"]
        result["independent_admission_sha256"]=expected_admission_sha256
        return result
    finally:
        # Closing the original SQLite handle does not retire any UNKNOWN native
        # invocation, undo its reservation, or claim process-wide memory restore.
        owner.db.close()
