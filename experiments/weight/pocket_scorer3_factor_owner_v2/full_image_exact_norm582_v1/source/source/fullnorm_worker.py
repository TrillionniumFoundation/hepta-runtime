"""One complete-image scope; all science requires a separately signed Root gate."""
import time
ENTRY_NS=time.monotonic_ns()
import argparse,importlib,json,os,resource,signal,sys,traceback
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from fullnorm_common import need,wire,create
from fullnorm_boundary import Boundary

def main():
    parser=argparse.ArgumentParser()
    for key in ("config","config_sha256","admission","admission_sha256","deadline_ns"):
        parser.add_argument("--"+key,required=True)
    a=parser.parse_args();absolute=int(a.deadline_ns)
    need(time.monotonic_ns()<absolute,"NO_LATE_WORKER_START")
    def deadline(*_):raise TimeoutError("same-image full norm absolute worker deadline")
    def cpu(*_):raise TimeoutError("same-image full norm fixed CPU limit")
    signal.signal(signal.SIGALRM,deadline);signal.signal(signal.SIGXCPU,cpu)
    signal.setitimer(signal.ITIMER_REAL,(absolute-time.monotonic_ns())/1e9)
    signal.pthread_sigmask(signal.SIG_UNBLOCK,{signal.SIGALRM,signal.SIGXCPU})
    b=None
    try:
        b=Boundary(a.config,a.config_sha256,a.admission,a.admission_sha256,absolute)
        module=importlib.import_module("fullnorm_phase")
        result=module.run(b)
        sys.setprofile(None);b.due();b.close_service();b.verify_all()
        need(b.access_audit["unbound_task_refusals"]==0 and
          b.access_audit["frozen_write_refusals"]==0,"NO_UNBOUND_TASK_INPUT_OR_IMMUTABLE_WRITE")
        need(b.capture_counts["original_norm_attempts"]==b.capture_counts["original_norm_returns"]==1
          and b.capture_counts["effective_entries"]==b.capture_counts["effective_returns"]==3
          and b.capture_counts["saved_A_install_attempts"]==b.capture_counts["saved_A_install_completed"]==1
          and b.capture_counts["restore_attempts"]==b.capture_counts["restore_completed"]==1,
          "ONE_ORIGINAL_NORM_ON_THREE_CAPTURED_IMAGES_AND_EXACT_RESTORE")
        need(b.counts["compile_entries"]==b.counts["reference_runner_entries"]==0,
          "NO_COMPILER_OR_VM_SCOPE")
        original_rejected=result["status"]=="completed_original_gate_rejection"
        planned=0 if original_rejected else 582
        need(result["status"] in ("completed_original_gate_rejection","completed_exact_gate_evaluation")
          and b.counts["native_runner_entries"]==b.counts["native_runner_terminal_returns"]==
          b.counts["native_calls_reported"]==b.counts["native_full_success_cases"]==planned,
          "FINAL_EXACT_NATIVE_ACCOUNTING")
        need(b.counts["sdk_acquire_attempts"]==b.counts["sdk_acquire_completed"]==
          b.counts["sdk_release_attempts"]==b.counts["sdk_release_completed"]==
          (0 if original_rejected else 2),"EVERY_NEW_LEASE_RELEASED")
        if original_rejected:
            need(b.counts["service_constructor_attempts"]==b.counts["service_constructor_completed"]==
              b.counts["formal_image_path_captures"]==b.counts["page_reference_calls"]==
              b.counts["merge_reference_calls"]==0,"ORIGINAL_REJECTION_BEFORE_NEW_SDK_OR_REFERENCE")
        else:
            need(b.counts["service_constructor_attempts"]==b.counts["service_constructor_completed"]==1
              and b.counts["formal_image_path_captures"]==6
              and b.counts["page_reference_calls"]==578 and b.counts["merge_reference_calls"]==4,
              "COMPLETE_CAPTURE_REFERENCE_AND_SERVICE_ACCOUNTING")
        result.update({"counts_finalized":True,"source_input_environment_postcheck":True,
          "actual_route_counts":dict(b.counts),"same_image_counts":dict(b.capture_counts),
          "closure_reads":dict(b.read_counts),"input_access_audit":dict(b.access_audit),
          "fd_open_guard":dict(b.open_guard_metadata),"phase_config":b.config_descriptor,
          "root_admission":b.admission_descriptor,"phase_worker_entry_ns":str(ENTRY_NS),
          "absolute_success_deadline_ns":str(absolute),
          "elapsed_worker_before_receipt_fsync_seconds":(time.monotonic_ns()-ENTRY_NS)/1e9,
          "worker_rusage_cpu_seconds_before_receipt_fsync":
              resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime,
          "SDK_subprocess_rusage_cpu_seconds_before_receipt_fsync":
              resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,
          "timing_scope":"prefix before final receipt fsync/close; owner and provider remain authoritative",
          "full_runtime_image_byte_identity_claimed":False,"automatic_retry":False,
          "target_call_scope":"the 582 declared public Core export invocations, not every helper instruction",
          "ordinary_constructor_discovery_Core_parse_verify_can_occur":not original_rejected,
          "new_finite_image_scope_is_not_original90_or_Pocket_training_replay":True})
        create(b.out/"RESULT.private.json",wire(result));b.due()
    except BaseException as exc:
        sys.setprofile(None)
        if b is not None:
            failure={"schema":"hepta.full-image-exact-norm582.failure.v1",
              "status":"failed_or_unknown_not_retried","counts_finalized":False,
              "counts_snapshot_not_finalized":True,
              "attempt_and_entry_counters_record_started_operations":True,
              "return_and_completed_counters_are_completed_lower_bounds":True,
              "word_pairs_credit_only_complete_integer_reference_pages":True,
              "counts_snapshot":dict(b.counts),"same_image_counts_snapshot":dict(b.capture_counts),
              "unreturned_runner_entry_records":list(b.active_frames.values()),
              "native_unconfirmed_entry_upper_bound":b.counts["native_runner_entries"]-b.counts["native_calls_reported"],
              "zero_confirmed_calls_does_not_prove_no_work":True,
              "local_unknown_marker":b.unknown,
              "original_SQL_journal_host_cgroup_must_be_observed_after_unknown":True,
              "input_access_audit":dict(b.access_audit),"fd_open_guard":dict(b.open_guard_metadata),
              "private_tensor_restore_not_inferred_from_worker_exit":True,
              "exception":{"type":type(exc).__name__,"message":str(exc)},
              "traceback":traceback.format_exc(),"production_adoption_count":0}
            try:create(b.out/"FAILURE.private.json",wire(failure))
            except BaseException:pass
        raise
    finally:
        sys.setprofile(None)
        if b is not None:b.close()
    need(time.monotonic_ns()<absolute,"FINAL_FSYNC_CLOSE_WITHIN_ORIGINAL_SUCCESS_DEADLINE")
    return 0

if __name__=="__main__":raise SystemExit(main())
