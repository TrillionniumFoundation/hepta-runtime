"""Future Root-only execution entry. Source preparation never invokes main."""
import time
ENTRY_NS=time.monotonic_ns()
import argparse,json,resource,signal,sys,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT/"upstream_fullnorm/source"))
sys.path.insert(0,str(ROOT/"support_contract"))
sys.path.insert(0,str(ROOT/"source"))
from fullnorm_common import need,wire,create
from owner587_boundary import Boundary

def main():
    p=argparse.ArgumentParser()
    for key in ("config","config_sha256","admission","admission_sha256","deadline_ns"):
        p.add_argument("--"+key,required=True)
    a=p.parse_args();absolute=int(a.deadline_ns)
    def alarm(*_):raise TimeoutError("owner587 absolute success deadline")
    def cpu(*_):raise TimeoutError("owner587 fixed CPU limit")
    signal.signal(signal.SIGALRM,alarm);signal.signal(signal.SIGXCPU,cpu)
    need(time.monotonic_ns()<absolute,"NO_LATE_WORKER_START")
    signal.setitimer(signal.ITIMER_REAL,(absolute-time.monotonic_ns())/1e9)
    signal.pthread_sigmask(signal.SIG_UNBLOCK,{signal.SIGALRM,signal.SIGXCPU})
    b=None
    try:
        b=Boundary.__new__(Boundary)
        Boundary.__init__(b,a.config,a.config_sha256,a.admission,a.admission_sha256,absolute)
        b.activate_import_paths()
        from controller587 import run
        result=run(b)
        sys.setprofile(None)
        need(b.parameter_counts["constructor_attempts"]==b.parameter_counts["constructor_completed"]==1
             and b.parameter_counts["acquire_attempts"]==b.parameter_counts["acquire_completed"]==
                 b.parameter_counts["release_attempts"]==b.parameter_counts["release_completed"]==2,
             "REAL_PARAMETER_SERVICE_AND_TWO_FRESH_RELEASED_LEASES")
        expected=582 if result["norm_native_calls"] else 0
        need(b.counts["service_constructor_attempts"]==b.counts["service_constructor_completed"]==(1 if expected else 0)
             and b.counts["sdk_acquire_attempts"]==b.counts["sdk_acquire_completed"]==
                 b.counts["sdk_release_attempts"]==b.counts["sdk_release_completed"]==(2 if expected else 0),
             "REAL_NORM_SERVICE_AND_LEASE_COUNTS")
        need(b.capture_counts["original_norm_attempts"]==b.capture_counts["original_norm_returns"]==1
             and b.capture_counts["effective_entries"]==b.capture_counts["effective_returns"]==3
             and b.capture_counts["saved_A_install_attempts"]==b.capture_counts["saved_A_install_completed"]==1
             and b.capture_counts["restore_attempts"]==b.capture_counts["restore_completed"]==1,
             "ONE_ORIGINAL_NORM_THREE_SAME_IMAGES_PRIVATE_RESTORATION")
        need(not b.unknown and not b.active_frames and b.active_native is None
             and b.counts["compile_entries"]==b.counts["reference_runner_entries"]==0,
             "NO_NEW_COMPILE_VM_OR_UNKNOWN_NATIVE")
        b.close_services_only()
        b.verify_all();b.due(10)
        from closed_custody import preserve
        custody=preserve(b)
        need(b.access_audit["unbound_task_refusals"]==b.access_audit["frozen_write_refusals"]==0,
             "NO_UNBOUND_READ_OR_FROZEN_WRITE")
        result.update(counts_finalized=True,source_input_environment_postcheck=True,
          norm_route_counts=dict(b.counts),parameter_route_counts=dict(b.parameter_counts),
          same_image_counts=dict(b.capture_counts),closed_three_store_custody=custody,
          actual_cgroup_observation=b.cgroup_observation,
          actual_cgroup_observation_file=b.cgroup_observation_descriptor,input_access_audit=dict(b.access_audit),
          closure_reads=dict(b.read_counts),phase_config=b.config_descriptor,root_admission=b.admission_descriptor,
          source_freeze=b.config["source_freeze"],current_metadata=b.config["actual_metadata"],
          elapsed_before_final_result_fsync_seconds=(time.monotonic_ns()-ENTRY_NS)/1e9,
          worker_CPU_prefix_seconds=resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime,
          SDK_child_CPU_prefix_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,
          timing_scope="prefix; authoritative owner and provider completion still required",
          original_service_constructor_discovery_parse_verify_may_occur=True,
          native_runtime_or_model_quality_gain_claimed=False)
        create(b.out/"RESULT.private.json",wire(result));b.due()
    except BaseException as exc:
        sys.setprofile(None)
        if b is not None:
            pf=getattr(b,"parameter_profile",None)
            failure={"schema":"hepta.target-word.original-owner587.failure.v1",
              "status":"failed_or_unknown_no_retry","counts_finalized":False,
              "boundary_initialization_completed":getattr(b,"initialization_completed",False),
              "actual_cgroup_observation":getattr(b,"cgroup_observation",None),
              "actual_cgroup_observation_file":getattr(b,"cgroup_observation_descriptor",None),
              "attempt_and_entry_counts_are_started_operations":True,
              "return_completed_counts_are_only_completed_lower_bounds":True,
              "norm_counts_snapshot":dict(getattr(b,"counts",{})),"parameter_counts_snapshot":dict(getattr(b,"parameter_counts",{})),
              "same_image_counts_snapshot":dict(getattr(b,"capture_counts",{})),
              "parameter_runner_entries":pf.entries if pf else 0,
              "parameter_runner_terminal_returns":pf.terminal_returns if pf else 0,
              "parameter_reported_calls":pf.measured_calls if pf else 0,
              "parameter_compile_entry_attempts":pf.compile_entries if pf else 0,
              "unconfirmed_parameter_frames":list(pf.active.values()) if pf else [],
              "unconfirmed_norm_frames":list(getattr(b,"active_frames",{}).values()),
              "local_unknown_marker":getattr(b,"unknown",False),
              "zero_confirmed_calls_not_proof_of_zero_physical_work":True,
              "all_three_SQL_states_and_original_journal_require_observation":True,
              "restoration_not_inferred_from_worker_exit":True,
              "no_release_retry_inverse_guess_or_automatic_retirement":True,
              "exception":{"type":type(exc).__name__,"message":str(exc)},"traceback":traceback.format_exc(),
              "production_adoption_count":0}
            try:
                if getattr(b,"out",None) is not None and b.out.is_dir():
                    create(b.out/"FAILURE.private.json",wire(failure))
            except BaseException:pass
        raise
    finally:
        sys.setprofile(None)
        if b is not None:b.close()
    need(time.monotonic_ns()<absolute,"FINAL_FSYNC_AND_CLOSE_INSIDE_SUCCESS_DEADLINE")
    return 0

if __name__=="__main__":raise SystemExit(main())
