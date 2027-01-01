# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One phase only, with inherited absolute deadline; never reruns a phase."""
import time
ENTRY_NS=time.monotonic_ns()
import argparse,importlib,json,os,resource,signal,sys,traceback
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from norm90_common import Boundary,PHASES,need,wire,create

def main():
    p=argparse.ArgumentParser()
    for key in ("config","config_sha256","admission","admission_sha256","deadline_ns"):
        p.add_argument("--"+key,required=True)
    a=p.parse_args();absolute=int(a.deadline_ns)
    need(time.monotonic_ns()<absolute,"NO_LATE_WORKER_START")
    def deadline(*_):raise TimeoutError("fixed norm90 absolute worker deadline")
    def cpu(*_):raise TimeoutError("fixed norm90 worker CPU limit")
    signal.signal(signal.SIGALRM,deadline);signal.signal(signal.SIGXCPU,cpu)
    signal.setitimer(signal.ITIMER_REAL,(absolute-time.monotonic_ns())/1e9)
    # The owner masks only the spawn/registration critical section.
    signal.pthread_sigmask(signal.SIG_UNBLOCK,{signal.SIGALRM,signal.SIGXCPU})
    b=None;code=1
    try:
        b=Boundary(a.config,a.config_sha256,a.admission,a.admission_sha256,absolute)
        sys.setprofile(b.profile)
        module=importlib.import_module("norm90_phase")
        result=(module.metadata(b) if b.phase=="metadata" else module.qualification(b))
        sys.setprofile(None)
        b.due();b.close_service();b.verify_all()
        need("torch" not in sys.modules and "numpy" not in sys.modules,
             "NO_MODEL_OR_ARRAY_PACKAGE_IMPORTED")
        need(b.access_audit["unbound_task_refusals"]==0
             and b.access_audit["frozen_write_refusals"]==0,"NO_UNBOUND_TASK_SOURCE_READ_OR_WRITE")
        limit=PHASES[b.phase]
        need(b.counts["compile_entries"]==limit["compile"]
             and b.counts["native_calls_reported"]==limit["native"]
             and b.counts["VM_cases_reported"]==limit["vm"],"FINAL_PHASE_EXECUTION_ACCOUNTING")
        if b.phase=="metadata":
            need(b.counts["native_runner_entries"]==b.counts["reference_runner_entries"]==
                 b.counts["sdk_acquire_attempts"]==b.counts["sdk_release_attempts"]==0,"METADATA_NO_EXECUTION")
        result.update({"source_input_environment_postcheck":True,"counts_finalized":True,
          "actual_route_counts":dict(b.counts),"closure_reads":dict(b.read_counts),
          "input_access_audit":dict(b.access_audit),"fd_open_guard":dict(b.open_guard_metadata),
          "phase_config":b.config_descriptor,"root_admission":b.admission_descriptor,
          "phase_worker_entry_ns":str(ENTRY_NS),"absolute_success_deadline_ns":str(absolute),
          "elapsed_worker_before_receipt_fsync_seconds":(time.monotonic_ns()-ENTRY_NS)/1e9,
          "worker_rusage_cpu_seconds_before_receipt_fsync":resource.getrusage(resource.RUSAGE_SELF).ru_utime+
              resource.getrusage(resource.RUSAGE_SELF).ru_stime,
          "SDK_subprocess_rusage_cpu_seconds_before_receipt_fsync":resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+
              resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,
          "timing_scope":"prefix through postchecks; receipt fsync/close and external cleanup not included",
          "full_runtime_image_byte_identity_claimed":False,"automatic_retry":False,
          "target_call_scope":"Core public export invocations; not every internal helper operation",
          "fixed_fixture_qualification_does_not_certify_arbitrary_inputs":True})
        create(b.out/"RESULT.private.json",wire(result));b.due()
        code=0
    except BaseException as exc:
        sys.setprofile(None)
        if b is not None:
            failure={"schema":"hepta.future-exact-norm.sdk-phase-failure.v1","phase":b.phase,
              "status":"failed_or_unknown_not_retried","counts_finalized":False,
              "counts_snapshot_lower_bounds":dict(b.counts),
              "unreturned_entry_records":list(b.active_frames.values()),
              "native_unconfirmed_case_upper_bound":
                  b.counts["native_planned_cases_at_entry"]-b.counts["native_calls_reported"],
              "VM_unconfirmed_case_upper_bound":
                  b.counts["VM_planned_cases_at_entry"]-b.counts["VM_cases_reported"],
              "zero_confirmed_calls_does_not_prove_no_work":True,
              "input_access_audit_snapshot":dict(b.access_audit),
              "fd_open_guard":dict(b.open_guard_metadata),
              "local_unknown_marker":b.unknown,
              "original_journal_SQL_and_host_cgroup_must_be_observed_after_unknown":True,
              "exception":{"type":type(exc).__name__,"message":str(exc)},
              "traceback":traceback.format_exc(),"production_adoption_count":0}
            try:create(b.out/"FAILURE.private.json",wire(failure))
            except BaseException:pass
        raise
    finally:
        sys.setprofile(None)
        if b is not None:b.close()
    need(time.monotonic_ns()<absolute,"RECEIPT_FSYNC_CLOSE_WITHIN_ABSOLUTE_DEADLINE")
    return code
if __name__=="__main__":raise SystemExit(main())
