# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
import sys,time
ENTRY_NS=time.monotonic_ns()
import argparse,importlib,json,os,signal,traceback
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from sdk_route_common import Boundary,PHASES,need,wire,create,describe

def main():
    p=argparse.ArgumentParser()
    for key in ("config","config_sha256","admission","admission_sha256","deadline_ns"):
        p.add_argument("--"+key,required=True)
    a=p.parse_args()
    absolute=int(a.deadline_ns)
    remaining=(absolute-time.monotonic_ns())/1e9
    need(remaining>0,"NO_LATE_WORKER_START")
    signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(TimeoutError("absolute phase deadline")))
    signal.setitimer(signal.ITIMER_REAL,remaining)
    b=None;result=None;code=1
    try:
        b=Boundary(a.config,a.config_sha256,a.admission,a.admission_sha256,absolute)
        sys.setprofile(b.profile)
        module=importlib.import_module("phase_"+b.phase)
        result=module.run(b)
        sys.setprofile(None)
        b.due()
        b.close_service()
        b.verify_all()
        need(b.access_audit["unbound_task_refusals"]==0
             and b.access_audit["frozen_write_refusals"]==0,"NO_UNBOUND_SOURCE_INPUT_ACCESS")
        need(b.counts["native_runner_entries"]==PHASES[b.phase][2],"EXACT_TARGET_PHASE_ENTRY_TOTAL")
        if b.phase=="metadata":
            need(b.counts["compile_entries"]==b.counts["reference_runner_entries"]==0,"METADATA_ONLY")
        code=0 if result.get("all_cases_qualified",True) is True else 1
        result.update({"source_input_environment_postcheck":True,"counts_finalized":True,
            "actual_route_counts":dict(b.counts),"closure_reads":dict(b.read_counts),
            "input_access_audit":dict(b.access_audit),
          "fd_open_guard":dict(b.open_guard_metadata),
            "phase_config":b.config_descriptor,"root_admission":b.admission_desc,
            "phase_worker_entry_ns":str(ENTRY_NS),"absolute_success_deadline_ns":str(absolute),
            "elapsed_worker_before_receipt_fsync_seconds":(time.monotonic_ns()-ENTRY_NS)/1e9,
            "historical_failed_transports_rewritten":False,
            "target_native_calls_scope":"HIA_PROGRAM_ENTRIES_ONLY_NOT_LIBC_OR_TORCH_INTERNAL_OPS"})
        b.due()
        create(b.out/"RESULT.json",wire(result));b.due()
    except BaseException as exc:
        sys.setprofile(None)
        if b is not None:
            failure={"schema":"hepta.pocket768.sdk-phase-failure.v1","phase":b.phase,
                "status":"failed_not_retried","counts_finalized":False,
                "counts_snapshot_lower_bounds":dict(b.counts),
              "input_access_audit_snapshot":dict(b.access_audit),
              "fd_open_guard":dict(b.open_guard_metadata),
                "local_unknown_marker":b.unknown,
                "execution_or_lease_scope_requires_original_journal_SQL_review":b.phase!="metadata",
                "false_local_marker_does_not_certify_absence_of_unconfirmed_calls":True,
                "exception":{"type":type(exc).__name__,"message":str(exc)},
                "traceback":traceback.format_exc(),"production_adoption_count":0}
            try:create(b.out/"FAILURE.json",wire(failure))
            except BaseException:pass
        raise
    finally:
        sys.setprofile(None)
        if b is not None:b.close()
    need(time.monotonic_ns()<absolute,"FSYNC_WITHIN_ABSOLUTE_PHASE_DEADLINE")
    return code
if __name__=="__main__":raise SystemExit(main())
