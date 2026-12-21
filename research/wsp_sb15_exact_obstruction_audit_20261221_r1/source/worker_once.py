"""One released exact scan of frozen rows; no optimization or candidate construction."""
from pathlib import Path
from collections import Counter
import json
import os
import resource
import signal
import sys
import time
import traceback
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'vendor'))
sys.path.insert(0,str(ROOT/'source'))
from saved_bytes_io import Writer
from audit_runtime import (bootstrap,parent_guard,apply_limits,budget,input_checks,
                           runtime_checks,source_checks,output_inventory)
from original_rows import bind_original,physical_rows
from exact_obstruction import Audit


def main():
    os.umask(0o077)
    expected=sys.argv[1]
    p=bootstrap(expected)
    parent_guard(int(os.environ['SB15_AUDIT_EXPECTED_PARENT_PID']))
    apply_limits(p,'worker')
    started=time.monotonic();cpu0=time.process_time()
    out=ROOT/'run';out.mkdir(mode=0o700,exist_ok=False)
    writer=Writer(out,p['resources']['single_file_bytes'],p['resources']['worker_output_bytes'],reserve=4*1024*1024)
    writer.write('RUN_STARTED.json',{'event_key':p['event_key'],'protocol_sha256':expected,
        'pid':os.getpid(),'parent_pid':os.getppid()})
    counts=Counter()
    r={'schema':'hepta.sb15.exact-obstruction-result.v1','event_key':p['event_key'],
       'protocol_sha256':expected,'status':'FAILED','original_fixed_branch_only':True,
       'original_features_are_saved_F64_words_interpreted_as_exact_reals':True,
       'actual_F64_sequential_or_all_SB_exclusion':False,
       'new_solver_calls':0,'new_feature_evaluations':0,'new_model_or_tail_calls':0,
       'new_Actor_calls':0,'new_DP_calls':0,'new_worlds_or_RNG_calls':0,
       'new_candidates_or_parameter_edits':0,'new_target_or_witness_selection':0,
       'runtime_profile_scope':'original Python and663 selected native/stdlib images; no array-library imports'}
    system=None;phase='INPUT_IDENTITY'
    check=lambda:budget(p,'worker',started)
    try:
        r['inputs_before']=input_checks(p)
        r['runtime_before']=runtime_checks(p)
        check()
        phase='BIND_ORIGINAL_SAVED_ROWS_AND_CENTER'
        system,features,witnesses,forced,center,original=bind_original(ROOT,writer,counts,check)
        writer.write('INPUT_BINDING_COMPLETE.json',{'counts':dict(counts),'original_result_sha256':
            'f2ef6904030f7f8f23523d561d261230da5b04a91f6f0b756fed470ff6fa0dd1',
            'read_saved_features_without_recomputing':True,'new_scientific_calls':0})
        audit=Audit(center,writer,counts,check,p['diagnostic_storage_bounds'])
        phase='ONE_EXACT_SINGLE_ROW_AND_DIRECTION_PASS'
        rows=physical_rows(ROOT,system,witnesses,forced,features,original,counts,check)
        r['row_audit_artifact']=writer.jsonlines('rows/ROW_AUDIT.private.jsonl',audit.row_records(rows))
        writer.write('ROW_PASS_COMPLETE.json',{'counts':dict(counts),'rows':r['row_audit_artifact']})
        phase='EXACT_OPPOSITE_DIRECTION_EXTREMA_PASS'
        r['pair_artifact']=writer.jsonlines('pairs/OPPOSITE_DIRECTION_AUDIT.private.jsonl',audit.pair_records())
        r['diagnostic']=audit.summary()
        check()
        r['status']='COMPLETE_EXACT_DIAGNOSTIC'
    except BaseException as e:
        r.update(status='FAILED',failed_phase=phase,error=repr(e),traceback=traceback.format_exc())
    finally:
        try:
            if system is not None:
                r['B_archive_consumed_members']=system.archive.after()
                if hasattr(system,'plan_archive'):r['old_SB_consumed_members']=system.plan_archive.after()
            r['inputs_after']=input_checks(p)
            r['runtime_after']=runtime_checks(p)
            r['sources_after']=source_checks(p)
            r['outputs_before_result']=output_inventory(p)
            check()
        except BaseException as e:
            r.update(status='FAILED',terminal_identity_or_resource_error=repr(e))
        r.update(counts=dict(counts),CPU_seconds_in_worker_main=time.process_time()-cpu0,
                 whole_process_CPU_seconds=resource.getrusage(resource.RUSAGE_SELF).ru_utime+
                    resource.getrusage(resource.RUSAGE_SELF).ru_stime,
                 wall_seconds_in_worker_main=time.monotonic()-started,
                 peak_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,
                 final_receipt_serialization_fsync_print_excluded_from_samples=True,
                 artifacts_before_result=dict(writer.artifacts))
        identity=writer.write('RESULT.json',r,final=True)
        output_inventory(p)
        check()
        signal.alarm(0)
        print(json.dumps({'status':r['status'],'result':identity}),flush=True)
    return 0 if r['status']=='COMPLETE_EXACT_DIAGNOSTIC' else 2


if __name__=='__main__':
    raise SystemExit(main())
