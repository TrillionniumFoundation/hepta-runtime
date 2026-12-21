"""One released exact explanation; no solver, model, candidate or DP."""
from pathlib import Path
from collections import defaultdict
import json
import os
import resource
import sys
import time
import traceback

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'source'))
from event_runtime import EVENT,need,load,identity,prepare_worker,Budget,pin

def main(expected,parent):
    wall,cpu=time.monotonic(),time.process_time()
    p=load(expected);prepare_worker(p,parent);before=identity(p);limits=p['resources']
    from saved_bytes_io import Writer
    from retained_system import RetainedSystem
    from analyze_fixed import analyze
    budget=Budget(p,wall,cpu)
    out=ROOT/'run';out.mkdir(mode=0o700,exist_ok=False)
    writer=Writer(out,limits['single_output_bytes'],limits['total_output_bytes'])
    counts=defaultdict(int)
    for key in ('new_LP','new_MILP','new_Bareiss','new_support_optimization',
                'new_target_or_witness_selection','new_parameter_artifacts','new_model_Actor_head_argmax',
                'new_value_or_occupancy_DP','new_RNG'):
        counts[key]=0
    result={'event_key':EVENT,'protocol_sha256':expected,'status':'FAILED','decision':'UNDECIDED',
            'quality_admission':False,'old_events_rewritten':False,
            'all_SB_or_root_family_impossibility_claimed':False,
            'original_F64_HIA_policy_impossibility_claimed':False,'identity_before':before}
    system=None
    try:
        writer.write('RUN_STARTED.json',{'event_key':EVENT,'protocol_sha256':expected,
                     'pid':os.getpid(),'parent_pid':parent,'unix_time':time.time()})
        system=RetainedSystem(p,counts,budget)
        result.update(analyze(system,writer,counts,budget,limits))
        result['status']='COMPLETE'
    except BaseException as error:
        result.update(status='FAILED',decision='UNDECIDED',error_type=type(error).__name__,
                      error=str(error),traceback=traceback.format_exc(limit=12))
    finally:
        try:
            if system is not None:result['original_member_reads']=system.close()
            for a in p['archives'].values():
                need(pin(a['path'])=={k:a[k] for k in ('bytes','sha256')},'final whole original archives')
            result['identity_after']=identity(p)
            budget()
            result['final_identity_and_resources_passed']=True
        except BaseException as error:
            result.update(status='FAILED',decision='UNDECIDED',terminal_error=repr(error))
        result['claim_admission']=result['status']=='COMPLETE'
        result['counts']=dict(counts)
        result['peak_RSS_bytes']=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024
        result['CPU_seconds']=time.process_time()-cpu;result['wall_seconds']=time.monotonic()-wall
        result['final_receipt_serialization_fsync_print_excluded_from_cost']=True
        result['artifacts_before_result']=dict(writer.artifacts)
        final=writer.write('RESULT.json',result,final=True)
        if result['status']=='COMPLETE':
            writer.write('COMPLETE.json',{'event_key':EVENT,'protocol_sha256':expected,'result':final},final=True)
        print(json.dumps({'status':result['status'],'decision':result['decision'],'event_key':EVENT}),flush=True)
    return 0 if result['status']=='COMPLETE' else 2

if __name__=='__main__':
    need(len(sys.argv)==3,'one protocol hash and owned parent')
    raise SystemExit(main(sys.argv[1],int(sys.argv[2])))
