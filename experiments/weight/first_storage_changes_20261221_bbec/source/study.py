"""Separately review-gated unique actual run. Preparation never calls this CLI."""
import sys,time
sys.dont_write_bytecode=True
ENTRY_WALL=time.monotonic()
from common import *
from run_stage import execute
import argparse,re,resource,signal,traceback

ROOT=Path(__file__).resolve().parents[1]

def interruption(signum,frame):
    signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(2)
    raise TimeoutError('first-storage-changes resource signal '+str(signum))

def admit(review_path,count):
    review_raw=Path(review_path).read_bytes();review=decode(review_raw)
    need(review.get('schema')=='hepta.first-storage-changes.review.v1' and
         review.get('actual_events_authorized') is True and review.get('single_actual_run_only') is True,
         'separate actual-run approval required, implementation authorization is insufficient')
    need(re.fullmatch(r'[0-9a-f]{40}',review.get('prefrozen_publication_commit','')) is not None,
         'root recorded immutable pre-execution source publication')
    freeze_raw=(ROOT/'SOURCE_FROZEN.json').read_bytes()
    need(pin(freeze_raw)['sha256']==review['source_freeze_sha256'],'root review binds exact source freeze')
    frozen=decode(freeze_raw)
    for item in frozen['files']:checked(ROOT,item,count)
    actual={str(x.relative_to(ROOT)) for x in (ROOT/'source').glob('*.py')}
    expected={x['relative_path'] for x in frozen['files'] if x['relative_path'].startswith('source/')}
    need(actual==expected,'closed executable Python source set')
    protocol=decode((ROOT/'PROTOCOL_FROZEN.json').read_bytes())
    q=decode(checked(ROOT,protocol['qualification'],count))
    need(q['all_passed'] and q['actual_model_reads']==0 and q['actual_guard_checks']==0 and
         q['actual_alpha_path_queries']==0,'synthetic-only qualification completed')
    for item in q['source_files']:checked(ROOT,item,count)
    current=profile();need(current==q['runtime_profile'],'same qualified runtime')
    need(protocol['directions']==list(ARMS) and protocol['events_per_direction']==2 and
         protocol['primary_path_query_cap']==520 and protocol['reference_endpoint_query_cap']==16,
         'fixed finite scientific range and separate reference accounting')
    manifest=decode(checked(ROOT,protocol['input_manifest'],count))
    return review,pin(review_raw),protocol,manifest,frozen,pin(freeze_raw),current

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--review',required=True);args=parser.parse_args()
    sys.set_int_max_str_digits(50000);budget=Budget()
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_CPU,(118,120))
    signal.signal(signal.SIGALRM,interruption);signal.signal(signal.SIGXCPU,interruption);signal.alarm(178)
    count=Counter()
    review,review_pin,protocol,manifest,frozen,freeze_pin,runtime=admit(args.review,count)
    out=ROOT/'run_v1';out.mkdir(exist_ok=False)
    partial={'directions_completed':0,'guard_checks_completed':0,'events_freeze':None}
    save(out/'STARTED.json',{'review':review,'review_pin':review_pin,'source_freeze':freeze_pin,
                           'runtime_profile':runtime,'event_cap':8,'new_quality_evaluations':0})
    try:
        raws={x['relative_path']:checked(ROOT,x,count) for x in manifest['files']}
        result,files=execute(ROOT,raws,count,budget.check,out,partial)
        need(count['directions_completed']==4,'all four fixed directions complete')
        for item in frozen['files']:checked(ROOT,item,count)
        for item in manifest['files']:checked(ROOT,item,count)
        need(profile()==runtime,'same profile at completion')
        result.update(schema='hepta.first-storage-changes.result.v1',status='COMPLETED_FINITE_STORAGE_EVENT_DIAGNOSTIC',
                      source_freeze=freeze_pin,review_pin=review_pin,protocol=pin((ROOT/'PROTOCOL_FROZEN.json').read_bytes()),
                      counts=dict(count),runtime_profile=runtime,Actor_calls=0,head_calls=0,fit_calls=0,
                      DP_calls=0,actual_PMF_reads=0,Fresh64_reads=0,production_writes=0,
                      process_CPU_seconds=time.process_time(),wall_since_module_entry_seconds=time.monotonic()-ENTRY_WALL,
                      peak_RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                      whole_call_outer_wrapper_required=True,logical_counts_are_not_machine_instruction_counts=True,
                      primary_and_independent_reference_queries_are_distinct_costs=True)
        files.append(save(out/'RESULT.json',result))
        save(out/'OUTPUT_MANIFEST.json',{'files':files,'source_freeze':freeze_pin,
                                        'STARTED':pin((out/'STARTED.json').read_bytes())})
        print(json.dumps({'status':result['status'],'events':result['event_count'],
                          'unique_endpoints':result['unique_endpoint_count'],'CPU_seconds':result['process_CPU_seconds']}))
    except BaseException as error:
        save(out/'FAILED.json',{'status':'FAILED','type':type(error).__name__,'message':str(error),
             'traceback':traceback.format_exc(),'counts':dict(count),'partial':partial,
             'source_freeze':freeze_pin,'process_CPU_seconds':time.process_time(),
             'wall_since_module_entry_seconds':time.monotonic()-ENTRY_WALL,
             'Actor':0,'head':0,'fit':0,'DP':0,'no_automatic_retry':True})
        raise
    finally:signal.alarm(0)

if __name__=='__main__':main()
