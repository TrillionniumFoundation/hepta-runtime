"""Review-gated single actual geometry run; no fit, Actor, DP or new endpoint."""
import sys, time
sys.dont_write_bytecode=True
ENTRY_WALL=time.monotonic()
from common import *
from geometry import analyze, rational_json
import argparse, re, resource, signal, traceback

ROOT=Path(__file__).resolve().parents[1]

def interruption(signum,frame):
    signal.signal(signal.SIGALRM,signal.SIG_DFL)
    signal.alarm(2)
    raise TimeoutError('geometry resource deadline signal '+str(signum))

def admit(review_path,counts):
    review_raw=Path(review_path).read_bytes()
    review=decode(review_raw)
    need(review.get('schema')=='hepta.alpha-geometry.review.v1' and
         review.get('actual_geometry_authorized') is True and
         review.get('single_actual_run_only') is True,'separate root approval for actual geometry')
    need(re.fullmatch(r'[0-9a-f]{40}',review.get('prefrozen_publication_commit','')) is not None,
         'root recorded immutable pre-execution publication')
    freeze_raw=(ROOT/'SOURCE_FROZEN.json').read_bytes()
    need(pin(freeze_raw)['sha256']==review['source_freeze_sha256'],'review binds source freeze')
    frozen=decode(freeze_raw)
    for item in frozen['files']:
        checked(ROOT,item,counts)
    expected={i['relative_path'] for i in frozen['files'] if i['relative_path'].startswith('source/')}
    actual={str(p.relative_to(ROOT)) for p in (ROOT/'source').glob('*.py')}
    need(expected==actual,'exact Python source closure')
    protocol=decode((ROOT/'PROTOCOL_FROZEN.json').read_bytes())
    manifest_raw=checked(ROOT,protocol['input_manifest'],counts)
    qualification_raw=checked(ROOT,protocol['qualification'],counts)
    q=decode(qualification_raw)
    need(q['all_passed'] and q['actual_geometry_input_reads']==0 and q['actual_geometry_runs']==0,
         'toy-only qualification completed')
    for item in q['source_files']:
        checked(ROOT,item,counts)
    current=profile()
    need(current==q['runtime_profile'],'same qualified arithmetic/runtime profile')
    need(protocol['actual_alpha_arithmetic']=='separate_F64_sub_mul_add_then_F32_no_FMA',
         'fixed interpolation arithmetic')
    need(protocol['actual_alpha_zero']=='copy_original_E6_bytes' and
         protocol['positive_alpha_zero_direction']=='execute_all_coordinates_no_copy_branch',
         'fixed signed-zero semantics')
    return review,pin(review_raw),protocol,decode(manifest_raw),frozen,pin(freeze_raw),current

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--review',required=True)
    args=parser.parse_args()
    sys.set_int_max_str_digits(50000)
    budget=Budget()
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_CPU,(118,120))
    signal.signal(signal.SIGALRM,interruption)
    signal.signal(signal.SIGXCPU,interruption)
    signal.alarm(178)
    counts=Counter()
    review,review_pin,protocol,manifest,frozen,freeze_pin,runtime=admit(args.review,counts)
    output=ROOT/'run_v1'
    output.mkdir(exist_ok=False)
    partial={'completed_output_files':[],'completed_directions':0}
    save(output/'STARTED.json',{'review':review,'review_pin':review_pin,
                              'source_freeze':freeze_pin,'runtime_profile':runtime,
                              'four_directions_only':True,'new_endpoints_permitted':False})
    try:
        raws={item['relative_path']:checked(ROOT,item,counts) for item in manifest['files']}
        scientific,output_pins=analyze(ROOT,raws,counts,budget,output,partial)
        need(counts['completed_four_direction_reports']==4,'complete four directions')
        for item in frozen['files']:
            checked(ROOT,item,counts)
        for item in manifest['files']:
            checked(ROOT,item,counts)
        need(profile()==runtime,'runtime profile remains bound')
        result={'schema':'hepta.alpha-geometry.result.v1','status':'COMPLETED_SINGLE_FOUR_DIRECTION_GEOMETRY',
                **scientific,'source_freeze':freeze_pin,'review_pin':review_pin,
                'protocol':pin((ROOT/'PROTOCOL_FROZEN.json').read_bytes()),
                'input_manifest':protocol['input_manifest'],'runtime_profile':runtime,
                'counts':dict(counts),'Actor_calls':0,'head_forward_calls':0,'fit_calls':0,
                'value_DP_calls':0,'new_candidate_count':0,'Fresh64_reads':0,'policy_changed':False,
                'NDU_or_risk_or_R3_floor_qualified':False,'unknown_is_not_feasible':True,
                'logical_counts_are_not_machine_instruction_counts':True,
                'process_CPU_seconds':time.process_time(),'wall_since_module_entry_seconds':time.monotonic()-ENTRY_WALL,
                'whole_call_outer_wrapper_still_required':True,
                'peak_RSS_KiB':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
        output_pins.append(save(output/'RESULT.json',rational_json(result)))
        save(output/'OUTPUT_MANIFEST.json',{'files':output_pins,'source_freeze':freeze_pin,
                                          'STARTED':pin((output/'STARTED.json').read_bytes())})
        print(json.dumps({'status':result['status'],'CPU_seconds':result['process_CPU_seconds'],
                          'new_candidate_count':0,'directions':4}))
    except BaseException as error:
        save(output/'FAILED.json',rational_json({'status':'FAILED','type':type(error).__name__,
             'message':str(error),'traceback':traceback.format_exc(),'counts':dict(counts),
             'partial':partial,'source_freeze':freeze_pin,'process_CPU_seconds':time.process_time(),
             'wall_since_module_entry_seconds':time.monotonic()-ENTRY_WALL,
             'new_candidates':0,'Actor':0,'fit':0,'DP':0,'no_automatic_retry':True}))
        raise
    finally:
        signal.alarm(0)

if __name__=='__main__':
    main()
