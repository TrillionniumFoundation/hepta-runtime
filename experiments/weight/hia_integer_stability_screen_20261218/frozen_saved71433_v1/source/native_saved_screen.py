"""One 36-call native screen of fixed saved BP4/D/T bytes, no numerical oracle."""
from pathlib import Path
import ctypes,datetime,json,os,platform,resource,struct,sys,time,traceback
START=time.monotonic();ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True;sys.path.insert(0,str(ROOT))
from io_support import need,sha,canonical,parse,stable_read,write_new,pin_read,Guarded
from saved_bindings import Reader,lineage,collect_rows

COUNTS={k:0 for k in ('saved_worlds_read','saved_score_rows_read','native_calls','native_calls_returned','native_rows',
 'native_mask_bytes_compared','native_parent_action_bytes_compared','new_Actor_calls','new_value_DP_passes','new_optimizer_calls',
 'new_dot_oracle_calls','new_host_stability_margin_comparisons','new_host_argmax_checks','new_H_reads','assembly_calls','emission_calls','link_calls','model_weight_writes')}


def save(name,value):
    raw=canonical(value)+b'\n';write_new(OUT/name,raw)
    return {'path':name,'bytes':len(raw),'sha256':sha(raw)}


def freeze(name,raw):
    write_new(OUT/name,raw)
    return {'path':name,'bytes':len(raw),'sha256':sha(raw)}


def log(value):
    with (OUT/'ATTEMPTS.jsonl').open('ab') as stream:
        stream.write(canonical(value)+b'\n');stream.flush();os.fsync(stream.fileno())


def prepare(p,protocol_raw):
    need(p['schema']=='hepta.gamma34.saved71433_protocol.v1','protocol schema')
    need(p['native_call_cap']==36 and p['batch_rows']==4096,'fixed native call/batch budget')
    need(platform.system()=='Linux' and platform.machine()=='x86_64' and sys.byteorder=='little','same machine ABI')
    need(sys.flags.isolated==sys.flags.no_site==1 and os.sched_getaffinity(0)=={0},'isolated stdlib CPU0')
    need(resource.getrlimit(resource.RLIMIT_CPU)==(60,60) and resource.getrlimit(resource.RLIMIT_AS)==(536870912,536870912),'hard CPU/AS limits')
    need(resource.getrlimit(resource.RLIMIT_FSIZE)==(16777216,16777216),'file bound')
    need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'no compiler dispatch')
    read=Reader(ROOT)
    for pin in p['source_files']:read.relative(ROOT,pin)
    for pin in p['host_files'].values():read.absolute(pin,64<<20)
    need(str(Path(sys.executable).resolve())==p['host_files']['python']['path'],'pinned actual Python')
    read.relative(ROOT.parent/'kernels',p['kernel'],1<<20)
    context=lineage(p,read);rows,parent_actions,worlds=collect_rows(context,read,COUNTS)
    row_pin=freeze('private/ALL_SAVED_ROWS.bin',rows)
    action_pin=freeze('private/BP4.actions.uint8.bin',parent_actions)
    parent_pin=freeze('private/BP4.safetensors',context['parent_checkpoint'])
    index_pin=freeze('private/ORIGINAL_INDEX.json',context['index_raw'])
    arms={};records={}
    for name in ('direct','autograd2048'):
        arm=context['arms'][name];cp=freeze('private/'+name+'.safetensors',arm['checkpoint'])
        mp=freeze('private/'+name+'.expected_mask.uint8.bin',arm['expected_mask'])
        batches=[];batch_records=[]
        for begin in range(0,71433,4096):
            n=min(4096,71433-begin)
            raw=struct.pack('<8Q',int.from_bytes(b'HGAMMA01','little'),1,n,147,6,56,4080,0)
            raw+=struct.pack('<294Q',*context['parent_weights'],*arm['weights'])+rows[56*begin:56*(begin+n)]
            need(len(raw)==2416+56*n and len(raw)<=262144,'exact bounded native input')
            record={'batch':len(batches),'offset':begin,'states':n,'input_bytes':len(raw),'input_sha256':sha(raw),
                    'durable_score_rows':row_pin,'score_byte_offset':56*begin,'parent_checkpoint':parent_pin,'candidate_checkpoint':cp}
            batches.append((record,raw));batch_records.append(record)
        need(len(batches)==18,'17 full batches plus one1801-row tail')
        arms[name]={'batches':batches,'expected_mask':arm['expected_mask'],'mask':bytearray(),'actions':bytearray()}
        records[name]={'candidate':cp,'expected_mask':mp,'original_planning_gate':p['arms'][name]['original_planning_gate'],'batches':batch_records}
    inputs=save('INPUTS_FROZEN.json',{'schema':'hepta.gamma34.saved71433_inputs.v1','protocol_sha256':sha(protocol_raw),
        'all_native_inputs_materialized_before_CDLL':True,'all_exact_components_durable_before_CDLL':True,
        'native_input_storage':'immutable in-memory wire bytes, reconstructible from durable full checkpoint + score rows; every wire SHA frozen here',
        'saved_rows':row_pin,'parent_checkpoint':parent_pin,'parent_actions':action_pin,'original_index':index_pin,'worlds':worlds,'arms':records,
        'original_master_sha256':context['master_sha256'],'prior_native_result_sha256':sha(read.local('PRIOR_NATIVE_RESULT.json')),
        'screen_result_sha256':sha(read.local('SCREEN_RESULT.json')),'screen_bindings_sha256':sha(read.local('SCREEN_INPUT_BINDINGS.json')),
        'H_provenance':'prior complete H/grid/dot certificate reused; no H is consumed by this integer-only kernel',
        'source_reads':read.ledger,'quality_admission':False,**COUNTS})
    return arms,parent_actions,inputs,read


def invoke(function,record,raw,arm,parent_actions,name):
    need(COUNTS['native_calls']<36,'fixed36-call cap')
    n=record['states'];begin=record['offset'];size=2*n+4080
    need((len(raw),sha(raw))==(record['input_bytes'],record['input_sha256']),'immutable pre-frozen wire')
    source=Guarded(raw);output=Guarded(b'\xa5'*size)
    log({'phase':'before_native','arm':name,'batch':record['batch'],'rows':n,'input_sha256':sha(raw),**COUNTS})
    started=time.monotonic();COUNTS['native_calls']+=1
    status=int(function(source.pointer,len(raw),output.pointer,size))
    COUNTS['native_calls_returned']+=1
    data=output.data();mask=data[1:2*n:2];actions=data[:2*n:2]
    expected_mask=arm['expected_mask'][begin:begin+n];expected_actions=parent_actions[begin:begin+n]
    output_pin=freeze('private/'+name+'.batch'+str(record['batch'])+'.native_output.bin',data)
    report={'arm':name,'batch':record['batch'],'offset':begin,'states':n,'status':status,
        'input_sha256':sha(raw),'output':output_pin,'input_unchanged':source.all()==source.before,
        'canaries_unchanged':source.canaries() and output.canaries(),'scratch_zero':data[-4080:]==bytes(4080),
        'mask_equal':mask==expected_mask,'parent_actions_equal':actions==expected_actions,
        'mask_difference_count':sum(x!=y for x,y in zip(mask,expected_mask)),
        'parent_action_difference_count':sum(x!=y for x,y in zip(actions,expected_actions)),
        'wall_seconds':time.monotonic()-started}
    report['first_mask_differences']=[begin+i for i,(x,y) in enumerate(zip(mask,expected_mask)) if x!=y][:32]
    report['first_action_differences']=[begin+i for i,(x,y) in enumerate(zip(actions,expected_actions)) if x!=y][:32]
    report['passed']=status==0 and all(report[k] for k in ('input_unchanged','canaries_unchanged','scratch_zero','mask_equal','parent_actions_equal'))
    COUNTS['native_rows']+=n;COUNTS['native_mask_bytes_compared']+=n;COUNTS['native_parent_action_bytes_compared']+=n
    arm['mask'].extend(mask);arm['actions'].extend(actions)
    log({'phase':'after_native',**report,**COUNTS})
    return report


def main(protocol_raw):
    p=parse(protocol_raw);arms,parent_actions,inputs,read=prepare(p,protocol_raw)
    kernel=ROOT.parent/'kernels'/p['kernel']['path']
    read.relative(ROOT.parent/'kernels',p['kernel'],1<<20)
    handle=ctypes.CDLL(str(kernel),mode=os.RTLD_NOW|os.RTLD_LOCAL)
    function=getattr(handle,'hia_f32_f64_stability_screen_v1')
    function.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64]
    function.restype=ctypes.c_uint64
    reports=[];results={}
    try:
        for name in ('direct','autograd2048'):
            arm=arms[name]
            for record,raw in arm['batches']:
                report=invoke(function,record,raw,arm,parent_actions,name);reports.append(report)
                need(report['passed'],'native saved-mask mismatch retained without retry')
            mask=bytes(arm['mask']);actions=bytes(arm['actions'])
            mask_pin=freeze('private/'+name+'.native_mask.uint8.bin',mask)
            action_pin=freeze('private/'+name+'.native_parent_actions.uint8.bin',actions)
            need(len(mask)==len(actions)==71433 and mask==arm['expected_mask'] and actions==parent_actions,'complete exact saved outputs')
            need(sha(mask)==p['arms'][name]['stable_mask_sha256'] and sum(mask)==p['arms'][name]['stable_states'],'original exact mask SHA/count')
            results[name]={'candidate_sha256':p['arms'][name]['candidate_sha256'],'original_planning_gate':p['arms'][name]['original_planning_gate'],
                'complete_states':71433,'native_calls':18,'stable_states':sum(mask),'unresolved_states':71433-sum(mask),
                'native_mask':mask_pin,'native_parent_actions':action_pin,'exact_original_mask_equal':True,'parent_actions_equal':True,
                'quality_admission':False,'new_candidate_head_forward':False}
    finally:
        call_pin=save('CALL_RESULTS.json',reports);save('ARM_RESULTS.json',results)
    need(COUNTS['native_calls']==COUNTS['native_calls_returned']==36,'36 actual calls completed')
    need(COUNTS['native_rows']==COUNTS['native_mask_bytes_compared']==COUNTS['native_parent_action_bytes_compared']==142866,'full two-arm domain')
    for pin in p['source_files']:read.relative(ROOT,pin)
    read.relative(ROOT.parent/'kernels',p['kernel'],1<<20)
    return {'schema':'hepta.gamma34.saved71433_result.v1','passed':True,'protocol_sha256':sha(protocol_raw),
        'kernel':p['kernel'],'input_freeze':inputs,'calls':call_pin,'arms':results,
        'scope':'same qualified HIA integer ELF computes both complete masks; comparison reuses original exact-mask and old-dot certificates; no new host margin/dot/Actor/DP',
        'new_quality_admission':False,'production_integration':False,'original_direct_planning_gate_rewritten':False,**COUNTS}


if __name__=='__main__':
    need(len(sys.argv)==4,'frozen protocol, SHA, create-only output root')
    path,digest,out=sys.argv[1:];OUT=Path(out);OUT.mkdir(mode=0o700,exist_ok=False)
    (OUT/'private').mkdir(mode=0o700)
    try:
        raw=stable_read(path,65536);need(sha(raw)==digest,'exact frozen protocol')
        result=main(raw);code=0
    except BaseException as error:
        result={'schema':'hepta.gamma34.saved71433_result.v1','passed':False,'error':repr(error),
            'traceback':traceback.format_exc(),'partial_counts_are_lower_bounds':True,**COUNTS};code=1
    usage=resource.getrusage(resource.RUSAGE_SELF)
    result.update(wall_seconds=time.monotonic()-START,CPU_seconds=usage.ru_utime+usage.ru_stime,maxrss_KiB=usage.ru_maxrss,
        cpu_affinity=sorted(os.sched_getaffinity(0)),rlimit_cpu=list(resource.getrlimit(resource.RLIMIT_CPU)),
        rlimit_as=list(resource.getrlimit(resource.RLIMIT_AS)),rlimit_fsize=list(resource.getrlimit(resource.RLIMIT_FSIZE)),
        isolated=sys.flags.isolated,no_site=sys.flags.no_site,completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    save('RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True)
    raise SystemExit(code)
