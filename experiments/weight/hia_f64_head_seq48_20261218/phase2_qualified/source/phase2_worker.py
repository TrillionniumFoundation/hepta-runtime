"""One fixed saved71433 native-head composition; zero compilation or Actor."""
from pathlib import Path
import ctypes,datetime,json,os,platform,resource,struct,sys,time,traceback
START=time.monotonic();sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent;sys.path.insert(0,str(ROOT))
from io_support import need,sha,canonical,parse,stable_read,write_new,pin_read,Guarded
from phase2_codec import checkpoint,world,replay,migration,wires,first_legal
from phase2_integer_verifier import verify_world,ratio_update,ratio_json

COUNTERS={'assembly_calls':0,'emission_calls':0,'link_calls':0,'native_calls':0,'native_calls_returned':0,
    'native_head_calls':0,'native_argmax_calls':0,'input_worlds_frozen':0,'saved_states_frozen':0,
    'saved_argmax_checks':0,'new_host_argmax_checks':0,'integer_sequential_scores_checked':0,
    'exact_real_dot_scores_checked':0,'exact_real_dot_terms':0,'integer_oracle_multiplications':0,
    'integer_oracle_additions':0,'hoisted_reference_F32_widenings':0,
    'Actor_calls':0,'optimizer_calls':0,'value_DP_passes':0,'new_worlds':0,'new_entropy_calls':0,
    'model_weight_writes':0}
FEnv=ctypes.c_uint32*8

def save(name,value):
    raw=canonical(value)+b'\n';write_new(OUT/name,raw)
    return {'path':name,'bytes':len(raw),'sha256':sha(raw)}

def log(value):
    with (OUT/'ATTEMPTS.jsonl').open('ab') as f:
        f.write(canonical(value)+b'\n');f.flush();os.fsync(f.fileno())

class FloatingEnvironment:
    def __init__(self,path):
        self.library=ctypes.CDLL(path,mode=os.RTLD_NOW|os.RTLD_LOCAL)
        self.get=self.library.fegetenv;self.set=self.library.fesetenv
        self.get.argtypes=[ctypes.POINTER(FEnv)];self.get.restype=ctypes.c_int
        self.set.argtypes=[ctypes.POINTER(FEnv)];self.set.restype=ctypes.c_int
        need(ctypes.sizeof(FEnv)==32,'pinned x86-64 glibc fenv_t')
    def capture(self):
        value=FEnv();need(self.get(ctypes.byref(value))==0,'fegetenv');return value
    def install(self,value):need(self.set(ctypes.byref(value))==0,'fesetenv')

def budget(p):need(time.monotonic()-START<p['wall_seconds'],'worker elapsed wall bound')

def prepare(p,protocol_raw):
    need(p['schema']=='hepta.FP64_head_saved71433_protocol.v1','phase2 protocol schema')
    need(platform.system()=='Linux' and platform.machine()=='x86_64' and sys.byteorder=='little','Linux x86-64')
    need(sys.flags.isolated==sys.flags.no_site==1 and os.sched_getaffinity(0)=={p['cpu']},'isolated single pinned CPU')
    need(resource.getrlimit(resource.RLIMIT_CPU)==(180,180),'hardCPU180')
    need(resource.getrlimit(resource.RLIMIT_AS)==(536870912,536870912),'hardAS512MiB')
    need(resource.getrlimit(resource.RLIMIT_FSIZE)==(16777216,16777216),'hard individual file cap16MiB')
    need(p['native_call_cap']==322 and p['wall_seconds']==240,'frozen322-call/240-second task')
    need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'no compiler owner dispatch')
    for key,pin in p['host_files'].items():
        raw=stable_read(pin['path'],64<<20)
        need((len(raw),sha(raw))==(pin['bytes'],pin['sha256']),'host pin '+key)
    need(str(Path(sys.executable).resolve())==p['host_files']['python']['path'],'actual frozen Python')
    need(len({x['path'] for x in p['source_files']})==len(p['source_files']),'unique source closure')
    for pin in p['source_files']:pin_read(ROOT,pin)
    libraries=ROOT.parent/'kernels';kernel_records={}
    for role,pin in p['kernels'].items():
        data=pin_read(libraries,pin,1<<20);kernel_records[role]={'absolute_path':str(libraries/pin['path']),**pin}
        need(data[:4]==b'\x7fELF','retained ELF image')
    prior_head=parse(stable_read(ROOT/'PRIOR_HEAD_STAGE1_RESULT.json',65536))
    prior_argmax=parse(stable_read(ROOT/'PRIOR_ARGMAX_RESULT.json',65536))
    need(prior_head['passed'] is True and prior_head['native_calls']==141 and
        prior_head['kernel_sha256']==p['kernels']['head']['sha256'],'qualified141-head lineage')
    need(prior_argmax['passed'] is True and prior_argmax['native_calls']==233 and
        prior_argmax['kernel_sha256']==p['kernels']['argmax']['sha256'],'qualified233-argmax lineage')
    manifest_raw=stable_read(p['input_manifest'],1<<20)
    need(sha(manifest_raw)==p['input_manifest_sha256'],'unchanged original matched161 manifest')
    pins={}
    for pin in parse(manifest_raw)['files']:
        rel=Path(pin['path']);need(not rel.is_absolute() and '..' not in rel.parts and str(rel) not in pins,'contained unique original pin')
        pins[str(rel)]=pin
    input_root=Path(p['input_root']);ledger=[]
    def read(rel):
        budget(p);need(rel in pins,'original source pin present')
        data=pin_read(input_root,pins[rel],8<<20);ledger.append(pins[rel]);return data
    bp4_raw=read('output/candidate_04/CANDIDATE_FROZEN.safetensors')
    need(sha(bp4_raw)==p['BP4_sha256'],'exact BP4 complete F32 endpoint')
    bp4=checkpoint(bp4_raw)
    robust_raw=read('inputs/models/robust_f32.safetensors');robust=checkpoint(robust_raw)
    need(sha(robust_raw)==p['robust_sha256'],'exact migration body source')
    need(bp4['w1']==robust['w1'] and bp4['b1']==robust['b1'],
        'BP4 body raw F32 words equal original migration source')
    B_difference_report={'w2_row3_different_words':sum(a!=b for a,b in zip(bp4['w2'][144:],robust['w2'][144:])),
        'b2_row3_differs':bp4['b2'][3]!=robust['b2'][3],
        'H_does_not_depend_on_B':True,'fixed_terminal_source':'original_BP4_replay_words'}
    index_raw=read('SANITIZED_WORLD_INDEX.json')
    need(sha(index_raw)==p['index_sha256'],'entire indexed state ordering')
    index=parse(index_raw);entries=index['worlds']
    need(index['world_count']==len(entries)==161 and index['states']==71433,'full161/71433 domain')
    need(len({x['key'] for x in entries})==161,'unique world keys')
    private=OUT/'private';private.mkdir(mode=0o700)
    write_new(private/'BP4.safetensors',bp4_raw);write_new(private/'MIGRATION_BODY.safetensors',robust_raw)
    write_new(private/'ORIGINAL_INDEX.json',index_raw);write_new(private/'ORIGINAL_SCIENTIFIC_MANIFEST.json',manifest_raw)
    records=[];all_actions=bytearray();minimum_power=0
    def freeze_bytes(name,data):
        write_new(private/name,data);return {'path':name,'bytes':len(data),'sha256':sha(data)}
    for item in entries:
        key=item['key'];need(Path(key).name==key and key not in ('','.','..'),'simple original world key')
        need(item['offset']==len(all_actions),'complete original global row order')
        n,masks,world_meta=world(read('inputs/worlds/'+key+'/WORLD.private.json.gz'),item)
        replay_raw=read('output/candidate_04/replay/'+key+'.npz')
        q,actions,replay_meta=replay(replay_raw,n)
        migration_raw=read('output/migration/'+key+'.npz')
        hidden,hidden_meta=migration(migration_raw,n)
        head,old=wires(bp4['Q147'],hidden,q,actions,masks,n)
        COUNTERS['saved_argmax_checks']+=n;all_actions.extend(actions)
        prefix=str(len(records))
        record={'world':key,'offset':item['offset'],'states':n,
            'head_input':freeze_bytes(prefix+'.head_input.private.bin',head),
            'old_argmax_wire':freeze_bytes(prefix+'.old_argmax.private.bin',old),
            'expected_actions':freeze_bytes(prefix+'.expected_actions.private.bin',actions),
            'replay_npz_sha256':sha(replay_raw),'migration_npz_sha256':sha(migration_raw),
            **world_meta,**replay_meta,**hidden_meta}
        minimum_power=min(minimum_power,hidden_meta['minimum_nonzero_H_raw_dyadic_power'])
        records.append(record);COUNTERS['input_worlds_frozen']+=1;COUNTERS['saved_states_frozen']+=n
    need(len(all_actions)==71433 and sha(all_actions)==p['BP4_policy_sha256'],'original complete BP4 policy identity')
    need(len(records)==161 and max(x['states'] for x in records)==1036,'exact161 worlds and known maximum1036')
    need(COUNTERS['saved_argmax_checks']==COUNTERS['saved_states_frozen']==71433,'complete saved-side checks')
    freeze=save('INPUTS_FROZEN.json',{'schema':'hepta.FP64_head_saved71433_inputs.v1',
        'status':'ALL_INPUT_BYTES_AND_BASELINES_DURABLE_BEFORE_FIRST_MODEL_KERNEL_CDLL_OR_NATIVE_CALL',
        'protocol_sha256':sha(protocol_raw),'input_manifest_sha256':sha(manifest_raw),'index_sha256':sha(index_raw),
        'BP4_sha256':sha(bp4_raw),'BP4_policy_sha256':sha(all_actions),'migration_body_sha256':sha(robust_raw),
        'body_words_equal':True,'B_difference_report':B_difference_report,
        'minimum_nonzero_H_raw_dyadic_power':minimum_power,
        'underflow_argument':'F32 grid >=2^-149 and H grid >=2^-873 imply every nonzero exact product/partial sum lies on a >=2^-1022 grid;49*maxF32 is far below F64 overflow.',
        'worlds':161,'states':71433,'native_call_cap':322,'kernels':p['kernels'],
        'cases':records,'source_read_ledger':ledger,**COUNTERS})
    return private,records,freeze,kernel_records

def invoke(function,environment,raw,output_size,kind,ordinal,p):
    budget(p);need(COUNTERS['native_calls']<322,'native invocation cap')
    source=Guarded(raw);output=Guarded(b'\xa5'*output_size)
    log({'phase':'before_native','ordinal':ordinal,'kind':kind,'input_sha256':sha(raw),**COUNTERS})
    started=time.monotonic();saved=environment.capture()
    try:
        before=environment.capture();COUNTERS['native_calls']+=1;COUNTERS['native_'+kind+'_calls']+=1
        status=int(function(source.pointer,len(raw),output.pointer,output_size));COUNTERS['native_calls_returned']+=1
        after=environment.capture()
    finally:environment.install(saved)
    restored=environment.capture()
    record={'ordinal':ordinal,'kind':kind,'status':status,'input_sha256':sha(raw),
        'output_sha256':sha(output.data()),'input_unchanged':source.all()==source.before,
        'canaries_unchanged':source.canaries() and output.canaries(),
        'mxcsr_before':before[7],'mxcsr_after':after[7],'mxcsr_restored':restored[7],
        'mxcsr_restoration_passed':before[7]==after[7]==saved[7]==restored[7],
        'wall_seconds':time.monotonic()-started}
    record['passed']=status==0 and record['input_unchanged'] and record['canaries_unchanged'] and record['mxcsr_restoration_passed']
    if status:record['complete_output_unchanged']=output.all()==output.before
    log(dict(record,phase='after_native'));return output.data(),record

def main(protocol_raw):
    p=parse(protocol_raw);private,cases,freeze,libraries=prepare(p,protocol_raw)
    budget(p);functions={};handles={}
    for role,name in (('head','hia_saved_head_seq48_v1'),('argmax','hia_f64_first_legal_argmax_v1')):
        pin=p['kernels'][role];path=ROOT.parent/'kernels'/pin['path']
        need(sha(stable_read(path,1<<20))==pin['sha256'],'exact retained ELF before dlopen')
        handle=ctypes.CDLL(str(path),mode=os.RTLD_NOW|os.RTLD_LOCAL);handles[role]=handle
        fn=getattr(handle,name);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];fn.restype=ctypes.c_uint64
        functions[role]=fn
    environment=FloatingEnvironment(p['host_files']['libm']['path'])
    calls=[];reports=[];maxima={k:(0,1) for k in ('old','new','difference')};all_new_actions=bytearray()
    try:
        for ordinal,case in enumerate(cases):
            budget(p);n=case['states']
            head=pin_read(private,case['head_input'],1<<20)
            old=pin_read(private,case['old_argmax_wire'],1<<20)
            expected=pin_read(private,case['expected_actions'],2048)
            new,call=invoke(functions['head'],environment,head,len(old),'head',2*ordinal,p)
            calls.append(dict(call,world=case['world']))
            write_new(private/(str(ordinal)+'.new_argmax.private.bin'),new)
            need(call['passed'],'native head failed; retain without retry')
            # The independently qualified second kernel consumes actual returned
            # head bytes. There is no Python score conversion between kernels.
            actions,call=invoke(functions['argmax'],environment,new,n,'argmax',2*ordinal+1,p)
            calls.append(dict(call,world=case['world']))
            write_new(private/(str(ordinal)+'.native_actions.private.bin'),actions)
            need(call['passed'],'native argmax failed; retain without retry')
            check,ratios=verify_world(head,old,new,expected,n)
            check.update(world=case['world'],offset=case['offset'],native_actions_equal_saved=actions==expected,
                native_actions_equal_integer_argmax=all(actions[i]==first_legal(struct.unpack_from('<6Q',new,56+56*i),struct.unpack_from('<Q',new,48+56*i)[0]) for i in range(n)))
            check['passed']=check['passed'] and check['native_actions_equal_saved'] and check['native_actions_equal_integer_argmax']
            COUNTERS['new_host_argmax_checks']+=n;COUNTERS['integer_sequential_scores_checked']+=3*n
            COUNTERS['exact_real_dot_scores_checked']+=3*n;COUNTERS['exact_real_dot_terms']+=147*n
            COUNTERS['integer_oracle_multiplications']+=144*n
            COUNTERS['integer_oracle_additions']+=147*n;COUNTERS['hoisted_reference_F32_widenings']+=147
            all_new_actions.extend(actions)
            details=save('private/'+str(ordinal)+'.INTEGER_VERIFICATION.private.json',check)
            report={k:v for k,v in check.items() if k!='failures'}
            report['failure_records']=len(check['failures']);report['complete_verification']=details
            reports.append(report)
            for key in maxima:maxima[key]=ratio_update(maxima[key],*ratios[key])
            save('progress/'+str(ordinal)+'.json',{'world':case['world'],'passed':check['passed'],**COUNTERS})
            log({'phase':'after_world_integer_verification','world':case['world'],'passed':check['passed'],**COUNTERS})
    finally:
        calls_pin=save('CALL_RESULTS.json',calls);reports_pin=save('WORLD_RESULTS.json',reports)
    need(len(reports)==161 and COUNTERS['native_head_calls']==COUNTERS['native_argmax_calls']==161 and
         COUNTERS['native_calls']==COUNTERS['native_calls_returned']==322,'complete paired161/322 invocation scope')
    need(COUNTERS['integer_sequential_scores_checked']==COUNTERS['exact_real_dot_scores_checked']==214299,'complete214299 Q scores')
    for role,pin in p['kernels'].items():pin_read(ROOT.parent/'kernels',pin,1<<20)
    for pin in p['source_files']:pin_read(ROOT,pin)
    need(sha(stable_read(p['input_manifest'],1<<20))==p['input_manifest_sha256'],'original manifest unchanged')
    passed=all(r['passed'] for r in reports) and sha(all_new_actions)==p['BP4_policy_sha256']
    sums={k:sum(r[k] for r in reports) for k in ('sequential_word_mismatches','old_gamma100_violations',
        'new_gamma100_violations','difference_2gamma100_violations','fixed_word_mismatches','mask_mismatches',
        'saved_action_mismatches','old_new_score_word_differences','old_new_score_real_differences')}
    return {'schema':'hepta.FP64_head_saved71433_result.v1','passed':passed,'input_freeze':freeze,'calls':calls_pin,
        'world_results':reports_pin,'protocol_sha256':sha(protocol_raw),'kernel_pins':p['kernels'],
        'worlds_completed':161,'states_completed':71433,'new_policy_sha256':sha(all_new_actions),
        'counts':sums,'maximum_error_over_sum_abs':{k:ratio_json(v) for k,v in maxima.items()},
        'error_bound_exact':{'gamma100_numerator':'100','gamma100_denominator':str((1<<53)-100),'old_new_factor':2},
        'new_head_contract':'Exact integer oracle agrees with F32-widen,48 sequential RN64 multiplies/adds from +0,then separate RN64 bias for all saved rows.',
        'old_BLAS_bit_equivalence_claim':False,'model_quality_admission':False,
        'parameter_to_full_Actor_binding_complete':False,'new_value_DP':False,
        'scope':'Retained BP4 Q147 weights and retained H49 to native Q1/Q2/Q3 then native first-legal argmax. Fixed Q0/Q4/Q5 and legal masks remain saved original words. No body/B/First-Passage/Reset/NDU forward is implemented here.',
        **COUNTERS}

if __name__=='__main__':
    need(len(sys.argv)==4,'protocol path, SHA, unique output root')
    protocol_path,protocol_sha,output=sys.argv[1:];OUT=Path(output);OUT.mkdir(mode=0o700,exist_ok=False)
    (OUT/'progress').mkdir(mode=0o700)
    try:
        raw=stable_read(protocol_path,65536);need(sha(raw)==protocol_sha,'reviewed protocol identity')
        result=main(raw);code=0 if result['passed'] else 1
    except BaseException as error:
        result={'schema':'hepta.FP64_head_saved71433_result.v1','passed':False,'error':repr(error),
            'traceback':traceback.format_exc(),**COUNTERS};code=1
    result.update(wall_seconds=time.monotonic()-START,completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        maxrss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,cpu_affinity=sorted(os.sched_getaffinity(0)),
        rlimit_cpu=resource.getrlimit(resource.RLIMIT_CPU),rlimit_as=resource.getrlimit(resource.RLIMIT_AS),
        rlimit_fsize=resource.getrlimit(resource.RLIMIT_FSIZE),isolated=sys.flags.isolated,no_site=sys.flags.no_site)
    prior_raw=stable_read(ROOT/'PRIOR_PHASE2_RESULT.json',65536)
    need(sha(prior_raw)=='ff9cf6fee210d29197b495619ea863db7df580667aa4a2fbd7a3ec44a6ed78b7','unchanged zero-native preflight refusal')
    prior=parse(prior_raw)
    need(prior['passed'] is False and prior['native_calls']==prior['Actor_calls']==prior['optimizer_calls']==prior['value_DP_passes']==0,'original refusal before science')
    result['prior_phase2_result_sha256']=sha(prior_raw)
    result['prior_phase2_protocol_sha256']='a6a27d6db36170064f448860253af1645c80c3088c0dc60f12222ba899a23690'
    result['phase2_attempts_in_lineage']=2
    result['cumulative_counts_including_body_guard_refusal']={k:prior[k]+COUNTERS[k] for k in COUNTERS}
    save('RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True);raise SystemExit(code)
