"""Eight fixed native calls for previously unresolved D/T rows; no new Actor or dot oracle."""
from pathlib import Path
import ctypes,datetime,json,os,platform,resource,struct,sys,time,traceback
START=time.monotonic();ROOT=Path(__file__).resolve().parent
sys.dont_write_bytecode=True;sys.path.insert(0,str(ROOT))
from io_support import need,sha,canonical,parse,stable_read,write_new,pin_read
from phase2_codec import checkpoint,replay,first_legal
import native_pair

COUNTS={k:0 for k in ('saved_worlds_read','saved_states_read','candidate_replay_files_read',
 'frozen_unresolved_rows','saved_argmax_checks','native_output_argmax_checks','native_terminal_mask_checks',
 'Actor_calls','optimizer_calls','backward_calls','value_DP_passes','integer_dot_oracle_calls',
 'new_stability_margin_comparisons','new_worlds','new_entropy_calls','model_weight_writes',
 'assembly_calls','emission_calls','link_calls')}
LEDGER=[]

def save(name,value):
    data=canonical(value)+b'\n';write_new(OUT/name,data)
    return {'path':name,'bytes':len(data),'sha256':sha(data)}

def freeze_bytes(name,data):
    write_new(OUT/name,data)
    return {'path':name,'bytes':len(data),'sha256':sha(data)}

def budget(p):need(time.monotonic()-START<p['wall_seconds'],'fixed total worker wall cap')

def read_absolute(pin,limit=16<<20):
    data=stable_read(pin['path'],min(pin['bytes'],limit))
    need((len(data),sha(data))==(pin['bytes'],pin['sha256']),'absolute pin '+pin['path'])
    LEDGER.append(pin);return data

def read_relative(root,pin,limit=16<<20):
    data=pin_read(root,pin,limit)
    LEDGER.append({'path':str(root/pin['path']),'bytes':len(data),'sha256':sha(data)})
    return data

def manifest(raw):
    pins={}
    for pin in parse(raw)['files']:
        path=Path(pin['path'])
        need(not path.is_absolute() and '..' not in path.parts and str(path) not in pins,'unique contained manifest')
        pins[str(path)]=pin
    return pins

def source_json(name):return parse(stable_read(ROOT/name,1<<20))

def prepare(p,protocol_raw):
    need(p['schema']=='hepta.fixed-candidate-unresolved-native-replay.v1','protocol schema')
    need(p['native_call_cap']==8 and p['worker_cpu_seconds']==60 and p['wall_seconds']==90,'frozen8-call/60CPU/90wall task')
    need(platform.system()=='Linux' and platform.machine()=='x86_64' and sys.byteorder=='little','qualified target')
    need(sys.flags.isolated==sys.flags.no_site==1 and os.sched_getaffinity(0)=={0},'isolated stdlib CPU0')
    need(resource.getrlimit(resource.RLIMIT_CPU)==(60,60) and resource.getrlimit(resource.RLIMIT_AS)==(536870912,536870912),'hard CPU/AS caps')
    need(resource.getrlimit(resource.RLIMIT_FSIZE)==(16777216,16777216),'hard file cap')
    need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'no compiler dispatch')
    for pin in p['source_files']:read_relative(ROOT,pin)
    for pin in p['host_files'].values():read_absolute(pin,64<<20)
    need(str(Path(sys.executable).resolve())==p['host_files']['python']['path'],'same qualified interpreter')
    for pin in p['kernels'].values():read_relative(ROOT.parent/'kernels',pin,1<<20)
    prior=source_json('PRIOR_NATIVE_RESULT.json');oldp=source_json('PRIOR_NATIVE_PROTOCOL.json')
    frozen=source_json('PRIOR_NATIVE_INPUTS.json');worlds=source_json('PRIOR_NATIVE_WORLD_RESULTS.json')
    need(prior['passed'] is True and prior['states_completed']==71433 and prior['worlds_completed']==161,'complete original qualification')
    need(prior['counts']['old_gamma100_violations']==0 and prior['counts']['new_gamma100_violations']==0,'prior actual error bounds')
    need(prior['error_bound_exact']['gamma100_numerator']=='100' and prior['error_bound_exact']['gamma100_denominator']=='9007199254740892','exact original gamma schema')
    need(prior['kernel_pins']==oldp['kernels']==frozen['kernels']==p['kernels'],'same existing ELF bytes')
    need(prior['protocol_sha256']==frozen['protocol_sha256']==sha(stable_read(ROOT/'PRIOR_NATIVE_PROTOCOL.json',65536)),'original protocol linkage')
    need(prior['input_freeze']['sha256']==sha(stable_read(ROOT/'PRIOR_NATIVE_INPUTS.json',1<<20)) and
         prior['world_results']['sha256']==sha(stable_read(ROOT/'PRIOR_NATIVE_WORLD_RESULTS.json',1<<20)),'original input/world bindings')
    screen=source_json('SCREEN_RESULT.json');screenp=source_json('SCREEN_PROTOCOL.json')
    sb=source_json('SCREEN_INPUT_BINDINGS.json');sm=manifest(stable_read(ROOT/'SCREEN_OUTPUT_MANIFEST.json',65536))
    need(screen['status']=='COMPLETE_SAVED_ONLY_SCREEN' and screen['candidate_native_has_run'] is False,'complete saved-only screen')
    need(screen['protocol_sha256']==sha(stable_read(ROOT/'SCREEN_PROTOCOL.json',65536)),'screen protocol linkage')
    need(screen['counts']['states']==71433 and screen['counts']['worlds']==161,'full prior screen scope')
    for counter in ('new_Actor','new_head_forward','new_value_DP','new_optimizer','new_backward','new_worlds','new_entropy','new_native_calls','new_integer_dot_oracle','model_weight_writes'):
        need(screen['counts'][counter]==0,'no prior candidate execution or optimization')
    for name in ('RESULT.json','BOUND_CONSTANTS.json','INPUT_BINDINGS.json'):
        data=stable_read(ROOT/('SCREEN_'+name),1<<20)
        need((len(data),sha(data))==(sm[name]['bytes'],sm[name]['sha256']),'screen retained original '+name)
    need(sb['native_qualification_result_sha256']==sha(stable_read(ROOT/'PRIOR_NATIVE_RESULT.json',65536)) and
         sb['native_inputs_sha256']==prior['input_freeze']['sha256'] and sb['native_world_results_sha256']==prior['world_results']['sha256'],'screen exact native parent')
    need(sb['candidate_actual_original_Actor_fixed_H_terminal_qualifications'] is True and sb['candidate_native_execution'] is False,'screen old Actor fixed body/B/H/terminal evidence')
    master_raw=read_absolute(screenp['original_master']);pins=manifest(master_raw)
    need(sha(master_raw)==frozen['input_manifest_sha256']==sb['original_master_sha256'],'same original master')
    for pin in frozen['source_read_ledger']:need(pins[pin['path']]==pin,'original read ledger unchanged')
    data_root=Path(screenp['original_data_root']);cache=Path(screenp['native_private_root'])
    bp4_raw=read_relative(data_root,pins['output/candidate_04/CANDIDATE_FROZEN.safetensors'])
    need(sha(bp4_raw)==frozen['BP4_sha256']==screenp['BP4_sha256'],'exact BP4 checkpoint')
    bp4=checkpoint(bp4_raw);index_raw=read_relative(data_root,pins['SANITIZED_WORLD_INDEX.json']);index=parse(index_raw)
    need(sha(index_raw)==frozen['index_sha256']==sb['index_sha256'] and
         index['world_count']==161 and index['states']==71433,'original full state order')
    need(len(frozen['cases'])==len(worlds)==len(index['worlds'])==161,'complete paired input lists')
    freeze_bytes('private/BP4.safetensors',bp4_raw);freeze_bytes('private/ORIGINAL_INDEX.json',index_raw)
    arms={}
    for name,expected in p['arms'].items():
        ap=screenp['arms'][name];sr=screen['arms'][name]
        need(ap['candidate_sha256']==sr['candidate_sha256']==expected['candidate_sha256'],'fixed candidate full SHA')
        need(sr['original_planning_gate'] is expected['original_planning_gate'] and ap['original_planning_gate'] is expected['original_planning_gate'],'original planning gate preserved')
        mask=read_relative(ROOT,sr['stable_mask'],71433)
        need(sr['stable_mask']==sm[sr['stable_mask']['path']],'screen mask in original output manifest')
        need(len(mask)==71433 and all(v in (0,1) for v in mask),'complete uint8 stable mask')
        need(71433-sum(mask)==sr['unresolved_states']==expected['unresolved_states'] and sum(mask)==sr['stable_states'],'exact frozen unresolved count')
        need(sr['stable_saved_BLAS_action_disagreements']==0,'prior stable-row diagnostic')
        candidate_raw=read_absolute(ap['checkpoint']);candidate=checkpoint(candidate_raw)
        need(candidate['w1']==bp4['w1'] and candidate['b1']==bp4['b1'] and candidate['w2'][144:]==bp4['w2'][144:] and candidate['b2'][3]==bp4['b2'][3],'only Q147 changes; body and B words fixed')
        freeze_bytes('private/'+name+'.safetensors',candidate_raw)
        audit_pins=manifest(read_absolute(ap['output_manifest']))
        arms[name]={'mask':mask,'words':candidate['Q147'],'rows':bytearray(),'ids':[],'saved_actor':bytearray(),
                    'audit_root':Path(ap['audit_root']),'audit_pins':audit_pins,'batches':[],
                    'stable_states':sum(mask),'unresolved_states':expected['unresolved_states'],
                    'candidate_sha256':expected['candidate_sha256'],'original_planning_gate':expected['original_planning_gate'],
                    'saved_actor_policy_sha256':sr['saved_original_BLAS_policy_sha256']}
    baseline=bytearray();masks=bytearray()
    for item,case,qual in zip(index['worlds'],frozen['cases'],worlds):
        budget(p);key=item['key'];n=item['states'];offset=item['offset']
        need(key==case['world']==qual['world'] and n==case['states']==qual['states'] and offset==case['offset']==qual['offset']==len(baseline),'complete original world/order binding')
        need(qual['passed'] is True and qual['old_gamma100_violations']==qual['new_gamma100_violations']==0,'per-world original qualification')
        for field,rel in [('replay_npz_sha256','output/candidate_04/replay/'+key+'.npz'),('migration_npz_sha256','output/migration/'+key+'.npz'),('world_gzip_sha256','inputs/worlds/'+key+'/WORLD.private.json.gz')]:
            need(case[field]==pins[rel]['sha256'],'source manifest binding '+field)
        head=read_relative(cache,case['head_input'],1<<20);old=read_relative(cache,case['old_argmax_wire'],1<<20)
        actions=read_relative(cache,case['expected_actions'],2048)
        need(len(head)==1240+424*n and len(old)==48+56*n and len(actions)==n,'qualified full wire extents')
        need(struct.unpack_from('<8Q',head)==(int.from_bytes(b'HFHEAD01','little'),1,n,49,3,424,147,0),'original head header')
        need(struct.unpack_from('<6Q',old)==(int.from_bytes(b'HFARGM01','little'),1,n,6,56,0),'original argmax header')
        need(struct.unpack_from('<147Q',head,64)==bp4['Q147'],'old cache exact full Q147')
        candidate_actions={}
        for name,a in arms.items():
            q,ca,_=replay(read_relative(a['audit_root'],a['audit_pins']['output/replay/'+key+'.npz']),n)
            COUNTS['candidate_replay_files_read']+=1;candidate_actions[name]=(q,ca);a['saved_actor'].extend(ca)
        for i in range(n):
            global_id=offset+i;pos=1240+424*i;row=head[pos:pos+424]
            mask=struct.unpack_from('<Q',old,48+56*i)[0];words=struct.unpack_from('<6Q',old,56+56*i)
            need(struct.unpack_from('<4Q',row,392)==(words[0],words[4],words[5],mask),'same fixed terminal/mask bytes')
            need(first_legal(words,mask)==actions[i],'original baseline action identity')
            COUNTS['saved_argmax_checks']+=1
            masks.append(mask)
            for name,a in arms.items():
                cq,ca=candidate_actions[name];cw=struct.unpack_from('<6Q',cq,48*i)
                need((cw[0],cw[4],cw[5])==(words[0],words[4],words[5]) and first_legal(cw,mask)==ca[i],'saved original Actor terminal/mask/action identity')
                COUNTS['saved_argmax_checks']+=1
                if a['mask'][global_id]:need(ca[i]==actions[i],'reused stable proof and saved Actor comparison')
                else:a['rows'].extend(row);a['ids'].append(global_id)
        baseline.extend(actions);COUNTS['saved_worlds_read']+=1;COUNTS['saved_states_read']+=n
    need(len(baseline)==71433 and sha(baseline)==frozen['BP4_policy_sha256']==sb['BP4_policy_sha256'],'entire baseline policy')
    need(sha(masks)==sb['mask_bytes_sha256'],'entire legal mask identity')
    baseline_pin=freeze_bytes('private/BP4.actions.uint8.bin',bytes(baseline));batch_count=0;arm_freezes={}
    for name,a in arms.items():
        need(len(a['ids'])==a['unresolved_states'] and len(a['rows'])==424*a['unresolved_states'],'complete unresolved materialization')
        need(sha(a['saved_actor'])==a['saved_actor_policy_sha256'],'original complete candidate Actor policy')
        a['policy']=bytearray(baseline)
        saved_pin=freeze_bytes('private/'+name+'.saved_actor.actions.uint8.bin',bytes(a['saved_actor']))
        for begin in range(0,len(a['ids']),2048):
            n=min(2048,len(a['ids'])-begin);ids=a['ids'][begin:begin+n]
            header=struct.pack('<8Q',int.from_bytes(b'HFHEAD01','little'),1,n,49,3,424,147,0)
            raw=header+struct.pack('<147Q',*a['words'])+a['rows'][begin*424:(begin+n)*424]
            pin=freeze_bytes('private/'+name+'.batch'+str(len(a['batches']))+'.head_input.bin',raw)
            a['batches'].append({'input':pin,'states':n,'global_ids':ids,'global_ids_sha256':sha(struct.pack('<'+str(n)+'I',*ids))})
            batch_count+=1;COUNTS['frozen_unresolved_rows']+=n
        arm_freezes[name]={'candidate_sha256':a['candidate_sha256'],'original_planning_gate':a['original_planning_gate'],
            'stable_mask':screen['arms'][name]['stable_mask'],'stable_states':a['stable_states'],'unresolved_states':a['unresolved_states'],
            'saved_actor_policy':saved_pin,'batches':a['batches']}
    need(batch_count==4 and COUNTS['frozen_unresolved_rows']==6293,'exact frozen4-batch6293-row scope')
    freeze=save('INPUTS_FROZEN.json',{'schema':'hepta.fixed-candidate-unresolved-native-inputs.v1',
        'all_before_first_native_kernel_load':True,'protocol_sha256':sha(protocol_raw),'BP4_policy':baseline_pin,
        'original_master_sha256':sha(master_raw),'index_sha256':sha(index_raw),'native_parent_result_sha256':sha(stable_read(ROOT/'PRIOR_NATIVE_RESULT.json',65536)),
        'screen_result_sha256':sha(stable_read(ROOT/'SCREEN_RESULT.json',1<<20)),'screen_input_bindings_sha256':sha(stable_read(ROOT/'SCREEN_INPUT_BINDINGS.json',1<<20)),
        'arms':arm_freezes,'source_reads':LEDGER,'complete_parent_and_candidate_checkpoint_binding':True,
        'H_and_terminal_source':'previous qualified original BP4 saved wire; body/B words checked against each complete candidate',
        'new_actor_binding_claim':False,**COUNTS,**native_pair.COUNTERS})
    return arms,freeze,index

def main(protocol_raw):
    p=parse(protocol_raw);arms,freeze,index=prepare(p,protocol_raw)
    handles={};functions={}
    for role,symbol in [('head','hia_saved_head_seq48_v1'),('argmax','hia_f64_first_legal_argmax_v1')]:
        pin=p['kernels'][role];path=ROOT.parent/'kernels'/pin['path'];read_relative(ROOT.parent/'kernels',pin,1<<20)
        handle=ctypes.CDLL(str(path),mode=os.RTLD_NOW|os.RTLD_LOCAL);handles[role]=handle
        fn=getattr(handle,symbol);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];fn.restype=ctypes.c_uint64;functions[role]=fn
    env=native_pair.FloatingEnvironment(p['host_files']['libm']['path']);calls=[];results={}
    try:
        for name in ('direct','autograd2048'):
            a=arms[name]
            for ordinal,batch in enumerate(a['batches']):
                n=batch['states'];raw=read_relative(OUT,batch['input'],1<<20)
                scores,call=native_pair.invoke(functions['head'],env,raw,48+56*n,'head',len(calls),p)
                calls.append(dict(call,arm=name,batch=ordinal));freeze_bytes('private/'+name+'.batch'+str(ordinal)+'.native_scores.bin',scores)
                need(call['passed'],'native head failure retained; no retry')
                actions,call=native_pair.invoke(functions['argmax'],env,scores,n,'argmax',len(calls),p)
                calls.append(dict(call,arm=name,batch=ordinal));freeze_bytes('private/'+name+'.batch'+str(ordinal)+'.native_actions.bin',actions)
                need(call['passed'],'native argmax failure retained; no retry')
                need(struct.unpack_from('<6Q',scores)==(int.from_bytes(b'HFARGM01','little'),1,n,6,56,0),'head output header')
                for i,gid in enumerate(batch['global_ids']):
                    mask=struct.unpack_from('<Q',scores,48+56*i)[0];words=struct.unpack_from('<6Q',scores,56+56*i)
                    fixed=struct.unpack_from('<4Q',raw,1240+424*i+392)
                    need((words[0],words[4],words[5],mask)==fixed,'native unchanged terminal/mask words')
                    need(actions[i]==first_legal(words,mask),'actual native output first legal action')
                    need(a['mask'][gid]==0 and actions[i]<6,'only unresolved positions written')
                    a['policy'][gid]=actions[i];COUNTS['native_terminal_mask_checks']+=1;COUNTS['native_output_argmax_checks']+=1
                save('progress/'+name+'.batch'+str(ordinal)+'.json',{'arm':name,'batch':ordinal,'states':n,**COUNTS,**native_pair.COUNTERS})
            policy=bytes(a['policy']);expected=bytes(a['saved_actor']);diffs=[]
            for item in index['worlds']:
                for i in range(item['states']):
                    gid=item['offset']+i
                    if policy[gid]!=expected[gid]:diffs.append({'world':item['key'],'state':i,'global_id':gid,'native_action':policy[gid],'saved_original_Actor_action':expected[gid],'stable':bool(a['mask'][gid])})
            need(all(not r['stable'] for r in diffs),'stable proof cannot become a new native disagreement')
            policy_pin=freeze_bytes('private/'+name+'.complete_native_policy.uint8.bin',policy)
            mismatch_pin=save(name+'.POLICY_DIFFERENCES.json',diffs)
            results[name]={'candidate_sha256':a['candidate_sha256'],'original_planning_gate':a['original_planning_gate'],
                'stable_reused_states':a['stable_states'],'native_states':a['unresolved_states'],'complete_states':len(policy),
                'native_batches':len(a['batches']),'complete_native_policy':policy_pin,'saved_original_Actor_policy_sha256':sha(expected),
                'actions_equal_saved_original_Actor':policy==expected,'different_actions':len(diffs),'differences':mismatch_pin,
                'full_original_Actor_bit_equivalence_claim':False,'new_value_DP':False,'model_quality_admission':False}
    finally:calls_pin=save('CALL_RESULTS.json',calls);save('ARM_RESULTS.json',results)
    need(native_pair.COUNTERS['native_calls']==native_pair.COUNTERS['native_calls_returned']==8 and
         native_pair.COUNTERS['native_head_calls']==native_pair.COUNTERS['native_argmax_calls']==4,'exact complete8-call scope')
    need(COUNTS['native_output_argmax_checks']==COUNTS['native_terminal_mask_checks']==6293,'all unresolved rows checked')
    for pin in p['source_files']:read_relative(ROOT,pin)
    for pin in p['kernels'].values():read_relative(ROOT.parent/'kernels',pin,1<<20)
    complete=all(r['complete_states']==71433 for r in results.values())
    return {'schema':'hepta.fixed-candidate-unresolved-native-result.v1','passed':complete and all(r['actions_equal_saved_original_Actor'] for r in results.values()),
        'native_execution_complete':complete,'protocol_sha256':sha(protocol_raw),'input_freeze':freeze,'calls':calls_pin,'arms':results,
        'scope':'Prior exact stability proof plus actual HIA calls only on unresolved fixed D/T rows. Complete saved-H policies compared to original saved Actor actions; no full Actor or quality admission.',
        'model_quality_admission':False,'production_mutations':False,'original_direct_planning_gate_rewritten':False,
        'new_integer_dot_oracle':False,**COUNTS,**native_pair.COUNTERS}

if __name__=='__main__':
    need(len(sys.argv)==4,'protocol path, SHA, create-only output root')
    path,digest,out=sys.argv[1:];OUT=Path(out);OUT.mkdir(mode=0o700,exist_ok=False)
    (OUT/'private').mkdir(mode=0o700);(OUT/'progress').mkdir(mode=0o700);native_pair.OUT=OUT;native_pair.START=START
    try:
        raw=stable_read(path,65536);need(sha(raw)==digest,'frozen protocol SHA')
        result=main(raw);code=0 if result['passed'] else 1
    except BaseException as error:
        result={'schema':'hepta.fixed-candidate-unresolved-native-result.v1','passed':False,'error':repr(error),
            'traceback':traceback.format_exc(),'partial_counts_are_lower_bounds':True,**COUNTS,**native_pair.COUNTERS};code=1
    result.update(wall_seconds=time.monotonic()-START,CPU_seconds=time.process_time(),maxrss_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        cpu_affinity=sorted(os.sched_getaffinity(0)),rlimit_cpu=list(resource.getrlimit(resource.RLIMIT_CPU)),rlimit_as=list(resource.getrlimit(resource.RLIMIT_AS)),
        isolated=sys.flags.isolated,no_site=sys.flags.no_site,completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    save('RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True);raise SystemExit(code)
