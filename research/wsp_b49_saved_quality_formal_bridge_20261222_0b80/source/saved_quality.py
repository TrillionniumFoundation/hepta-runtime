"""Verify sealed observations; no model, encoder, solver, DP or new PMF call."""
from fractions import Fraction
import struct
from common import need,loads,pin,sha,checked_file,words

MUTABLE=tuple(range(144,192))+(195,)
PROTECTED=tuple(i for i in range(196) if i not in MUTABLE)
RHO2=Fraction(7473634191514381335401,18889465931478580854784)
SOURCE_PINS={
 'actual_producer.py':'fe9ea4162155f34f6a6f0e1cedb7af0376e37d1c5bc4b6f5d83f94cabdefdfb0',
 'body_geometry.py':'74a7c1af1f5ecfc7774174a8683e5aaf47164f05cf0dc5061ad66d913c06778c',
 'cached_program.py':'6d2216dbdaa6ff685d496b1a99874f13a10ef77672490219c809eea63ad2b262',
 'joint_deploy.original.py':'c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26',
 'numeric_profile.py':'a4217ef8e2b3802242cdc66ab446438d764a1c382bf698d02c92859e0f8ee6c8'}

def unwrap(value):
    if type(value) is dict and value.get('status')=='fulfilled':value=value['value']
    need(type(value) is dict and value.get('isError') is not True,'successful retained tool envelope')
    if 'content' not in value:return value
    texts=[x['text'] for x in value['content'] if x.get('type')=='text']
    need(len(texts)==1,'one original JSON object')
    return loads(texts[0])

def identity(ref,raw):
    need(type(ref) is dict and {k:ref[k] for k in ('bytes','sha256')}==pin(raw),'retained object identity')

def require_slot_qualification(root,protocol):
    refs=protocol['slot_fault_qualification']
    need(set(refs)=={'protocol','result','start','terminal'},'complete independent slot qualification')
    raw={}
    for name,ref in refs.items():
        need(ref['staged_name']=='SLOT_QUALIFICATION_'+name.upper()+'.json','fixed qualification input name')
        raw[name]=checked_file(root/ref['staged_name'],ref)
    qp=loads(raw['protocol']);result=loads(raw['result']);start=unwrap(loads(raw['start']))['job']
    terminal=loads(raw['terminal']);need(type(terminal) is list and len(terminal)==2,'two qualification terminal records')
    status,logs=map(unwrap,terminal)
    need(qp['event_key']=='wsp0b80-b49-slot-post-rename-qualification-once-v1' and
         qp['root']=='/home/qian/HeptaWspRead49F64Bridge0b80V1/b49_saved_quality_bridge_v1/slot_fault_qualification' and
         qp['status']=='FROZEN_FOR_ONE_SLOT_QUALIFICATION' and qp['execution_authorized'] is True,
         'original frozen slot qualification')
    need(start['id']==status['job_id']==logs['job_id'] and start['launch_state']=='launched' and start['idempotency_key']==qp['event_key'] and
         start['executable']=='/usr/bin/python3' and start['args']==['-I','-B',qp['root']+'/qualify_slot_once.py',sha(raw['protocol'])],
         'qualification launch identity')
    need(status['state']=='succeeded' and status['exit_code']==0 and status['output_complete'] is True and
         status['output_durable'] is True and status['terminal_publication_confirmed'] is True and
         status['timed_out'] is False and status['cancelled'] is False,'qualification durable result')
    for name in ('stdout','stderr'):
        row=logs[name];body=bytes.fromhex(row['bytes_hex'])
        need(row['offset']==0 and row['eof'] is True and row['size']==row['next_offset']==len(body) and
             status['log_bytes'][name]=={'seen':len(body),'stored':len(body)} and status['log_synced'][name] is True and
             status['log_truncated'][name] is False and status['log_errors'][name] is None,'complete qualification logs')
        if name=='stdout':end=loads(body)
    need(end['event_key']==qp['event_key'] and end['complete'] is True and end['post_artifact_fsync'] is True,
         'qualification terminal predicate')
    identity(end['result'],raw['result'])
    source_pins={x['path']:{k:x[k] for k in ('bytes','sha256')} for x in protocol['sources']}
    for name in ('common.py','slot_state.py'):
        need(result['shared_sources'][name]==qp['sources'][name]==source_pins[name],'exact qualified host recovery implementation')
    need(result['event_key']==qp['event_key'] and result['passed'] is True and result['fixture_count']==1 and
         result['faults_injected']==1 and result['old_memory_generation']==0 and result['disk_generation_after_fault']==1 and
         result['recovery_taken_from_real_HEAD'] is True and result['stale_memory_was_generation0'] is True and
         result['full_parent_restored'] is True and result['final_head']['generation']==2 and
         result['native_calls']==result['MCP_calls']==result['model_calls']==0,'exact bounded fault check completed')
    return {'job_id':start['id'],'protocol':pin(raw['protocol']),'result':pin(raw['result']),
            'same_common_and_slot_bytes':True,'no_qualification_reexecution':True}

def event_binding(get,prefix):
    pr=get(prefix+'PROTOCOL');protocol=loads(pr);topraw=get(prefix+'TOP_RESULT');top=loads(topraw)
    start=unwrap(loads(get(prefix+'H_START')));terminal=loads(get(prefix+'H_TERMINAL'))
    need(type(terminal) is list and len(terminal)==2,'original two terminal channels')
    status,logs=map(unwrap,terminal);job=start['job']
    need(job['id']==status['job_id']==logs['job_id'] and job['launch_state']=='launched' and
         job['idempotency_key']==protocol['event_key'] and job['executable']=='/bin/bash' and
         job['args']==[protocol['root']+'/run_real_once.sh',sha(pr)],'original launch/protocol binding')
    need(status['state']=='succeeded' and status['exit_code']==0 and status['output_complete'] is True and
         status['output_durable'] is True and status['terminal_publication_confirmed'] is True and
         status['timed_out'] is False and status['cancelled'] is False,'original durable completion')
    channels={}
    for name in ('stdout','stderr'):
        row=logs[name];raw=bytes.fromhex(row['bytes_hex'])
        need(row['offset']==0 and row['eof'] is True and row['size']==row['next_offset']==len(raw) and
             status['log_bytes'][name]=={'seen':len(raw),'stored':len(raw)} and
             status['log_synced'][name] is True and status['log_truncated'][name] is False and
             status['log_errors'][name] is None,'complete retained logs')
        channels[name]=raw
    end=loads(channels['stdout'])
    need(end['complete'] is True and end['event_key']==protocol['event_key'],'original terminal science status')
    identity(end['result'],topraw)
    need(top['complete'] is True and top['failure'] is None and top['event_key']==protocol['event_key'] and
         top['protocol_sha256']==sha(pr) and top['worlds']==177 and top['support_states']==1236 and
         top['teacher']=='filtered_direct_belief49','complete original fixed experiment')
    for child in top['children'].values():
        need(child['returncode']==child['observed_final_returncode']==0 and child['logs_complete'] is True and
             child['log_truncated'] is False,'complete original child')
    for name,wanted in SOURCE_PINS.items():need(protocol['source_files'][name]['sha256']==wanted,'producer source changed')
    return protocol,top,{'job_id':job['id'],'protocol':pin(pr),'result':pin(topraw),
                         'stdout':pin(channels['stdout']),'stderr':pin(channels['stderr'])}

def phase_binding(get,prefix,top,phase,protocol_sha):
    raw=get(prefix+'SEAL');seal=loads(raw);identity(top['phase_seals'][phase],raw)
    need(seal['complete'] is True and seal['phase']==phase and seal['protocol_sha256']==protocol_sha,
         'original phase seal')
    result_raw=get(prefix+'RESULT');identity(seal['result'],result_raw);result=loads(result_raw)
    need(result['complete'] is True and result['phase']==phase and result['protocol_sha256']==protocol_sha and
         result['analysis']==top['phases'][phase],'original phase result and top summary')
    return result['analysis'],seal

def bind_evidence(root,protocol,parent,candidate):
    """Bind metadata and exact payload bytes before either native or MCP mutation."""
    refs=protocol['quality_evidence'];cache={};read_bytes=0
    def get(role):
        nonlocal read_bytes
        need(role in refs,'undeclared quality input role')
        if role not in cache:
            item=refs[role];name=item['staged_name']
            need(type(name) is str and '/' not in name and name not in ('','.','..'),'quality input basename')
            need(item['bytes']<=1024*1024 and read_bytes+item['bytes']<=3*1024*1024,'quality input precharge')
            read_bytes+=item['bytes'];cache[role]=checked_file(root/name,item)
        return cache[role]
    bp,base,binding0=event_binding(get,'BASE_')
    cp,case,binding1=event_binding(get,'CASE_')
    prepared,_=phase_binding(get,'PREPARE_',base,'prepare',sha(get('BASE_PROTOCOL')))
    actual,aseal=phase_binding(get,'ACTUAL_',case,'actual',sha(get('CASE_PROTOCOL')))
    origin,_=phase_binding(get,'ORIGIN_',case,protocol['quality_candidate_phase'],sha(get('CASE_PROTOCOL')))
    need(prepared['complete'] is True and prepared['support_rows']==1236 and prepared['worlds']==177 and
         prepared['binding']['original_teacher']=='filtered_direct_belief49','original complete teacher support')
    for role,key in [('AXIS','axis'),('PARENT_Q','scores')]:identity(prepared['files'][key],get(role))
    identity(prepared['files']['parent'],parent);identity(origin['files']['candidate'],candidate)
    for role,key in [('OBSERVED_PARENT_Q','parent_q'),('PARENT_ACTIONS','parent_actions'),
                     ('CANDIDATE_Q','candidate_q'),('CANDIDATE_ACTIONS','candidate_actions'),
                     ('ACTUAL_ROWS','actual_rows')]:
        raw=get(role);identity(actual['files'][key],raw)
        need(any(pin(raw)=={k:f[k] for k in ('bytes','sha256')} and
                 f['path']==actual['files'][key]['path'] for f in aseal['files']),'phase full artifact membership')
    need(actual['candidate_sha256']==sha(candidate) and actual['complete'] is True and
         actual['support_rows']==1236 and actual['parent_head_calls']==actual['candidate_head_calls']==1236 and
         actual['new_encoder_calls']==actual['new_DP']==actual['new_PMF']==actual['new_worlds']==0 and
         actual['producer']['full_Q_and_sigmoid_AST_preserved'] is True and
         actual['producer']['source_sha256']==SOURCE_PINS['joint_deploy.original.py'], 'actual producer scope')
    need(get('OBSERVED_PARENT_Q')==get('PARENT_Q'),'whole saved parent Q reproduction')
    return {'raw':cache,'actual_summary':actual,'base_binding':binding0,'case_binding':binding1,
            'parent':pin(parent),'candidate':pin(candidate),'read_bytes':read_bytes,
            'input_pins':{k:pin(v) for k,v in cache.items()}}

def finite_key(word):
    need(((word>>52)&2047)!=2047,'finite saved binary64 scores')
    if word&0x7fffffffffffffff==0:return 0
    if word>>63:return (word^0x7fffffffffffffff)-(1<<64)
    return word

def first_legal(raw,mask):
    need(len(raw)==48 and type(mask) is list and len(mask)==6 and all(type(v) is bool for v in mask)
         and mask[0] and mask[4] and mask[5],'complete original legal axis')
    keys=[finite_key(x) for x in struct.unpack('<6Q',raw)]
    best=None
    for action,legal in enumerate(mask):
        if legal and (best is None or keys[action]>keys[best]):best=action
    return best

def assess_saved_outputs(bound,parent,observed_candidate,writer):
    """Run only integer comparisons and exact saved-word geometry, never a forward."""
    need(pin(parent)==bound['parent'] and pin(observed_candidate)==bound['candidate'],
         'quality must bind actual MCP-read payload')
    raw=bound['raw'];axes=loads(raw['AXIS']);rows=loads(raw['ACTUAL_ROWS'])
    pq,cq=raw['PARENT_Q'],raw['CANDIDATE_Q'];pa,ca=raw['PARENT_ACTIONS'],raw['CANDIDATE_ACTIONS']
    need(type(axes) is list and type(rows) is list and len(axes)==len(rows)==len(pa)==len(ca)==1236
         and len(pq)==len(cq)==1236*48,'complete 1236 saved observed rows')
    failures=[];fixed_bad=0;changed=0;seen=set();ordinals=set();q_comparisons=0
    for i,(axis,row) in enumerate(zip(axes,rows)):
        src=axis['source'];need(set(src)=={'ordinal','case_id','state','split'},'source axis shape')
        need(type(src['ordinal']) is int and 0<=src['ordinal']<177 and type(src['state']) is int and src['state']>=0,
             'source axis integers')
        key=(src['ordinal'],src['state']);need(key not in seen,'duplicate original support member')
        seen.add(key);ordinals.add(src['ordinal']);target=axis['teacher'];mask=axis['mask']
        need(type(target) is int and 0<=target<6 and mask[target],'legal fixed teacher')
        pblock=pq[i*48:i*48+48];cblock=cq[i*48:i*48+48]
        need(sha(pblock)==axis['q6_sha256'],'original parent row pin')
        a0=first_legal(pblock,mask);a1=first_legal(cblock,mask);q_comparisons+=12
        need(a0==pa[i] and a1==ca[i],'saved actions match saved Q first-legal rule')
        fixed=(pblock[:32]==cblock[:32]);fixed_bad+=int(not fixed);changed+=int(a1!=a0)
        need(row['support_row']==i and row['source']==src and row['teacher']==target and
             row['actual_action']==a1 and row['fixed_Q_words_equal']==fixed,'all original per-row observation bindings')
        if a1!=target:failures.append({'support_row':i,'source':src,'teacher':target,'actual_action':a1})
    need(ordinals==set(range(177)),'entire original world axis')
    pw,cw=words(parent),words(observed_candidate)
    for word in pw+cw:finite_key(word)
    protect=all(pw[i]==cw[i] for i in PROTECTED);norm=Fraction(0)
    for j in MUTABLE:
        a=struct.unpack('<d',parent[j*8:j*8+8])[0];b=struct.unpack('<d',observed_candidate[j*8:j*8+8])[0]
        delta=Fraction.from_float(b)-Fraction.from_float(a);norm+=delta*delta
    reasons=[]
    if failures:reasons.append('SAVED_TEACHER_ACTION_MISMATCH')
    if fixed_bad:reasons.append('SAVED_FIXED_Q_WORD_MISMATCH')
    if not protect:reasons.append('PROTECTED147_WORD_MISMATCH')
    if norm>RHO2:reasons.append('ORIGINAL_PARAMETER_SPHERE_EXCEEDED')
    summary=bound['actual_summary']
    need(summary['teacher_action_mismatches']==len(failures) and summary['fixed_Q0_to_Q3_mismatches']==fixed_bad and
         summary['changed_supported_actions_vs_parent']==changed,'recomputed saved counts disagree with original evidence')
    accepted=not reasons
    need(summary['accepted']==accepted and summary['teacher_PMF_reused']==accepted,
         'saved original classification and independently derived gate disagree')
    witness=writer.obj('SAVED_QUALITY_FAILURE_ROWS.private.json',failures)
    return {'schema':'hepta.b49.saved-output-realization-gate.v1','fixed_teacher_realized':accepted,
        'worlds':177,'support_rows':1236,'Q_words_checked':q_comparisons,'saved_first_legal_checks':2472,
        'teacher_action_mismatches':len(failures),'fixed_Q0_Q3_mismatches':fixed_bad,
        'changed_supported_actions_vs_parent':changed,'protected147_exact':protect,
        'actual_squared_edit_norm':str(norm),'original_rho_squared':str(RHO2),'exact_original_sphere_pass':norm<=RHO2,
        'reasons':reasons,'failure_rows':witness,'parent':pin(parent),'candidate':pin(observed_candidate),
        'source_bindings':{k:bound[k] for k in ('base_binding','case_binding','input_pins')},
        'quality_is_client_derived':True,'quality_is_native_or_server_enforced':False,
        'eligible_for_adoption':False,'production_NDU':False,'new_forward':0,'new_DP':0,'new_PMF':0,
        'scope':'fixed177 exposed own-law teacher support only; same saved law/fees/masks/initial states'}
