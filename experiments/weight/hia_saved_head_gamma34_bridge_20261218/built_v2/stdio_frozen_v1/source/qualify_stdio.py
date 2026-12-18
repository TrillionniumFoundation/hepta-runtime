"""One real research MCP session; fixed D checkpoint; native screen and two budget failure branches."""
from pathlib import Path
import argparse,copy,hashlib,json,os,resource,struct,sys,time,traceback
sys.path.insert(0,str(Path(__file__).parent))
from build_once import read,pin,write,sha,encode,need,duration_us
from mcp_fixture_client import Mcp

START=time.monotonic()
OUT=None
def generation(receipt,request):
    return {'artifact_id':receipt['artifact_id'],'request_id':request['request_id'],
            'checkpoint_sha256':receipt['sha256']}
def exact_header(raw):
    need(len(raw)==17592,'complete frozen checkpoint extent')
    n=struct.unpack_from('<Q',raw)[0];need(0<n<=4096,'bounded header')
    return n,json.loads(raw[8:8+n])
def key(protocol_sha,label):return sha(('hepta.saved-head-MCP-qualification.v2:'+protocol_sha+':'+label).encode())
def private_copy(path,raw):
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True);write(path,raw);path.chmod(0o600)
def envelope(p):
    import subprocess
    names=['Id','Type','ExitType','RemainAfterExit','RuntimeMaxUSec','MemoryMax',
           'CPUQuotaPerSecUSec','Nice','KillMode','TimeoutStopUSec','SendSIGKILL',
           'KillSignal','FinalKillSignal','MainPID','ControlGroup','TasksMax']
    unit=p['systemd']['unit'];argv=['/usr/bin/systemctl','--user','show',unit,'--no-pager','--property='+','.join(names)]
    proc=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                        text=True,timeout=5,env={**os.environ,'LC_ALL':'C','SYSTEMD_PAGER':''})
    props={}
    for line in proc.stdout.splitlines():
        k,sep,v=line.partition('=');need(sep and k not in props,'systemd properties');props[k]=v
    cg=Path('/proc/self/cgroup').read_text()
    write(OUT/'SYSTEMD_ENVELOPE_OBSERVED.json',{'argv':argv,'returncode':proc.returncode,
        'stdout':proc.stdout,'stderr':proc.stderr,'properties':props,'self_cgroup':cg})
    need(proc.returncode==0 and set(props)==set(names),'complete systemd properties')
    exact={'Id':unit,'Type':'exec','ExitType':'main','RemainAfterExit':'no','MemoryMax':str(2<<30),
           'Nice':'15','KillMode':'control-group','SendSIGKILL':'yes','KillSignal':'15',
           'FinalKillSignal':'9','MainPID':str(os.getpid()),'TasksMax':'64'}
    need(all(props[k]==v for k,v in exact.items()),'exact stdio service limits')
    need(duration_us(props['RuntimeMaxUSec'])==240_000_000 and
         duration_us(props['TimeoutStopUSec'])==5_000_000 and
         duration_us(props['CPUQuotaPerSecUSec'])==1_000_000,'stdio wall/CPU limits')
    groups=[line.split(':',2)[2] for line in cg.splitlines() if line.startswith('0::')]
    need(groups==[props['ControlGroup']] and props['ControlGroup'].endswith('/'+unit),'same stdio cgroup')
    group=Path('/sys/fs/cgroup')/props['ControlGroup'].lstrip('/')
    need((group/'memory.max').read_text().strip()==str(2<<30),'actual stdio MemoryMax')
    q,t=map(int,(group/'cpu.max').read_text().split());need(q==t,'actual stdio CPU quota1')
    return group

class RpcRejected(Exception):
    def __init__(self,value):self.value=value;super().__init__(str(value))
class RecordedMcp(Mcp):
    def request(self,method,params):
        self.sequence+=1;seq=self.sequence
        need(seq<=14,'bounded14 JSON-RPC requests')
        wire={'jsonrpc':'2.0','id':seq,'method':method,'params':params}
        row={'sent':wire,'stdout_line_text':[],'scope':'decoded UTF-8 text, not OS raw bytes'}
        self.send(wire);deadline=min(START+220,time.monotonic()+120)
        try:
            for unused in range(64):
                line=self.lines.get(timeout=max(.001,deadline-time.monotonic()))
                need(line is not None,'MCP replied before EOF');row['stdout_line_text'].append(line)
                need(sum(len(v.encode()) for v in row['stdout_line_text'])<=2<<20,'bounded RPC capture')
                reply=json.loads(line)
                if reply.get('id')==seq:
                    row['decoded_response']=reply
                    if 'error' in reply:raise RpcRejected(reply)
                    return reply['result']
            raise ValueError('too many unrelated MCP messages')
        finally:write(OUT/('request-%02d.private.json'%seq),row)

def main():
    global OUT
    parser=argparse.ArgumentParser();parser.add_argument('--protocol',required=True);parser.add_argument('--sha256',required=True);a=parser.parse_args()
    raw,_=read(Path(a.protocol),131072);need(sha(raw)==a.sha256,'stdio protocol pin');p=json.loads(raw)
    need(p['schema']=='hepta.saved-head-gamma34.stdio-qualification.v1','stdio schema')
    OUT=Path(p['output_root']);OUT.mkdir(mode=0o700,exist_ok=False);os.umask(0o077)
    write(OUT/'CLAIM.json',{'protocol_sha256':a.sha256,'pid':os.getpid(),'automatic_retry':False})
    client=None;group=None;calls=[];closed=None;error=None;code=1;counts={'screen_native':0,'head_native':0,'argmax_native':0,
       'HIA_F32_patch_native_receipts':0,'logical_model_parser_calls_inferred_from_successful_branches':0,
       'new_Actor':0,'new_value_DP':0,'new_integer_dot_oracle':0,'new_optimizer':0,'new_compile':0}
    result={'passed':False,'quality_admission':False,'production_incumbent_modified':False,
            'original_D_planning_gate':False,'native_parser_count_is_control_flow_inference':True}
    try:
        for f in p['source_files']:pin(Path(__file__).parent/f['path'],f,262144)
        resource.setrlimit(resource.RLIMIT_CPU,(90,90));resource.setrlimit(resource.RLIMIT_AS,(2<<30,2<<30))
        resource.setrlimit(resource.RLIMIT_FSIZE,(256<<20,256<<20));os.sched_setaffinity(0,{0})
        os.environ['TOKIO_WORKER_THREADS']='1';os.environ['OMP_NUM_THREADS']='1';os.environ['OPENBLAS_NUM_THREADS']='1'
        for name in list(os.environ):
            if name.startswith(('HEPTA_TEST_','HEPTA_HIA_')):del os.environ[name]
        group=envelope(p);write(OUT/'CGROUP_BEFORE.json',{'cpu.stat':(group/'cpu.stat').read_text()})
        build_raw,_=pin(Path(p['qualified_build_result']['path']),p['qualified_build_result'],65536)
        build=json.loads(build_raw)
        need(build['passed'] and build['protocol_sha256']==p['build_protocol_sha256'] and
             build['source_manifest_sha256']==p['source_manifest_sha256'] and
             build['cargo_invocations_started']==2 and len(build['passed_tests'])==5,'qualified exact build')
        binary_raw,_=pin(Path(build['binary']['path']),p['executed_binary'],256<<20)
        need(build['binary']['sha256']==p['executed_binary']['sha256'],'binary linked to actual build receipt')
        binary=OUT/'executed-mcp';private_copy(binary,binary_raw);binary.chmod(0o500)
        parent_raw,_=pin(Path(p['checkpoints']['BP4']['path']),p['checkpoints']['BP4'],32768)
        direct_raw,_=pin(Path(p['checkpoints']['direct']['path']),p['checkpoints']['direct'],32768)
        n,h=exact_header(parent_raw);nd,hd=exact_header(direct_raw)
        need(parent_raw[:8+n]==direct_raw[:8+nd],'identical checkpoint header')
        parent_input=OUT/'input/BP4.safetensors';private_copy(parent_input,parent_raw)
        fixed=bytearray(parent_raw);members=[]
        for name,count in [('network.w2',144),('network.b2',3)]:
            off=8+n+h[name]['data_offsets'][0];edits=[]
            for i in range(count):
                start=off+4*i;old=parent_raw[start:start+4];new=direct_raw[start:start+4]
                fixed[start:start+4]=new;edits.append({'index':i,'expected_hex':old.hex(),'replacement_hex':new.hex()})
            members.append({'tensor_name':name,'edits':edits,'maximum_update_l2_norm':0.03125})
        need(bytes(fixed)==direct_raw,'complete D reconstructed only by fixed147 records')
        for role,f in p['kernels'].items():
            b,_=pin(Path(f['path']),f,131072);private_copy(OUT/'kernels'/role,b)
        profile_raw=encode(p['head_profile']);private_copy(OUT/'kernels/head-profile.json',profile_raw)
        need(sha(profile_raw)==p['head_profile_sha256'],'frozen head profile')
        state=OUT/'state';state.mkdir(mode=0o700)
        config={'state_dir':str(state),'controller_workspace_roots':[str(OUT)],
            'hosts':{'fixture':{'ssh_target':'unused-never-contacted','remote_state_dir':str(OUT/'unused'),
                              'allow_execute':False,'allow_write':False}},
            'weight_cohort_hia':{'profile_path':str(OUT/'kernels/patch_profile'),
                 'profile_sha256':p['kernels']['patch_profile']['sha256'],'kernel_path':str(OUT/'kernels/patch')},
            'weight_saved_head_hia':{'native':{'profile_path':str(OUT/'kernels/head-profile.json'),
                 'profile_sha256':p['head_profile_sha256'],'head_path':str(OUT/'kernels/head'),
                 'argmax_path':str(OUT/'kernels/argmax'),'screen_path':str(OUT/'kernels/screen'),
                 'screen_qualification_path':str(OUT/'kernels/screen_qualification')},'qualification_root':p['qualification_root']}}
        config_path=OUT/'CONFIG.private.json';write(config_path,config)
        client=RecordedMcp(binary,config_path,OUT/'MCP.stderr')
        catalog=client.request('tools/list',{});entry=next(x for x in catalog['tools'] if x['name']=='weight_cohort_saved_head_trial')
        schema=entry['inputSchema'];need(schema.get('additionalProperties') is False,'closed trial request schema')
        need(not any(k in schema['properties'] for k in ['path','backend','kernel_path','profile_path']),'caller cannot choose backend')
        write(OUT/'CATALOG_ENTRY.json',entry)
        def call(label,tool,arguments,refusal=None):
            need(len(calls)<12,'frozen12 tool calls');row={'label':label,'tool':tool,'arguments':arguments};calls.append(row)
            try:
                try:answer=client.request('tools/call',{'name':tool,'arguments':arguments});rejected=bool(answer.get('isError'))
                except RpcRejected as e:answer=e.value;rejected=True
                row['response']=answer
                if refusal is not None:
                    need(rejected and refusal in json.dumps(answer,sort_keys=True),'expected refusal '+label);row['expected_refusal_matched']=True;return None
                need(not rejected,'MCP succeeded '+label);parsed=json.loads(answer['content'][0]['text']);row['parsed']=parsed;return parsed
            finally:write(OUT/('CALL_%02d.private.json'%len(calls)),row)
        def owner_checked(receipt,expected_sha,records,parser_count):
            need(receipt['sha256']==expected_sha and receipt['all_members_verified'] and
                 not receipt['production_eligible'] and not receipt['incumbent_pointer_modified'],'full owner receipt')
            execution=receipt['hia_patch'];need(execution['ffi_return_word']==0 and execution['batch_records']==records and
                 execution['identity']['kernel_sha256']==p['kernels']['patch']['sha256'],'actual HIA patch receipt')
            counts['HIA_F32_patch_native_receipts']+=1
            counts['logical_model_parser_calls_inferred_from_successful_branches']+=parser_count
            b,_=read(Path(receipt['artifact_path']),32768);need(sha(b)==expected_sha,'complete owner artifact SHA')
            return b
        start=8+n+h['network.b2']['data_offsets'][0];word=parent_raw[start:start+4].hex()
        anchor={'request_id':key(a.sha256,'parent-anchor'),'path':str(parent_input),'expected_sha256':p['checkpoints']['BP4']['sha256'],
            'identity':p['cohort_identity'],'members':[{'tensor_name':'network.b2','edits':[{'index':0,'expected_hex':word,'replacement_hex':word}],
            'maximum_update_l2_norm':0.0}],'maximum_update_l2_norm':0.0,'training':{'policy':'inference_only'}}
        parent=call('parent-exact-noop-anchor','weight_cohort_patch',anchor)
        need(owner_checked(parent,p['checkpoints']['BP4']['sha256'],1,1)==parent_raw,'anchor full bytes')
        candidate_request={'request_id':key(a.sha256,'fixed-D-Q147'),'path':parent['artifact_path'],
            'expected_sha256':p['checkpoints']['BP4']['sha256'],'identity':p['cohort_identity'],
            'members':members,'maximum_update_l2_norm':0.03125,'training':{'policy':'inference_only'}}
        candidate=call('fixed-D-cohort','weight_cohort_patch',candidate_request)
        need(owner_checked(candidate,p['checkpoints']['direct']['sha256'],147,2)==direct_raw,'fixed D full bytes')
        trial={'request_id':key(a.sha256,'saved-head-pass'),'parent':generation(parent,anchor),
            'candidate':generation(candidate,candidate_request),'expected_profile_sha256':p['head_profile_sha256'],
            'expected_qualified_inputs_sha256':p['qualified_inputs_sha256'],'expected_policy_sha256':p['expected_policy_sha256'],
            'maximum_native_calls':20}
        wrong=copy.deepcopy(trial);wrong['request_id']=key(a.sha256,'wrong-profile');wrong['expected_profile_sha256']='0'*64
        call('wrong-operator-profile','weight_cohort_saved_head_trial',wrong,'asserted saved-head profile differs')
        wrong=copy.deepcopy(trial);wrong['request_id']=key(a.sha256,'wrong-generation');wrong['candidate']['request_id']='0'*64
        call('wrong-candidate-generation','weight_cohort_saved_head_trial',wrong,'generation or lineage mismatch')
        wrong=dict(trial,kernel_path='/caller/not-used')
        call('forbidden-kernel-choice','weight_cohort_saved_head_trial',wrong,'unknown field')
        passed=call('fixed-D-saved-head-trial','weight_cohort_saved_head_trial',trial)
        need(passed['passed'] and passed['selected_generation']==trial['candidate'] and
             passed['native_call_intents']==passed['native_calls_returned']==20 and
             passed['policy']['policy_sha256']==p['expected_policy_sha256'] and
             passed['policy']['actual_native_head_rows']==323 and
             passed['policy']['actual_native_screen_rows']==71433 and
             passed['policy']['stable_mask_sha256']==p['expected_stable_mask_sha256'] and
             passed['policy']['host_stability_margin_comparisons']==0 and not passed['quality_admission'],'one exact D trial')
        counts['logical_model_parser_calls_inferred_from_successful_branches']+=2
        journal=state/'weight-cohort-journal-v1'/sha(('hepta.saved-head.journal.v1:'+trial['request_id']).encode())
        sizes={}
        for name in ['inputs.json','kernels.json','prepared.json','policy.json']:
            b,_=read(journal/name,524288);sizes[name]={'bytes':len(b),'sha256':sha(b)}
        for ordinal,role in enumerate(['screen']*18+['head','argmax']):
            b,_=read(journal/('call-%d.returned.json'%ordinal),16384);receipt=json.loads(b)
            need(receipt['passed'] and receipt['role']==role,'actual returned native '+role);counts[role+'_native']+=1
        need(counts['screen_native']==18 and counts['head_native']==counts['argmax_native']==1,'exact18 screen and2 head/argmax calls')
        wrong=copy.deepcopy(trial);wrong['maximum_native_calls']=0
        call('same-key-content-drift','weight_cohort_saved_head_trial',wrong,'immutable record conflicts')
        replay=call('completed-same-key-replay','weight_cohort_saved_head_trial',trial)
        need(replay==passed,'completed replay exactly equals original outcome')
        limited=copy.deepcopy(trial);limited['request_id']=key(a.sha256,'eighteen-screen-budget');limited['maximum_native_calls']=18
        limited_out=call('eighteen-budget-after-screen-inverse','weight_cohort_saved_head_trial',limited)
        need(not limited_out['passed'] and limited_out['recovery_complete'] and
             limited_out['native_call_intents']==limited_out['native_calls_returned']==18 and
             'native budget' in limited_out['failure']['reason'] and
             limited_out['selected_generation']['checkpoint_sha256']==p['checkpoints']['BP4']['sha256'],
             'budget18 after actual screening restored complete parent')
        counts['logical_model_parser_calls_inferred_from_successful_branches']+=2
        limited_journal=state/'weight-cohort-journal-v1'/sha(('hepta.saved-head.journal.v1:'+limited['request_id']).encode())
        for ordinal in range(18):
            rb,_=read(limited_journal/('call-%d.returned.json'%ordinal),16384);rr=json.loads(rb)
            need(rr['passed'] and rr['role']=='screen','budget18 actual successful screen receipt')
            counts['screen_native']+=1
        need(not any((limited_journal/('call-%d.started.json'%i)).exists() for i in [18,19]),'budget18 forbids head and argmax')
        for name in ['inputs.json','kernels.json','prepared.json']:
            rb,_=read(limited_journal/name,524288);sizes['budget18_'+name]={'bytes':len(rb),'sha256':sha(rb)}
        rb,_=read(limited_journal/'prepared.json',524288);prepared18=json.loads(rb)
        need(prepared18['unresolved_states']==323 and prepared18['stable_mask_sha256']==p['expected_stable_mask_sha256'],
             'budget18 used actual complete same native mask')
        need(not (limited_journal/'policy.json').exists(),'budget18 did not produce/adopt a candidate policy')
        restored18=limited_out['inverse_owner_receipt']
        need(owner_checked(restored18,p['checkpoints']['BP4']['sha256'],147,2)==parent_raw,'budget18 inverse exact parent bytes')
        repeated18=call('completed-eighteen-budget-refusal-replay','weight_cohort_saved_head_trial',limited)
        need(repeated18==limited_out,'budget18 replay does not reexecute screen or inverse')
        reject=copy.deepcopy(trial);reject['request_id']=key(a.sha256,'zero-head-budget');reject['maximum_native_calls']=0
        refused=call('zero-head-budget-original-inverse','weight_cohort_saved_head_trial',reject)
        need(not refused['passed'] and refused['recovery_complete'] and
             refused['native_call_intents']==refused['native_calls_returned']==0 and
             refused['selected_generation']['checkpoint_sha256']==p['checkpoints']['BP4']['sha256'] and
             'native budget' in refused['failure']['reason'],'budget failure restored parent')
        restored=refused['inverse_owner_receipt'];need(owner_checked(restored,p['checkpoints']['BP4']['sha256'],147,2)==parent_raw,'inverse exact parent bytes')
        repeat=call('completed-refusal-same-key-replay','weight_cohort_saved_head_trial',reject)
        need(repeat==refused,'failure replay does not reexecute inverse/native')
        failed_journal=state/'weight-cohort-journal-v1'/sha(('hepta.saved-head.journal.v1:'+reject['request_id']).encode())
        need(not any((failed_journal/name).exists() for name in ['inputs.json','kernels.json','prepared.json','policy.json']),'zero-budget refusal precedes input preparation')
        need(not any((failed_journal/('call-%d.started.json'%i)).exists() for i in range(20)),'zero-budget has no screen/head/argmax intents')
        for receipt,wanted in [(parent,parent_raw),(candidate,direct_raw),(restored18,parent_raw),(restored,parent_raw)]:
            current,_=read(Path(receipt['artifact_path']),32768);need(current==wanted,'all immutable generations preserved')
        need(counts['HIA_F32_patch_native_receipts']==4 and counts['logical_model_parser_calls_inferred_from_successful_branches']==11,'separate owner/parser counts')
        need(counts['screen_native']==36 and counts['head_native']==counts['argmax_native']==1,'all three consumer budget branches accounted')
        closed=client.close();client=None;need(closed['graceful_exit'] and closed['reader_joined'],'graceful MCP EOF')
        pin(binary,p['executed_binary'],256<<20)
        result.update(passed=True,complete_policy_sha256=p['expected_policy_sha256'],stable_reused_states=71110,
            actual_native_screen_rows=142866,actual_native_head_rows=323,tool_calls=len(calls),json_record_sizes=sizes,selected_success_generation=trial['candidate'],
            selected_budget18_failure_generation=limited_out['selected_generation'],budget18_actual_screen_then_inverse=True,
            host_stability_margin_comparisons=0,prior_integer_dot_oracle_reexecuted=False,external_stable_mask_consumed_by_runtime=False,
            selected_failure_generation=refused['selected_generation'],binary_sha256=p['executed_binary']['sha256'],
            all_generation_full_bytes_equal=True,same_key_replays_equal=True,parser_calls_OS_traced=False)
        code=0
    except BaseException as e:error={'repr':repr(e),'traceback':traceback.format_exc()}
    finally:
        if client is not None:
            try:closed=client.close()
            except BaseException as e:closed={'graceful_exit':False,'error':repr(e)}
        if group is not None:write(OUT/'CGROUP_AFTER.json',{name:(group/name).read_text() for name in ['cpu.stat','memory.current','memory.peak','memory.events','pids.current']})
    result.update(error=error,counts=counts,close=closed,protocol_sha256=a.sha256,
        wall_seconds=time.monotonic()-START,parent_CPU_seconds=time.process_time(),automatic_retry=False,
        zero_screen_head_budget_does_not_mean_zero_session_native_work=True,
        partial_counts_are_verified_completed_receipt_lower_bounds=True,
        unknown_native_work_not_retried=True,tool_calls_started=len(calls),
        protocol_call_order_is_the_attempt_ledger=True)
    write(OUT/'STDIO_RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True);return code
if __name__=='__main__':raise SystemExit(main())
