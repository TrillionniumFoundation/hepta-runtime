"""One real research MCP session; fixed T checkpoint; bounded head batches and partial-budget inverse."""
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
def key(protocol_sha,label):return sha(('hepta.saved-head-batched-MCP-qualification.v1:'+protocol_sha+':'+label).encode())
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
        need(seq<=10,'bounded10 JSON-RPC requests')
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
    need(p['schema']=='hepta.saved-head-batched.stdio-qualification.v1','stdio schema')
    OUT=Path(p['output_root']);OUT.mkdir(mode=0o700,exist_ok=False);os.umask(0o077)
    write(OUT/'CLAIM.json',{'protocol_sha256':a.sha256,'pid':os.getpid(),'automatic_retry':False})
    client=None;group=None;calls=[];closed=None;error=None;code=1;counts={'screen_native':0,'head_native':0,'argmax_native':0,
       'HIA_F32_patch_native_receipts':0,'logical_model_parser_calls_inferred_from_successful_branches':0,
       'new_Actor':0,'new_value_DP':0,'new_integer_dot_oracle':0,'new_optimizer':0,'new_compile':0}
    result={'passed':False,'quality_admission':False,'production_incumbent_modified':False,
            'fixed_T_original_planning_gate':True,'historical_D_planning_gate_rewritten':False,'native_parser_count_is_control_flow_inference':True}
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
        trained_raw,_=pin(Path(p['checkpoints']['autograd2048']['path']),p['checkpoints']['autograd2048'],32768)
        n,h=exact_header(parent_raw);nd,hd=exact_header(trained_raw)
        need(parent_raw[:8+n]==trained_raw[:8+nd],'identical checkpoint header')
        parent_input=OUT/'input/BP4.safetensors';private_copy(parent_input,parent_raw)
        fixed=bytearray(parent_raw);members=[]
        for name,count in [('network.w2',144),('network.b2',3)]:
            off=8+n+h[name]['data_offsets'][0];edits=[]
            for i in range(count):
                start=off+4*i;old=parent_raw[start:start+4];new=trained_raw[start:start+4]
                fixed[start:start+4]=new;edits.append({'index':i,'expected_hex':old.hex(),'replacement_hex':new.hex()})
            members.append({'tensor_name':name,'edits':edits,'maximum_update_l2_norm':0.03125})
        need(bytes(fixed)==trained_raw,'complete T reconstructed only by fixed147 records')
        prior_inputs,_=pin(Path(p['prior_qualification']['inputs']['path']),p['prior_qualification']['inputs'],262144)
        prior_result,_=pin(Path(p['prior_qualification']['result']['path']),p['prior_qualification']['result'],16384)
        saved=json.loads(prior_inputs);qualified=json.loads(prior_result);arm=saved['arms']['autograd2048']
        need(qualified['passed'] and qualified['native_calls']==qualified['native_calls_returned']==8 and
             qualified['protocol_sha256']==p['prior_qualification']['protocol_sha256'] and
             qualified['input_freeze']['sha256']==sha(prior_inputs) and
             qualified['arms']['autograd2048']['actions_equal_saved_original_Actor'] is True and
             qualified['arms']['autograd2048']['complete_native_policy']['sha256']==p['expected_policy_sha256'],
             'actual prior complete original-Actor/native policy qualification')
        need(arm['candidate_sha256']==p['checkpoints']['autograd2048']['sha256'] and
             arm['unresolved_states']==5970 and arm['stable_states']==65463 and
             arm['stable_mask']['sha256']==p['expected_stable_mask_sha256'],'exact prior T candidate/mask')
        declared=[];offset=0;last=-1
        for index,item in enumerate(arm['batches']):
            ids=item['global_ids'];nrows=len(ids)
            need(nrows==item['states'] and nrows in (2048,1874) and ids==sorted(set(ids)) and
                 ids[0]>last and ids[-1]<71433,'original ordered disjoint global IDs')
            need(sha(struct.pack('<'+str(nrows)+'I',*ids))==item['global_ids_sha256'],'original uint32 ID bytes')
            declared.append({'batch':index,'unresolved_offset':offset,'rows':nrows,
                'first_global_id':ids[0],'last_global_id':ids[-1],
                'global_ids_uint64_le_sha256':sha(struct.pack('<'+str(nrows)+'Q',*ids)),
                'wire_sha256':item['input']['sha256'],'wire_bytes':item['input']['bytes']})
            offset+=nrows;last=ids[-1]
        need(offset==5970 and declared==p['expected_head_batches'],'fixed prior wire/ID contract')
        expected_policy,_=pin(Path(p['prior_qualification']['policy']['path']),p['prior_qualification']['policy'],71433)
        need(len(expected_policy)==71433 and all(a<6 for a in expected_policy) and
             sha(expected_policy)==p['expected_policy_sha256'],'complete previously qualified policy bytes')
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
            need(len(calls)<8,'frozen8 tool calls');row={'label':label,'tool':tool,'arguments':arguments};calls.append(row)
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
        candidate_request={'request_id':key(a.sha256,'fixed-T-Q147'),'path':parent['artifact_path'],
            'expected_sha256':p['checkpoints']['BP4']['sha256'],'identity':p['cohort_identity'],
            'members':members,'maximum_update_l2_norm':0.03125,'training':{'policy':'inference_only'}}
        candidate=call('fixed-T-cohort','weight_cohort_patch',candidate_request)
        need(owner_checked(candidate,p['checkpoints']['autograd2048']['sha256'],147,2)==trained_raw,'fixed T full bytes')
        trial={'request_id':key(a.sha256,'saved-head-pass'),'parent':generation(parent,anchor),
            'candidate':generation(candidate,candidate_request),'expected_profile_sha256':p['head_profile_sha256'],
            'expected_qualified_inputs_sha256':p['qualified_inputs_sha256'],'expected_policy_sha256':p['expected_policy_sha256'],
            'maximum_native_calls':24}
        def journal_for(request):
            return state/'weight-cohort-journal-v1'/sha(('hepta.saved-head.journal.v1:'+request['request_id']).encode())
        def native_snapshot(journal):
            snapshot={}
            for f in sorted(journal.glob('call-*.json')):
                b,_=read(f,16384);snapshot[f.name]={'bytes':len(b),'sha256':sha(b)}
            need(len(snapshot)<=176,'bounded88 call journal pairs')
            return snapshot
        def verify_calls(journal,head_batches):
            roles=['screen']*18+['head','argmax']*head_batches
            for ordinal,role in enumerate(roles):
                sb,_=read(journal/('call-%d.started.json'%ordinal),16384)
                rb,_=read(journal/('call-%d.returned.json'%ordinal),16384)
                started=json.loads(sb);returned=json.loads(rb)
                need(started['kind']==role and returned['passed'] and returned['role']==role,
                     'actual bounded successful native '+role)
                need(returned['input_sha256']==started['input_sha256'],'same started/returned native bytes')
                counts[role+'_native']+=1
            need(len(native_snapshot(journal))==2*len(roles),'only expected completed native records')
            for ordinal in range(len(roles),88):
                need(not (journal/('call-%d.started.json'%ordinal)).exists() and
                     not (journal/('call-%d.returned.json'%ordinal)).exists(),'no extra or partial native calls')
            for index in range(head_batches):
                expected=p['expected_head_batches'][index]
                hs=json.loads(read(journal/('call-%d.started.json'%(18+2*index)),16384)[0])
                hr=json.loads(read(journal/('call-%d.returned.json'%(18+2*index)),16384)[0])
                ar=json.loads(read(journal/('call-%d.returned.json'%(19+2*index)),16384)[0])
                need(hs['batch']==index and hs['rows']==expected['rows'] and
                     hs['unresolved_offset']==expected['unresolved_offset'] and
                     hs['input_sha256']==expected['wire_sha256'],'same original qualified T batch order/input')
                need(hr['input_bytes']==expected['wire_bytes'] and
                     hr['output_bytes']==48+56*expected['rows'] and
                     ar['input_sha256']==hr['output_sha256'] and ar['output_bytes']==expected['rows'],
                     'head-to-argmax exact batch output chain')
        def check_prepared(journal):
            b,_=read(journal/'prepared.json',524288);value=json.loads(b)
            need(value['schema']=='hepta.weight.saved-head-prepared.v3' and
                 value['unresolved_states']==5970 and value['stable_states']==65463 and
                 value['stable_mask_sha256']==p['expected_stable_mask_sha256'] and
                 value['head_batches_required']==3 and value['native_calls_required']==24 and
                 value['all_head_batches_frozen_before_first_candidate_head'] is True,'complete T prepared contract')
            mask=bytes.fromhex(value['stable_mask_hex'])
            need(len(mask)==71433 and set(mask)<={0,1} and sum(mask)==65463 and
                 sha(mask)==p['expected_stable_mask_sha256'],'complete original T stable mask')
            need(value['head_batches']==p['expected_head_batches'],'original complete T batch wire/ID pins')
            return {'bytes':len(b),'sha256':sha(b)}

        wrong=copy.deepcopy(trial);wrong['request_id']=key(a.sha256,'outside-call-domain');wrong['maximum_native_calls']=89
        call('budget89-early-refusal','weight_cohort_saved_head_trial',wrong,'Gamma34/head call bound rejected')
        need(not journal_for(wrong).exists(),'invalid upper bound precedes retained trial/native')
        passed=call('fixed-T-three-batch-trial','weight_cohort_saved_head_trial',trial)
        need(passed['passed'] and passed['selected_generation']==trial['candidate'] and
             passed['native_call_intents']==passed['native_calls_returned']==24 and
             passed['policy']['policy_sha256']==p['expected_policy_sha256'] and
             passed['policy']['actual_native_head_rows']==5970 and
             passed['policy']['actual_native_head_calls']==passed['policy']['actual_native_argmax_calls']==3 and
             passed['policy']['head_batches_completed']==3 and
             passed['policy']['maximum_rows_per_head_batch']==2048 and
             passed['policy']['actual_native_screen_rows']==71433 and
             passed['policy']['stable_mask_sha256']==p['expected_stable_mask_sha256'] and
             passed['policy']['host_stability_margin_comparisons']==0 and not passed['quality_admission'],
             'exact full T three-batch research result')
        actual=bytes.fromhex(passed['policy']['policy_hex'])
        need(actual==expected_policy,'complete policy equals the originally qualified saved Actor actions')
        counts['logical_model_parser_calls_inferred_from_successful_branches']+=2
        journal=journal_for(trial);sizes={}
        for name in ['inputs.json','kernels.json','prepared.json','policy.json']:
            b,_=read(journal/name,524288);sizes[name]={'bytes':len(b),'sha256':sha(b)}
        need(check_prepared(journal)==sizes['prepared.json'],'frozen positive prepared input')
        verify_calls(journal,3);original_calls=native_snapshot(journal)
        wrong=copy.deepcopy(trial);wrong['maximum_native_calls']=22
        call('same-key-content-drift','weight_cohort_saved_head_trial',wrong,'immutable record conflicts')
        replay=call('completed-success-same-key-replay','weight_cohort_saved_head_trial',trial)
        need(replay==passed and native_snapshot(journal)==original_calls,'success replay does not rerun any batch')

        limited=copy.deepcopy(trial);limited['request_id']=key(a.sha256,'one-pair-budget');limited['maximum_native_calls']=20
        limited_out=call('budget20-first-pair-then-inverse','weight_cohort_saved_head_trial',limited)
        need(not limited_out['passed'] and limited_out['recovery_complete'] and
             limited_out['native_call_intents']==limited_out['native_calls_returned']==20 and
             limited_out['failure']['reason']=='saved-head native budget exhausted before unresolved batch 1; complete pairs only' and
             limited_out['selected_generation']['checkpoint_sha256']==p['checkpoints']['BP4']['sha256'],
             'partial pair budget restores the complete parent')
        counts['logical_model_parser_calls_inferred_from_successful_branches']+=2
        limited_journal=journal_for(limited);verify_calls(limited_journal,1)
        for name in ['inputs.json','kernels.json','prepared.json']:
            b,_=read(limited_journal/name,524288);sizes['budget20_'+name]={'bytes':len(b),'sha256':sha(b)}
            need(sizes['budget20_'+name]==sizes[name],'same complete frozen input despite shorter budget')
        need(check_prepared(limited_journal)==sizes['prepared.json'] and not (limited_journal/'policy.json').exists(),
             'partial prefix never publishes a policy')
        restored=limited_out['inverse_owner_receipt']
        need(owner_checked(restored,p['checkpoints']['BP4']['sha256'],147,2)==parent_raw,'inverse restores every parent byte')
        prefix_calls=native_snapshot(limited_journal)
        repeat=call('completed-prefix-refusal-same-key-replay','weight_cohort_saved_head_trial',limited)
        need(repeat==limited_out and native_snapshot(limited_journal)==prefix_calls,
             'failure replay does not rerun prefix or inverse')
        for owner,wanted in [(parent,parent_raw),(candidate,trained_raw),(restored,parent_raw)]:
            current,_=read(Path(owner['artifact_path']),32768);need(current==wanted,'all immutable generations preserved')
        need(counts['HIA_F32_patch_native_receipts']==3 and
             counts['logical_model_parser_calls_inferred_from_successful_branches']==9,'separate owner/parser counts')
        need(counts['screen_native']==36 and counts['head_native']==counts['argmax_native']==4 and len(calls)==8,
             'exact fixed eight-call consumer budget')
        closed=client.close();client=None;need(closed['graceful_exit'] and closed['reader_joined'],'graceful MCP EOF')
        pin(binary,p['executed_binary'],256<<20)
        result.update(passed=True,complete_policy_sha256=p['expected_policy_sha256'],stable_reused_states=65463,
            actual_native_screen_rows=142866,actual_native_head_rows=8018,tool_calls=len(calls),json_record_sizes=sizes,
            selected_success_generation=trial['candidate'],selected_failure_generation=limited_out['selected_generation'],
            budget20_actual_first_pair_then_inverse=True,complete_T_head_batch_rows=[2048,2048,1874],
            host_stability_margin_comparisons=0,prior_integer_dot_oracle_reexecuted=False,
            external_stable_mask_consumed_by_runtime=False,binary_sha256=p['executed_binary']['sha256'],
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
