"""One versioned KKT proof MCP session; five retained wires, eleven tools, no new arithmetic oracle."""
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
def key(protocol_sha,label):return sha(('hepta.q147-kkt-MCP-qualification.v2:'+protocol_sha+':'+label).encode())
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
        need(seq<=13,'bounded13 JSON-RPC requests')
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
    need(p['schema']=='hepta.q147-kkt-consumer.stdio-qualification.v2','stdio schema')
    OUT=Path(p['output_root']);fs=os.statvfs(OUT.parent)
    need(fs.f_bavail*fs.f_frsize>=256<<20,'minimum256MiB free before immutable MCP binary/artifacts')
    OUT.mkdir(mode=0o700,exist_ok=False);os.umask(0o077)
    write(OUT/'CLAIM.json',{'protocol_sha256':a.sha256,'pid':os.getpid(),'automatic_retry':False})
    client=None;group=None;calls=[];closed=None;error=None;code=1
    counts={'KKT_native_receipts_verified':0,'HIA_F32_patch_native_receipts':0,
        'logical_model_parser_calls_inferred_from_successful_branches':0,
        'new_Actor':0,'new_DP':0,'new_optimizer':0,'new_compile':0,
        'new_host_KKT_oracle':0,'new_witness_encoding':0,'prior54_controls_repeated':0}
    result={'passed':False,'historical_D_planning_gate':False,'quality_admission':False,
        'production_admission':False,'production_incumbent_modified':False,
        'native_parser_count_is_control_flow_inference':True,
        'proof_scope':'frozen_continuous_inner_KKT_and_RN32_only','crash_recovery_exercised':False}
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
             build['cargo_invocations_started']==2 and len(build['passed_tests'])==5 and
             set(build['passed_tests'])==set(p['expected_tests']),
             'exact qualified build with only five designated tests')
        binary_raw,_=pin(Path(build['binary']['path']),p['executed_binary'],256<<20)
        need(build['binary']['sha256']==p['executed_binary']['sha256'],'binary bound to qualified build')
        binary=OUT/'executed-mcp';private_copy(binary,binary_raw);binary.chmod(0o500)
        parent_raw,_=pin(Path(p['checkpoints']['BP4']['path']),p['checkpoints']['BP4'],32768)
        direct_raw,_=pin(Path(p['checkpoints']['direct']['path']),p['checkpoints']['direct'],32768)
        n,h=exact_header(parent_raw);nd,hd=exact_header(direct_raw)
        need(parent_raw[:8+n]==direct_raw[:8+nd],'fixed complete checkpoint header unchanged')
        parent_input=OUT/'input/BP4.safetensors';private_copy(parent_input,parent_raw)
        fixed=bytearray(parent_raw);members=[]
        for name,count in [('network.w2',144),('network.b2',3)]:
            off=8+n+h[name]['data_offsets'][0];edits=[]
            for i in range(count):
                start=off+4*i;before=parent_raw[start:start+4];after=direct_raw[start:start+4]
                fixed[start:start+4]=after
                edits.append({'index':i,'expected_hex':before.hex(),'replacement_hex':after.hex()})
            members.append({'tensor_name':name,'edits':edits,'maximum_update_l2_norm':0.03125})
        need(bytes(fixed)==direct_raw,'entire frozen D copied only by original147 Q words')
        problem_raw,_=pin(Path(__file__).parent/p['problem_file']['path'],p['problem_file'],16384)
        witness_raw,_=pin(Path(__file__).parent/p['witness_file']['path'],p['witness_file'],16384)
        profile_raw,_=pin(Path(__file__).parent/p['profile_file']['path'],p['profile_file'],16384)
        problem=json.loads(problem_raw);witness=json.loads(witness_raw);profile=json.loads(profile_raw)
        need(sha(problem_raw)==witness['problem_sha256']==profile['problem_sha256'] and
             sha(witness_raw)==profile['witness_sha256'] and
             problem['parent_checkpoint_sha256']==p['checkpoints']['BP4']['sha256'] and
             problem['candidate_checkpoint_sha256']==p['checkpoints']['direct']['sha256'] and
             problem['historical_D_planning_gate'] is False and problem['quality_admission'] is False and
             problem['production_admission'] is False,'exact problem/profile/endpoint identity')
        qualified_raw,_=pin(Path(p['native_qualification_result']['path']),p['native_qualification_result'],16384)
        qualified=json.loads(qualified_raw)
        need(sha(qualified_raw)==witness['qualification_sha256']==profile['qualification_sha256'] and
             qualified['passed'] and qualified['native_calls']==qualified['native_calls_returned']==59 and
             qualified['native_evidence_calls']==5 and qualified['kernel_sha256']==profile['kernel_sha256'] and
             qualified['source_sha256']==profile['hia_source_sha256'] and
             qualified['original_D_model_sha256']==p['checkpoints']['direct']['sha256'] and
             qualified['historical_D_planning_gate_changed'] is False and not qualified['quality_admission'] and
             not qualified['production_admission'],'original native qualification, no gate rewriting')
        specs=witness['wires'];need(len(specs)==5 and [s['ordinal'] for s in specs]==list(range(5)),'five retained ordered specs')
        need([s['n'] for s in specs]==[4,1024,1024,1024,351] and
             [s['start'] for s in specs]==[0,0,1024,2048,3072],'original complete row coverage')
        for role,f in p['kernels'].items():
            b,_=pin(Path(f['path']),f,131072);private_copy(OUT/'kernels'/role,b)
        need(set(p['kernels'])=={'kkt','patch','patch_profile'} and
             p['kernels']['kkt']['sha256']==profile['kernel_sha256'],'only qualified proof and patch exports')
        private_copy(OUT/'kernels/kkt-profile.json',profile_raw)
        state=OUT/'state';state.mkdir(mode=0o700)
        config={'state_dir':str(state),'controller_workspace_roots':[str(OUT)],
            'hosts':{'fixture':{'ssh_target':'unused-never-contacted','remote_state_dir':str(OUT/'unused'),
                              'allow_execute':False,'allow_write':False}},
            'weight_cohort_hia':{'profile_path':str(OUT/'kernels/patch_profile'),
                'profile_sha256':p['kernels']['patch_profile']['sha256'],'kernel_path':str(OUT/'kernels/patch')},
            'weight_q147_kkt_hia':{'profile_path':str(OUT/'kernels/kkt-profile.json'),
                'profile_sha256':p['profile_file']['sha256'],'kernel_path':str(OUT/'kernels/kkt'),
                'qualification_root':p['qualification_root']}}
        config_path=OUT/'CONFIG.private.json';write(config_path,config)
        client=RecordedMcp(binary,config_path,OUT/'MCP.stderr')
        catalog=client.request('tools/list',{})
        entry=next(x for x in catalog['tools'] if x['name']=='weight_cohort_q147_kkt_verify')
        schema=entry['inputSchema'];need(schema.get('additionalProperties') is False,'closed proof request schema')
        need(not any(k in schema['properties'] for k in ['path','kernel_path','profile_path','qualification_root']),
             'caller cannot select an unqualified witness path or backend')
        write(OUT/'CATALOG_ENTRY.json',entry)
        def call(label,tool,arguments,refusal=None):
            need(len(calls)<11,'fixed eleven tool calls');row={'label':label,'tool':tool,'arguments':arguments};calls.append(row)
            try:
                try:answer=client.request('tools/call',{'name':tool,'arguments':arguments});rejected=bool(answer.get('isError'))
                except RpcRejected as e:answer=e.value;rejected=True
                row['response']=answer
                if refusal is not None:
                    need(rejected and refusal in json.dumps(answer,sort_keys=True),'expected refusal '+label)
                    row['expected_refusal_matched']=True;return None
                need(not rejected,'MCP succeeded '+label)
                parsed=json.loads(answer['content'][0]['text']);row['parsed']=parsed;return parsed
            finally:write(OUT/('CALL_%02d.private.json'%len(calls)),row)
        def owner_checked(receipt,expected_sha,records,parser_count):
            need(receipt['sha256']==expected_sha and receipt['all_members_verified'] and
                 not receipt['production_eligible'] and not receipt['incumbent_pointer_modified'],'whole owner receipt')
            execution=receipt['hia_patch']
            need(execution['ffi_return_word']==0 and execution['batch_records']==records and
                 execution['identity']['kernel_sha256']==p['kernels']['patch']['sha256'],'actual native patch receipt')
            counts['HIA_F32_patch_native_receipts']+=1
            counts['logical_model_parser_calls_inferred_from_successful_branches']+=parser_count
            value,_=read(Path(receipt['artifact_path']),32768);need(sha(value)==expected_sha,'whole artifact SHA')
            return value
        def recorded_identity(identity):
            fields=['code_sha256','tensor_map_sha256','data_manifest_sha256','objective_sha256','dependency_manifest_sha256']
            need(set(identity)==set(fields) and all(len(identity[k])==64 and
                all(c in '0123456789abcdef' for c in identity[k]) for k in fields),'exact provenance strings')
            return sha(b'hepta.weight.cohort-identity.v1\0'+b''.join(identity[k].encode() for k in fields))
        def journal_for(request):
            return state/'weight-cohort-journal-v1'/sha(('hepta.q147-kkt.journal.v1:'+request['request_id']).encode())
        def native_snapshot(journal):
            snapshot={}
            for f in sorted(journal.glob('call-*.json')):
                value,_=read(f,16384);snapshot[f.name]={'bytes':len(value),'sha256':sha(value)}
            need(len(snapshot)<=10,'only five call-intent/return pairs')
            return snapshot
        def no_proof_work(journal):
            need(not (journal/'inputs.json').exists() and not (journal/'kernels.json').exists() and
                 not (journal/'certificate.json').exists() and native_snapshot(journal)=={},
                 'no partial proof input/kernel/certificate or native journal')
        def proof_records(journal,proof,outcome):
            expected_coverage={'variables':147,'nonnegative_multipliers':4,'active_equalities':4,
                'inequality_rows':3423,'box_checks':294,'RN32_checks':147,'fixed_terminal_checks':1138}
            names=['request.json','started.json','inputs.json','kernels.json','certificate.json','outcome.json']
            rawfiles={};values={}
            for name in names:
                b,_=read(journal/name,524288);rawfiles[name]=b;values[name]=json.loads(b)
            owner_request=values['request.json'];request_digest=sha(rawfiles['request.json'])
            need(owner_request['schema']=='hepta.weight.q147-kkt-owner-request.v1' and
                 owner_request['request']==proof and owner_request['installation']==config['weight_q147_kkt_hia'] and
                 owner_request['state_directory']==str(state) and
                 owner_request['implementation_sha256']==p['expected_implementation_sha256'],
                 'full owned request bytes, state, operator installation and implementation')
            need(values['started.json']['request_digest']==request_digest and
                 values['started.json']['parent_generation']==proof['parent'] and
                 values['started.json']['candidate_generation']==proof['candidate'],'started generation binding')
            certificate=values['certificate.json'];prepared=values['inputs.json'];kernels=values['kernels.json']
            expected_kernel={'profile_sha256':p['profile_file']['sha256'],
                'kernel_sha256':profile['kernel_sha256'],'hia_source_sha256':profile['hia_source_sha256'],
                'qualification_sha256':profile['qualification_sha256'],
                'qualification_protocol_sha256':profile['qualification_protocol_sha256'],
                'problem_sha256':sha(problem_raw),'witness_sha256':sha(witness_raw),
                'integer_bits':2176,'maximum_native_calls':5,'host_KKT_fallback':False,'production_v9_modified':False}
            need(kernels==expected_kernel,'exact qualified kernel identity')
            expected_prepared={'schema':'hepta.weight.q147-kkt-prepared.v1',
                'parent_checkpoint_sha256':p['checkpoints']['BP4']['sha256'],
                'candidate_checkpoint_sha256':p['checkpoints']['direct']['sha256'],
                'problem_sha256':sha(problem_raw),'witness_sha256':sha(witness_raw),
                'qualification_sha256':profile['qualification_sha256'],
                'qualification_protocol_sha256':profile['qualification_protocol_sha256'],
                'normalization_sha256':witness['normalization_sha256'],
                'common_prefix_sha256':witness['common_prefix_sha256'],
                'binding_files':witness['binding_files'],'wires':specs,
                'captured_original_input_bytes':sum(x['bytes'] for x in witness['binding_files']+specs),
                'all_five_inputs_frozen_before_native':True,'native_calls_required':5,'coverage':expected_coverage,
                'host_witness_encoding':0,'host_KKT_oracle':0,
                'historical_D_planning_gate':False,'quality_admission':False,'production_admission':False}
            need(prepared==expected_prepared,'all original qualified input identities and complete coverage')
            expected_certificate={'schema':'hepta.weight.q147-kkt-certificate.v1','request_digest':request_digest,
                'parent_generation':proof['parent'],'candidate_generation':proof['candidate'],
                'parent_recorded_identity_sha256':proof['expected_parent_identity_sha256'],
                'candidate_recorded_identity_sha256':proof['expected_candidate_identity_sha256'],
                'profile_sha256':p['profile_file']['sha256'],'problem_sha256':sha(problem_raw),
                'witness_sha256':sha(witness_raw),'qualification_sha256':profile['qualification_sha256'],
                'qualification_protocol_sha256':profile['qualification_protocol_sha256'],
                'kernel_sha256':profile['kernel_sha256'],'hia_source_sha256':profile['hia_source_sha256'],
                'implementation_sha256':p['expected_implementation_sha256'],
                'inputs_receipt_sha256':sha(rawfiles['inputs.json']),
                'kernel_identity_sha256':sha(rawfiles['kernels.json']),'problem':problem,
                'native_input_sha256':[s['sha256'] for s in specs],
                'native_output_sha256':[s['expected_output_sha256'] for s in specs],
                'coverage':expected_coverage,'native_calls':5,
                'continuous_frozen_inner_KKT_verified':True,'exact_RN32_to_candidate_verified':True,
                'scope':'frozen_continuous_inner_KKT_and_RN32_only',
                'historical_D_planning_gate':False,'quality_admission':False,'production_admission':False,
                'new_Actor':0,'new_DP':0,'new_optimizer':0,'new_host_KKT_oracle':0}
            need(certificate==expected_certificate and outcome['certificate']==certificate and
                 outcome['certificate_sha256']==sha(rawfiles['certificate.json']) and
                 values['outcome.json']==outcome and outcome['request_digest']==request_digest,
                 'complete versioned certificate bytes and outcome identity')
            for spec in specs:
                ordinal=spec['ordinal']
                sb,_=read(journal/('call-%d.started.json'%ordinal),16384)
                rb,_=read(journal/('call-%d.returned.json'%ordinal),16384)
                intent=json.loads(sb);returned=json.loads(rb);receipt=returned['receipt']
                need(intent=={'request_digest':request_digest,'spec':spec} and
                     returned['request_digest']==request_digest and returned['ordinal']==ordinal,'native intent identity')
                need(receipt['role']=='q147_kkt' and receipt['passed'] is True and
                     receipt['status']==0 and receipt['status_hex']=='0000000000000000' and
                     receipt['input_sha256']==spec['sha256'] and receipt['input_bytes']==spec['bytes'] and
                     receipt['output_sha256']==spec['expected_output_sha256'] and receipt['output_bytes']==51584 and
                     receipt['input_unchanged'] is True and receipt['canaries_unchanged'] is True and
                     receipt['mxcsr_before']==receipt['mxcsr_after_native']==receipt['mxcsr_after_host_restore'] and
                     isinstance(receipt['mxcsr_before'],int) and 0<=receipt['mxcsr_before']<2**32,
                     'actual native returned receipt, complete output identity and hardware restoration')
                counts['KKT_native_receipts_verified']+=1
            need(len(native_snapshot(journal))==10,'exact five native intents and returns')
            return {name:{'bytes':len(b),'sha256':sha(b)} for name,b in rawfiles.items()}
        def common_outcome(outcome,proof):
            need(outcome['schema']=='hepta.weight.q147-kkt-proof-result.v1' and
                 outcome['parent_generation']==proof['parent'] and outcome['candidate_generation']==proof['candidate'] and
                 outcome['problem_sha256']==sha(problem_raw) and outcome['witness_sha256']==sha(witness_raw) and
                 outcome['qualification_sha256']==profile['qualification_sha256'] and
                 outcome['historical_D_planning_gate'] is False and outcome['quality_admission'] is False and
                 outcome['production_admission'] is False and outcome['production_incumbent_modified'] is False and
                 outcome['original_parent_preserved'] is True and
                 outcome['selection_scope']=='retained_research_generation_only','separate historical and admission gates')
        start=8+n+h['network.b2']['data_offsets'][0];word=parent_raw[start:start+4].hex()
        anchor={'request_id':key(a.sha256,'parent-anchor'),'path':str(parent_input),
            'expected_sha256':p['checkpoints']['BP4']['sha256'],'identity':p['cohort_identity'],
            'members':[{'tensor_name':'network.b2','edits':[{'index':0,'expected_hex':word,'replacement_hex':word}],
                'maximum_update_l2_norm':0.0}],'maximum_update_l2_norm':0.0,'training':{'policy':'inference_only'}}
        parent=call('parent-exact-noop-anchor','weight_cohort_patch',anchor)
        need(owner_checked(parent,p['checkpoints']['BP4']['sha256'],1,1)==parent_raw,'exact parent anchor bytes')
        direct_request={'request_id':key(a.sha256,'fixed-D-generation-1'),'path':parent['artifact_path'],
            'expected_sha256':p['checkpoints']['BP4']['sha256'],'identity':p['cohort_identity'],
            'members':members,'maximum_update_l2_norm':0.03125,'training':{'policy':'inference_only'}}
        candidate=call('fixed-D-generation-1','weight_cohort_patch',direct_request)
        need(owner_checked(candidate,p['checkpoints']['direct']['sha256'],147,2)==direct_raw,'complete original D generation1')
        identity=recorded_identity(p['cohort_identity'])
        proof={'schema':'hepta.weight.q147-kkt-proof-request.v1','request_id':key(a.sha256,'exact-five-call-proof'),
            'parent':generation(parent,anchor),'candidate':generation(candidate,direct_request),
            'expected_parent_identity_sha256':identity,'expected_candidate_identity_sha256':identity,
            'expected_profile_sha256':p['profile_file']['sha256'],'expected_problem_sha256':sha(problem_raw),
            'expected_witness_sha256':sha(witness_raw),'expected_qualification_sha256':profile['qualification_sha256'],
            'maximum_native_calls':5}
        wrong=copy.deepcopy(proof);wrong['request_id']=key(a.sha256,'wrong-problem');wrong['expected_problem_sha256']='0'*64
        call('wrong-mathematical-problem','weight_cohort_q147_kkt_verify',wrong,
             'Q147 KKT version, generation, fixed problem or native call bound rejected')
        need(not journal_for(wrong).exists(),'wrong mathematical problem precedes owner proof')
        stale=copy.deepcopy(proof);stale['request_id']=key(a.sha256,'stale-creation')
        stale['candidate']['request_id']=key(a.sha256,'not-the-candidate-creation')
        call('stale-candidate-creation-request','weight_cohort_q147_kkt_verify',stale,
             'Q147 KKT owned generation, lineage or recorded provenance identity mismatch')
        stale_journal=journal_for(stale)
        need((stale_journal/'request.json').is_file() and not (stale_journal/'started.json').exists() and
             not (stale_journal/'outcome.json').exists(),'wrong generation not admitted to a proof')
        no_proof_work(stale_journal)
        passed=call('exact-five-call-proof','weight_cohort_q147_kkt_verify',proof)
        common_outcome(passed,proof)
        need(passed['passed'] is True and passed['recovery_complete'] is True and
             passed['restore_required'] is False and passed['selected_generation']==proof['candidate'] and
             passed['native_call_intents']==passed['native_calls_returned']==5 and
             passed['unknown_native_calls_not_retried'] is False,'complete five-call original proof')
        journal=journal_for(proof);sizes=proof_records(journal,proof,passed)
        original_calls=native_snapshot(journal)
        replay=call('completed-success-identical-key-replay','weight_cohort_q147_kkt_verify',proof)
        need(replay==passed and native_snapshot(journal)==original_calls,'success key replays exact receipt without KKT')
        changed=copy.deepcopy(proof);changed['maximum_native_calls']=4
        call('same-key-budget-content-drift','weight_cohort_q147_kkt_verify',changed,'immutable record conflicts')
        need(native_snapshot(journal)==original_calls,'conflicting budget cannot borrow or rerun successful proof')
        direct_request2=copy.deepcopy(direct_request);direct_request2['request_id']=key(a.sha256,'fixed-D-generation-2')
        candidate2=call('fixed-D-generation-2','weight_cohort_patch',direct_request2)
        need(owner_checked(candidate2,p['checkpoints']['direct']['sha256'],147,2)==direct_raw and
             candidate2['artifact_id']!=candidate['artifact_id'],'same complete D bytes, distinct immutable generation')
        limited=copy.deepcopy(proof);limited['request_id']=key(a.sha256,'whole-proof-budget4-refusal')
        limited['candidate']=generation(candidate2,direct_request2);limited['maximum_native_calls']=4
        refused=call('whole-proof-budget4-refusal','weight_cohort_q147_kkt_verify',limited)
        common_outcome(refused,limited)
        need(refused['passed'] is False and refused['recovery_complete'] is True and
             refused['native_call_intents']==refused['native_calls_returned']==0 and
             refused['unknown_native_calls_not_retried'] is False and
             refused['failure']['reason']=='Q147 KKT native budget must cover the complete five-call proof' and
             refused['selected_generation']['checkpoint_sha256']==p['checkpoints']['BP4']['sha256'],
             'whole-proof budget rejection before all KKT work with complete parent recovery')
        limited_journal=journal_for(limited);no_proof_work(limited_journal)
        limited_request_raw,_=read(limited_journal/'request.json',524288)
        limited_digest=sha(limited_request_raw)
        inverse_key=sha(('hepta.q147-kkt.inverse.v1:'+limited_digest).encode())
        need(refused['request_digest']==limited_digest and refused['restore_request_id']==inverse_key and
             refused['selected_generation']['request_id']==inverse_key,'one immutable original inverse identity')
        first_failure=json.loads(read(limited_journal/'failure.json',524288)[0])
        need(first_failure==refused['failure'],'original refusal retained')
        restored=refused['inverse_owner_receipt']
        need(restored['artifact_id']==refused['selected_generation']['artifact_id'] and
             owner_checked(restored,p['checkpoints']['BP4']['sha256'],147,2)==parent_raw,
             'original inverse owner restores every17592 parent byte')
        restored_manifest=json.loads(read(Path(restored['manifest_path']),524288)[0])
        need(restored_manifest['parent_artifact_id']==candidate2['artifact_id'] and
             restored_manifest['request']['request_id']==inverse_key,'restoration lineage matches rejected generation2')
        prefix_calls=native_snapshot(limited_journal)
        repeat=call('completed-budget-refusal-identical-key-replay','weight_cohort_q147_kkt_verify',limited)
        need(repeat==refused and native_snapshot(limited_journal)==prefix_calls,
             'failure key replays without native proof or another inverse')
        substituted=copy.deepcopy(proof);substituted['candidate']=generation(candidate2,direct_request2)
        call('success-key-candidate-generation-substitution','weight_cohort_q147_kkt_verify',substituted,
             'immutable record conflicts')
        need(native_snapshot(journal)==original_calls,'generation2 cannot borrow generation1 success')
        for owner,wanted in [(parent,parent_raw),(candidate,direct_raw),(candidate2,direct_raw),(restored,parent_raw)]:
            current,_=read(Path(owner['artifact_path']),32768)
            need(current==wanted,'all four immutable generations remain exact')
        # The only complete positive certificate in this fresh owner belongs to proof.
        all_certificates=sorted((state/'weight-cohort-journal-v1').glob('*/certificate.json'))
        need(all_certificates==[journal/'certificate.json'],'no certificate for stale, budget-limited or substituted generation')
        need(counts['KKT_native_receipts_verified']==5 and counts['HIA_F32_patch_native_receipts']==4 and
             counts['logical_model_parser_calls_inferred_from_successful_branches']==7 and
             len(calls)==11 and client.sequence==13,'frozen11 tools/13requests/5KKT/4patch/7inferred parsers')
        write(OUT/'ALL_CALLS.private.json',calls)
        closed=client.close();client=None;need(closed['graceful_exit'] and closed['reader_joined'],'graceful MCP EOF')
        inventory=[]
        for f in sorted(state.rglob('*')):
            if f.is_file():
                b,_=read(f,524288);inventory.append({'path':str(f.relative_to(state)),'bytes':len(b),'sha256':sha(b)})
        need(len(inventory)<=256,'bounded complete owner/journal inventory')
        write(OUT/'OWNER_AND_JOURNAL_INVENTORY.json',inventory)
        pin(binary,p['executed_binary'],256<<20)
        result.update(passed=True,tool_calls=len(calls),JSON_RPC_requests=13,native_KKT_calls=5,
            certificate_sha256=passed['certificate_sha256'],problem_sha256=sha(problem_raw),
            witness_sha256=sha(witness_raw),profile_sha256=p['profile_file']['sha256'],
            qualification_sha256=profile['qualification_sha256'],kernel_sha256=profile['kernel_sha256'],
            json_record_sizes=sizes,all_generation_full_bytes_equal=True,same_key_replays_equal=True,
            protocol_drift_refused=True,stale_generation_refused=True,success_generation_substitution_refused=True,
            complete_five_call_budget_reserved=True,budget4_no_proof_work_and_full_parent_inverse=True,
            selected_success_generation=proof['candidate'],selected_failure_generation=refused['selected_generation'],
            only_original_success_generation_has_certificate=True,full_owner_inventory_files=len(inventory),
            binary_sha256=p['executed_binary']['sha256'],implementation_sha256=p['expected_implementation_sha256'],
            original54_synthetic_controls_executed=0,model_parameter_selection=0,
            artifact_parameter_materializations='one no-op BP4 anchor,two fixed D generations,one exact inverse',
            recorded_identity_scope='existing five metadata commitments; not a new provenance authenticity proof')
        code=0
    except BaseException as e:error={'repr':repr(e),'traceback':traceback.format_exc()}
    finally:
        if client is not None:
            try:closed=client.close()
            except BaseException as e:closed={'graceful_exit':False,'error':repr(e)}
        if group is not None:
            write(OUT/'CGROUP_AFTER.json',{name:(group/name).read_text() for name in
                ['cpu.stat','memory.current','memory.peak','memory.events','pids.current']})
    result.update(error=error,counts=counts,close=closed,protocol_sha256=a.sha256,
        wall_seconds=time.monotonic()-START,parent_CPU_seconds=time.process_time(),automatic_retry=False,
        zero_KKT_budget_does_not_mean_zero_session_native_work=True,
        partial_counts_are_verified_completed_receipt_lower_bounds=True,
        unknown_native_work_not_retried=True,tool_calls_started=len(calls),
        protocol_call_order_is_the_attempt_ledger=True,CPU90_is_per_process_not_aggregate=True)
    write(OUT/'STDIO_RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True);return code
if __name__=='__main__':raise SystemExit(main())
