"""Independent static closure/control review; imports no author implementation."""
import ast, hashlib, json, os, pathlib, stat, time, traceback

BASE=pathlib.Path('/workspace/scratch/4f65de059a71')
ROOT=BASE/'native_projection_r4_owner_preparation/frozen'
OUT=BASE/'pocket4_audit/native_owner_actual4_review/execution_v1'
PSHA='e1c52821ac3b34e58d77057ccecda09379746d14bb660493fbf44a18db1d5d3f'
KEY='wsp4f65-e6-native-owner-existing-20261221-v1'

def need(x,m):
    if not x: raise ValueError(m)
def sha(b): return hashlib.sha256(b).hexdigest()
def put(name,obj):
    raw=(json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    p=OUT/name;p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
def load(p):return json.loads(p.read_bytes())

def main():
    OUT.mkdir(mode=0o700,exist_ok=False)
    put('CLAIM.json',{'review_key':'wsp4f65-actual4-independent-static-20261221-v1','protocol_sha256':PSHA,'new_native_or_worker_calls':0})
    cpu,wall=time.process_time(),time.monotonic();count=0;asts=0;fake=0
    result={'review_status':'FAIL','protocol_sha256':PSHA,'execution_key':KEY}
    try:
        protocol=(ROOT/'PROTOCOL_FROZEN.json').read_bytes();need(sha(protocol)==PSHA,'fixed protocol')
        p=json.loads(protocol);need(p['execution_key']==KEY,'fixed actual key')
        need(not (ROOT.parent/'execution_v1').exists(),'local actual execution has not begun')
        need(len(p['files'])==84 and len(p['host_files'])==7 and len(p['host_execution_pins'])==3,'complete closure counts')
        seen=set();verified=[];source_snapshots=[]
        for item in p['files']:
            rel=pathlib.PurePosixPath(item['path']);need(not rel.is_absolute() and '..' not in rel.parts and str(rel) not in seen,'unique contained source')
            seen.add(str(rel));file=ROOT/rel;st=file.lstat();need(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'regular frozen source')
            raw=file.read_bytes();need(len(raw)==item['bytes'] and sha(raw)==item['sha256'],'pin '+str(rel));count+=1;verified.append(item)
            if file.suffix=='.py':
                ast.parse(raw,filename=str(file));asts+=1;source_snapshots.append((rel,raw))
        need(len(seen)==84,'complete unique closure')
        core=load(ROOT/'support/CORE8_SOURCE_IDENTITY.json');blobs=[]
        for item in core['core8']:
            f=ROOT/'support/runtime_source'/pathlib.Path(item['path']).name;raw=f.read_bytes()
            need(len(raw)==item['bytes'] and sha(raw)==item['sha256'],'core8 bytes');blobs.append(raw)
        need(sha(b''.join(blobs))==p['core8_sha256']==core['core8_sha256'],'original core8 concatenated identity')
        adapters=load(ROOT/'support/ADAPTER_SOURCE_IDENTITY.json');blobs=[]
        for item in adapters['files']:
            raw=(ROOT/'support/runtime_source'/item['path']).read_bytes();need(sha(raw)==item['sha256'],'adapter byte identity');blobs.append(raw)
        need(sha(b''.join(blobs))==p['adapter_source_sha256']==adapters['adapter_source_sha256'],'adapter aggregate')
        config=load(ROOT/'actual_inputs/RUNTIME_CONFIG.json')
        need(config['controller_workspace_roots']==p['controller_workspace_roots'] and config['state_dir']==p['state_dir'],'isolated config')
        need(len(config['hosts'])==1 and all(x['allow_execute'] is False and x['allow_write'] is False for x in config['hosts'].values()),'disabled fixture host')
        prof=load(ROOT/'installation/patch.profile.json')
        need(prof['production_eligible'] is False and prof['owner_MCP_route_installed'] is False,'original research profile retained')
        q=load(ROOT/'support/ACTUAL_CONTROL_RESULT.json')
        qp=load(ROOT/'support/ACTUAL_CONTROLS_FROZEN.json')
        need(q['passed'] is True and q['error'] is None and q['protocol_sha256']==sha((ROOT/'support/ACTUAL_CONTROLS_FROZEN.json').read_bytes()),'qualification complete binding')
        need(len(q['binding_checks'])==17 and len(q['terminal_checks'])==16 and q['fake_parent_processes']==q['fake_worker_processes']==4 and q['fake_orphan_processes']==1,'qualification scope')
        need(q['real_native_calls']==q['target_ELF_loads']==q['MCP_launches']==q['quality_forwards']==0,'qualification was synthetic')
        for item in qp['files']:
            source=ROOT/item['path']
            if not source.exists():source=ROOT.parent/item['path']
            raw=source.read_bytes();need(len(raw)==item['bytes'] and sha(raw)==item['sha256'],'qualified source unchanged')
        for case in q['fake_parents']:
            folder=ROOT.parent/'qualification/actual_control_v1'/('fake_'+case['name'])
            need((folder/'frozen/launch_actual_once.py').read_bytes()==(ROOT/'launch_actual_once.py').read_bytes(),'actual launcher controls exercised')
            saved=load(folder/'execution/LAUNCH_RESULT.json');need(saved==case['parent_result'],'saved fake parent exact receipt')
            need(saved['reaped'] is True and saved['adopted_children_unreaped'] is False,'fake process tree reaped')
            if case['name']=='success':need(saved['passed'] is True and saved['work_accounting']=='complete','valid fake terminal')
            else:need(saved['passed'] is False and saved['work_accounting']=='UNKNOWN_OR_FAILED_RETAINED_INTENTS','malformed/orphan refused without zero-work claim')
            fake+=1
        auxpath=BASE/'neuron_audit/actual4_aux_review/INDEPENDENT_SOURCE_MATH_REVIEW.json';auxraw=auxpath.read_bytes();aux=json.loads(auxraw)
        need(sha(auxraw)=='7478d493ea9ff1ec1db015b727ede213e4489c799febb9c9b3b1fac5e20027a5' and aux['protocol']['sha256']==PSHA and aux['status']=='PASS_SOURCE_MATH_AND_BINDING_SCOPE','independent source/math auxiliary')
        oldpost=load(ROOT/'support/HOST_INDEPENDENT_EXECUTION_REVIEW.json')
        need(sha((ROOT/'support/HOST_INDEPENDENT_EXECUTION_REVIEW.json').read_bytes())=='8c3e15e318719d6912fe73620b833b241345c4c02fcbe1f43536b701a561a038','existing desktop host6 review identity')
        need(p['counter_caps']['native_started']==p['counter_caps']['native_returned']==2 and p['counter_caps']['owner_operations_started']==p['counter_caps']['owner_operations_verified']==2,'four native ceiling split')
        need(p['counter_caps']['MCP_requests_started']==p['counter_caps']['MCP_requests_returned']==6 and p['counter_caps']['MCP_wire_send_started']==p['counter_caps']['MCP_wire_send_returned']==7,'exact request and notification accounting')
        need(p['worker_cpu_seconds']==30 and p['parent_cpu_seconds']==10 and p['worker_wall_seconds']==120 and p['adopted_reap_wait_seconds']==5,'fixed resource contract')
        need(p['scope']['new_parameter_candidates']==p['scope']['new_quality_evaluations']==p['scope']['new_Actor_calls']==p['scope']['new_DP_calls']==0,'existing artifact scope')
        for rel,raw in source_snapshots:
            dest=OUT/'reviewed_source'/rel;dest.parent.mkdir(parents=True,exist_ok=True);dest.open('xb').write(raw)
        (OUT/'PROTOCOL_FROZEN.json').open('xb').write(protocol)
        (OUT/'SOURCE_MATH_AUX_REVIEW.json').open('xb').write(auxraw)
        put('VERIFIED_LOCAL_PINS.json',verified)
        result.update(review_status='PASS',static_control_findings=[
            'Independent protocol and review hashes checked before closure, claim or fork; create-only sibling output key prevents re-execution.',
            'Both parent and worker rehash frozen local/host/runtime/host6 closure; reviewer has not independently re-read current desktop host bytes.',
            'Parent CPU/AS limits are applied after fork, so worker and MCP inherit intended 30-second/1GiB limits rather than the parent cap.',
            'Worker intent precedes native/MCP send, completion follows return and verification; failed/partial schemas preserve UNKNOWN rather than zero work.',
            'One fixed six-request MCP sequence plus initialized notification; complete counts exclude bool and exact terminal scope/scalars must match.',
            'Subreaper owns the worker group; leftover or adopted pending processes reject even if killed. Parse errors and parent errors prevent PASS.',
            'Whole evaluated e6 gzip equality is required before cached negative fixed177 decision; restoration is explicit separate owner operation and complete original R3 readback.',
            'No promotion or incumbent pointer writes; failed research artifacts and all original R3 protection failures remain retained.'
        ],math_and_identity_scope='Independent neuron source/math review plus this direct source read; no actual projection, norm, model parse, cached-checker execution or geometry recomputation.',
        source_math_aux_review_sha256=sha(auxraw),host6_postreview_sha256='8c3e15e318719d6912fe73620b833b241345c4c02fcbe1f43536b701a561a038',
        total_planned_native_calls=4,planned_direct_native_calls=2,planned_owner_native_calls=2,
        planned_Rust_model_parses_source_derived=14,planned_Rust_Q147_norms_source_derived=7,planned_Rust_square_terms_source_derived=1029,
        runtime_pinned_source_commit=p['runtime_binary']['source_commit'],runtime_pinned_sha256=p['runtime_binary']['sha256'],
        no_new_native_or_scientific_execution=True,execution_admission_only_not_actual_PASS=True,
        limits=['Direct expected box reference was prepared previously; it is not an independent new optimization.',
                'Real native requests, complete owner outputs and restoration still require the unique execution and a separate posterior audit.',
                'Old fixed177 quality is exposed, provider_attestation=false and reused only for unchanged whole e6; no new NDU quality estimate.',
                'Normal-path 70 CPU seconds is a cap sum, not measured cost; parent timing starts after preclaim hashes. Worker wait4 includes reaped MCP CPU; adopted CPU is separate.',
                '120-second parent wait and 5-second adopted cleanup are thresholds, not an end-to-end hard wall bound.',
                'Finite cgroup/host runtime identity is an observed qualification scope, not a complete OS reproducibility proof.'])
    except BaseException as e:result.update(error=repr(e),traceback=traceback.format_exc())
    result.update(local_frozen_files_verified=count,Python_AST_parses=asts,saved_fake_parent_receipts_verified=fake,
        reviewer_CPU_seconds=time.process_time()-cpu,reviewer_wall_seconds=time.monotonic()-wall,
        new_native_calls=0,new_MCP_launches=0,new_model_parses=0,new_host_norms=0,new_Actor_calls=0,new_DP_calls=0,
        imported_author_modules=0,replayed_qualification_workers=0,timing_excludes_final_receipt_write=True)
    put('INDEPENDENT_REVIEW.json',result);print(json.dumps(result));return int(result['review_status']!='PASS')

if __name__=='__main__':raise SystemExit(main())
