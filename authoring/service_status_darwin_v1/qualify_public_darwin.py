#!/usr/bin/env python3
"""Actual Mac service_status over the normal MCP/SSH path; explicit fixture scope."""
from pathlib import Path
import argparse,hashlib,json,os,re,shlex,subprocess,sys,threading,time,traceback,types
os.umask(0o077)
PIN=lambda p:{'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
ENC=lambda v:json.dumps(v,ensure_ascii=False,separators=(',',':')).encode()
WRITE=lambda p,v:p.write_text(json.dumps(v,sort_keys=True,indent=2,ensure_ascii=False)+chr(10))
# Target and private observation root are explicit command-line inputs.
DARWIN={'bytes':69912,'sha256':'496797265d89741c20845c94058a27724bc313b24b677fa8dd503b3e3a2ddbbb'}
LINUX={'bytes':977536,'sha256':'71b4d05b7c9a752570e6aca924caa066ed4d352868da9481a7fa01741713ab21'}
def module(path,name):
    m=types.ModuleType(name);m.__file__=str(path);exec(compile(path.read_bytes(),str(path),'exec'),m.__dict__);return m
def source_identity(r):
    git=lambda *a:subprocess.check_output(['/usr/bin/git','--no-replace-objects','-C',str(r),*a],text=True).strip()
    return {'head':git('rev-parse','HEAD'),'tree':git('rev-parse','HEAD^{tree}'),'tracked_status':git('status','--porcelain=v1','--untracked-files=no')}
REMOTE_READ=r'''
from pathlib import Path
import ctypes,errno,hashlib,json,sys,time
root=Path(sys.argv[1])
p=root/'observations.jsonl'
raw=p.read_bytes() if p.exists() else b''
lines=raw.splitlines(keepends=True)
events=[json.loads(line) for line in lines if line.endswith(b'\n')]
lib=ctypes.CDLL('/usr/lib/libproc.dylib',use_errno=True)
lib.proc_pidpath.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_uint32]
lib.proc_pidpath.restype=ctypes.c_int
def path(pid):
 b=ctypes.create_string_buffer(4096);ctypes.set_errno(0);n=lib.proc_pidpath(pid,b,len(b))
 if n>0:return b.value.decode()
 e=ctypes.get_errno()
 if e not in (0,errno.ESRCH,errno.ENOENT):raise OSError(e,'proc_pidpath')
 return None
states={}
for row in events:
 if row['event']=='manager_alive' and row['native_helper']:
  for pid,expected in ((row['pid'],row['child_path']),(row['parent'],row['parent_path'])):
   actual=path(pid);state={'path':actual,'alive':actual==expected}
   if state['alive']:
    b=Path(actual).read_bytes();state['executable']={'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
   states[str(pid)]=state
print(json.dumps({'monotonic_ns':time.clock_gettime_ns(time.CLOCK_MONOTONIC),'events':events,'states':states,
 'raw_sha256':hashlib.sha256(raw).hexdigest(),'raw_bytes':len(raw),
 'complete_lines':len(events),'partial_tail_bytes':0 if not lines or lines[-1].endswith(b'\n') else len(lines[-1])}))
'''
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('runtime','build','invocation','oracle','forward','output'):
        p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--mac-target',required=True)
    p.add_argument('--mac-root',required=True)
    p.add_argument('--mac-fixture-root',required=True)
    a=p.parse_args()
    assert a.mac_target and not a.mac_target.startswith('-') and '\n' not in a.mac_target
    assert a.mac_root.startswith('/') and a.mac_fixture_root.startswith('/')
    r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(mode=0o700)
    initial=source_identity(r)
    invocation=json.loads((a.invocation/'RESULT.json').read_bytes())
    assert invocation['status']=='FRESH_NORMAL_DARWIN_CANDIDATE_BUILD_PASS'
    assert invocation['source_identity']==initial
    sources=invocation['source_inputs']
    assert all({**PIN(r/n),'mode':(r/n).stat().st_mode&0o777}==v for n,v in sources.items())
    built=json.loads((a.build/'BUILD.json').read_bytes())
    assert built['status']=='NATIVE_BUILD_PASS' and built['default_public_entrypoint']
    assert (built['direct_hia_members'],built['physical_images'],built['runtime_hia_images'],
        built['fresh_member_compiles'],built['fresh_embedded_service_compiles'],
        built['admitted_darwin_hia_objects'],built['fresh_darwin_compiles_in_this_build'])==(158,164,335,158,64,3,0)
    binary=Path(built['elf']);manifest_path=Path(built['manifest'])
    assert PIN(binary)['sha256']==built['elf_sha256'] and PIN(manifest_path)['sha256']==built['manifest_sha256']
    manifest=json.loads(manifest_path.read_bytes());assert 'source_override' not in manifest
    assert manifest['extra_table'][120:126]==['service_gateway','read_ssh','service_params','service_wire','service_helpers','service_pretty']
    folder=manifest_path.parent;bundle=folder/'service-helper-images.bin'
    linux=folder/'public-service-helper-fresh/helper/service-status-helper'
    darwin=folder/'public-service-darwin-admitted/service-status-darwin'
    assert PIN(linux)==LINUX and PIN(darwin)==DARWIN
    raw=bundle.read_bytes();assert raw[:8]==b'SVCHLP01'
    assert [int.from_bytes(raw[x:x+8],'little') for x in range(8,64,8)]==[LINUX['bytes'],DARWIN['bytes'],0,0,0,0,0]
    assert raw[64:64+LINUX['bytes']]==linux.read_bytes() and raw[64+LINUX['bytes']:]==darwin.read_bytes()
    oracle_path=a.oracle/'oracle.json';oracle=json.loads(oracle_path.read_bytes())
    assert oracle['status']=='ORIGINAL_SERVICE_SSH_ORACLE_BUILD_PASS'
    assert oracle['fragments_preserved_byte_for_byte'] and oracle['whole_original_ssh_owner_preserved']
    refs=oracle['source_references'];assert all(PIN(r/n)==v for n,v in refs.items())
    oracle_bin=a.oracle/'target/debug/original-service-success-oracle';assert PIN(oracle_bin)==oracle['oracle_executable']
    retained=r/'authoring/public_service_status_v1/retained_public_fixture/public_fixture.py'
    assert PIN(retained)=={'bytes':27571,'sha256':'3ba3619f85f67e58ddbe7b3608e4c14f61df2957fdd6cdad31658fee2685a706'}
    f=module(retained,'darwin_public_original_fixture')
    observer_source=r/'tests/hia_native/public_service_success_qualification.py'
    assert PIN(observer_source)=={'bytes':27019,'sha256':'607ab140bb761f546489115d626fdd61e51e5ed40939d4a94875afce262edc80'}
    # Exact original parser has already been source-bound by the normal build.
    parser=module(observer_source,'darwin_public_original_trace_parser')
    registry_source=r/'tests/hia_native/public_registry_cases.py'
    assert PIN(registry_source)=={'bytes':7693,'sha256':'811f971526f67946455a97b1846aff23ad6e884d46376764eb2d9fc4ac969e1f'}
    registry=module(registry_source,'darwin_public_original_protocol_metadata')
    forward=json.loads((a.forward/'FORWARD.json').read_bytes());assert forward['status']=='FIXTURE_FORWARD_READY'
    assert forward['mac_target']==a.mac_target
    assert forward['mac_fixture']['fixture_root']==a.mac_fixture_root
    assert forward['source_owner']==PIN(r/'authoring/service_status_darwin_v1/own_mac_forward.py')
    assert forward['mac_fixture']['source_owner']==PIN(r/'authoring/service_status_darwin_v1/mac_public_fixture_owner.py')
    for path,key in ((a.forward/'config','private_config'),(a.forward/'known_hosts','private_known_hosts')):
        assert PIN(path)==forward[key]
    inputs={str(path):PIN(path) for path in (binary,manifest_path,bundle,linux,darwin,a.build/'BUILD.json',
        oracle_path,oracle_bin,retained,observer_source,registry_source,Path(__file__),a.forward/'config',a.forward/'known_hosts')}
    env={k:v for k,v in os.environ.items() if k not in {'PYTHONPATH','PYTHONHOME','SSH_AUTH_SOCK','SSH_AGENT_PID'}
        and not k.startswith(('HIA_TRANSPORT_','HEPTA_HIA_'))}
    env.update(PATH='/usr/bin:/bin',LC_ALL='C',LANG='C.UTF-8')
    report={'schema':'hepta.runtime.service-darwin.current-public-ssh.v1','status':'RUNNING','cases':[],
        'source_identity':initial,'normal_invocation':PIN(a.invocation/'RESULT.json'),'source_inputs':sources,
        'immutable_inputs':inputs,'oracle_source_references':refs,'actual_public_stdin':True,
        'private_selectors_used':False,'default_build_qualified':True,'fixture_host_map_for_original_rust':True,
        'original_full_configuration_installation_qualified':False,'darwin_public_service_status_qualified':False,
        'whole_service_status_qualified':False,'darwin_full_selfhost_qualified':False,'whole_runtime_replaced':False,
        'unpublished_source_candidate':invocation['unpublished_source_candidate'],
        'mac_target':a.mac_target,'mac_root':a.mac_root,'mac_fixture_root':a.mac_fixture_root,'cleanup_errors':[]}
    save=lambda:WRITE(out/'RESULT.json',report)
    clients=[];namespace=None;began=time.monotonic();remote_index=0
    def passed(label,**fields):
        report['cases'].append(dict(case=label,passed=True,**fields));save();print('PUBLIC_DARWIN_PASS',label,flush=True)
    def remote(label):
        nonlocal remote_index
        remote_index+=1
        command=['/usr/bin/ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=8',a.mac_target,
            '/usr/bin/python3 -I -S -B -c '+shlex.quote(REMOTE_READ)+' '+shlex.quote(a.mac_fixture_root)]
        cp=subprocess.run(command,capture_output=True,timeout=12,env=env)
        name=out/('remote-'+str(remote_index)+'-'+label)
        name.with_suffix('.stdout').write_bytes(cp.stdout);name.with_suffix('.stderr').write_bytes(cp.stderr)
        assert cp.returncode==0 and cp.stderr==b'',(cp.returncode,cp.stderr)
        value=json.loads(cp.stdout);assert value['partial_tail_bytes']==0
        return value
    def reference(arguments,label,ns,host_map,modern=False):
        command=[str(oracle_bin)]
        if ns is not None:command=ns.command(command,'reference-'+label)
        packet=ENC({'enabled':True,'hosts':host_map})+b'\n'+ENC(arguments)+b'\n'
        before=time.monotonic()
        cp=subprocess.run(command,input=packet,capture_output=True,env=env,timeout=45)
        for suffix,data in (('stdin',packet),('stdout',cp.stdout),('stderr',cp.stderr)):
            (out/('reference-'+label+'.'+suffix)).write_bytes(data)
        assert cp.returncode==0 and cp.stderr==b'',(label,cp.returncode,cp.stderr)
        original=json.loads(cp.stdout);assert original['original_server_method_executed'] and original['error'] is None
        expected=json.loads(original['wire']);assert expected['resultType']=='complete'
        if not modern:del expected['resultType']
        return original['text'],expected,time.monotonic()-before
    def start(label,target,ns=None,modern=False,trace=False):
        work=out/label;work.mkdir(mode=0o700);state=work/'state';state.mkdir(mode=0o700)
        hosts={'mac_reader':{'ssh_target':target,'platform':'macos','remote_state_dir':a.mac_root,
            'allow_execute':False,'allow_write':False,'allow_pty':False}}
        config=work/'runtime-config.json';config.write_bytes(ENC({'state_dir':str(state),'hosts':hosts}));config.chmod(0o600)
        inputs[str(config)]=PIN(config)
        command=[str(binary),'--runtime-config',str(config)]
        trace_path=work/'public-exec.trace'
        if trace:command=['/usr/bin/strace','-f','-ttt','-qq','-s','4096','-e','trace=execve,execveat,kill,wait4,waitid,read','-o',str(trace_path)]+command
        if ns is not None:command=ns.command(command,'public-'+label)
        client=f.PublicClient(command,work,env);clients.append(client)
        client.send({'jsonrpc':'2.0','id':1,'method':'initialize','params':{
            'protocolVersion':'2025-06-18','capabilities':{},
            'clientInfo':{'name':'darwin-native-service-qualification','version':'1'}}})
        answer=client.receive(1,30);assert 'result' in answer and 'error' not in answer,answer
        client.send({'jsonrpc':'2.0','method':'notifications/initialized'})
        return client,hosts,trace_path,work
    def send(client,names,modern=False):
        ident=client.next_id;client.next_id+=1
        params={'name':'service_status','arguments':{'host':'mac_reader','services':names}}
        if modern:params['_meta']=registry.metadata()
        client.send({'jsonrpc':'2.0','id':ident,'method':'tools/call','params':params})
        return ident
    def compare(client,hosts,label,names,ns=None,modern=False,fixture=False,minimum=0):
        expected_text,expected,reference_seconds=reference({'host':'mac_reader','services':names},label,ns,hosts,modern)
        before=time.monotonic();actual=client.receive(send(client,names,modern),45);elapsed=time.monotonic()-before
        assert 'result' in actual and 'error' not in actual,actual
        assert ('resultType' in actual['result'])==modern,actual
        assert actual['result']==expected,(label,actual,expected)
        assert actual['result']['content'][0]['text']==expected_text
        value=json.loads(expected_text);assert [x['name'] for x in value['services']]==names
        assert len(expected_text.encode())>=minimum
        passed(label,exact_original_rust_sdk_result=True,fixture_manager_outputs=fixture,modern_protocol=modern,
            services=names,original_result_bytes=len(expected_text.encode()),actual_response=actual,
            reference_seconds=reference_seconds,native_seconds=elapsed)
    def close(client):
        errors=client.close();clients.remove(client);assert errors==[] and client.process.returncode==0,(errors,client.process.returncode)
    save()
    try:
        client,hosts,_,_=start('actual-ordinary',a.mac_target)
        compare(client,hosts,'actual-system-missing-duplicates',['com.hepta.b622.definitely_missing']*2)
        compare(client,hosts,'actual-system-loaded',['com.apple.logd'])
        close(client)
        client,hosts,_,_=start('actual-modern',a.mac_target,modern=True)
        compare(client,hosts,'actual-system-modern-complete',['com.hepta.b622.definitely_missing'],modern=True)
        close(client)
        private=out/'namespace';private.mkdir(mode=0o700);namespace=f.PrivateSSH(private);namespace.environment=env
        for name in ('known_hosts','config'):
            (namespace.private_ssh/name).write_bytes((a.forward/name).read_bytes());(namespace.private_ssh/name).chmod(0o600)
        report['account_configuration_before']=namespace.before
        report['private_ssh_target']=forward['target'];report['read_query_execute_write_pty_disabled']=True
        client,hosts,trace,work=start('private-macos',forward['target'],namespace,trace=True)
        compare(client,hosts,'private-capture-errors-order',['com.hepta.fixture.'+x for x in ['success','failure','signal','invalid','success']],namespace,fixture=True)
        compare(client,hosts,'private-unicode-character-boundaries',['com.hepta.fixture.unicode'],namespace,fixture=True,minimum=262144)
        compare(client,hosts,'private-64-ordered-growth',['com.hepta.fixture.success']*64,namespace,fixture=True,minimum=4097)
        compare(client,hosts,'private-original-three-second-probe',['com.hepta.fixture.timeout'],namespace,fixture=True)
        compare(client,hosts,'private-original-fifteen-second-aggregate',['com.hepta.fixture.timeout']*6,namespace,fixture=True)
        names=[['com.hepta.fixture.success'],['com.hepta.fixture.failure']]
        expected=[reference({'host':'mac_reader','services':n},'concurrent-'+str(i),namespace,hosts)[1] for i,n in enumerate(names)]
        ids=[send(client,n) for n in names];actual=[client.receive(i,45) for i in ids]
        assert [x['result'] for x in actual]==expected
        passed('concurrent-private-macos-owners',exact_original_rust_sdk_results=True,responses=actual)
        before=remote('before-cancel');old={e['parent'] for e in before['events'] if e['event']=='manager_alive'}
        ident=send(client,['com.hepta.fixture.timeout']*3)
        deadline=time.monotonic()+10;active=[]
        while time.monotonic()<deadline:
            current=remote('pending')
            active=[e for e in current['events'] if e['event']=='manager_alive' and e['native_helper'] and e['parent'] not in old
                and current['states'].get(str(e['parent']),{}).get('alive')
                and current['states'].get(str(e['pid']),{}).get('alive')]
            if active:break
        assert active,'actual native Mac helper and its manager were not observed pending'
        parent=active[-1]['parent']
        assert current['states'][str(parent)]['executable']==DARWIN
        client.send({'jsonrpc':'2.0','method':'notifications/cancelled','params':{'requestId':ident,'reason':'native Darwin owner qualification'}})
        time.sleep(.15);notification=remote('after-notification')
        assert notification['states'][str(parent)]['alive'],'notification destroyed the original handler future'
        ping=client.next_id;client.next_id+=1;client.send({'jsonrpc':'2.0','id':ping,'method':'ping'})
        assert client.receive(ping,10)=={'jsonrpc':'2.0','id':ping,'result':{}}
        passed('notification-retains-actual-macos-helper',helper_pid=parent,actual_helper=DARWIN,remote_snapshot=notification)
        during={}
        def drain_sample():
            try:
                time.sleep(4.3);during['snapshot']=remote('during-original-drain')
            except BaseException:during['failure']=traceback.format_exc()
        sampler=threading.Thread(target=drain_sample);sampler.start()
        begin_wall=time.time();begin=time.monotonic();close(client);elapsed=time.monotonic()-begin
        sampler.join(timeout=15);assert not sampler.is_alive() and 'failure' not in during,during
        assert during['snapshot']['states'][str(parent)]['alive'],'native remote helper did not remain pending during original EOF drain'
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            final=remote('after-eof')
            if not final['states'].get(str(parent),{}).get('alive'):break
            time.sleep(.05)
        assert not final['states'].get(str(parent),{}).get('alive')
        owned=[e for e in final['events'] if e['event']=='manager_alive' and e['parent']==parent and e['native_helper']]
        assert owned and all(not final['states'][str(e['pid'])]['alive'] for e in owned)
        early=[e for e in final['events'] if e['event']=='manager_gone' and e['parent']==parent
            and e['native_helper'] and e['elapsed_ns']<2900000000]
        assert early,'remote current manager did not end before its original three-second probe deadline'
        assert 4.95<=elapsed<12,elapsed
        calls=parser.completed_syscalls(trace.read_text())
        workers=[x for x in calls if x['body'].startswith('execve('+json.dumps(str(binary))+',') and x['body'].endswith(' = 0')]
        assert len(workers)==1
        eof=[x for x in calls if x['tid']==workers[0]['tid'] and re.fullmatch(r'read\(0, "", \d+\)\s+= 0',x['body']) and x['start']>=begin_wall]
        assert eof
        first=min(x['start'] for x in eof)
        sshpids={x['tid'] for x in calls if x['body'].startswith('execve("/usr/bin/ssh",') and x['body'].endswith(' = 0')}
        reaped=[]
        for kill in calls:
            m=re.fullmatch(r'kill\((\d+), SIGKILL\)\s+= 0',kill['body'])
            if not m or int(m[1]) not in sshpids or kill['start']<first:continue
            pid=int(m[1])
            for wait in calls:
                if wait['tid']==kill['tid'] and wait['start']>=kill['finish'] and re.fullmatch(r'wait4\('+str(pid)+r',.*\)\s+= '+str(pid),wait['body']):
                    reaped.append({'pid':pid,'owner_tid':kill['tid'],'kill':kill,'wait':wait})
        assert reaped,'no actual original local SSH owner kill and reap after stdin EOF'
        replies=[json.loads(line) for line in (work/'responses.jsonl').read_text().splitlines() if line.strip()]
        assert all(x.get('id')!=ident for x in replies)
        passed('public-eof-drops-pending-macos-helper-and-original-ssh-owner',close_seconds=elapsed,
            actual_worker_eof=eof,actual_local_kill_reap=reaped,trace=PIN(trace),remote_helper_pid=parent,
            remote_helper_alive_during_drain=True,remote_child_ended_before_probe_timeout=early,
            remote_observation_is_process_identity_not_syscall_trace=True,remote_final_snapshot=final)
        report.update(status='ACTUAL_PUBLIC_DARWIN_CANDIDATE_PASS',darwin_public_service_status_qualified=True)
    except BaseException:
        report.update(status='FAIL',failure=traceback.format_exc(),darwin_public_service_status_qualified=False)
    finally:
        for client in clients:
            report['cleanup_errors']+=client.close()
        if namespace is not None:
            report['cleanup_errors']+=namespace.close()
            report['account_configuration_after']=namespace.account_configuration()
            if namespace.account_configuration()!=namespace.before:report['cleanup_errors'].append('account SSH configuration changed')
        try:
            assert source_identity(r)==initial
            assert all({**PIN(r/n),'mode':(r/n).stat().st_mode&0o777}==v for n,v in sources.items())
            assert all(PIN(r/n)==v for n,v in refs.items())
            assert all(PIN(Path(n))==v for n,v in inputs.items())
            report['source_build_oracle_inputs_unchanged']=True
        except BaseException:
            report['source_build_oracle_inputs_unchanged']=False;report['input_recheck_failure']=traceback.format_exc()
        if report['cleanup_errors'] or not report['source_build_oracle_inputs_unchanged']:
            report.update(status='FAIL',darwin_public_service_status_qualified=False)
        report['passed_cases']=len(report['cases']);report['elapsed_seconds']=time.monotonic()-began;save()
        print(json.dumps({k:report[k] for k in ('status','passed_cases','darwin_public_service_status_qualified','cleanup_errors')}),flush=True)
    return 0 if report['status']=='ACTUAL_PUBLIC_DARWIN_CANDIDATE_PASS' else 1
if __name__=='__main__':raise SystemExit(main())

