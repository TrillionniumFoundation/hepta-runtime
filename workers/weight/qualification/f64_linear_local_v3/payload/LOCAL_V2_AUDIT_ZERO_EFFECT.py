"""Independent readonly audit of original local-v2 terminal and zero-call point."""
import ast, hashlib, json, os, resource, signal, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / 'local_native_v2'
P_SHA = 'daeb9e5bbcebf6008c83a05ec6fd55e3bf2a5406ca7e9ee652847c190ceb63ff'
def pin(raw): return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
def read(path):
    path = Path(path); assert path.resolve(strict=True) == path and not path.is_symlink()
    return path.read_bytes()
def main():
    os.umask(0o077); resource.setrlimit(resource.RLIMIT_CPU,(5,6));resource.setrlimit(resource.RLIMIT_AS,(268435456,)*2)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError('audit10s')));signal.alarm(10)
    started=time.monotonic();cpu=time.process_time()
    raw=read(OLD/'payload/NATIVE_PROTOCOL.json');assert pin(raw)['sha256']==P_SHA;p=json.loads(raw)
    root=Path(p['root']);output=root/'run_local';control=Path(p['durable_root'])
    assert read(root/'NATIVE_PROTOCOL.json')==raw
    for name,identity in p['sources'].items():assert pin(read(root/name))==identity
    expected_files={'NATIVE_PROTOCOL.json','SOURCE_CLOSURE_BEFORE.json','WORKLOAD.json','RESULT.json'}
    actual={x.relative_to(output).as_posix():read(x) for x in output.rglob('*') if x.is_file()}
    assert set(actual)==expected_files and not (output/'service').exists()
    controls={x.relative_to(control).as_posix():read(x) for x in control.rglob('*') if x.is_file()}
    terminal=json.loads(controls['TERMINAL.json']);result=json.loads(actual['RESULT.json'])
    assert terminal['state']=='failed' and terminal['exit_code']==1 and terminal['original_child_waited'] is True
    assert terminal['actual_result_received'] is True and terminal['result']==pin(actual['RESULT.json'])
    assert terminal['timed_out'] is False and terminal['logs_threads_complete'] is True
    for name in ('stdout','stderr'):
        log=controls[name+'.log'];desc=terminal['logs'][name]
        assert desc['complete'] and desc['seen']==desc['stored']==len(log) and desc['all_stream_sha256']==pin(log)['sha256']
    assert result['passed'] is False and result['evaluation_started'] is False and result['phase']=='preflight'
    assert all(result[k]==0 for k in ['Core_observed','native_observed','owned_calls','Actor_calls','fit_calls','model_quality_calls'])
    assert result['direct_child_system_seconds']==result['direct_child_user_seconds']==0
    assert len(result['failures'])==1 and result['failures'][0]['type']=='FileNotFoundError'
    missing=str(Path(p['hepta_source'])/'hepta/_data/docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json')
    assert missing in result['failures'][0]['message']
    assert "self.catalog, self.catalog_sha256 = catalog()" in result['failures'][0]['traceback']
    source=Path(p['hepta_source']);files={f.relative_to(source).as_posix():hashlib.sha256(read(f)).hexdigest() for f in sorted((source/'hepta').rglob('*')) if f.is_file()}
    assert len(files)==310 and hashlib.sha256(json.dumps(files,sort_keys=True,separators=(',',':')).encode()).hexdigest()==p['hepta_package_sha256']
    service_tree=ast.parse(read(source/'hepta/hia_agent_service.py'))
    service=next(n for n in service_tree.body if isinstance(n,ast.ClassDef) and n.name=='HIAAgentService')
    init=next(n for n in service.body if isinstance(n,ast.FunctionDef) and n.name=='__init__')
    named_calls={n.func.id:n.lineno for n in ast.walk(init) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in ('catalog','AgentStore')}
    assert named_calls['catalog']<named_calls['AgentStore']
    assert not (source/'pyproject.toml').exists() and (source/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json').is_file()
    assert pin(actual['SOURCE_CLOSURE_BEFORE.json'])==result['source_closure_before']
    for n in expected_files:assert controls['mirror/'+n]==actual[n]
    assert all(read(output/n)==b for n,b in actual.items()) and all(read(control/n)==b for n,b in controls.items())
    observation={'schema':'hepta.f64-local-v2-zero-effect-audit.v1','passed':True,'original_protocol':pin(raw),
        'original_terminal':pin(controls['TERMINAL.json']),'original_result':pin(actual['RESULT.json']),
        'original_state':'failed','original_request_key':p['operation_key'],'Core_calls':0,'native_invocations':0,
        'successful_HIA_service_instances':0,'HIA_service_constructor_attempts':1,'AgentStore_instances':0,
        'tool_requests':0,'Actor_calls':0,'fit_calls':0,'owned_calls':0,'replays':0,
        'basis':'Original complete failed terminal and source-bound catalog failure before AgentStore; no service directory, evaluation intent, TOOL_CALLS journal or native child.',
        'cause':'Restored original support files use source layout, but pyproject.toml was omitted from offline closure; official resolver correctly selected installed-layout _data.',
        'source_package_unchanged':True,'output_files':{n:pin(b) for n,b in actual.items()},
        'control_files':{n:pin(b) for n,b in controls.items()},'source_and_control_bytes_unchanged':True,
        'original_coordinator_CPU_seconds':result['coordinator_CPU_seconds'],'original_wall_seconds':result['wall_seconds'],
        'audit_Core':0,'audit_native':0,'audit_CPU_seconds':time.process_time()-cpu,'audit_wall_seconds':time.monotonic()-started,
        'source':pin(read(__file__))}
    out=(json.dumps(observation,sort_keys=True,indent=2)+'\n').encode()
    with (HERE/'AUDIT_ZERO_EFFECT.json').open('xb') as stream:stream.write(out);stream.flush();os.fsync(stream.fileno())
    print(json.dumps({'passed':True,'result':pin(out),'Core':0,'native':0}))
if __name__=='__main__':main()
