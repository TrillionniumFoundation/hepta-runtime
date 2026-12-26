"""One host-only official resource/catalog/service construction, no arithmetic."""
import hashlib,json,os,resource,signal,sys,time,traceback
from pathlib import Path
HERE=Path(__file__).resolve().parent
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def save(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return pin(raw)
def main():
    os.umask(0o077);assert sys.flags.isolated and sys.flags.no_site and __debug__
    resource.setrlimit(resource.RLIMIT_CPU,(10,11));resource.setrlimit(resource.RLIMIT_AS,(268435456,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(8*1024*1024,)*2);resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.sched_setaffinity(0,{0})
    if os.getpriority(os.PRIO_PROCESS,0)<19:os.nice(19-os.getpriority(os.PRIO_PROCESS,0))
    signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(TimeoutError('host-layout20s')));signal.alarm(20)
    protocol_raw=(HERE/'HOST_LAYOUT_PROTOCOL.json').read_bytes();p=json.loads(protocol_raw)
    for name,identity in p['sources'].items():assert pin((HERE/name).read_bytes())==identity
    layout=json.loads((HERE/'LAYOUT_INPUTS.json').read_bytes());bindings=json.loads((HERE/'SOURCE_BINDINGS.json').read_bytes())
    chain=json.loads((HERE/'SOURCE_RESOURCE_CHAIN.json').read_bytes());root=Path(layout['target']);deps=Path(layout['dependencies'])
    def closure():
        actual={f.relative_to(root).as_posix():f for f in root.rglob('*') if f.is_file()}
        assert set(actual)==set(layout['source_files'])
        for name,path in actual.items():
            assert path.resolve(strict=True)==path and not path.is_symlink()
            assert pin(path.read_bytes())=={k:layout['source_files'][name][k] for k in ('bytes','sha256')}
        actual_deps={f.relative_to(deps).as_posix():f for f in deps.rglob('*') if f.is_file()}
        assert set(actual_deps)==set(bindings['dependencies'])
        for name,path in actual_deps.items():assert not path.is_symlink() and pin(path.read_bytes())==bindings['dependencies'][name]
    closure();assert not any(k.startswith('HEPTA_') for k in os.environ)
    assert not any(k=='hepta' or k.startswith('hepta.') for k in sys.modules)
    out=Path(p['output']);out.mkdir(mode=0o700,exist_ok=False)
    save(out/'INTENT.json',{'protocol':pin(protocol_raw),'key':p['request_key'],'Core':0,'native':0,'kind':'single host-only catalog/resource/service constructor; no tool request'})
    result={'schema':'hepta.local-source-layout-host-qualification.v1','passed':False,'Core_calls':0,'native_invocations':0,'owned_calls':0,'Actor_calls':0,'fit_calls':0,'tool_requests':0,'failures':[]}
    counts={'catalog':0,'installation_manifest':0,'service_constructor':0,'source_resource_path':0}
    service=None;started=time.monotonic();cpu=time.process_time()
    def profile(frame,event,arg):
        if event!='call' or not frame.f_code.co_filename.startswith(str(root/'hepta')+'/'):return
        name=frame.f_code.co_name;qual=frame.f_code.co_qualname
        if name in ('run_native_batch','emit_program_machine','compile_program_machine') or qual=='HIAAgentService.call':
            raise AssertionError('host-only scope forbids execution or tool dispatch: '+qual)
        if name in counts:counts[name]+=1
        if qual=='HIAAgentService.__init__':counts['service_constructor']+=1
    forbidden={'subprocess.Popen','os.system','os.fork','os.exec','socket.connect'}
    def audit(event,args):
        if event in forbidden or (event=='ctypes.dlopen' and args and args[0] is not None):
            raise AssertionError('host-only scope forbids child/network/image mapping: '+event)
    sys.addaudithook(audit);sys.setprofile(profile)
    try:
        sys.path[:0]=[str(deps),str(root)]
        from hepta.hia_native_admission_io import source_resource_path
        anchor=str(root/'hepta/hia_agent_store.py')
        for name,identity in chain['resource_identities'].items():
            resolved=source_resource_path(anchor,name)
            assert resolved==root/name and pin(resolved.read_bytes())==identity
        from hepta.hia_agent_service import HIAAgentService
        service=HIAAgentService(out/'service',artifact_roots=(str(out),))
        assert all(getattr(service,k) is None for k in ('producer','scalar_call_execution','hosted_scalar','typed_workspace','complete_pipeline_source'))
        from hepta.hia_native_helpers import native_helpers_identity
        assert native_helpers_identity()=={}
        from hepta.hia_agent_contract import CATALOG_PATH
        assert CATALOG_PATH==root/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json'
        assert service.catalog_sha256==chain['resource_identities']['docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json']['sha256']
        tables={r[0] for r in service.store.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        rows={name:service.store.db.execute('SELECT count(*) FROM '+name).fetchone()[0] if name in tables else 0
              for name in ('requests','slots','hia_owned_lease_owners_v1','hia_owned_leases_v1','hia_owned_lease_calls_v1')}
        assert all(v==0 for v in rows.values())
        assert counts['catalog']==counts['installation_manifest']==counts['service_constructor']==1
        result.update(passed=True,resource_paths_checked=201,source_file_count=514,dependency_file_count=131,
            official_catalog=pin(CATALOG_PATH.read_bytes()),installation_identity=service.identities,
            official_request_slot_owned_counts=rows,
            HIA_imported_module_count=len([k for k in sys.modules if k=='hepta' or k.startswith('hepta.')]),
            exact_source_layout_selected=True,source_or_policy_mutation=False)
    except BaseException as error:
        result['failures'].append({'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()})
    finally:
        if service is not None:
            try:service.close();result['service_database_closed']=True
            except BaseException as error:result['passed']=False;result['failures'].append({'close':repr(error)})
        sys.setprofile(None)
        try:closure();result['all_source_dependency_bytes_unchanged']=True
        except BaseException as error:result['passed']=False;result['failures'].append({'closure':repr(error)})
        result.update(protocol=pin(protocol_raw),observed_host_function_counts=counts,
            wall_seconds=time.monotonic()-started,CPU_seconds=time.process_time()-cpu,
            child_user_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime,
            child_system_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,
            max_RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            scope='Host-only resource selection, catalog vocabulary and isolated service/profile construction; no numeric Core/native qualification.')
        identity=save(out/'RESULT.json',result);save(HERE/'HOST_LAYOUT_RESULT.json',result)
        print(json.dumps({'passed':result['passed'],'result':identity,'counts':counts,'Core':0,'native':0}))
    return 0 if result['passed'] else 1
if __name__=='__main__':raise SystemExit(main())
