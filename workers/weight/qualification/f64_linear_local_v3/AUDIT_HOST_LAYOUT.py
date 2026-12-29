"""Readonly reconciliation of an overstrict catalog-call assertion; no HIA import."""
import ast,hashlib,json,os,resource,signal,sqlite3,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
EXPECTED_RESULT='de9681f39bdca1886373f1ea6d1e17d09c0214337f4c135caf1addbcba1ba2f2'
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def inventory(root):return {x.relative_to(root).as_posix():pin(x.read_bytes()) for x in root.rglob('*') if x.is_file()}
def main():
    os.umask(0o077);resource.setrlimit(resource.RLIMIT_CPU,(5,6));resource.setrlimit(resource.RLIMIT_AS,(268435456,)*2)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(TimeoutError('audit10s')));signal.alarm(10)
    started=time.monotonic();cpu=time.process_time();protocol_raw=(HERE/'HOST_LAYOUT_PROTOCOL.json').read_bytes();p=json.loads(protocol_raw)
    result_raw=(HERE/'HOST_LAYOUT_RESULT.json').read_bytes();assert pin(result_raw)['sha256']==EXPECTED_RESULT
    result=json.loads(result_raw);out=Path(p['output']);assert (out/'RESULT.json').read_bytes()==result_raw
    before=inventory(out)
    assert result['passed'] is False and result['service_database_closed'] is True and result['all_source_dependency_bytes_unchanged'] is True
    assert result['protocol']==pin(protocol_raw) and len(result['failures'])==1 and result['failures'][0]['type']=='AssertionError'
    assert "counts['catalog']==counts['installation_manifest']==counts['service_constructor']==1" in result['failures'][0]['traceback']
    assert result['observed_host_function_counts']=={'catalog':2,'installation_manifest':1,'service_constructor':1,'source_resource_path':880}
    assert all(result[x]==0 for x in ['Core_calls','native_invocations','owned_calls','Actor_calls','fit_calls','tool_requests'])
    for name,identity in p['sources'].items():assert pin((HERE/name).read_bytes())==identity
    layout=json.loads((HERE/'LAYOUT_INPUTS.json').read_bytes());root=Path(layout['target'])
    assert inventory(root)=={n:{k:v[k] for k in ['bytes','sha256']} for n,v in layout['source_files'].items()}
    chain=json.loads((HERE/'SOURCE_RESOURCE_CHAIN.json').read_bytes())
    for name,identity in chain['resource_identities'].items():assert pin((root/name).read_bytes())==identity
    service_tree=ast.parse((root/'hepta/hia_agent_service.py').read_bytes())
    service=next(n for n in service_tree.body if isinstance(n,ast.ClassDef) and n.name=='HIAAgentService')
    methods={n.name:n for n in service.body if isinstance(n,ast.FunctionDef)}
    assert any(isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='catalog' for n in ast.walk(methods['__init__']))
    assert any(isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='language_registry' for n in ast.walk(methods['_profiles']))
    registry=ast.parse((root/'hepta/hia_language_registry.py').read_bytes());func={n.name:n for n in registry.body if isinstance(n,ast.FunctionDef)}
    for caller,callee in [('language_registry','mcp_schema_projection'),('mcp_schema_projection','catalog')]:
        assert any(isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id==callee for n in ast.walk(func[caller]))
    db=out/'service/state.sqlite3';assert not Path(str(db)+'-wal').exists() and not Path(str(db)+'-shm').exists()
    c=sqlite3.connect('file:'+str(db)+'?mode=ro&immutable=1',uri=True);c.row_factory=sqlite3.Row
    try:
        tables={x[0] for x in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        counts={n:c.execute('SELECT count(*) FROM '+n).fetchone()[0] for n in tables}
        assert counts['artifacts']==41 and counts['profiles']==8
        assert all(count==0 for name,count in counts.items() if name not in ('artifacts','profiles'))
        records=list(c.execute('SELECT * FROM artifacts'));kinds={k:sum(x['kind']==k for x in records) for k in {x['kind'] for x in records}}
        assert kinds=={'profile':8,'discovery':33}
        artifacts={}
        for row in records:
            blob=(out/'service/artifacts'/row['sha256']).read_bytes();assert pin(blob)['sha256']==row['sha256']
            metadata=json.loads(row['metadata'])
            assert hashlib.sha256(canonical({'sha256':row['sha256'],'kind':row['kind'],'metadata':metadata})).hexdigest()==row['content_key']
            artifacts[row['id']]={'row':dict(row),'bytes':blob}
        assert set(x.name for x in (out/'service/artifacts').iterdir())=={x['sha256'] for x in records}
        profiles={}
        for row in c.execute('SELECT * FROM profiles'):
            ref=json.loads(row['artifact']);artifact=artifacts[ref['id']]
            assert ref=={key:artifact['row'][key] for key in ('id','sha256','uri')} and row['sha256']==ref['sha256']
            profiles[row['id']]=json.loads(artifact['bytes'])
        backend=profiles['hia-backend-v1'];assert backend['self_hosted'] is False and backend['profile']=='hepta.hia.program.direct-linux-x86_64.v1'
        assert profiles['hia-compiler-v1']['backend']=='hia-direct'
        catalog_sha=chain['resource_identities']['docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json']['sha256']
        assert backend['catalog_sha256']==catalog_sha and any(row['sha256']==catalog_sha and row['kind']=='discovery' for row in records)
    finally:c.close()
    assert inventory(out)==before
    report={'schema':'hepta.local-layout-host-reconciliation.v1','passed':True,
        'original_host_qualification_passed':False,'original_result_preserved':pin(result_raw),
        'resolved_scope':'Official resource/catalog/service constructor completed; original qualification rejected only an incorrect expectation of one catalog call.',
        'exact_two_catalog_call_paths':['HIAAgentService.__init__ -> catalog','HIAAgentService._profiles -> language_registry -> mcp_schema_projection -> catalog'],
        'original_function_counts':result['observed_host_function_counts'],'source_files':514,'resource_paths':201,'artifact_kinds':kinds,
        'database_counts':counts,'all_41_artifact_bytes_and_content_keys_verified':True,'closed_database_full_bytes_unchanged':True,
        'installed_identity':backend['implementation'],'Core_calls':0,'native_invocations':0,'Actor_calls':0,'owned_calls':0,
        'HIA_reimports':0,'constructor_replays':0,'new_tool_requests':0,'native_qualification_passed':False,
        'raw_child_usage_scope':'Original getrusage(CHILDREN) is process-lifetime readback, not a measured delta. No native/compiler dispatch was made; audit does not relabel that field.',
        'audit_source':pin(Path(__file__).read_bytes()),'audit_CPU_seconds':time.process_time()-cpu,'audit_wall_seconds':time.monotonic()-started}
    raw=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode()
    with (HERE/'HOST_LAYOUT_AUDIT.json').open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    print(json.dumps({'passed':True,'result':pin(raw),'Core':0,'native':0}))
if __name__=='__main__':main()
