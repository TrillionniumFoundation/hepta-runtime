"""Install and execute the frozen 20-call MCP software qualification once."""
from pathlib import Path
import ast,base64,hashlib,json,os,resource,runpy,sys
sys.dont_write_bytecode=True
ROOT=Path('/home/qian-qi/.local/state/hepta-research/wsp2a7-native-mcp-hia-route-20261217-v1')
sha=lambda b:hashlib.sha256(b).hexdigest()
payload=json.load(sys.stdin)
files=payload['files']
assert set(files)=={'qualify_route.py','mcp_fixture_client.py','EXECUTION_FROZEN.json','ROUTE_PROTOCOL_FROZEN.json','execute_route.py'}
execution=json.loads(base64.b64decode(files['EXECUTION_FROZEN.json'],validate=True))
assert sha(base64.b64decode(files['EXECUTION_FROZEN.json'],validate=True))==payload['execution_sha256']
assert sha(base64.b64decode(files['execute_route.py'],validate=True))==execution['launcher_sha256']
buildraw=(ROOT/'build-v2/BUILD_RESULT.json').read_bytes()
assert sha(buildraw)==execution['build_result_sha256']
build=json.loads(buildraw)
assert build['passed'] is True and build['source_files_verified']==660 and build['new_model_calls']==0
assert build['binary']['sha256']==execution['binary_sha256'] and build['binary']['path']==execution['binary_path']
assert all(row['exit_code']==0 and row['timed_out'] is False for row in build['steps'])
assert not (ROOT/'qualification-v1').exists()
os.umask(0o077)
for name,encoded in files.items():
    content=base64.b64decode(encoded,validate=True)
    path=ROOT/name
    if path.exists():
        assert not path.is_symlink() and path.stat().st_nlink==1 and path.read_bytes()==content
    else:
        with path.open('xb') as f:
            f.write(content);f.flush();os.fsync(f.fileno())
for name,digest in execution['driver_sources'].items():
    assert sha((ROOT/name).read_bytes())==digest
assert sha((ROOT/'ROUTE_PROTOCOL_FROZEN.json').read_bytes())==execution['protocol_sha256']
for name in ['focused-all-features','focused-no-default-features']:
    path=ROOT/'build-v2'/(name+'.stderr')
    data=path.read_bytes()
    lines=data.decode('utf-8',errors='replace').splitlines()
    summary=[s for s in lines if 'Summary [' in s or ('tests run' in s and 'passed' in s)]
    print(json.dumps({'test_log':name,'bytes':len(data),'sha256':sha(data),'summary':summary},sort_keys=True),flush=True)
resource.setrlimit(resource.RLIMIT_CPU,(180,180))
resource.setrlimit(resource.RLIMIT_AS,(2<<30,2<<30))
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
assert len(os.sched_getaffinity(0))==1
sys.path.insert(0,str(ROOT))
runpy.run_path(str(ROOT/'qualify_route.py'),run_name='__main__')
