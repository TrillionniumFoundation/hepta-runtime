"""Install the frozen v3 payload beside the already qualified source layout."""
import hashlib,json,os,stat
from pathlib import Path
HERE=Path(__file__).resolve().parent
PROTOCOL_SHA='e414c0049824e6e611ba967b9fa138e5136f301eda7b65ed3a0c1e770f7f0c9c'
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def main():
    os.umask(0o077);source=HERE/'payload';raw=(source/'NATIVE_PROTOCOL.json').read_bytes();assert pin(raw)['sha256']==PROTOCOL_SHA
    p=json.loads(raw);manifest=json.loads((source/'PAYLOAD_MANIFEST.json').read_bytes());target=Path(manifest['target'])
    assert str(target)==p['root']=='/dev/shm/e044_f64_linear_local_v3/payload'
    assert not target.exists() and not target.is_symlink() and target.parent.resolve(strict=True)==target.parent
    s=target.parent.stat();assert s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700
    assert not Path(p['durable_root']).exists()
    assert {x.name for x in source.iterdir()}==set(manifest['files'])|{'PAYLOAD_MANIFEST.json'}
    assert sum(x['bytes'] for x in manifest['files'].values())<2*1024*1024
    for name,identity in manifest['files'].items():
        f=source/name;assert Path(name).name==name and not f.is_symlink() and pin(f.read_bytes())==identity
    old=HERE.parent/'local_native_v2';previous=p['previous_local_v2']
    assert pin((old/'control/TERMINAL.json').read_bytes())==previous['original_terminal']
    assert pin((old/'control/mirror/RESULT.json').read_bytes())==previous['original_result']
    old_p=json.loads((old/'payload/NATIVE_PROTOCOL.json').read_bytes());old_run=Path(old_p['root'])/'run_local'
    assert not(old_run/'service').exists() and not(old_run/'EVALUATION_INTENT.json').exists() and not(old_run/'TOOL_CALLS.jsonl').exists()
    audited=json.loads((source/'LOCAL_V2_AUDIT_ZERO_EFFECT.json').read_bytes())
    assert audited['passed'] and audited['Core_calls']==audited['native_invocations']==0
    host=json.loads((source/'HOST_LAYOUT_AUDIT.json').read_bytes())
    assert host['passed'] and host['Core_calls']==host['native_invocations']==host['constructor_replays']==0
    assert host['original_host_qualification_passed'] is False
    assert (target.parent/'host_qualification/RESULT.json').read_bytes()==(source/'HOST_LAYOUT_RESULT.json').read_bytes()
    assert Path(p['hepta_source'])==target.parent/'source' and (Path(p['hepta_source'])/'pyproject.toml').read_bytes()==(source/'pyproject.toml').read_bytes()
    target.mkdir(mode=0o700)
    for f in sorted(source.iterdir()):
        data=f.read_bytes()
        with (target/f.name).open('xb') as out:out.write(data);out.flush();os.fsync(out.fileno())
        (target/f.name).chmod(0o600);assert (target/f.name).read_bytes()==data
    result={'schema':'hepta.f64-local-v3-payload-preparation.v1','prepared':True,'target':str(target),
        'files':len(manifest['files'])+1,'protocol':pin(raw),'source_files':514,
        'prior_failed_outputs_unchanged':True,'host_layout_reconciliation_bound':True,
        'Core_calls':0,'native_invocations':0,'large_source_copies':0,'source':pin(Path(__file__).read_bytes())}
    with (HERE/'PAYLOAD_PREPARATION.json').open('x') as out:out.write(json.dumps(result,sort_keys=True,indent=2)+'\n');out.flush();os.fsync(out.fileno())
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
