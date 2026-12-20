"""Read-only reconciliation of a terminated source-copy attempt. No source imports."""
import hashlib,json,os,resource,signal,stat,time
from pathlib import Path
START=time.monotonic()
resource.setrlimit(resource.RLIMIT_CPU,(8,8));resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
signal.setitimer(signal.ITIMER_REAL,30)
ROOT=Path('/home/qian-qi/.local/state/hepta-research/wsp601614-q147-kkt-consumer-20261218-v2')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def read(path,cap):
    before=path.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=cap
    with path.open('rb') as f:raw=f.read(cap+1)
    after=path.lstat();fields=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_nlink')
    assert all(getattr(before,k)==getattr(after,k)for k in fields) and len(raw)==before.st_size
    return raw
manifest=read(ROOT/'BASE_QUALIFIED_SOURCE_MANIFEST.json',262144)
assert sha(manifest)=='7b0a73919679470fc481987dad59608ca513d46189f852eeb7b81666f8c0aa8a'
base=json.loads(manifest)['all_source_files'];assert len(base)==678
packet=read(ROOT/'SOURCE_PACKET_FROZEN.json',1<<20)
assert sha(packet)=='c7997913e43f04ffcb6c8d0ef9a0ec96b42c11f1bc45e16967abd2bf24d637cb'
over=json.loads(packet)['source_files'];assert len(over)==9
expected={f['path']:{'base':{'bytes':f['bytes'],'sha256':f['sha256']}}for f in base}
for f in over:expected.setdefault(f['path'],{})['overlay']={'bytes':f['bytes'],'sha256':f['sha256']}
rows=[];missing=[];mismatched=[];source=ROOT/'runtime'
for name,pins in sorted(expected.items()):
    p=source/name
    if not p.exists():missing.append(name);continue
    raw=read(p,8<<20);pin={'bytes':len(raw),'sha256':sha(raw)}
    matched=[kind for kind,v in pins.items()if v==pin]
    row={'path':name,**pin,'matches':matched};rows.append(row)
    if not matched:mismatched.append(row)
actual=[]
for directory,dirs,files in os.walk(source,followlinks=False):
    for name in dirs:assert not (Path(directory)/name).is_symlink()
    actual += [str((Path(directory)/name).relative_to(source))for name in files]
unexpected=sorted(set(actual)-set(expected))
markers={}
for name in ['CLAIM.json','FORMAT_INTENT.json','UNFORMATTED_SOURCE_MANIFEST.json','BUILD_SOURCE_MANIFEST_FROZEN.json','PREPARATION_RESULT.json','rustfmt.stdout','rustfmt.stderr']:
    p=ROOT/name
    if p.exists():
        raw=read(p,262144);markers[name]={'exists':True,'bytes':len(raw),'sha256':sha(raw)}
    else:markers[name]={'exists':False}
result={'schema':'hepta.q147-kkt-consumer.terminated-copy-readonly-reconciliation.v1',
    'read_only':True,'source_write_formatter_build_test_native_MCP':0,
    'original_terminal_exit_code':-14,'original_parent_alarm_seconds':95,
    'original_formatter_started':markers['FORMAT_INTENT.json']['exists'],
    'expected_full_source_files':684,'present_files':len(rows),'present_bytes':sum(x['bytes']for x in rows),
    'base_files_matched':sum('base'in x['matches']for x in rows),
    'overlay_files_matched':sum('overlay'in x['matches']for x in rows),
    'missing_files':missing,'mismatched_files':mismatched,'unexpected_files':unexpected,
    'markers':markers,'complete_present_file_pins':rows,'wall_seconds':time.monotonic()-START,
    'CPU_seconds':time.process_time()}
print(json.dumps(result,sort_keys=True,separators=(',',':')),flush=True)
