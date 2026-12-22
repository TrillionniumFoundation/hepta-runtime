import os,sys,json,hashlib,importlib.util,time
from pathlib import Path
root=Path('/home/qian-qi/hia-native-read-live-driver-core826-source-a79e-20261221-r8')
import base64,lzma
from pathlib import PurePosixPath
payload=json.load(sys.stdin)
packed=base64.b64decode(payload['data_base64'],validate=True)
assert len(packed)==payload['bytes'] and hashlib.sha256(packed).hexdigest()==payload['sha256']
bundle=json.loads(lzma.decompress(packed));expected={}
os.umask(0o077);root.mkdir(mode=0o700,exist_ok=False)
for name,encoded in bundle['files'].items():
 rel=PurePosixPath(name);assert not rel.is_absolute() and all(part not in ('','.','..') for part in rel.parts)
 path=root.joinpath(*rel.parts);path.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
 raw=base64.b64decode(encoded,validate=True)
 with path.open('xb') as stream:stream.write(raw)
 path.chmod(0o400)
 expected[name]={'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

os.umask(0o077);out=root/'source-gate-r8';out.mkdir(mode=0o700)
tmp=out/'private-temp';tmp.mkdir(mode=0o700)
def wire(v):return (json.dumps(v,sort_keys=True,separators=(',',':'))+'\n').encode()
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def save(name,raw):
 with (out/name).open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
def snapshot():
 rows={name:pin((root/name).read_bytes()) for name in expected}
 assert rows==expected
 old=Path('/home/qian-qi/hia-native-read-live-driver-source-a79e-20261221-r7')
 original={p.name:pin(p.read_bytes()) for p in sorted(old.glob('*.py'))}
 assert original==bundle['original_freeze']['source_files']
 return {'candidate':rows,'original':original}
before=snapshot();save('SOURCE_BEFORE.json',wire(before))
spec=importlib.util.spec_from_file_location('_original_owner',root/'retained_hia_selfhost_process_owner.py')
owner=importlib.util.module_from_spec(spec);spec.loader.exec_module(owner)
sequence="import json,os,subprocess,sys\nfrom pathlib import Path\nroot=Path('/home/qian-qi/hia-native-read-live-driver-core826-source-a79e-20261221-r8')\nout=root/'source-gate-r8'\ncases=[\n('source-36',[str(root/'source_controls.py'),'--fixtures',str(root/'fixtures'),'--output',str(out/'source-36.json')],36),\n('release-11',[str(root/'release_source_controls.py'),'--fixtures',str(root/'release-fixtures'),'--output',str(out/'release-11.json')],11),\n('prepare-9',[str(root/'prepare_source_controls.py'),'--driver-root',str(root),'--fixtures',str(root/'fixtures'),'--release-fixtures',str(root/'release-fixtures'),'--output',str(out/'prepare-9.json')],9)]\nfor name,args,count in cases:\n with (out/(name+'.stdout')).open('xb') as stdout,(out/(name+'.stderr')).open('xb') as stderr:\n  result=subprocess.run([sys.executable,'-I','-B',*args],cwd=root,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,check=False,close_fds=True)\n  stdout.flush();os.fsync(stdout.fileno());stderr.flush();os.fsync(stderr.fileno())\n print(json.dumps({'name':name,'returncode':result.returncode,'expected':0}),flush=True)\n if result.returncode!=0:raise SystemExit(1)\n report=json.loads((out/(name+'.json')).read_bytes())\n assert report['tests_run']==count and report['passed'] and report['skips']==0\n"
cmd=[sys.executable,'-I','-B','-c',sequence]
env={'PATH':'','LANG':'C','LC_ALL':'C','TMPDIR':str(tmp)}
report={'schema':'hepta.native-read-live-core826-source-gate.v1','passed':False,'failure':None,'native_target_entries':0,
 'runtime_binary_executed':False,'manager_invoked':False,'lease_applied':False,'live_qualified':False}
try:
 result=owner.run_owned(cmd,cwd=str(root),env=env,stdout_path=out/'stdout.bin',stderr_path=out/'stderr.bin',
  receipt_path=out/'owner.json',qualification_seconds=60,cleanup_seconds=3)
 report['owner']=result
 groups=('source-36','release-11','prepare-9')
 controls=[json.loads((out/(name+'.json')).read_bytes()) for name in groups if (out/(name+'.json')).exists()];report['controls']=controls
 report['unexecuted_control_groups']=[name for name in groups if not (out/(name+'.json')).exists()]
 c=result['cleanup']
 assert result['status']=='OWNED_PROCESS_COMPLETED' and result['returncode']==result['supervisor_returncode']==0
 assert result['qualification_seconds']==60 and result['cleanup_seconds']==3
 assert result['subreaper_enabled'] and result['exit_observed_before_deadline'] and not result['timed_out']
 assert result['interrupted_signals']==[] and not result['event_overflow']
 assert c['complete'] and c['observed_echild'] and c['leader_reaped'] and not c['deadline_exceeded']
 assert c['errors']==c['remaining_direct_children']==[]
 assert len(controls)==3 and all(c['passed'] and c['skips']==0 for c in controls)
 report['tests_run']=sum(c['tests_run'] for c in controls);assert report['tests_run']==56
 report['passed']=True
except BaseException as e:
 report['failure']={'type':type(e).__name__,'message':str(e)}
finally:
 try:
  after=snapshot();save('SOURCE_AFTER.json',wire(after));assert before==after;report['source_after']=True
 except BaseException as e:report['source_after']=False;report['passed']=False;report['source_error']=repr(e)
 save('REPORT.json',wire(report))
print(wire(report).decode(),end='')
raise SystemExit(0 if report['passed'] else 1)
