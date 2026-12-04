from pathlib import Path
from hashlib import sha256
import json,os,sys,types,subprocess,time,traceback
ROOT=Path('/home/hia-explicit-env-source-20261204-b1359-v1/source')
BASE=Path('/home/hia-explicit-env-selfhost-construction-v2-b1359')
SOURCE=Path('/workspace/scratch/b1359c98bba6/runtime-explicit-environment-native-v2/tests/hia_explicit_entry_environment.py')
ARTIFACT=Path('/workspace/scratch/b1359c98bba6/runtime-gha-entry-firststart-readback-v1/members/hia-original-entry-diagnostic')
raw=SOURCE.read_bytes()
assert sha256(raw).hexdigest()=='7ad3df49284518894ae019158d052813ebf6f55baa1c4e31f15681c413442a0f'
m=types.ModuleType('captured_explicit_construction');m.__file__=str(SOURCE)
exec(compile(raw,str(SOURCE),'exec'),m.__dict__)
owner_path=ROOT/'tools/hia_selfhost_process_owner.py'
owner,owner_pin=m.captured(owner_path,m.OWNER_SHA256,'captured_owner')
if '--child' not in sys.argv:
 out=BASE/'run';out.mkdir(mode=0o700,exist_ok=False)
 m.create(out/'INTENT.json',m.wire({'observer':m.pin(Path(__file__).read_bytes()),'component':m.pin(raw),'owner':owner_pin,'qualification_seconds':120,'cleanup_seconds':3,'scope':'constructor diagnosis only; no entry case or product qualification','ai_or_rog_calls':0}))
 result=owner.run_owned([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--child'],cwd=out,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1'},stdout_path=out/'stdout',stderr_path=out/'stderr',receipt_path=out/'OWNER.json',qualification_seconds=120,cleanup_seconds=3)
 print(json.dumps({'owner':result}));raise SystemExit(0 if result['status']=='OWNED_PROCESS_COMPLETED' and result['returncode']==0 else 1)
out=BASE/'run';deadline=json.loads((out/'OWNER.json.request.json').read_bytes())['deadline_ns']
report={'scope':'constructor diagnosis only; no entry case or product qualification','passed':False,'cases':0}
try:
 old={};new={};initial={}
 for relative in m.SOURCE_PATHS:
  path=ROOT/relative
  actual,identity=m.read(path);initial[relative]=identity
  old[relative]=m.git(ROOT,['show','c3796719e1a57028d33ae3de28a67a39c14466d1:'+relative],deadline)
  new[relative]=actual
  if relative not in ('tools/generate_hia_job_launch.py','examples/hia_bootstrap/job_launch.hepta'):
   assert actual==old[relative],relative
 assert m.pin(new['examples/hia_bootstrap/job_launch.hepta'])['git_blob']=='741a9efb318d7af2a27fb0fa388863f9dedcb1ee'
 assert m.pin(new['tools/generate_hia_job_launch.py'])['git_blob']=='52420279fd035da46c625591c46b63450670a6d6'
 original=types.SimpleNamespace(PINS={'hia-job-launch':(600557,'b17454f57893e5dcfada68309251dc95c9c69b1e3d58195231a0652d1aafd86b')},ARTIFACT=ARTIFACT)
 report['initial_sources']=initial
 d=out/'construction';d.mkdir(mode=0o700)
 launchers,construction=m.compile_launchers(ROOT,ROOT,old,new,original,d,deadline)
 report['construction']=construction
 report['launchers']={name:m.pin(data) for name,data in launchers.items()}
 assert {relative:m.read(ROOT/relative)[1] for relative in m.SOURCE_PATHS}==initial
 assert m.read(SOURCE)[0]==raw
 assert m.read(owner_path)[1]==owner_pin
 report['passed']=True
except BaseException as exc:
 report['error']={'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()}
m.create(out/'RESULT.json',m.wire(report));print(json.dumps({key:value for key,value in report.items() if key not in ('initial_sources','construction')}));raise SystemExit(0 if report['passed'] else 1)
