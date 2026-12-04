"""Prepare only the private 0a7727/c379 observer environment and source checkouts."""
from pathlib import Path
from hashlib import sha256,sha1
import json,os,signal,stat,subprocess,sys,time,traceback
ROOT=Path('/home/qq/HeptaRuntimeTasks/hia-common-0a7727-c379-original-campaign-20261204-b1359-v1')
PRIOR=Path('/home/qq/HeptaRuntimeTasks/hia-common-d749-2a-original-campaign-20261204-b1359-v1')
OUT=ROOT/'preparation-v1'
PY=Path('/home/qq/HeptaRuntimeTasks/hia-D5-original-verified-kernels-20261203-2c4ada-v1/managed-python/cpython-3.12.14-linux-x86_64-gnu/bin/python3.12')
RUNTIME_CACHE=PRIOR/'runtime'
HEPTA_CACHE=PRIOR/'hepta'
RHEAD='0a7727ea05da105dc13269b87c437d8f38c682f3';RTREE='73517c4b4313dad8d7eece4bd9d3463026717e01'
HHEAD='c3796719e1a57028d33ae3de28a67a39c14466d1';HTREE='b12552eafd58fa5fe742761ad9228889cde56f2c'
REQUIREMENTS=['z3-solver==4.15.4.0','jsonschema==4.26.0','setuptools==78.1.1','wheel==0.46.3']
os.umask(0o077)
ROOT.mkdir(mode=0o700);OUT.mkdir(mode=0o700);(ROOT/'tmp').mkdir(mode=0o700);(ROOT/'wheelhouse').mkdir(mode=0o700);(ROOT/'release-input').mkdir(mode=0o700)
started=time.monotonic_ns();deadline=started+1200_000_000_000
env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8','TMPDIR':str(ROOT/'tmp'),'PYTHONDONTWRITEBYTECODE':'1','GIT_OPTIONAL_LOCKS':'0','GIT_NO_LAZY_FETCH':'1','GIT_TERMINAL_PROMPT':'0','PIP_DISABLE_PIP_VERSION_CHECK':'1'}
report={'schema':'hepta.hia.0a7727-c379-private-common-prerequisite-preparation.v1','passed':False,
'root':str(ROOT),'intended_sources':{'runtime':{'commit':RHEAD,'tree':RTREE},'hepta':{'commit':HHEAD,'tree':HTREE}},
'commands':[],'requested_packages':REQUIREMENTS,'setup_seconds':1200,'cleanup_seconds':3,
'global_environment_modified':False,'original_source_trees_modified':False,'native_product_calls':0,
'model_or_provider_calls':0,'common_started':False,'complete_source_inventory_pending':True,
'complete_dependency_inventory_pending':True,'common_campaign_admitted':False,'release_input_pending':True}
def stamp(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def read(p,limit=256<<20):
 p=Path(p);assert p.parent.resolve(strict=True)==p.parent
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  s=os.fstat(fd);assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<=s.st_size<=limit
  b=b''
  while q:=os.read(fd,1048576):b+=q
  assert len(b)==s.st_size and stamp(s)==stamp(os.fstat(fd))==stamp(p.lstat())
  return b,stamp(s)
 finally:os.close(fd)
def write(p,b,mode=0o400):
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
 try:
  n=0
  while n<len(b):n+=os.write(fd,b[n:])
  os.fsync(fd)
 finally:os.close(fd)
 assert read(p,len(b))[0]==b
def save():(OUT/'REPORT.json').write_bytes(json.dumps(report,indent=2,sort_keys=True).encode()+b'\n')
def run(label,args,timeout):
 remaining=(deadline-time.monotonic_ns())/1e9;assert remaining>0
 limit=min(timeout,remaining);args=list(map(str,args));start=time.monotonic_ns()
 command={'argv':args,'cwd':str(ROOT),'env':env,'timeout_seconds':limit,'start_ns':start}
 write(OUT/(label+'.command.json'),json.dumps(command,indent=2,sort_keys=True).encode()+b'\n')
 with (OUT/(label+'.stdout')).open('xb') as out,(OUT/(label+'.stderr')).open('xb') as err:
  child=subprocess.Popen(args,cwd=ROOT,env=env,stdout=out,stderr=err,start_new_session=True)
  try:code=child.wait(timeout=limit)
  except subprocess.TimeoutExpired:
   os.killpg(child.pid,signal.SIGTERM)
   try:child.wait(timeout=3)
   except subprocess.TimeoutExpired:os.killpg(child.pid,signal.SIGKILL);child.wait()
   report['setup_timeout_at']=label;save();raise
 out,st1=read(OUT/(label+'.stdout'));err,st2=read(OUT/(label+'.stderr'))
 row={**command,'returncode':code,'elapsed_ns':time.monotonic_ns()-start,'stdout':pin(out),'stderr':pin(err)}
 report['commands'].append(row);save();print('PREREQUISITE',label,code,row['elapsed_ns'],flush=True)
 assert code==0,(label,code,err[-4096:].decode(errors='replace'))
 return out
def git_metadata(path):
 result={}
 for name,args in [('commit',['rev-parse','HEAD']),('tree',['rev-parse','HEAD^{tree}'])]:
  r=subprocess.run(['/usr/bin/git','--no-replace-objects','-C',str(path),*args],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
  assert r.returncode==0 and r.stderr==b''
  result[name]=r.stdout.decode().strip()
 return result
try:
 source_raw,source_st=read(Path(__file__))
 report['preparation_source']={'path':str(Path(__file__)),**pin(source_raw),'physical':source_st}
 py_raw,py_st=read(PY,64<<20)
 assert pin(py_raw)=={'bytes':30976376,'sha256':'5ebcd7993f0e40cb4b16e15d2c4c3c343ecad419966299b8e8f6f9e6a36bf779'}
 assert PY.resolve(strict=True)==PY and py_st[3]==os.geteuid() and stat.S_IMODE(py_st[2])==0o700
 report['original_python_image']={'path':str(PY),**pin(py_raw),'physical':py_st}
 version=run('python-version',[PY,'-I','-B','--version'],15)
 assert version==b'Python 3.12.14\n'
 runtime_cache_before=git_metadata(RUNTIME_CACHE);hepta_cache_before=git_metadata(HEPTA_CACHE)
 assert runtime_cache_before=={'commit':'d7498afe6257cdd4f70a0eaf382f8f442e77d526','tree':'c8adf235f449e7dee1be086ab6abdc12c145c117'}
 assert hepta_cache_before=={'commit':'2a03549ad6e9a6bf616a182b3888d10bdb2e134b','tree':'b18e30cf14f211b24b94ae4122ca40c3ac5132d8'}
 report['original_cache_identities']={'runtime':runtime_cache_before,'hepta':hepta_cache_before}
 run('private-venv-copies',[PY,'-I','-B','-m','venv','--copies',ROOT/'venv'],180)
 vpy=ROOT/'venv/bin/python'
 vraw,vst=read(vpy,64<<20);assert vraw==py_raw and vst[3]==os.geteuid() and vst[5]==1
 run('private-pip-version',[vpy,'-I','-B','-m','pip','--version'],20)
 prior_raw,prior_physical=read(PRIOR/'preparation-v1/REPORT.json',65536)
 assert pin(prior_raw)=={'bytes':22612,'sha256':'e2357c1988eca2368aea3e524e1f5c259b2095a9bd6f90ada7a1edd7cd751b1c'}
 prior=json.loads(prior_raw);assert prior['passed'] is True and prior['common_started'] is False
 prior_wheels=prior['wheelhouse'];assert prior_wheels
 assert sorted(path.name for path in (PRIOR/'wheelhouse').iterdir())==sorted(prior_wheels)
 prior_wheel_physical={}
 for name,expected in sorted(prior_wheels.items()):
  assert Path(name).name==name and name.endswith('.whl')
  wheel_raw,wheel_st=read(PRIOR/'wheelhouse'/name)
  assert pin(wheel_raw)=={key:expected[key] for key in ('bytes','sha256')}
  assert wheel_st==expected['physical']
  prior_wheel_physical[name]=wheel_st
  write(ROOT/'wheelhouse'/name,wheel_raw)
 report['prior_fixed_wheel_source']={'report':pin(prior_raw),'path':str(PRIOR/'wheelhouse'),'files':prior_wheels}
 assert read(PRIOR/'preparation-v1/REPORT.json',65536)==(prior_raw,prior_physical)
 wheels={}
 for path in sorted((ROOT/'wheelhouse').iterdir()):
  assert path.name.endswith('.whl') and path.is_file() and not path.is_symlink()
  raw,identity=read(path)
  wheels[path.name]={**pin(raw),'physical':identity}
 assert wheels
 write(OUT/'WHEELS-BEFORE.json',json.dumps(wheels,indent=2,sort_keys=True).encode()+b'\n')
 report['wheelhouse']=wheels;save()
 run('install-fixed-wheels-offline',[vpy,'-I','-B','-m','pip','--isolated','install','--no-index','--find-links',ROOT/'wheelhouse','--no-compile','--report',OUT/'pip-installed-report.json',*REQUIREMENTS],180)
 check="""import importlib.metadata as m,json,sys,os
import z3,jsonschema,setuptools,wheel
print(json.dumps({'version':sys.version,'prefix':sys.prefix,'base_prefix':sys.base_prefix,'executable':sys.executable,'distributions':{n:m.version(n) for n in ['pip','z3-solver','jsonschema','setuptools','wheel']},'z3_native_version':z3.get_version_string(),'loaded_modules':{n:globals()[n].__file__ for n in ['z3','jsonschema','setuptools','wheel']}},sort_keys=True))
"""
 raw=run('private-versions-and-imports',[vpy,'-I','-B','-c',check],30)
 versions=json.loads(raw);assert versions['version'].split()[0]=='3.12.14' and versions['prefix']==str(ROOT/'venv')
 assert {n:versions['distributions'][n] for n in ['z3-solver','jsonschema','setuptools','wheel']}=={'z3-solver':'4.15.4.0','jsonschema':'4.26.0','setuptools':'78.1.1','wheel':'0.46.3'}
 report['actual_private_environment']=versions
 for name,value in wheels.items():
  wheel_raw,wheel_physical=read(ROOT/'wheelhouse'/name)
  assert {**pin(wheel_raw),'physical':wheel_physical}==value
 assert sorted(path.name for path in (ROOT/'wheelhouse').iterdir())==sorted(wheels)
 # Checkout a new independent source tree; normalize mode through the original
 # ordinary Git checkout under umask 022, never by modifying the old caches.
 oldmask=os.umask(0o022)
 try:
  run('clone-runtime-cache',['/usr/bin/git','clone','--no-hardlinks','--no-checkout',RUNTIME_CACHE,ROOT/'runtime'],240)
  run('fetch-exact-runtime',['/usr/bin/git','--no-replace-objects','-C',ROOT/'runtime','fetch','--no-tags','https://github.com/TrillionniumFoundation/hepta-runtime.git',RHEAD],240)
  run('checkout-exact-runtime',['/usr/bin/git','--no-replace-objects','-C',ROOT/'runtime','checkout','--detach',RHEAD],120)
  run('clone-hepta-cache',['/usr/bin/git','clone','--no-hardlinks','--no-checkout',HEPTA_CACHE,ROOT/'hepta'],240)
  run('fetch-exact-hepta',['/usr/bin/git','--no-replace-objects','-C',ROOT/'hepta','fetch','--no-tags','https://github.com/TrillionniumFoundation/Hepta.git',HHEAD],240)
  run('checkout-exact-hepta',['/usr/bin/git','--no-replace-objects','-C',ROOT/'hepta','checkout','--detach',HHEAD],120)
 finally:os.umask(oldmask)
 assert git_metadata(ROOT/'runtime')=={'commit':RHEAD,'tree':RTREE}
 assert git_metadata(ROOT/'hepta')=={'commit':HHEAD,'tree':HTREE}
 assert git_metadata(RUNTIME_CACHE)==runtime_cache_before and git_metadata(HEPTA_CACHE)==hepta_cache_before
 assert read(PY,64<<20)==(py_raw,py_st) and read(vpy,64<<20)==(vraw,vst)
 assert read(Path(__file__))==(source_raw,source_st)
 for path in (ROOT/'runtime',ROOT/'hepta'):
  status_result=subprocess.run(['/usr/bin/git','--no-replace-objects','-C',str(path),'status','--porcelain=v1','--untracked-files=all'],env=env,capture_output=True,timeout=30)
  assert status_result.returncode==0 and status_result.stdout==b'' and status_result.stderr==b''
 report['new_checkout_identities']={'runtime':{'path':str(ROOT/'runtime'),**git_metadata(ROOT/'runtime')},'hepta':{'path':str(ROOT/'hepta'),**git_metadata(ROOT/'hepta')}}
 report['private_interpreter']={'path':str(vpy),**pin(vraw),'physical':vst}
 for name,expected in sorted(prior_wheels.items()):
  wheel_raw,wheel_st=read(PRIOR/'wheelhouse'/name)
  assert pin(wheel_raw)=={key:expected[key] for key in ('bytes','sha256')} and wheel_st==prior_wheel_physical[name]
 assert sorted(path.name for path in (PRIOR/'wheelhouse').iterdir())==sorted(prior_wheels)
 assert read(PRIOR/'preparation-v1/REPORT.json',65536)==(prior_raw,prior_physical)
 report['private_release_expected']={'source_commit':RHEAD,'source_tree':RTREE,'artifact_pending':True,'old_release_relabelled':False}
 write(OUT/'PENDING-COMMON-INPUTS.json',json.dumps({'runtime_source':RHEAD,'hepta_source':HHEAD,'ready':False,'unfulfilled':['complete_source_inventory','complete_dependency_inventory','fresh_release_input'],'original_step_seconds':19800,'original_job_seconds':21600},indent=2,sort_keys=True).encode()+b'\n')
 report['passed']=True
except BaseException:report['error']=traceback.format_exc()
finally:
 report['elapsed_ns']=time.monotonic_ns()-started;save()
 print(json.dumps({'preparation_passed':report['passed'],'report':pin((OUT/'REPORT.json').read_bytes()),'common_started':False,'elapsed_ns':report['elapsed_ns']},sort_keys=True),flush=True)
if not report['passed']:raise SystemExit(1)
