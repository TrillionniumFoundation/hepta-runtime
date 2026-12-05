from pathlib import Path
import json,hashlib,tarfile,io,shutil,subprocess,os,time,traceback,sys
TASK=Path('/home/qian-qi/work/wsp-fit53-reference-owner-20261204-v1')
OLD=Path('/home/qian-qi/work/wsp-reset-roundtrip-20261204-v1/source')
started=time.monotonic();report={'schema':'hepta.fit53-reference-owner-stage.v3','status':'RUNNING','base_commit':'1eaaf500e4cbe026ad17dbe411c2ae59ba6ed414','model_calls':0,'live_service_modified':False}
def sha(b):return hashlib.sha256(b).hexdigest()
def save(n,v):(TASK/n).write_text(json.dumps(v,indent=2,allow_nan=False)+'\n')
def extract(raw,root):
 with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as t:
  members=t.getmembers();assert len(members)<=1000 and sum(m.size for m in members)<32*1024**2
  for m in members:
   p=Path(m.name);assert not p.is_absolute() and '..' not in p.parts and (m.isfile() or m.isdir())
   out=root/p
   if m.isdir():out.mkdir(parents=True,exist_ok=True);continue
   out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(t.extractfile(m).read())
   os.chmod(out,0o644)
try:
 os.umask(0o022)
 base=b''.join(Path(str(TASK)+'.base.part'+str(i)).read_bytes() for i in range(11))
 assert len(base)==2347623 and sha(base)=='3dc53aba9434e76e6be17fb58de1b8005d4ef1e6f03b351f976b34e1f287513c'
 patch=Path(str(TASK)+'.patch-v2.tar.gz').read_bytes()
 assert len(patch)==246337 and sha(patch)=='07e62d11b625b50981a8bad0d927ef455cdc44224a7f8f786678619c5af953fb'
 assert json.loads((TASK/'STAGE_V2.json').read_text())['status']=='FAIL'
 source=TASK/'source'
 report['prior_stage_receipt_sha256']=sha((TASK/'STAGE_V2.json').read_bytes())
 expected=json.loads((source/'PATCH_INPUTS_V2.json').read_text())
 for n,m in expected['files'].items():
  b=(source/n).read_bytes();assert len(b)==m['bytes'] and sha(b)==m['sha256'],n
 fixtures=json.loads((source/'qualification/fit53-reference-owner-20261204/BASE_COMPILE_FIXTURE_GIT_BLOBS.json').read_text())
 failures=[]
 for n,gitsha in fixtures.items():
  p=source/n
  if not p.exists():
   q=OLD/n
   if not q.is_file() or q.is_symlink():failures.append({'path':n,'reason':'missing previous qualified fixture'});continue
   p.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(q,p)
  b=p.read_bytes();actual=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
  if actual!=gitsha:failures.append({'path':n,'expected_git_blob':gitsha,'actual_git_blob':actual})
 report['fixture_failures']=failures;assert not failures,failures
 report['fixed_fixture_git_blobs_verified']=len(fixtures)
 env=dict(os.environ,CARGO_BUILD_JOBS='1',CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_PROFILE_TEST_DEBUG='0',CARGO_TARGET_DIR=str(TASK/'target'),TMPDIR=str(TASK/'tmp'))
 env['PATH']='/home/qian-qi/work/wsp-darwin-linux-20261204-v1/tooling/bin:/home/qian-qi/.cargo/bin:/usr/local/bin:/usr/bin:/bin'
 t=time.monotonic();p=subprocess.run(['/home/qian-qi/.cargo/bin/cargo','+1.95.0','fmt','--all'],cwd=source,env=env,capture_output=True,timeout=60)
 (TASK/'fmt-v3.stdout').write_bytes(p.stdout);(TASK/'fmt-v3.stderr').write_bytes(p.stderr);report['fmt_exit_code']=p.returncode;report['fmt_seconds']=time.monotonic()-t;assert p.returncode==0,p.stderr.decode()
 inventory={str(p.relative_to(source)):{'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())} for p in sorted(source.rglob('*')) if p.is_file()}
 save('SOURCE_MANIFEST_V1.json',inventory)
 with tarfile.open(TASK/'formatted-patch-v3.tar.gz','w:gz') as t:
  for n in expected['files']:t.add(source/n,arcname=n,recursive=False)
 report.update({'status':'PASS','source_files':len(inventory),'source_manifest_sha256':sha((TASK/'SOURCE_MANIFEST_V1.json').read_bytes()),'formatted_archive':{'bytes':(TASK/'formatted-patch-v3.tar.gz').stat().st_size,'sha256':sha((TASK/'formatted-patch-v3.tar.gz').read_bytes())},'target_cache_reused':False})
except BaseException as e:report.update({'status':'FAIL','error':repr(e),'traceback':traceback.format_exc()})
finally:
 report['wall_seconds']=time.monotonic()-started
 if TASK.exists():save('STAGE_V3.json',report)
 print(json.dumps(report,sort_keys=True))
sys.exit(0 if report['status']=='PASS' else 1)
