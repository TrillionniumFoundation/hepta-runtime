"""Verify exact staged source and run bounded isolated offline test processes."""
import base64,gzip,hashlib,json,os,re,subprocess,sys,time
from pathlib import Path
payload=json.load(sys.stdin)
archive=base64.b64decode(payload["archive_base64"],validate=True)
digest=hashlib.sha256(archive).hexdigest()
assert digest==payload["archive_sha256"]
raw=gzip.decompress(archive)
assert len(raw)<=4*1024*1024
bundle=json.loads(raw)
root=Path('/home/qian-qi/HeptaRuntimeTasks')/('pft-r7-release-qualification-'+digest[:12]+'-v1')
root.mkdir(mode=0o700,parents=True,exist_ok=True)
if root.is_symlink():raise RuntimeError("Unsafe task root")
os.chmod(root,0o700)
for name,row in bundle["files"].items():
 rel=Path(name)
 if rel.is_absolute() or '..' in rel.parts:raise RuntimeError('Invalid packaged path')
 data=row["content"].encode()
 if hashlib.sha256(data).hexdigest()!=row["sha256"]:raise RuntimeError('File hash mismatch')
 destination=root/rel;destination.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 if destination.is_symlink():raise RuntimeError('Symlink refused')
 try:
  with destination.open('xb') as f:f.write(data)
 except FileExistsError:
  if destination.read_bytes()!=data:raise RuntimeError('Existing frozen bytes differ')
 os.chmod(destination,0o600)
temp=root/'tmp';temp.mkdir(mode=0o700,exist_ok=True)
environment=os.environ.copy();environment['TMPDIR']=str(temp);environment['PYTHONDONTWRITEBYTECODE']='1'
runner=root/'offline_test_runner.py'
groups=[
 ('current_control','baseline_colab',['discover','-s','.','-p','test_*.py','-v']),
 ('candidate_control','candidate_colab',['discover','-s','.','-p','test_*.py','-v']),
 ('candidate_actual_router_contracts','router',['test_resource_profiles','test_work_file_budget','-v']),
 ('candidate_actual_entrypoint_and_schema2','.', ['discover','-s','tests','-p','test_*.py','-v'])]
report={'schema':'pft.r7.actual-release-offline-qualification.v1','source_commit':'d5be552929fbb9ddda63ab69c304a4c6596992f8',
 'source_archive_sha256':digest,'root':str(root),'host':'desktop','python':sys.version,
 'installed_release_changed':False,'cloud_allocations':False,'started_unix':time.time(),'groups':[]}
for name,relative,args in groups:
 started=time.perf_counter()
 try:
  result=subprocess.run([sys.executable,'-B',str(runner),*args],cwd=root/relative,env=environment,
      capture_output=True,text=True,timeout=240)
  stdout,stderr,exit_code=result.stdout,result.stderr,result.returncode
 except subprocess.TimeoutExpired as exc:
  stdout=exc.stdout.decode(errors='replace') if isinstance(exc.stdout,bytes) else (exc.stdout or '')
  stderr=exc.stderr.decode(errors='replace') if isinstance(exc.stderr,bytes) else (exc.stderr or '')
  exit_code=124
 match=re.search(r'Ran (\d+) tests? in ',stderr)
 row={'name':name,'exit_code':exit_code,'elapsed_seconds':time.perf_counter()-started,
      'tests':int(match.group(1)) if match else None,'stdout':stdout,'stderr':stderr,
      'stdout_sha256':hashlib.sha256(stdout.encode()).hexdigest(),'stderr_sha256':hashlib.sha256(stderr.encode()).hexdigest()}
 report['groups'].append(row)
 (root/'qualification.partial.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({k:v for k,v in row.items() if k not in ('stdout','stderr')}),flush=True)
report['completed_unix']=time.time();report['all_passed']=all(g['exit_code']==0 for g in report['groups'])
data=(json.dumps(report,indent=2)+'\n').encode();(root/'qualification.json').write_bytes(data)
with gzip.GzipFile(filename=str(root/'qualification.json.gz'),mode='wb',mtime=0) as f:f.write(data)
print(json.dumps({'status':'complete','all_passed':report['all_passed'],'root':str(root),'validation_bytes':len(data),
 'validation_sha256':hashlib.sha256(data).hexdigest(),'gzip_sha256':hashlib.sha256((root/'qualification.json.gz').read_bytes()).hexdigest()}),flush=True)
sys.exit(0 if report['all_passed'] else 1)
