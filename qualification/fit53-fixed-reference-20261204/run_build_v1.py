import os, pathlib, json, hashlib, tarfile, io, subprocess, time, resource, sys, traceback
TASK=pathlib.Path('/home/qian-qi/work/wsp-fit53-fixed-reference-20261204-v1')
parts=[pathlib.Path(str(TASK)+'.part'+str(i)) for i in range(6)]
expected='302934b3ab5a0561f8ded81d0a561a84c7badc5b4b431d6588bab59f99051fc7'
started=time.monotonic(); deadline=started+600
def sha(b):return hashlib.sha256(b).hexdigest()
def save(name,obj): (TASK/name).write_text(json.dumps(obj,indent=2,allow_nan=False)+'\n')
receipt={'schema':'hepta.fit53-reference-core-build.v1','status':'RUNNING','commands':[],'new_scientific_candidates':0,'gpu_used':False,'compiled_full_runtime':False}
try:
 raw=b''.join(p.read_bytes() for p in parts)
 assert len(raw)==1206785 and sha(raw)==expected
 TASK.mkdir(mode=0o700)
 (TASK/'tmp').mkdir(mode=0o700)
 with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as archive:
  members=archive.getmembers()
  assert len(members)==43 and sum(m.size for m in members)<8*1024*1024
  for m in members:
   p=pathlib.PurePosixPath(m.name);assert m.isfile() and not p.is_absolute() and '..' not in p.parts
   dest=TASK/p;dest.parent.mkdir(parents=True,exist_ok=True);data=archive.extractfile(m).read()
   assert len(data)==m.size;dest.write_bytes(data);os.chmod(dest,0o600)
 manifest=json.loads((TASK/'STAGE_INPUTS_V1.json').read_text())
 for f in manifest['files']:
  data=(TASK/f['path']).read_bytes();assert len(data)==f['bytes'] and sha(data)==f['sha256']
 mem={line.split(':',1)[0]:int(line.split()[1])*1024 for line in pathlib.Path('/proc/meminfo').read_text().splitlines() if len(line.split())>=2 and line.split()[1].isdigit()}
 receipt['mem_available_before']=mem['MemAvailable'];assert mem['MemAvailable']>=3*1024**3
 receipt['hostname']=os.uname().nodename
 receipt['archive_sha256']=sha(raw)
 reader=TASK/'qualification/fit53-fixed-reference-20261204/reader'
 env=dict(os.environ);env.update({'TMPDIR':str(TASK/'tmp'),'CARGO_BUILD_JOBS':'1','CARGO_TARGET_DIR':str(TASK/'target'),'PATH':'/home/qian-qi/work/wsp-darwin-linux-20261204-v1/tooling/bin:/home/qian-qi/.cargo/bin:/usr/local/bin:/usr/bin:/bin'})
 os.umask(0o022)
 def run(label,cmd):
  t=time.monotonic(); before=resource.getrusage(resource.RUSAGE_CHILDREN)
  with (TASK/(label+'.stdout')).open('wb') as out,(TASK/(label+'.stderr')).open('wb') as err:
   p=subprocess.run(cmd,cwd=reader,env=env,stdout=out,stderr=err,timeout=max(1,deadline-time.monotonic()))
  after=resource.getrusage(resource.RUSAGE_CHILDREN)
  row={'label':label,'command':cmd,'exit_code':p.returncode,'wall_seconds':time.monotonic()-t,'children_cpu_seconds':after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,'stdout_sha256':sha((TASK/(label+'.stdout')).read_bytes()),'stderr_sha256':sha((TASK/(label+'.stderr')).read_bytes())}
  receipt['commands'].append(row);save('BUILD_V1.json',receipt)
  assert p.returncode==0,(label,p.returncode)
  return row
 cargo='/home/qian-qi/.cargo/bin/cargo'
 run('fmt',[cargo,'+1.95.0','fmt','--all'])
 sources=[]
 for f in manifest['files']:
  if f['path'].startswith('src/') or f['path'].startswith('qualification/fit53-fixed-reference-20261204/reader/'):
   data=(TASK/f['path']).read_bytes();sources.append({'path':f['path'],'bytes':len(data),'sha256':sha(data)})
 save('COMPILED_SOURCE_MANIFEST_V1.json',{'base_commit':manifest['base_commit'],'files':sources})
 receipt['compiled_source_manifest_sha256']=sha((TASK/'COMPILED_SOURCE_MANIFEST_V1.json').read_bytes())
 run('nextest',[cargo,'+1.95.0','nextest','run','--locked','--offline','--all-targets','--test-threads','1','--retries','0','--no-fail-fast','--success-output','immediate'])
 run('clippy',[cargo,'+1.95.0','clippy','--locked','--offline','--all-targets','--','-D','warnings'])
 run('release',[cargo,'+1.95.0','build','--locked','--offline','--release'])
 binary=TASK/'target/release/fit53-fixed-reference-native-reader'
 receipt['binary']={'path':str(binary),'bytes':binary.stat().st_size,'sha256':sha(binary.read_bytes())}
 for f in sources: assert sha((TASK/f['path']).read_bytes())==f['sha256']
 receipt['source_unchanged_during_build']=True
 receipt['status']='PASS'
except BaseException as e:
 receipt['status']='FAIL';receipt['error']=repr(e);receipt['traceback']=traceback.format_exc()
finally:
 receipt['wall_seconds']=time.monotonic()-started
 receipt['self_cpu_seconds']=time.process_time()
 receipt['children_rusage']={'user':resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime,'system':resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,'maxrss_kib':resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}
 if TASK.exists():save('BUILD_V1.json',receipt)
 print(json.dumps(receipt,sort_keys=True,allow_nan=False))
sys.exit(0 if receipt['status']=='PASS' else 1)
