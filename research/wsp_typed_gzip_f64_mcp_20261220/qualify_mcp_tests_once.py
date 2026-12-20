"""One frozen test-only qualification; reuses R3 main binary; no main build or model."""
from pathlib import Path
import hashlib,json,os,re,resource,signal,subprocess,sys,time,traceback

def sha(b):return hashlib.sha256(b).hexdigest()
def put(p,v):
 b=(json.dumps(v,sort_keys=True,indent=2)+'\n').encode()
 with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def check(v):
 p=Path(v['path']);b=p.read_bytes();assert len(b)==v['bytes'] and sha(b)==v['sha256'],str(p)
def source_check(p):
 for row in p['source_files']:
  b=(Path(p['source_root'])/row['path']).read_bytes();assert len(b)==row['bytes'] and sha(b)==row['sha256'],row['path']
def main():
 protocol_path,expected=sys.argv[1:];raw=Path(protocol_path).read_bytes();assert sha(raw)==expected;p=json.loads(raw)
 assert len(p['commands'])==1 and p['commands'][0]['label']=='02_targeted_tests' and p['commands'][0]['wall_seconds']==360
 assert 'test' in p['commands'][0]['argv'] and 'build' not in p['commands'][0]['argv']
 out=Path(p['output_root']);out.mkdir(mode=0o700,exist_ok=False)
 put(out/'RUN_STARTED.json',{'protocol_sha256':expected,'pid':os.getpid(),'unix_time':time.time(),'one_test_only':True,'Cargo_build_commands':0,'production_binary_origin':'R3 build'})
 start=time.monotonic();before=resource.getrusage(resource.RUSAGE_CHILDREN);steps=[];result={'schema':'hepta.gzip-f64-mcp.test-only-with-retained-R3-binary.v1','passed':False,'steps':steps,'protocol_sha256':expected,'Cargo_build_commands':0,'production_binary_reused_from_R3':True,'native_calls':0,'Actor_calls':0,'head_calls':0,'DP_calls':0,'optimizer_calls':0}
 try:
  os.sched_setaffinity(0,set(p['CPU_affinity']));assert os.sched_getaffinity(0)==set(p['CPU_affinity'])
  for v in p['pins']:check(v)
  source_check(p)
  env=os.environ.copy();env.update(p['environment']);env.pop('RUSTFLAGS',None);env.pop('CARGO_ENCODED_RUSTFLAGS',None)
  for step in p['commands']:
   label=step['label'];row={'label':label,'argv':step['argv'],'attempted':True,'started':False,'completed':False}
   steps.append(row);put(out/(label+'.attempted.json'),row)
   cpu=resource.getrusage(resource.RUSAGE_CHILDREN);began=time.monotonic();proc=None
   with (out/(label+'.stdout')).open('xb') as stdout,(out/(label+'.stderr')).open('xb') as stderr:
    try:
     proc=subprocess.Popen(step['argv'],cwd=p['source_root'],env=env,stdout=stdout,stderr=stderr,start_new_session=True)
     row.update(started=True,pid=proc.pid);put(out/(label+'.started.json'),row)
     proc.wait(timeout=min(step['wall_seconds'],max(1,p['driver_wall_seconds']-(time.monotonic()-start))))
    except BaseException as e:
     row['error']=repr(e);row['timed_out']=isinstance(e,subprocess.TimeoutExpired)
     if proc is not None and proc.poll() is None:os.killpg(proc.pid,signal.SIGKILL);proc.wait(timeout=10)
    finally:
     if proc is not None:row.update(completed=proc.returncode is not None,exit_code=proc.returncode)
   after=resource.getrusage(resource.RUSAGE_CHILDREN)
   row.update(wall_seconds=time.monotonic()-began,CPU_seconds=after.ru_utime+after.ru_stime-cpu.ru_utime-cpu.ru_stime)
   for stream in ['stdout','stderr']:
    b=(out/(label+'.'+stream)).read_bytes();row[stream]={'bytes':len(b),'sha256':sha(b)}
   put(out/(label+'.receipt.json'),row)
   assert row.get('exit_code')==0 and not row.get('error'),row
   assert time.monotonic()-start<p['driver_wall_seconds']
  test_stdout=(out/'02_targeted_tests.stdout').read_text();names=re.findall(r'^test (\S+) \.\.\. ok$',test_stdout,re.M)
  assert sorted(names)==sorted(p['expected_test_names']),names
  assert '7 passed; 0 failed' in test_stdout
  source_check(p)
  src=Path(p['built_binary']);b=src.read_bytes();assert 0<len(b)<=p['binary_byte_cap']
  target=Path(p['installed_binary']);target.parent.mkdir(parents=True,exist_ok=True)
  with target.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
  os.chmod(target,0o500);assert target.read_bytes()==b
  result.update(passed=True,tests_passed=len(names),tests_failed=0,test_names=names,source_unchanged_after_terminal=True,server_binary={'path':str(target),'bytes':len(b),'sha256':sha(b)})
 except BaseException as e:
  result.update(error=repr(e),traceback=traceback.format_exc())
 finally:
  child=resource.getrusage(resource.RUSAGE_CHILDREN);own=resource.getrusage(resource.RUSAGE_SELF)
  result.update(wall_seconds=time.monotonic()-start,reaped_children_CPU_seconds=child.ru_utime+child.ru_stime-before.ru_utime-before.ru_stime,own_CPU_seconds=own.ru_utime+own.ru_stime,maximum_child_RSS_KiB=child.ru_maxrss,completed_unix=time.time(),build_cache_reused=p['build_cache_reused'],full_CI_claimed=False)
  put(out/'TEST_RESULT.json',result);print(json.dumps({'passed':result['passed'],'steps_completed':sum(x['completed'] for x in steps),'wall_seconds':result['wall_seconds'],'native_calls':0}))
 return 0 if result['passed'] else 2
if __name__=='__main__':sys.exit(main())
