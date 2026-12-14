import datetime,hashlib,json,os,signal,subprocess,sys,time
from pathlib import Path
base=Path('/tmp/wsp31_label_retention_5177/upstream/label_retention_v1')
seal='d3703b762a6e23421931e434a3d7a49a042bb016cb8dc24aa4df7a7d030be6ff'
assert hashlib.sha256((base/'QUALIFICATION_SOURCE_SEALED.json').read_bytes()).hexdigest()==seal
assert not (base/'evidence').exists()
env=dict(os.environ)
for key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS'):env[key]='1'
env['PYTHONDONTWRITEBYTECODE']='1'
cpu=min(os.sched_getaffinity(0))
def save(p,data):
 body=(json.dumps(data,indent=2,sort_keys=True)+'\n').encode()
 with p.open('xb') as f:f.write(body)
 return dict(name=p.name,bytes=len(body),sha256=hashlib.sha256(body).hexdigest())
start=time.monotonic()
attempt=dict(schema='wsp31-label-qualification-attempt-v1',source_seal_sha256=seal,
 utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),maximum_highs_run_calls=4,
 planned_lp_calls=2,planned_qp_calls=2,planned_checks=13,actual_model_oracle_calls=0,
 source_of_authorization='Original root assignment explicitly authorizes finite tiny qualification with predeclared budget',
 cpu_affinity=[cpu],outer_hard_seconds=180,inner_seconds=150,one_attempt=True)
save(base/'QUALIFICATION_ATTEMPT.json',attempt)
args=[sys.executable,'-B',str(base/'qualify_label.py'),'--seal-sha256',seal,'--output',str(base/'evidence')]
def bind_cpu():os.sched_setaffinity(0,{cpu})
with (base/'qualification.stdout.log').open('xb') as out,(base/'qualification.stderr.log').open('xb') as err:
 p=subprocess.Popen(args,env=env,stdout=out,stderr=err,start_new_session=True,preexec_fn=bind_cpu)
 timed_out=False
 try:rc=p.wait(timeout=180)
 except subprocess.TimeoutExpired:
  timed_out=True;os.killpg(p.pid,signal.SIGTERM)
  try:rc=p.wait(timeout=3)
  except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);rc=p.wait()
result=dict(schema='wsp31-label-qualification-execution-v1',returncode=rc,timeout=timed_out,
 wall_seconds=time.monotonic()-start,child_pid=p.pid,source_seal_sha256=seal,
 python_executable_sha256=hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest(),
 stdout_sha256=hashlib.sha256((base/'qualification.stdout.log').read_bytes()).hexdigest(),
 stderr_sha256=hashlib.sha256((base/'qualification.stderr.log').read_bytes()).hexdigest(),
 actual_model_oracle_calls=0,actual_checkpoint_loads=0)
identity=save(base/'QUALIFICATION_EXECUTION.json',result)
q=base/'evidence/QUALIFICATION.json'
if q.is_file():
 raw=q.read_bytes();obj=json.loads(raw)
 result['qualification']=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  passed=obj['passed'],checks=len(obj['checks']),actual_highs_run_calls=obj['actual_highs_run_calls'],
  failure=obj['failure'])
print(json.dumps(dict(execution=result,execution_file=identity,stdout=(base/'qualification.stdout.log').read_text(),stderr=(base/'qualification.stderr.log').read_text())))
