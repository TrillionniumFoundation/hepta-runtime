"""Exclusive bounded launcher. Source/protocol are frozen stdin, not model data."""
import base64,datetime,hashlib,json,os,resource,signal,subprocess,sys,time,traceback
from pathlib import Path
START=time.monotonic();child=None;owned=False;root=None
sha=lambda b:hashlib.sha256(b).hexdigest()
receipt={'schema':'hepta.bp4.pistar.native-support-supervisor.v1','passed':False,'verification_attempts':1,
         'started_utc':datetime.datetime.now(datetime.timezone.utc).isoformat()}
def put(path,raw):
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
try:
    payload=json.loads(sys.stdin.read(1048577));worker=base64.b64decode(payload['worker_base64'],validate=True)
    protocol=base64.b64decode(payload['protocol_base64'],validate=True)
    if sha(worker)!=payload['worker_sha256'] or sha(protocol)!=payload['protocol_sha256']:raise ValueError('payload SHA')
    p=json.loads(protocol)
    if p['worker_sha256']!=sha(worker) or p['execution_root']!='/tmp/wsp601614-bp4-pistar-native-closure-20261218-v1':raise ValueError('frozen identity')
    root=Path(p['execution_root']);root.mkdir(mode=0o700,exist_ok=False);owned=True
    put(root/'run_native_closure.py',worker);put(root/'PROTOCOL_FROZEN.json',protocol)
    cpus=sorted(os.sched_getaffinity(0))
    if not cpus:raise ValueError('no admitted CPU')
    cpu=cpus[0]
    bootstrap="""import os,resource,runpy,sys
cpu=int(sys.argv[1]);worker=sys.argv[2];protocol=sys.argv[3];digest=sys.argv[4];output=sys.argv[5]
os.sched_setaffinity(0,{cpu})
resource.setrlimit(resource.RLIMIT_CPU,(60,60))
resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
resource.setrlimit(resource.RLIMIT_FSIZE,(16777216,16777216))
sys.argv=[worker,protocol,digest,output]
runpy.run_path(worker,run_name='__main__')
"""
    command=[sys.executable,'-I','-S','-c',bootstrap,str(cpu),str(root/'run_native_closure.py'),str(root/'PROTOCOL_FROZEN.json'),sha(protocol),str(root/'output')]
    receipt.update(worker_sha256=sha(worker),protocol_sha256=sha(protocol),cpu=cpu,wall_limit_seconds=90,
                   cpu_limit_seconds=60,address_space_bytes=536870912,output_file_limit_bytes=16777216,
                   source_kernel_sha256=p['kernel_sha256'],output_root=str(root/'output'),command=command)
    put(root/'LAUNCH_BINDING.json',(json.dumps(receipt,sort_keys=True,indent=2)+'\n').encode())
    with (root/'stdout.bin').open('xb') as out,(root/'stderr.bin').open('xb') as err:
        if time.monotonic()-START>=90:raise TimeoutError('preparation wall budget')
        child=subprocess.Popen(command,stdout=out,stderr=err,cwd=root,start_new_session=True)
        try:receipt['exit_code']=child.wait(timeout=max(.001,90-(time.monotonic()-START)));receipt['timed_out']=False
        except subprocess.TimeoutExpired:
            os.killpg(child.pid,signal.SIGKILL);child.wait();receipt['exit_code']=child.returncode;receipt['timed_out']=True
    out=(root/'stdout.bin').read_bytes();err=(root/'stderr.bin').read_bytes()
    if len(out)>131072 or len(err)>131072:raise ValueError('receipt stream extent')
    receipt.update(stdout_bytes=len(out),stdout_sha256=sha(out),stderr_bytes=len(err),stderr_sha256=sha(err),stderr_utf8=err.decode('utf8'))
    rp=root/'output/RESULT.json'
    if rp.exists():
        raw=rp.read_bytes();result=json.loads(raw);receipt.update(result_sha256=sha(raw),result=result)
        receipt['passed']=(receipt['exit_code']==0 and not receipt['timed_out'] and result['passed']
            and result['native_calls']==result['native_calls_returned']==322
            and result['actor_calls']==result['solver_calls']==result['value_dp_calls']==result['compiler_calls']==result['model_weight_writes']==0
            and result['cpu_affinity']==[cpu] and result['rlimit_cpu']==[60,60]
            and result['rlimit_as']==[536870912,536870912] and result['rlimit_fsize']==[16777216,16777216]
            and result['isolated']==result['no_site']==1)
except BaseException as error:
    if child is not None and child.poll() is None:os.killpg(child.pid,signal.SIGKILL);child.wait()
    receipt.update(error=repr(error),traceback=traceback.format_exc())
receipt.update(wall_seconds=time.monotonic()-START,completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
raw=(json.dumps(receipt,sort_keys=True,indent=2)+'\n').encode()
if owned:put(root/'SUPERVISOR_RESULT.json',raw)
print(raw.decode(),flush=True)
raise SystemExit(0 if receipt['passed'] else 1)
