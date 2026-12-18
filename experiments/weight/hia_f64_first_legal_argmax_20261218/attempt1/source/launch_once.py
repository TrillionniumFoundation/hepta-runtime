"""Single-use bounded source deployment and native qualification supervisor.

The input contains source text and protocol bytes, never checkpoint tensors.
No preexec_fn: isolated child bootstrap installs limits before the worker.
"""
import base64,datetime,hashlib,json,os,signal,subprocess,sys,time,traceback
from pathlib import Path

START=time.monotonic();child=None;owned=False;root=None
sha=lambda raw:hashlib.sha256(raw).hexdigest()
receipt={'schema':'hepta.hia.f64-first-legal-argmax.phase1-supervisor.v1','passed':False,'qualification_attempts':1,
         'started_utc':datetime.datetime.now(datetime.timezone.utc).isoformat()}
def need(ok,label):
    if not ok:raise ValueError(label)
def put(path,raw):
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
try:
    envelope=sys.stdin.buffer.read(1048577);need(len(envelope)<=1048576,'source envelope cap')
    payload=json.loads(envelope)
    protocol=base64.b64decode(payload['protocol_base64'],validate=True)
    need(len(protocol)<=65536 and sha(protocol)==payload['protocol_sha256'],'protocol binding')
    p=json.loads(protocol)
    need(p['execution_root']=='/tmp/wsp601614-hia-f64-argmax-local-phase1-20261218-v1','single frozen execution root')
    source_pins={x['path']:x for x in p['source_files']}
    need(len(source_pins)==len(p['source_files'])<=16,'unique bounded source inventory')
    received={};total=0
    for row in payload['files']:
        name=row['path'];need(Path(name).name==name and name not in ('','.','..','PROTOCOL_FROZEN.json'),'source basename')
        need(name in source_pins and name not in received,'exact unique source inventory')
        raw=base64.b64decode(row['base64'],validate=True);pin=source_pins[name]
        need(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'source SHA '+name)
        total+=len(raw);need(total<=524288,'source bytes cap');received[name]=raw
    need(set(received)==set(source_pins),'complete source envelope')
    root=Path(p['execution_root']);root.mkdir(mode=0o700,exist_ok=False);owned=True
    for name,raw in received.items():put(root/name,raw)
    put(root/'PROTOCOL_FROZEN.json',protocol)
    cpus=sorted(os.sched_getaffinity(0));need(bool(cpus),'admitted CPU');cpu=p['cpu_affinity_id'];need(cpu in cpus,'fixed CPU admitted')
    bootstrap="""import ctypes,os,resource,runpy,signal,sys
parent=int(sys.argv[1]);cpu=int(sys.argv[2]);worker=sys.argv[3];protocol=sys.argv[4];digest=sys.argv[5];output=sys.argv[6]
if os.getppid()!=parent:raise SystemExit('parent already absent')
libc=ctypes.CDLL(None,use_errno=True)
if libc.prctl(1,signal.SIGKILL,0,0,0)!=0:raise OSError(ctypes.get_errno(),'PR_SET_PDEATHSIG')
if os.getppid()!=parent:raise SystemExit('parent changed during guard')
os.sched_setaffinity(0,{cpu})
resource.setrlimit(resource.RLIMIT_CPU,(60,60))
resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
resource.setrlimit(resource.RLIMIT_FSIZE,(16777216,16777216))
sys.argv=[worker,protocol,digest,output]
runpy.run_path(worker,run_name='__main__')
"""
    command=[sys.executable,'-I','-S','-c',bootstrap,str(os.getpid()),str(cpu),str(root/'argmax_worker.py'),
             str(root/'PROTOCOL_FROZEN.json'),sha(protocol),str(root/'output')]
    receipt.update(protocol_sha256=sha(protocol),source_bytes=total,source_envelope_sha256=sha(envelope),
        cpu=cpu,wall_limit_seconds=90,cpu_soft_hard_seconds=[60,60],address_space_bytes=536870912,
        output_file_limit_bytes=16777216,output_root=str(root/'output'),command=command,
        source_files=p['source_files'],compiler_source_closure_sha256=p['compiler_source_closure_sha256'])
    put(root/'LAUNCH_BINDING.json',(json.dumps(receipt,sort_keys=True,indent=2)+'\n').encode())
    with (root/'stdout.bin').open('xb') as out,(root/'stderr.bin').open('xb') as err:
        need(time.monotonic()-START<90,'preparation wall cap')
        child=subprocess.Popen(command,stdout=out,stderr=err,cwd=root,start_new_session=True)
        put(root/'WORKER_GROUP.json',(json.dumps({'pid':child.pid,'pgid':child.pid,'supervisor_pid':os.getpid(),
            'protocol_sha256':sha(protocol)},sort_keys=True)+'\n').encode())
        try:
            receipt['exit_code']=child.wait(timeout=max(.001,90-(time.monotonic()-START)));receipt['timed_out']=False
        except subprocess.TimeoutExpired:
            os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=2)
            receipt['exit_code']=child.returncode;receipt['timed_out']=True
    out=(root/'stdout.bin').read_bytes();err=(root/'stderr.bin').read_bytes()
    need(len(out)<=131072 and len(err)<=131072,'bounded receipt streams')
    receipt.update(stdout_bytes=len(out),stdout_sha256=sha(out),stderr_bytes=len(err),stderr_sha256=sha(err),stderr_utf8=err.decode('utf8'))
    result_path=root/'output/RESULT.json'
    if result_path.exists():
        raw=result_path.read_bytes();need(len(raw)<=131072,'bounded worker receipt');result=json.loads(raw)
        receipt.update(result_sha256=sha(raw),result=result)
        receipt['passed']=(receipt['exit_code']==0 and not receipt['timed_out'] and result['passed']
            and result['native_calls']==result['native_calls_returned']==72
            and result['compile_calls']==result['assembly_calls']==result['emission_calls']==result['compile_wrapper_calls']==1
            and result['Actor_calls']==result['optimizer_calls']==result['value_DP_passes']==result['model_weight_writes']==0
            and result['cpu_affinity']==[cpu] and result['rlimit_cpu']==[60,60]
            and result['rlimit_as']==[536870912,536870912] and result['rlimit_fsize']==[16777216,16777216]
            and result['isolated']==result['no_site']==1)
except BaseException as error:
    if child is not None and child.poll() is None:
        os.killpg(child.pid,signal.SIGKILL)
        try:child.wait(timeout=2)
        except subprocess.TimeoutExpired:pass
    receipt.update(error=repr(error),traceback=traceback.format_exc())
receipt.update(wall_seconds=time.monotonic()-START,completed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
raw=(json.dumps(receipt,sort_keys=True,indent=2)+'\n').encode()
if owned:put(root/'SUPERVISOR_RESULT.json',raw)
print(raw.decode(),flush=True)
raise SystemExit(0 if receipt['passed'] else 1)
