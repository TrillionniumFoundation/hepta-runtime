"""One local bounded execution of the already frozen P641 protocol."""
import hashlib,json,os,signal,subprocess,sys,time
from pathlib import Path

ROOT=Path(__file__).resolve().parent
SOURCE=ROOT/'f64_patch_v1'
PROTOCOL=SOURCE/'prepared/PROTOCOL.json'
EXPECTED='c4ed161dd9ae0b54a6ba4d11a785ba35e28dc5d1cccfb0f5e0a18c55eed0a641'
assert hashlib.sha256(PROTOCOL.read_bytes()).hexdigest()==EXPECTED
record=ROOT/'F64_EXECUTION_INTENT.json'
assert not record.exists() and not (SOURCE/'run_q1').exists()
cpu=min(os.sched_getaffinity(0))
actual=[sys.executable,'-B',str(SOURCE/'qualify.py'),'--protocol',str(PROTOCOL),'--protocol-sha256',EXPECTED]
child="""import os,resource,sys
os.nice(19)
os.sched_setaffinity(0,{int(sys.argv[1])})
resource.setrlimit(resource.RLIMIT_AS,(2147483648,2147483648))
resource.setrlimit(resource.RLIMIT_CPU,(240,245))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
os.execv(sys.argv[2],sys.argv[2:])
"""
command=[sys.executable,'-B','-c',child,str(cpu),*actual]
intent={'protocol_sha256':EXPECTED,'actual_command':actual,'cpu_affinity':[cpu],'nice':19,'per_process_address_space_bytes':2147483648,
        'cpu_seconds_soft':240,'cpu_seconds_hard':245,'driver_wall_seconds':240,'outer_wall_seconds':270,
        'memory_bound_scope':'per-process inherited RLIMIT_AS, not whole-process-tree cgroup sum','new_native_execution_keys':1,
        'unknown_policy':'retain original journal/owner; never replay this qualification or replace it under another key'}
with record.open('x') as f:json.dump(intent,f,sort_keys=True,indent=2);f.flush();os.fsync(f.fileno())
start=time.monotonic()
with (ROOT/'F64_NATIVE_STDOUT.log').open('xb') as out,(ROOT/'F64_NATIVE_STDERR.log').open('xb') as err:
    process=subprocess.Popen(command,cwd=SOURCE,stdout=out,stderr=err,start_new_session=True)
    timed_out=False
    try:code=process.wait(timeout=270)
    except subprocess.TimeoutExpired:
        timed_out=True;os.killpg(process.pid,signal.SIGTERM)
        try:code=process.wait(timeout=5)
        except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL);code=process.wait(timeout=5)
terminal={'pid':process.pid,'exit_code':code,'timed_out':timed_out,'wall_seconds':time.monotonic()-start,'original_key':'p641-functional-q1',
          'leader_termination_confirmed':True,'automatic_retry':False}
(ROOT/'F64_EXECUTION_TERMINAL.json').write_text(json.dumps(terminal,sort_keys=True,indent=2)+'\n')
print(json.dumps(terminal,sort_keys=True))
raise SystemExit(code if code>=0 else 1)
