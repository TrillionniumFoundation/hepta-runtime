"""One local bounded execution of the frozen negative v3 candidate bridge."""
import hashlib,json,os,signal,subprocess,sys,time
from pathlib import Path

ROOT=Path(__file__).resolve().parent
SOURCE=ROOT/'f64_v3_bridge_v1'
PROTOCOL=SOURCE/'prepared/PROTOCOL.json'
EXPECTED='7cf02506e1d129ce9647b6de4f0c2d55d05ec22255bd1278621e72fc0bc7d3a1'
assert hashlib.sha256(PROTOCOL.read_bytes()).hexdigest()==EXPECTED
record=ROOT/'F64_V3_BRIDGE_EXECUTION_INTENT.json'
assert not record.exists() and not (SOURCE/'run_q1').exists()
cpu=min(os.sched_getaffinity(0))
actual=[sys.executable,'-B',str(SOURCE/'qualify.py'),'--protocol',str(PROTOCOL),'--protocol-sha256',EXPECTED]
child="""import os,resource,sys
os.nice(19)
os.sched_setaffinity(0,{int(sys.argv[1])})
resource.setrlimit(resource.RLIMIT_AS,(2147483648,2147483648))
resource.setrlimit(resource.RLIMIT_CPU,(120,125))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
os.execv(sys.argv[2],sys.argv[2:])
"""
command=[sys.executable,'-B','-c',child,str(cpu),*actual]
intent={'protocol_sha256':EXPECTED,'actual_command':actual,'cpu_affinity':[cpu],'nice':19,'per_process_address_space_bytes':2147483648,
        'cpu_seconds_soft':120,'cpu_seconds_hard':125,'driver_wall_seconds':120,'outer_wall_seconds':150,
        'memory_bound_scope':'per-process inherited RLIMIT_AS, not whole-process-tree cgroup sum','new_native_execution_keys':1,
        'unknown_policy':'retain original journal/owner; never replay this qualification or replace it under another key'}
with record.open('x') as f:json.dump(intent,f,sort_keys=True,indent=2);f.flush();os.fsync(f.fileno())
start=time.monotonic()
with (ROOT/'F64_V3_BRIDGE_NATIVE_STDOUT.log').open('xb') as out,(ROOT/'F64_V3_BRIDGE_NATIVE_STDERR.log').open('xb') as err:
    process=subprocess.Popen(command,cwd=SOURCE,stdout=out,stderr=err,start_new_session=True)
    timed_out=False
    try:code=process.wait(timeout=150)
    except subprocess.TimeoutExpired:
        timed_out=True;os.killpg(process.pid,signal.SIGTERM)
        try:code=process.wait(timeout=5)
        except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL);code=process.wait(timeout=5)
terminal={'pid':process.pid,'exit_code':code,'timed_out':timed_out,'wall_seconds':time.monotonic()-start,'original_key':'p641-v3-selected-direct-q1',
          'leader_termination_confirmed':True,'automatic_retry':False}
(ROOT/'F64_V3_BRIDGE_EXECUTION_TERMINAL.json').write_text(json.dumps(terminal,sort_keys=True,indent=2)+'\n')
print(json.dumps(terminal,sort_keys=True))
raise SystemExit(code if code>=0 else 1)
