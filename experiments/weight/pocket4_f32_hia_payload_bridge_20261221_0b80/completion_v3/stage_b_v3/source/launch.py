"""Reviewed one-shot operator load; source/protocol identities precede imports."""
import hashlib,json,os,resource,signal,sys,time,types
from pathlib import Path
ROOT=Path('/tmp/wsp0b80-runtime-admission-20261221-v1/pocket4_hia_payload_v3')
SOURCES=('common.py','mcp_bounded.py','native_stage.py','qualification.py','run_bridge.py','launch.py')

def main():
    origin=time.monotonic()
    if len(sys.argv)!=3 or sys.argv[2]!='--reviewed-once':raise RuntimeError('exact reviewed invocation required')
    resource.setrlimit(resource.RLIMIT_CPU,(10,25))
    resource.setrlimit(resource.RLIMIT_AS,(768*1024*1024,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(2*1024*1024,64*1024*1024))
    resource.setrlimit(resource.RLIMIT_NOFILE,(512,512))
    affinity=sorted(os.sched_getaffinity(0));os.sched_setaffinity(0,{affinity[0]})
    if os.geteuid()!=1000 or os.getpriority(os.PRIO_PROCESS,0)<15:raise RuntimeError('operator profile differs')
    def interrupted(*args):raise TimeoutError('frozen bridge wall/signal guard')
    signal.signal(signal.SIGALRM,interrupted);signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted);signal.alarm(60)
    raw=(ROOT/'PROTOCOL.json').read_bytes()
    if len(raw)>65536 or hashlib.sha256(raw).hexdigest()!=sys.argv[1]:raise RuntimeError('protocol identity')
    p=json.loads(raw)
    if p['status']!='FROZEN_FOR_ONE_REVIEWED_OPERATOR_EVENT' or p['operator_execution_authorized'] is not True or p['native_load_authorized'] is not True:
        raise RuntimeError('draft or unauthorized event')
    if p['limits']!={'file_descriptors_each':512,'inherited_file_size_soft_bytes':2097152,'inherited_file_size_hard_bytes':67108864,'python_cpu_soft':10,'python_cpu_hard':25,'mcp_cpu_soft':10,'mcp_cpu_hard':25,
        'address_space_bytes_each':805306368,'h_memory_max_bytes':1610612736,'h_cpu_quota_percent':100,'h_timeout_seconds':75,
        'guard_wall_seconds':60,'completed_accounted_cpu_max_seconds':24,'python_prewrite_aggregate_bytes':4194304,
        'python_file_bytes':2097152,'confirmed_terminal_output_bytes':8388608,'mcp_tool_calls':13,'native_calls':2}:
        raise RuntimeError('resource contract differs')
    code={}
    for row in p['sources']:
        name=row['path']
        if name not in SOURCES:raise RuntimeError('source path')
        data=(ROOT/name).read_bytes()
        if len(data)!=row['bytes'] or hashlib.sha256(data).hexdigest()!=row['sha256']:raise RuntimeError('source identity')
        code[name]=data
    if set(code)!=set(SOURCES):raise RuntimeError('source closure')
    claim=os.open(ROOT/'EXECUTION_CLAIM',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:os.write(claim,(sys.argv[1]+'\n').encode());os.fsync(claim)
    finally:os.close(claim)
    for name in ('common','mcp_bounded','native_stage','qualification','run_bridge'):
        module=types.ModuleType(name);module.__file__=str(ROOT/(name+'.py'));sys.modules[name]=module
        exec(compile(code[name+'.py'],module.__file__,'exec'),module.__dict__)
    authority={'native_load_authorized':True,'basis':'explicit_reviewed_operator_event',
        'scope':'exact qualified live-v8 scalar ELF, two synchronous calls, isolated real F32 artifact copies',
        'reviewed_protocol_sha256':sys.argv[1],'serialized_proof_is_authority':False,'production_permission_inferred':False}
    return sys.modules['run_bridge'].main(p,sys.argv[1],origin,authority)
if __name__=='__main__':sys.exit(main())
