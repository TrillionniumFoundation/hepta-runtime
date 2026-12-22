"""One explicit operator invocation; verify source before executing local modules."""
import hashlib, json, os, resource, signal, sys, time, types
from pathlib import Path
ROOT=Path(__file__).resolve().parent
if ROOT.parent!=Path('/home/qian/HeptaWspRead49F64Bridge0b80V1/b49_saved_quality_bridge_v1') or ROOT.name not in ('original_qp','exact_repair'):
    raise RuntimeError('fixed isolated case root')

def main():
    start=time.monotonic()
    if len(sys.argv)!=3 or sys.argv[2]!='--reviewed-once':raise RuntimeError('exact reviewed launch required')
    resource.setrlimit(resource.RLIMIT_CPU,(10,25))
    resource.setrlimit(resource.RLIMIT_AS,(768*1024*1024,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(2*1024*1024,64*1024*1024))
    resource.setrlimit(resource.RLIMIT_NOFILE,(512,512))
    affinity=sorted(os.sched_getaffinity(0));os.sched_setaffinity(0,{affinity[0]})
    if os.geteuid()!=1000 or os.getpriority(os.PRIO_PROCESS,0)<15:raise RuntimeError('operator profile mismatch')
    def timeout(*args):raise TimeoutError('bounded research event signal')
    signal.signal(signal.SIGALRM,timeout);signal.signal(signal.SIGTERM,timeout);signal.alarm(60)
    raw=(ROOT/'PROTOCOL.json').read_bytes()
    if len(raw)>65536 or hashlib.sha256(raw).hexdigest()!=sys.argv[1]:raise RuntimeError('protocol identity')
    p=json.loads(raw)
    if p['status']!='FROZEN_FOR_ONE_REVIEWED_OPERATOR_EVENT':raise RuntimeError('protocol state')
    if p.get('execution_authorized') is not True or p.get('native_load_authorized') is not True:
        raise RuntimeError('explicit reviewed execution and native-load authorization required')
    code={}
    for item in p['sources']:
        name=item['path']
        if name not in ('launch.py','common.py','native_stage.py','mcp_bounded.py','saved_quality.py','slot_state.py','run_bridge.py'):raise RuntimeError('source path')
        data=(ROOT/name).read_bytes()
        if len(data)!=item['bytes'] or hashlib.sha256(data).hexdigest()!=item['sha256']:raise RuntimeError('source pin')
        code[name]=data
    if set(code)!={'launch.py','common.py','native_stage.py','mcp_bounded.py','saved_quality.py','slot_state.py','run_bridge.py'}:raise RuntimeError('source closure')
    claim=os.open(ROOT/'EXECUTION_CLAIM',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:os.write(claim,(sys.argv[1]+'\n').encode());os.fsync(claim)
    finally:os.close(claim)
    rootfd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:os.fsync(rootfd)
    finally:os.close(rootfd)
    for name in ('common','mcp_bounded','native_stage','saved_quality','slot_state','run_bridge'):
        module=types.ModuleType(name);module.__file__=str(ROOT/(name+'.py'));sys.modules[name]=module
        exec(compile(code[name+'.py'],module.__file__,'exec'),module.__dict__)
    authority={'native_load_authorized':True,'basis':'explicit_reviewed_operator_event',
               'scope':'this exact pinned stage.so, two synchronous borrowed-buffer calls, isolated files',
               'reviewed_protocol_sha256':sys.argv[1],
               'serialized_mathematical_receipt_is_authority':False,'live_hia_permission_inferred':False}
    return sys.modules['run_bridge'].main(p,sys.argv[1],start,authority)

if __name__=='__main__':sys.exit(main())
