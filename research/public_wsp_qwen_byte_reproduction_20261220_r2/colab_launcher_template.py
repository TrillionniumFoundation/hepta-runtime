"""Authenticated Colab entry. Only the child receives scientific resource limits."""
from pathlib import Path
import hashlib,json,os,resource,signal,subprocess,sys,time,zipfile

# FROZEN_PUBLIC_PAYLOAD is inserted here by the preparation builder.

def sha(b):return hashlib.sha256(b).hexdigest()
def enc(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def write(p,b):
    with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def run():
    start=time.monotonic();cwd=Path.cwd().resolve()
    claim=cwd/'wsp4e1f-public-qwen-rebuild-v2';claim.mkdir(mode=0o700,exist_ok=False)
    payload=claim/'payload';payload.mkdir(mode=0o700)
    for name,text in PUBLIC_SOURCES.items():
        b=text.encode();pin=PROTOCOL['sources'][name]
        if len(b)!=pin['bytes'] or sha(b)!=pin['sha256']:raise ValueError('EMBEDDED_PUBLIC_SOURCE_PIN')
        write(payload/name,b)
    protocol_bytes=enc(PROTOCOL)
    if sha(protocol_bytes)!=PROTOCOL_SHA256:raise ValueError('EMBEDDED_PROTOCOL_PIN')
    write(payload/'PROTOCOL.json',protocol_bytes)
    argv=[sys.executable,'-I','-B',str(payload/'public_rebuild_worker.py'),'--root',str(payload),
          '--protocol',str(payload/'PROTOCOL.json'),'--protocol-sha256',PROTOCOL_SHA256,'--expected-parent',str(os.getpid())]
    env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1',
         'OMP_NUM_THREADS':'1','OPENBLAS_NUM_THREADS':'1','MKL_NUM_THREADS':'1','NUMEXPR_NUM_THREADS':'1',
         'CUDA_VISIBLE_DEVICES':'','HIP_VISIBLE_DEVICES':'','ROCR_VISIBLE_DEVICES':''}
    write(claim/'LAUNCH_INTENT.json',enc({'event_key':PROTOCOL['event_key'],'protocol_sha256':PROTOCOL_SHA256,
          'argv':argv,'environment':env,'scientific_children_planned':1,'kernel_resource_limits_modified':False,
          'child_resources':PROTOCOL['resources'],'parent_wait_seconds':250,'automatic_retry':False}))
    proc=None;error=None;cleanup=[];rc=None;child_cpu_before=resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        with (claim/'worker.stdout').open('xb') as stdout,(claim/'worker.stderr').open('xb') as stderr:
            proc=subprocess.Popen(argv,cwd=payload,env=env,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                                  start_new_session=True,close_fds=True)
            write(claim/'CHILD_STARTED.json',enc({'pid':proc.pid,'parent_pid':os.getpid(),'at_unix_ns':time.time_ns()}))
            rc=proc.wait(timeout=250)
    except BaseException as exc:error=type(exc).__name__+':'+str(exc)
    finally:
        if proc is not None and proc.poll() is None:
            for sig,wait in ((signal.SIGTERM,3),(signal.SIGKILL,5)):
                if proc.poll() is not None:break
                try:os.killpg(proc.pid,sig);cleanup.append(signal.Signals(sig).name)
                except ProcessLookupError:pass
                try:proc.wait(timeout=wait)
                except subprocess.TimeoutExpired:pass
        if proc is not None:rc=proc.poll()
    result_path=payload/'outputs/RESULT.json'
    result=None;parse_error=None
    if result_path.is_file():
        try:
            if result_path.stat().st_size>1048576:raise ValueError('RESULT_TOO_LARGE')
            result=json.loads(result_path.read_bytes())
            if result.get('event_key')!=PROTOCOL['event_key'] or result.get('protocol_sha256')!=PROTOCOL_SHA256:
                raise ValueError('RESULT_IDENTITY')
        except BaseException as exc:parse_error=type(exc).__name__+':'+str(exc);result=None
    success=rc==0 and error is None and result is not None and result['status']=='PASS_TWO_TENSOR_BYTE_RECONSTRUCTION'
    child_cpu_after=resource.getrusage(resource.RUSAGE_CHILDREN)
    launch={'schema':'hepta.public-wsp.two-tensor-launch.v2','event_key':PROTOCOL['event_key'],
            'status':'COMPLETE_TWO_TENSOR_REBUILD' if success else 'INCOMPLETE_NO_RETRY',
            'protocol_sha256':PROTOCOL_SHA256,'child_started':proc is not None,'child_exit_code':rc,
            'error':error,'result_parse_error':parse_error,'cleanup_signals':cleanup,
            'wall_until_child_terminal':time.monotonic()-start,'actual_counts':result.get('counts') if result else 'UNKNOWN_NOT_ZERO',
            'reaped_children_CPU_seconds':child_cpu_after.ru_utime+child_cpu_after.ru_stime-child_cpu_before.ru_utime-child_cpu_before.ru_stime,
            'maximum_child_RSS_bytes_process_lifetime':child_cpu_after.ru_maxrss*1024,
            'inherited_parent_FSIZE_limits':list(resource.getrlimit(resource.RLIMIT_FSIZE)),
            'kernel_resource_limits_modified':False,'cgroup_enforced':False,'aggregate_CPU_or_memory_limit_claimed':False,
            'automatic_retry':False,'accuracy_evaluation_completed':False}
    write(claim/'LAUNCH_RESULT.json',enc(launch))
    files=[p for p in claim.rglob('*') if p.is_file()]
    rebuilt=[p for p in files if p.parent==payload/'outputs' and p.name in ('tensor0.rebuilt.bf16','tensor1.rebuilt.bf16')]
    main=[p for p in files if p not in rebuilt]
    archives=[]
    for filename,group in [('WSP_PUBLIC_REBUILD_EVIDENCE.zip',main),('WSP_PUBLIC_REBUILD_TENSOR_OUTPUTS.zip',rebuilt)]:
        total=sum(p.stat().st_size for p in group)
        if total>31*1024**2:raise ValueError('COLLECTION_BYTE_LIMIT_'+filename)
        archive=cwd/filename
        with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_STORED) as z:
            for p in sorted(group):z.write(p,str(p.relative_to(claim)))
        if archive.stat().st_size>32*1024**2:raise ValueError('COLLECTION_SINGLE_FILE_LIMIT_'+filename)
        archives.append({'name':filename,'bytes':archive.stat().st_size,'sha256':sha(archive.read_bytes()),'members':len(group)})
    write(cwd/'WSP_PUBLIC_REBUILD_RESULT.json',enc(result if result is not None else launch))
    launch['collected_archives']=archives
    launch['collected_archive_bytes']=sum(x['bytes'] for x in archives)
    launch['wall_including_collection_packaging']=time.monotonic()-start
    write(cwd/'WSP_PUBLIC_REBUILD_LAUNCH.json',enc(launch))
    print(json.dumps({'event_key':PROTOCOL['event_key'],'status':launch['status'],
                     'child_exit_code':rc,'archive_bytes':launch['collected_archive_bytes']},sort_keys=True),flush=True)
    if not success:raise RuntimeError('PUBLIC_REBUILD_INCOMPLETE_OR_FAILED_NO_RETRY')

run()
