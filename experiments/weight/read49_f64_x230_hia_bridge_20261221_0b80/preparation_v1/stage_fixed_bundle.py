"""Only unpack and verify the reviewed fixed files; never execute payload code."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import time
import zipfile

BASE = Path('/home/qian/HeptaWspRead49F64Bridge0b80V1')
TRANSPORT = BASE / '_transport'
ROOT = BASE / 'hia_read49_bridge_v1'
ARCHIVE = TRANSPORT / 'FIXED_BUNDLE.zip'
MANIFEST = TRANSPORT / 'BUNDLE_MANIFEST.json'
SOURCE_NAMES = {'common.py','launch.py','mcp_bounded.py','native_stage.py','run_bridge.py'}
INPUT_NAMES = {'AGGREGATES.json','CANDIDATE_THETA49.f64le','EVALUATION_INPUT_MANIFEST.json',
    'EVALUATION_OUTPUT_MANIFEST.json','EVALUATION_PROTOCOL.json','EVALUATION_RESULT.json',
    'EXPECTED_TOOL_CONTRACTS.json','HIA_BUILD.json','HIA_CORE.json','HIA_PRIOR_PROTOCOL.json',
    'HIA_PRIOR_RESULT.json','HIA_SOURCE.hepta','IMMUTABLE_HEADER.bin',
    'PARENT_THETA49.f64le','SAVED_QUALITY_REJECTION.json','stage.so'}
ALLOWED = {'runtime-config.json'} | {'hia_read49_bridge_v1/'+n for n in SOURCE_NAMES}
ALLOWED |= {'hia_read49_bridge_v1/inputs/'+n for n in INPUT_NAMES}
ALLOWED |= {'hia_read49_bridge_v1/'+n for n in ['PROTOCOL.json','PREPARED_LAUNCH.json','PARENT_APPROVAL.json']}


def need(v, message):
    if not v: raise RuntimeError(message)


def pin(b): return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}


def encode(v): return (json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()


def read(path, cap):
    need(path.resolve()==path, 'symlink refused')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=cap,'regular bounded independent file')
        with os.fdopen(fd,'rb',closefd=False) as f: b=f.read(cap+1)
        z=os.fstat(fd)
        need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
             (z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),'input changed')
        need(len(b)==a.st_size and len(b)<=cap,'read extent')
        return b
    finally: os.close(fd)


def put(path,b):
    need(path.resolve()==path and len(b)<=8*1024*1024,'output extent/path')
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        view=memoryview(b)
        while view:
            n=os.write(fd,view);need(n>0,'write progress');view=view[n:]
        os.fsync(fd)
    finally: os.close(fd)
    need(read(path,len(b))==b,'full stage readback')


def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:os.fsync(fd)
    finally:os.close(fd)


def main():
    start=time.monotonic(); cpu=time.process_time()
    need(len(sys.argv)==4 and sys.argv[3]=='--stage-only','exact stage invocation')
    resource.setrlimit(resource.RLIMIT_CPU,(10,12))
    resource.setrlimit(resource.RLIMIT_AS,(256*1024*1024,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(8*1024*1024,)*2)
    resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
    os.umask(0o077)
    affinity=sorted(os.sched_getaffinity(0));os.sched_setaffinity(0,{affinity[0]})
    need(os.geteuid()==1000 and os.getpriority(os.PRIO_PROCESS,0)>=15,'stage operator profile')
    def timeout(*_):raise TimeoutError('stage wall limit')
    signal.signal(signal.SIGALRM,timeout);signal.signal(signal.SIGTERM,timeout);signal.alarm(20)
    need(pin(read(Path(__file__).resolve(),32768))['sha256']==sys.argv[2],'stage source identity')
    mr=read(MANIFEST,65536);need(pin(mr)['sha256']==sys.argv[1],'bundle manifest identity')
    m=json.loads(mr);need(m['schema']=='hepta.wsp.read49-x230-fixed-stage.v1' and m['base']==str(BASE),'stage schema/root')
    entries=m['files'];need(type(entries) is list and len(entries)==25,'fixed entry count')
    lookup={x['path']:x for x in entries}
    need(len(lookup)==len(entries) and set(lookup)==ALLOWED,'exact stage whitelist')
    total=sum(x['bytes'] for x in entries)
    need(all(type(x['bytes']) is int and 0<=x['bytes']<=8*1024*1024 for x in entries)
         and total<=8*1024*1024,'stage whole uncompressed limit')
    raw=read(ARCHIVE,2*1024*1024);need(pin(raw)==m['archive'],'archive full identity')
    disk=os.statvfs(BASE);need(disk.f_bavail*disk.f_frsize>=32*1024*1024,'stage free disk')
    claim=TRANSPORT/'STAGE_CLAIM.json';put(claim,encode({'manifest':pin(mr),'source_sha256':sys.argv[2]}));syncdir(TRANSPORT)
    completed=[];result={'schema':'hepta.wsp.read49-x230-fixed-stage-result.v1',
        'complete':False,'native_MCP_model_calls':0,'manifest':pin(mr),'archive':pin(raw),'members':completed}
    try:
        need(not ROOT.exists() and not (BASE/'runtime-config.json').exists(),'fresh isolated stage required')
        ROOT.mkdir(mode=0o700);(ROOT/'inputs').mkdir(mode=0o700)
        # ZipFile is given the exact hash-checked bytes, not an alternate path.
        import io
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            info=z.infolist();need(len(info)==25 and set(z.namelist())==ALLOWED,'zip duplicate/extra member')
            for x in info:
                target=lookup[x.filename]
                need(x.file_size==target['bytes'] and x.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)
                     and not x.is_dir() and x.flag_bits&1==0,'zip extent/type')
                mode=(x.external_attr>>16)&0o170000
                need(mode in (0,stat.S_IFREG),'zip special file refused')
                with z.open(x) as f:b=f.read(target['bytes']+1)
                need(pin(b)=={k:target[k] for k in ('bytes','sha256')},'member identity')
                put(BASE/x.filename,b);completed.append(target)
        p=json.loads(read(ROOT/'PROTOCOL.json',65536))
        need(p['root']==str(ROOT) and p['state_root']==str(BASE/'controller-state'),'staged protocol roots')
        need(p['status']=='FROZEN_FOR_ONE_REVIEWED_OPERATOR_EVENT'
             and p['execution_authorized'] is True and p['native_load_authorized'] is True,'reviewed frozen payload required')
        for x in p['sources']+p['inputs']:
            need(pin(read(ROOT/x['path'],8*1024*1024))=={k:x[k] for k in ('bytes','sha256')},'protocol member pin')
        need(pin(read(BASE/'runtime-config.json',65536))=={k:p['runtime_config'][k] for k in ('bytes','sha256')},'config pin')
        for d in (ROOT/'inputs',ROOT,BASE,BASE.parent):syncdir(d)
        result.update(complete=True,payload_bytes=total,protocol=pin(read(ROOT/'PROTOCOL.json',65536)))
    except BaseException as ex:
        result['failure']={'class':type(ex).__name__,'message':str(ex)}
    result['cpu_seconds_before_receipt']=time.process_time()-cpu
    result['wall_seconds_before_receipt']=time.monotonic()-start
    out=encode(result);need(len(out)<=65536,'stage receipt bound')
    put(TRANSPORT/'STAGE_RECEIPT.json',out);syncdir(TRANSPORT)
    terminal={'completed':result['complete'],'receipt':pin(out),'payload_files':len(completed),
        'post_fsync':True,'cpu_seconds':time.process_time()-cpu,'wall_seconds':time.monotonic()-start,
        'native_MCP_model_calls':0}
    print(json.dumps(terminal,sort_keys=True),flush=True)
    need(time.process_time()-cpu<10 and time.monotonic()-start<20,'stage postflush limits')
    return 0 if result['complete'] else 1


if __name__=='__main__':sys.exit(main())
