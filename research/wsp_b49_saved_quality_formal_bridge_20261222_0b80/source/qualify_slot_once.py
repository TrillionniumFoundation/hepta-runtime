"""One deterministic post-rename/stale-memory recovery check; no model/native/MCP."""
import hashlib,json,os,resource,signal,stat,sys,time,types
from pathlib import Path

ROOT=Path('/home/qian/HeptaWspRead49F64Bridge0b80V1/b49_saved_quality_bridge_v1/slot_fault_qualification')
KEY='wsp0b80-b49-slot-post-rename-qualification-once-v1'

def read_fixed(path,cap):
    if path.resolve()!=path:raise RuntimeError('qualification symlink path')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        a=os.fstat(fd)
        if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or a.st_uid!=1000 or not 0<=a.st_size<=cap:
            raise RuntimeError('qualification input extent/owner')
        raw=os.read(fd,cap+1)
        if len(raw)>cap or len(raw)!=a.st_size:raise RuntimeError('qualification input length')
        b=os.fstat(fd)
        if (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns):
            raise RuntimeError('qualification input changed')
        return raw
    finally:os.close(fd)

def main():
    start=time.monotonic();resource.setrlimit(resource.RLIMIT_CPU,(2,3))
    resource.setrlimit(resource.RLIMIT_AS,(128*1024*1024,)*2)
    resource.setrlimit(resource.RLIMIT_FSIZE,(65536,)*2)
    resource.setrlimit(resource.RLIMIT_NOFILE,(32,)*2)
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    if os.geteuid()!=1000 or os.getpriority(os.PRIO_PROCESS,0)<15:raise RuntimeError('qualification operator profile')
    def stop(*_):raise TimeoutError('fixed slot qualification deadline')
    signal.signal(signal.SIGALRM,stop);signal.signal(signal.SIGTERM,stop);signal.alarm(5)
    if Path(__file__).resolve().parent!=ROOT:raise RuntimeError('fixed qualification source root')
    if len(sys.argv)!=2:raise RuntimeError('one frozen protocol hash')
    raw=read_fixed(ROOT/'PROTOCOL.json',16384)
    if len(raw)>16384 or hashlib.sha256(raw).hexdigest()!=sys.argv[1]:raise RuntimeError('qualification protocol pin')
    p=json.loads(raw)
    if p['event_key']!=KEY or p['root']!=str(ROOT) or p['status']!='FROZEN_FOR_ONE_SLOT_QUALIFICATION' or p['execution_authorized'] is not True:
        raise RuntimeError('qualification not authorized')
    source={}
    if set(p['sources'])!={'qualify_slot_once.py','common.py','slot_state.py'}:raise RuntimeError('qualification source closure')
    for name,identity in p['sources'].items():
        b=read_fixed(ROOT/name,65536)
        if len(b)!=identity['bytes'] or hashlib.sha256(b).hexdigest()!=identity['sha256']:raise RuntimeError('qualification source pin')
        source[name]=b
    fd=os.open(ROOT/'ONCE.claim',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        if os.write(fd,(sys.argv[1]+'\n').encode())!=65:raise RuntimeError('short once claim')
        os.fsync(fd)
    finally:os.close(fd)
    fd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:os.fsync(fd)
    finally:os.close(fd)
    for name in ('common','slot_state'):
        module=types.ModuleType(name);module.__file__=str(ROOT/(name+'.py'));sys.modules[name]=module
        exec(compile(source[name+'.py'],module.__file__,'exec'),module.__dict__)
    c=sys.modules['common'];Slot=sys.modules['slot_state'].Slot
    out=ROOT/'output';out.mkdir(mode=0o700)
    class FaultWriter(c.Writer):
        fail_next_fsync=False
        def reserve(self,name,n):
            c.need(self.total+n<=32768,'qualification aggregate output limit')
            return super().reserve(name,n)
        def fsync_root(self):
            if self.fail_next_fsync:
                self.fail_next_fsync=False
                raise OSError('FROZEN_INJECTED_AFTER_REPLACE_BEFORE_FSYNC')
            return super().fsync_root()
    w=FaultWriter(out);parent=b'parent-parameter-fixture';candidate=b'candidate-parameter-fixture'
    journal=[]
    def factory(g,body,native,previous):
        return {'event':KEY,'epoch':KEY+'-epoch0','generation':g,'artifact':'generation-'+str(g)+'.safetensors',
                **c.pin(body),'predecessor_head_sha256':previous,'native_receipt_sha256':native}
    slot=Slot(w,factory,parent,candidate,lambda kind,**kw:journal.append({'kind':kind,**kw}))
    result={'event_key':KEY,'passed':False,'fixture_count':1,'faults_injected':0,
            'native_calls':0,'MCP_calls':0,'model_calls':0,'shared_sources':p['sources']}
    try:
        slot.initialize();old=slot.head.copy();w.fail_next_fsync=True
        try:slot.advance(1,candidate,None)
        except OSError as ex:
            c.need(str(ex)=='FROZEN_INJECTED_AFTER_REPLACE_BEFORE_FSYNC','unexpected qualification exception')
            result['faults_injected']=1
        else:raise RuntimeError('post-rename fault did not fire')
        on_disk,body=slot.read_live();c.need(on_disk['generation']==1 and body==candidate,'fault must follow actual replace')
        # Explicitly recreate the stale controller state that the prior bridge could retain.
        slot.head=old
        result['old_memory_generation']=slot.head['generation'];result['disk_generation_after_fault']=on_disk['generation']
        recovered=slot.restore_if_candidate();final,body=slot.final_parent()
        c.need(recovered and final['generation']==2 and body==parent,'disk-driven complete parent recovery')
        result.update(passed=True,recovery_taken_from_real_HEAD=True,stale_memory_was_generation0=True,
                      full_parent_restored=True,final_head=final,final_body=c.pin(body),journal=journal)
    except BaseException as ex:
        result['failure']={'type':type(ex).__name__,'message':str(ex)}
    result['cpu_before_result']=time.process_time();result['wall_before_result']=time.monotonic()-start
    ref=w.obj('RESULT.json',result);w.fsync_root()
    terminal={'event_key':KEY,'complete':result['passed'],'post_artifact_fsync':True,'result':ref,
              'cpu_seconds':time.process_time(),'wall_seconds':time.monotonic()-start,
              'output_bytes_precharged':w.total,'claim_bytes_separate':65,
              'native_calls':0,'MCP_calls':0,'model_calls':0}
    print(json.dumps(terminal,sort_keys=True),flush=True)
    c.need(time.process_time()<=2 and time.monotonic()-start<5,'qualification postflush resource gate')
    return 0 if result['passed'] else 1

if __name__=='__main__':sys.exit(main())
