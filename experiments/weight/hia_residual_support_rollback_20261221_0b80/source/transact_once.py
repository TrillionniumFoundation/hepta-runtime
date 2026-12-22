"""Isolated actual parameter-word edit, native support gate, exact rollback.
No model execution, training, compilation or production paths. Normal rejection.
"""
from pathlib import Path
import ctypes, hashlib, json, mmap, os, resource, signal, stat, struct, sys, time, traceback

ROOT=Path(__file__).resolve().parents[1]
KEY='wsp0b80-native-support-gated-residual-rollback-20261221-v1'
OUT=Path('/tmp/wsp0b80-hia-build/residual-gate-transaction-v1')
EVENTS=0
COUNTS=dict(word_patch_intents=0,word_patch_returns=0,rollback_intents=0,
            rollback_returns=0,native_intents=0,native_returns=0,ELF_loads=0,
            model_calls=0,DP_calls=0,optimizer_calls=0,compiler_calls=0)

def need(ok,msg):
    if not ok:raise ValueError(msg)

def digest(raw):return hashlib.sha256(raw).hexdigest()
def raw_json(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()

def readpin(p):
    f=Path(p['path']);s=f.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_nlink==1,'ordinary immutable input')
    raw=f.read_bytes();t=f.stat()
    need((s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==
         (t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns),'stable complete read')
    need(len(raw)==p['bytes'] and digest(raw)==p['sha256'],'complete pin '+str(f))
    return raw

def save(name,raw):
    need('/' not in name and len(raw)<=1<<20,'bounded evidence')
    fd=os.open(OUT/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    need((OUT/name).read_bytes()==raw,'complete retained output')
    return dict(bytes=len(raw),sha256=digest(raw))

def event(kind,**kw):
    global EVENTS
    save('event_%02d.json'%EVENTS,raw_json(dict(ordinal=EVENTS,kind=kind,**kw)));EVENTS+=1

def mutate_word(path,before_expected,new_word,after_expected):
    need(path==OUT/'WORKING_PARAMETERS.f64le' and len(new_word)==8,'fixed owned target')
    fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        s=os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1
             and s.st_size==696,'owned exact working artifact')
        before=os.pread(fd,697,0);need(before==before_expected,'whole-artifact expected before')
        need(os.pwrite(fd,new_word,688)==8,'one complete scalar-word write');os.fsync(fd)
        after=os.pread(fd,697,0)
        need(after==after_expected and before[:688]==after[:688],'complete exact readback')
        return dict(before_sha256=digest(before),after_sha256=digest(after),byte_offset=688,
                    word_bytes=8,unchanged_prefix_bytes=688,full_bytes_verified=696)
    finally:os.close(fd)

def native_gate(function,libc,wire,expected,name):
    maps=[]
    try:
        before=[];addresses=[]
        for body in (wire,b'\xa5'*len(expected)):
            size=((len(body)+64+4095)//4096)*4096
            mm=mmap.mmap(-1,size,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,
                         prot=mmap.PROT_READ|mmap.PROT_WRITE)
            maps.append(mm);mm[:]=b'\xcc'*size;mm[32:32+len(body)]=body
            addresses.append(ctypes.addressof(ctypes.c_ubyte.from_buffer(mm)));before.append(mm[:])
        need(addresses[0]+len(maps[0])<=addresses[1] or addresses[1]+len(maps[1])<=addresses[0],
             'nonoverlapping actual mappings')
        need(libc.mprotect(addresses[0],len(maps[0]),mmap.PROT_READ)==0,'readonly input')
        save(name+'.input.page',before[0]);save(name+'.output.initial.page',before[1])
        event('before_native_gate',law=name);COUNTS['native_intents']+=1
        returned=int(function(addresses[0]+32,len(wire),addresses[1]+32,len(expected)))
        COUNTS['native_returns']+=1
        actual_in,actual=maps[0][:],maps[1][:]
        save(name+'.input.after.page',actual_in);save(name+'.output.actual.page',actual)
        need(returned==0 and actual_in==before[0],'native return/input integrity')
        need(actual==before[1][:32]+expected+before[1][32+len(expected):],
             'entire native output and canaries match frozen qualification')
        h=struct.unpack_from('<8Q',actual,32)
        need(h[0]==int.from_bytes(b'HWSPRCO1','little') and h[1]==h[7]==1
             and h[2]==278 and h[3]==0,'full gate header')
        record=dict(law=name,returned_u64=returned,reachable_count=h[4],
                    changed_reachable_count=h[5],output_sha256=digest(actual),full_bytes_match=True)
        event('after_native_gate',**record);return record
    finally:
        for mm in reversed(maps):mm.close()

def main(protocol_sha):
    c0,w0=time.process_time_ns(),time.monotonic_ns()
    raw=(ROOT/'PROTOCOL.json').read_bytes();need(digest(raw)==protocol_sha,'frozen protocol')
    p=json.loads(raw);need(p['key']==KEY and p['output_root']==str(OUT),'fixed operation')
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated Python')
    need(not (ROOT/'CLAIM.json').exists() and not OUT.exists(),'new transaction only')
    for pin in p['inputs']:readpin(pin)
    control,candidate=readpin(p['control']),readpin(p['candidate'])
    need(len(control)==len(candidate)==696 and control[:688]==candidate[:688] and
         control[688:]==b'\0'*8 and candidate[688:]==bytes.fromhex('000000000000f03f'),
         'original same-direction alpha zero/one pair')
    fd=os.open(ROOT/'CLAIM.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(raw_json(dict(key=KEY,protocol_sha256=protocol_sha,automatic_retry=False)))
        f.flush();os.fsync(f.fileno())
    OUT.mkdir(mode=0o700)
    resource.setrlimit(resource.RLIMIT_CPU,(15,20));resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
    resource.setrlimit(resource.RLIMIT_FSIZE,(2<<20,2<<20));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.sched_setaffinity(0,{8});os.setpriority(os.PRIO_PROCESS,0,15);signal.alarm(25)
    result=dict(schema='hepta.support-gated.residual.rollback.actual.v1',key=KEY,passed=False,
                gate_calls=[],decision='UNKNOWN',rollback_verified=False,protocol_sha256=protocol_sha,
                live_production_touched=False,candidate_audit=json.loads(readpin(p['candidate_audit'])))
    working=OUT/'WORKING_PARAMETERS.f64le';edit_intended=False
    try:
        save('CONTROL_ORIGINAL.f64le',control);save('CANDIDATE_RETAINED.f64le',candidate)
        save('WORKING_PARAMETERS.f64le',control)
        event('before_parameter_word_edit',from_sha256=digest(control),to_sha256=digest(candidate),
              byte_offset=688,new_word=candidate[688:].hex())
        COUNTS['word_patch_intents']+=1;edit_intended=True
        result['patch']=mutate_word(working,control,candidate[688:],candidate)
        COUNTS['word_patch_returns']+=1;event('parameter_word_edit_returned',**result['patch'])
        library=ctypes.CDLL(p['ELF']['path'],mode=os.RTLD_NOW|os.RTLD_LOCAL);COUNTS['ELF_loads']+=1
        function=library.hia_support_edit_reach_v1
        function.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64]
        function.restype=ctypes.c_uint64
        libc=ctypes.CDLL(None);libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
        libc.mprotect.restype=ctypes.c_int
        for case in p['gates']:
            result['gate_calls'].append(native_gate(function,libc,readpin(case['wire']),
                                                    readpin(case['expected']),case['law']))
        zero=all(x['changed_reachable_count']==0 for x in result['gate_calls'])
        result['decision']='REJECT_NO_ROOT_BEHAVIOR_EFFECT' if zero else 'HOLD_REQUIRES_VALUE_VALIDATION'
        result['acceptance_scope']='Two fixed exposed root laws; positive hits alone never admit.'
        event('candidate_decision',decision=result['decision'],automatic_adoption=False)
        need(zero,'actual fixed candidate expected semantic rejection')
    except BaseException as exc:result.update(error=repr(exc),traceback=traceback.format_exc())
    finally:
        if edit_intended:
            try:
                current=working.read_bytes()
                need(len(current)==696 and current[:688]==control[:688],'owned edit prefix intact')
                event('before_rollback',current_sha256=digest(current),restore_sha256=digest(control))
                COUNTS['rollback_intents']+=1
                result['rollback']=mutate_word(working,current,control[688:],control)
                COUNTS['rollback_returns']+=1;result['rollback_verified']=working.read_bytes()==control
                event('rollback_returned',**result['rollback'])
            except BaseException as exc:result['rollback_error']=repr(exc)
        signal.alarm(0)
        try:
            for pin in p['inputs']:readpin(pin)
            result['frozen_inputs_unchanged']=True
        except BaseException as exc:result['input_recheck_error']=repr(exc)
        result['passed']=(not any(k in result for k in ('error','rollback_error','input_recheck_error'))
                          and result['decision']=='REJECT_NO_ROOT_BEHAVIOR_EFFECT'
                          and result['rollback_verified'] and COUNTS['native_returns']==2)
        result.update(counters=dict(COUNTS),own_CPU_ns=time.process_time_ns()-c0,
                      own_wall_ns=time.monotonic_ns()-w0,automatic_retry=False,
                      whole_file_transaction_native=False,native_gate_only=True,
                      crash_recovery_tested=False,active_production_pointer_changed=False,
                      candidate_bytes_retained=True)
        event('transaction_complete',passed=result['passed'],rollback=result['rollback_verified'])
        save('RESULT.json',raw_json(result))
        manifest=[]
        for path in sorted(OUT.iterdir()):
            raw=path.read_bytes();manifest.append(dict(name=path.name,bytes=len(raw),sha256=digest(raw)))
        save('MANIFEST.json',raw_json(dict(files=manifest,bytes=sum(x['bytes'] for x in manifest))))
        print(json.dumps(dict(key=KEY,passed=result['passed'],decision=result['decision'],
                              rollback_verified=result['rollback_verified'],
                              result_sha256=digest((OUT/'RESULT.json').read_bytes())),sort_keys=True))
    return 0 if result['passed'] else 1

if __name__=='__main__':
    need(len(sys.argv)==2,'explicit protocol digest')
    raise SystemExit(main(sys.argv[1]))
