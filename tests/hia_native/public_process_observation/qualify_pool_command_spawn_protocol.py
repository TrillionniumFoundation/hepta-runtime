#!/usr/bin/env python3
"""Actual HIA protocol and pre-fork carrier rejection boundaries, without fork callbacks."""
import argparse,ctypes,hashlib,json,os,struct,sys,time,traceback
from pathlib import Path
from types import ModuleType
SUPPORT='834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
DRIVER='a375621a89578e7e16979ce69c8e9d7dcc6291ef359dbe65ec77e1ad17d1d435'
U64=ctypes.c_uint64;PTR=ctypes.c_void_p
IMAGE=ctypes.CFUNCTYPE(U64,PTR,U64,PTR,U64,PTR,U64)
INVALID=0xffffffff;SHORT=0xfffffffe;CALL=0xfffffff0;GROW=0xffffffd0;RESOURCE=0xfffffffc
MASK=(1<<64)-1
def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def encoded(values):return b''.join(struct.pack('<Q',len(x))+x for x in values)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','support','driver-source','native-build','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    for key,v in vars(a).items():setattr(a,key,v.absolute() if key=='output' else v.resolve(strict=True))
    a.output.mkdir(mode=0o700);start=time.monotonic();rows=[];failures=[];images={}
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    support=ModuleType('spawn_protocol_support');support.__file__=str(a.support);exec(compile(raw,str(a.support),'exec'),support.__dict__)
    guard=support.Guard();result=dict(schema='hia.command-spawn.protocol-qualification.v1',status='FAIL',
        fork_callbacks_used=False,synthetic_transcript_not_physical_spawn=True,Tokio_build_child_qualified=False,
        Core_spawn_qualified=False,public_pool_qualified=False,whole_runtime_qualified=False)
    def check(label,value,expected,**facts):
        assert type(value) is type(expected),(label,type(value),type(expected))
        row=dict(label=label,actual=value,expected=expected,passed=value==expected,**facts);rows.append(row)
        if value!=expected:failures.append(row)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        for path in (Path(__file__),a.support,Path(sys.executable).resolve(strict=True)):guard.capture(path)
        path=a.driver_source/'pool_command_spawn_native_driver.py';raw=guard.capture(path);assert support.pin(raw)['sha256']==DRIVER
        driver=support.module('spawn_protocol_original_driver',path,raw)
        path=a.runtime/'tests/hia_native/public_process_observation/preflight_native_support.py'
        raw=guard.capture(path);assert support.pin(raw)['sha256']==driver.PREFLIGHT
        preflight=support.module('spawn_protocol_preflight',path,raw);scope,proof=preflight.loader(a.runtime,guard)
        nbraw=guard.capture(a.native_build/'RESULT.json');nb=json.loads(nbraw)
        assert nb['status']=='PASS' and nb['all_inputs_terminal_reread'] is True
        for path,row in nb['inputs'].items():
            f=Path(path);guard.capture(f,{k:row[k] for k in ('bytes','sha256')});assert guard.files[f]==row
        images=scope['load_images'](a.runtime,a.native_build/'native');assert set(images)=={'spawn'}
        image=images['spawn'];expected=nb['construction']['components']['spawn']['image_identity']
        assert support.pin(ctypes.string_at(image._address,image._size))==expected
        native=IMAGE(image._address)
        library=Path(nb['library']['path']);guard.capture(library,{k:nb['library'][k] for k in ('bytes','sha256')})
        lib=ctypes.CDLL(str(library));new=lib.runtime_pool_command_spawn_new_native;new.argtypes=[PTR,U64,PTR,U64,U64,PTR,U64,ctypes.POINTER(PTR)];new.restype=U64
        run=lib.runtime_pool_command_spawn_run_native;run.argtypes=[PTR];run.restype=U64
        free=lib.runtime_pool_command_spawn_free_native;free.argtypes=[PTR];free.restype=U64
        take=lib.runtime_pool_command_spawn_take_native;take.argtypes=[PTR,ctypes.POINTER(PTR)];take.restype=U64
        get=lib.runtime_pool_command_spawn_result_native;get.argtypes=[PTR,ctypes.POINTER(PTR),ctypes.POINTER(U64)];get.restype=U64
        driver.mapped_files(guard,image,expected);baseline=driver.census()
        args=encoded([b'ignored',b'-V']);agent=b'/tmp/hia-protocol-agent'
        request=struct.pack('<8Q',int.from_bytes(b'HPCSQ001','little'),1,2,len(args),len(agent),os.getpid(),0,0)+args+agent
        need=8192+len(request)*5
        def invoke(body,work=b'',outcap=128):
            s=ctypes.create_string_buffer(body);o=ctypes.create_string_buffer(b'\xa6'*16+b'\0'*outcap+b'\xa6'*16)
            w=ctypes.create_string_buffer(b'\xb7'*16+bytes(work)+b'\xb7'*16)
            code=int(native(s,len(body),ctypes.addressof(o)+16,outcap,ctypes.addressof(w)+16,len(work)))
            assert o.raw[:16]==o.raw[16+outcap:32+outcap]==b'\xa6'*16
            assert w.raw[:16]==w.raw[16+len(work):32+len(work)]==b'\xb7'*16
            assert s.raw[:len(body)]==body
            return code,bytearray(o.raw[16:16+outcap]),bytearray(w.raw[16:16+len(work)])
        for n in (0,1,63):check('request-short-'+str(n),invoke(request[:n])[0],INVALID)
        for at,value in ((0,0),(8,0),(8,3),(16,0),(24,MASK),(32,MASK),(40,0),(40,1<<31),(48,1),(56,1)):
            b=bytearray(request);put(b,at,value);check('request-field-%d-%d'%(at,value),invoke(bytes(b))[0],INVALID)
        for n in (0,127):check('output-short-'+str(n),invoke(request,outcap=n)[0],SHORT)
        code,out,_=invoke(request);check('growth-code',code,GROW);check('growth-frame',list(struct.unpack('<4Q',out[:32])),[int.from_bytes(b'HGRWS002','little'),1,need,0])
        check('workspace-one-short',invoke(request,bytes(need-1))[0],GROW)
        code,out,initial=invoke(request,bytes(need));check('workspace-exact',code,CALL)
        check('initial-effect',list(struct.unpack_from('<5Q',initial,256)),[int.from_bytes(b'HPCSX001','little'),1,2,0,1])
        dirty=bytearray(need);put(dirty,8,1);check('nonzero-initial-workspace',invoke(request,dirty)[0],INVALID)
        changed=bytearray(request);changed[-1]^=1;check('retained-input-mutation',invoke(bytes(changed),initial)[0],INVALID)
        def acknowledge(work,value=0,n=16,pair=(11,12)):
            w=bytearray(work);put(w,256,int.from_bytes(b'HPCSA001','little'));put(w,336,value);put(w,344,n)
            put(w,640,pair[0]);put(w,648,pair[1]);return w
        valid=acknowledge(initial)
        check('valid-first-ack',invoke(request,valid)[0],CALL)
        for at in (256,264,272,280,288,296,304,312,320,328,352,360,368,376):
            b=bytearray(valid);put(b,at,word(b,at)^1);check('ack-shadow-'+str(at),invoke(request,b)[0],INVALID)
        for value,n,pair in ((1,16,(11,12)),(0,8,(11,12)),(0,24,(11,12)),(0,16,(0,12)),(0,16,(11,11)),(0,16,(1<<31|1,12))):
            check('pipe-ack-%d-%d-%d-%d'%(value,n,*pair),invoke(request,acknowledge(initial,value,n,pair))[0],INVALID)
        # Reach the real policy's child fatal branch with explicitly synthetic syscall replies.
        w=initial;transcript=[]
        for step in range(32):
            effect=list(struct.unpack_from('<5Q',w,256));kind=effect[2];x,y=effect[3:];transcript.append(effect)
            if kind==16:break
            if kind==2:reply=(11+x,12+x);value=0;n=16
            elif kind==3:reply=(17,18);value=0;n=16
            elif kind==4:reply=(0,0);value=0;n=0
            elif kind==5:reply=(0,0);value=0;n=0
            elif kind==6:reply=(0,0);value=y;n=0
            elif kind in (7,8):reply=(0,0);value=0;n=0
            elif kind==9:reply=(0,0);value=os.getpid();n=0
            elif kind==10:reply=(0,0);value=-13;n=0
            elif kind==13:reply=(0,0);value=-5;n=0
            else:raise AssertionError(effect)
            code,out,w=invoke(request,acknowledge(w,value,n,reply));assert code==CALL
        else:raise AssertionError('bounded child transcript did not reach diagnostic')
        check('fatal-first-effect',effect[2:],[16,768,78],synthetic_effects=transcript)
        check('fatal-bytes',bytes(w[768:846]).decode(),'fatal runtime error: assertion failed: output.write(&bytes).is_ok(), aborting\n')
        for value,nextparts in ((-4,[16,768,78]),(-5,[15,0,0]),(0,[15,0,0]),(78,[15,0,0]),(7,[16,775,71])):
            code,out,w2=invoke(request,acknowledge(w,value,0,(0,0)));check('fatal-progress-code-'+str(value),code,CALL)
            check('fatal-progress-action-'+str(value),list(struct.unpack_from('<3Q',w2,272)),nextparts)
        check('fatal-overreported-write',invoke(request,acknowledge(w,79,0,(0,0)))[0],INVALID)
        # These callbacks only run in the parent, and stop before the fork effect.
        def bridge(label,kind,patch=None,expect=INVALID):
            errors=[];seen=[]
            def policy(s,sn,o,on,w,wn):
                try:
                    code=int(native(s,sn,o,on,w,wn));seen.append(code)
                    if kind=='after-pipe' and len(seen)==3:
                        assert code==CALL and word(ctypes.string_at(w,384),272)==2
                        return CALL+(1<<32)
                    if kind=='return' and code==GROW:return patch
                    if kind=='growth' and code==GROW:
                        b=bytearray(ctypes.string_at(o,128))
                        for at,v in patch.items():put(b,at,v)
                        ctypes.memmove(o,bytes(b),128)
                    if code==128:
                        if kind=='terminal-high':return 128+(1<<32)
                        if kind=='terminal':
                            b=bytearray(ctypes.string_at(o,128))
                            for at,v in patch.items():put(b,at,v)
                            ctypes.memmove(o,bytes(b),128)
                    assert len(seen)<=3,seen
                    return code
                except BaseException:
                    errors.append(traceback.format_exc());return INVALID
            callback=IMAGE(policy);owner=PTR();argbuf=ctypes.create_string_buffer(args)
            agentbuf=ctypes.create_string_buffer(agent if kind=='after-pipe' else b'x\0y')
            rc=int(new(ctypes.cast(callback,PTR),1,argbuf,len(args),2,agentbuf,len(agent) if kind=='after-pipe' else 3,ctypes.byref(owner)))
            assert rc==0 and owner.value
            out=PTR(1);size=U64(1);assert get(owner,ctypes.byref(out),ctypes.byref(size))==INVALID and not out.value and size.value==0
            try:
                code=int(run(owner));check(label,code,expect,actual_HIA_codes=seen,callback_errors=errors)
                assert not errors
                during=driver.census()
                if kind=='after-pipe':assert len(during)==len(baseline)+2
                if code!=128:
                    out=PTR(1);size=U64(1);assert get(owner,ctypes.byref(out),ctypes.byref(size))==INVALID and not out.value and size.value==0
                    trans=PTR(1);assert take(owner,ctypes.byref(trans))==INVALID and not trans.value
                    assert run(owner)==INVALID
            finally:assert free(owner)==0
            assert driver.census()==baseline
        for code in (GROW+(1<<32),CALL+(1<<32),128+(1<<32),RESOURCE+(1<<32),0,MASK):bridge('full-u64-'+str(code),'return',code)
        bridge('original-resource','return',RESOURCE,RESOURCE)
        for at,value in ((0,0),(8,0),(16,0),(16,1<<63),(24,1)):bridge('growth-header-%d-%d'%(at,value),'growth',{at:value})
        bridge('final-full-u64','terminal-high')
        bridge('actual-pipe-retained-until-free','after-pipe')
        for at,value in ((0,0),(8,4),(16,1),(24,1),(32,1),(40,1),(48,1),(56,1),(64,1),(80,1),(88,1),(96,1),(104,1),(112,1),(120,1)):
            bridge('terminal-frame-%d-%d'%(at,value),'terminal',{at:value})
        for category,error in ((1,0),(1,1),(2,0),(3,0),(3,5),(4,0),(4,10)):
            bridge('panic-without-created-child-%d-%d'%(category,error),'terminal',{8:3,16:error,80:category})
        assert driver.census()==baseline
        driver.mapped_files(guard,image,expected)
        for module in tuple(sys.modules.values()):
            filename=getattr(module,'__file__',None)
            if filename and Path(filename).is_file():guard.capture(Path(filename).resolve(strict=True))
        guard.recheck()
        result.update(cases=rows,comparisons=len(rows),failures=failures,original_loader=proof,
            actual_HIA_image=expected,native_build=dict(path=str(a.native_build/'RESULT.json'),**support.pin(nbraw)),
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True)
        assert not failures,failures
        result['status']='PASS'
    except BaseException:
        result.update(cases=rows,failures=failures,traceback=traceback.format_exc());raise
    finally:
        for image in images.values():image.close()
        result['elapsed_seconds']=time.monotonic()-start;support.write(a.output/'RESULT.json',result)
        print(json.dumps(dict(status=result['status'],comparisons=len(rows),failures=len(failures),elapsed_seconds=result['elapsed_seconds'])),flush=True)
if __name__=='__main__':main()
