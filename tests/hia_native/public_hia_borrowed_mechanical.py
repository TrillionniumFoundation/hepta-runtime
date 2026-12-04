#!/usr/bin/env python3
"""Qualify captured-span mechanics with adversarial private-registry fixtures."""
from __future__ import annotations
import argparse,ctypes as C,fcntl,hashlib,json,mmap,os,struct,subprocess,time,traceback
from pathlib import Path
U=C.c_uint64;I=C.c_int64;PTR=C.c_void_p;CALL=C.CFUNCTYPE(U,PTR,U,PTR,U,PTR,U)
STATE=192<<20;DEST=160<<20;QUANTUM=1<<20;CAPACITY=1048832+8*QUANTUM
RAW_OFFSET=1048624+7*QUANTUM;RAW=bytes(range(256))*512+b"complete-tail-12345"
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
GET=lambda address,offset:U.from_address(address+offset).value
def PUT(address,offset,value):U.from_address(address+offset).value=value
def need(value,message):
    if not value:raise AssertionError(message)
def write(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
WRAPPER=""".intel_syntax noprefix
.section .text
.global captured_span_test_result
captured_span_test_result:
    push rbx
    mov rbx,rcx
    call runtime_configuration_borrow_snapshot
    mov [rbx],rax
    mov [rbx+8],rdx
    mov [rbx+16],rcx
    mov [rbx+24],r8
    mov [rbx+32],r9
    mov [rbx+40],r10
    mov [rbx+48],r11
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
"""
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","service","output"):parser.add_argument("--"+name,type=Path,required=True)
    a=parser.parse_args();a.output.mkdir(parents=True,exist_ok=False);os.umask(0o077);started=time.monotonic()
    files=[a.runtime/"asm/public_hia_owner_hub_borrowed.S",a.runtime/"scripts/runtime_mcp_configuration_borrow.S",a.runtime/"scripts/runtime_mcp_configuration_snapshot_borrow.S"]
    text="\n".join(path.read_text() for path in files)+"\n"+WRAPPER
    (a.output/"complete-mechanical.S").write_text(text)
    subprocess.run(["as","--64","-o",str(a.output/"mechanical.o"),str(a.output/"complete-mechanical.S")],check=True,capture_output=True)
    subprocess.run(["ld","-shared","-Bsymbolic","-o",str(a.output/"mechanical.so"),str(a.output/"mechanical.o")],check=True,capture_output=True)
    lib=C.CDLL(str(a.output/"mechanical.so"))
    for name,types in {"runtime_hia_hub_create":[PTR,U],"runtime_hia_request_start":[PTR,PTR,PTR,U],"runtime_hia_request_poll":[PTR],"runtime_hia_request_drop":[PTR],"runtime_hia_request_reset":[PTR],"runtime_hia_hub_shutdown":[PTR],"runtime_hia_hub_destroy":[PTR],"captured_span_test_result":[PTR,U,U,PTR]}.items():
        method=getattr(lib,name);method.argtypes=types;method.restype=I
    capture=C.create_string_buffer(CAPACITY);control=C.create_string_buffer(1088)
    first=(U*3)();second=(U*3)();wp=C.addressof(capture);cp=C.addressof(control)
    lockdir=a.output/"locks";lockdir.mkdir(mode=0o700);fds=[]
    for name in ("controller.owner.lock","controller.lock"):
        fd=os.open(lockdir/name,os.O_RDWR|os.O_CREAT|os.O_CLOEXEC,0o600);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);fds.append(fd)
    fd_identity=[(os.fstat(fd).st_dev,os.fstat(fd).st_ino) for fd in fds]
    def initialise():
        C.memset(cp,0,len(control));C.memset(wp,0,CAPACITY)
        PUT(cp,0,C.addressof(second));PUT(cp,8,2);PUT(cp,1024,wp);PUT(cp,1032,CAPACITY)
        first[:]=(0,1,fds[0]);second[:]=(C.addressof(first),2,fds[1])
        PUT(wp,0,int.from_bytes(b"HRCFGO01","little"));PUT(wp,24,1);PUT(wp,48,1);PUT(wp,56,2)
        PUT(wp,65000,QUANTUM);PUT(wp,65096,len(RAW));PUT(wp,65104,1);C.memmove(wp+RAW_OFFSET,RAW,len(RAW))
    initialise();pristine=C.string_at(wp,CAPACITY)
    result=(U*7)();rows=[];calls=[];errors=[];ctx=0;policy_events=[];token=1
    def record(name,**other):rows.append({"case":name,"passed":True,**other})
    def descriptor(owner=1,legacy=2):
        before=C.string_at(wp,CAPACITY);control_before=C.string_at(cp,len(control));nodes=bytes(first)+bytes(second)
        result[:]=[0xA5A5A5A5A5A5A5A5]*7
        rc=lib.captured_span_test_result(cp,owner,legacy,result)
        need(C.string_at(wp,CAPACITY)==before and C.string_at(cp,len(control))==control_before and bytes(first)+bytes(second)==nodes,"descriptor lookup has no writes")
        return rc,list(result)
    rc,got=descriptor();need(rc==0 and got==[0,*fds,wp+RAW_OFFSET,len(RAW),RAW_OFFSET,wp],"complete pointer, extent and raw descriptor translation")
    record("complete-original-capture-and-token-translation")
    # The existing kernel descriptor domain includes zero and INT_MAX. No new
    # syscall uses these fixtures; this check concerns the original registry ABI.
    for owner_fd,legacy_fd in ((0,1),(2,3),(2147483646,2147483647)):
        first[2]=owner_fd;second[2]=legacy_fd;rc,got=descriptor()
        need(rc==0 and got[1:3]==[owner_fd,legacy_fd],"original full borrowed descriptor domain")
        record("complete-descriptor-domain-"+str(owner_fd))
    initialise()
    for owner,legacy in ((0,2),(1,0),(1,1),(2,1),(3,2),(1,(1<<64)-1)):
        rc,_=descriptor(owner,legacy);need(rc==-22,"invalid token pair");record("refused-token-"+str(owner)+"-"+str(legacy))
    # All corruptions are to the explicitly adversarial private fixture.
    mutations=[
      ("uninstalled",wp,24,0),("wrong-state-magic",wp,0,0),("missing-capture",wp,65104,0),("invalid-capture-flag",wp,65104,2),
      ("empty-raw",wp,65096,0),("raw-outside-original-region",wp,65096,QUANTUM-63),
      ("short-original-workspace",cp,1032,9437439),("capacity-pointer-overflow",cp,1032,(1<<64)-1),
      ("quantum-too-small",wp,65000,QUANTUM//2),("quantum-not-power-of-two",wp,65000,QUANTUM+1),
      ("quantum-full-region-unmapped",wp,65000,QUANTUM*2),("quantum-multiplication-overflow",wp,65000,1<<63),
      ("wrong-owner-token",wp,48,3),("wrong-legacy-token",wp,56,3),("counter-before-owner",cp,8,0),
      ("missing-registry",cp,0,0),("registry-token-zero",C.addressof(second),8,0),
      ("registry-token-over-counter",C.addressof(second),8,3),("registry-order-loop",C.addressof(first),0,C.addressof(second)),
      ("descriptor-over-int-max",C.addressof(first),16,2147483648),("descriptor-negative",C.addressof(first),16,(1<<64)-1),
      ("duplicate-kernel-descriptor",C.addressof(first),16,fds[1])]
    for name,pointer,offset,value in mutations:
        old=GET(pointer,offset);PUT(pointer,offset,value);rc,_=descriptor();need(rc==-22,("invalid private capture admitted",name));PUT(pointer,offset,old);record(name)
    PUT(wp,65000,0);rc,got=descriptor();need(rc==0 and got[3:]==[wp+RAW_OFFSET,len(RAW),RAW_OFFSET,wp],"original implicit quantum retained");PUT(wp,65000,QUANTUM);record("zero-means-original-one-mib-quantum")
    @CALL
    def policy(s,n,o,c,w,z):
        try:
            need(z==STATE and c>=4096,"unchanged original state and output domain")
            event=policy_events.pop(0);code=event(s,n,o,c,w,z);calls.append(code);return code
        except BaseException:errors.append(traceback.format_exc());PUT(w,32792,0);return 0xffffffff
    @CALL
    def companion(*unused):errors.append("unrequested companion execution");return 0xffffffff
    service_raw=a.service.read_bytes();service=C.create_string_buffer(service_raw);manifest=C.create_string_buffer(b"/fixed/controller");digest=C.create_string_buffer(b"a"*64)
    administrator=(U*12)(int.from_bytes(b"HHUBCF01","little"),C.addressof(service),len(service_raw),C.cast(policy,PTR).value,C.cast(companion,PTR).value,C.cast(companion,PTR).value,0,C.addressof(manifest),17,C.addressof(digest),64,0)
    ctx=lib.runtime_hia_hub_create(administrator,96);need(ctx>0,"create original fixed-size mechanical hub");state=GET(ctx,8)
    def bind():
        for off,value in ((64,cp),(72,1),(80,2),(88,wp+RAW_OFFSET),(96,len(RAW)),(104,RAW_OFFSET),(112,fds[0]),(120,fds[1])):PUT(ctx,off,value)
    bind()
    def terminal(code=64):
        def event(s,n,o,c,w,z):
            PUT(w,32792,64 if code==64 else 0);return code
        return event
    def cleanup(future):
        policy_events[:]=[terminal(0xfffffff7)]
        need(lib.runtime_hia_request_drop(future)==0 and not policy_events and not errors,"actual terminal drop after malformed action")
        need(lib.runtime_hia_request_reset(future)==0,"terminal future reset")
    def check_chunk(name,at,size,valid,reserved=None,mutation=None):
        nonlocal token
        request_raw=b"unchanged complete fixture request"
        request=C.create_string_buffer(request_raw);future=C.create_string_buffer(4096);fp=C.addressof(future);PUT(fp,456,0x102)
        C.memset(state+DEST,0xD9,32<<20)
        for off,value in ((32768,1),(32776,0),(32784,0),(32792,0)):PUT(state,off,value)
        expected=bytearray(C.string_at(state,STATE))
        struct.pack_into("<Q",expected,32784,token)
        if valid:
            expected[DEST:DEST+size]=RAW[at:at+size]
            struct.pack_into("<Q",expected,8,0);struct.pack_into("<Q",expected,32792,64)
        changed=None
        if mutation:
            pointer,offset,value=mutation;changed=(pointer,offset,GET(pointer,offset));PUT(pointer,offset,value)
        def action(s,n,o,c,w,z):
            need(C.string_at(s,n)==request_raw,"whole request lifetime")
            C.memset(o,0,128);PUT(o,0,at);PUT(o,8,size)
            if reserved is not None:PUT(o,reserved,1)
            PUT(w,32784,token);return 9
        def complete(s,n,o,c,w,z):
            need(GET(w,8)==0 and C.string_at(w+DEST,size)==RAW[at:at+size],"complete source chunk bytes")
            return terminal()(s,n,o,c,w,z)
        policy_events[:]=[action,complete] if valid else [action]
        rc=lib.runtime_hia_request_start(future,ctx,request,len(request_raw))
        need(not errors and not policy_events,("unexpected callback behavior",errors,policy_events))
        need(rc==(0 if valid else -22),("bounded action result",name,rc))
        actual=C.string_at(state,STATE);need(actual==expected,("entire 192 MiB state differs outside the exact permitted action",name));del actual,expected
        need(C.string_at(request,len(request_raw))==request_raw,"borrowed request is unchanged")
        if changed:PUT(*changed)
        need(C.string_at(wp,CAPACITY)==pristine,"entire original captured workspace is unchanged")
        if valid:need(GET(fp,8)==2 and GET(ctx,40)==0 and lib.runtime_hia_request_reset(future)==0,"real terminal ownership")
        else:need(GET(fp,8)==1 and GET(ctx,40)==1,"malformed action retains active future");cleanup(future)
        record(name,offset=at,size=size,valid=valid);token+=1
    for at,size in ((0,1),(0,65536),(65535,2),(65536,65536),(len(RAW)-1,1),(len(RAW)-65536,65536)):
        check_chunk("full-capture-chunk-"+str(at)+"-"+str(size),at,size,True)
    for at,size in ((0,0),(0,65537),(0,(1<<64)-1),(len(RAW),1),(len(RAW)+1,1),((1<<64)-1,1),(len(RAW)-1,2)):
        check_chunk("invalid-capture-span-"+str(at)+"-"+str(size),at,size,False)
    for offset in range(16,128,8):check_chunk("reserved-plan-word-"+str(offset),0,1,False,reserved=offset)
    for off in (64,72,80,88,96,104,112,120):
        value=0 if off==64 else GET(ctx,off)+1
        check_chunk("live-binding-drift-"+str(off),0,1,False,mutation=(ctx,off,value))
    for name,pointer,offset,value in mutations:
        check_chunk("live-"+name,0,1,False,mutation=(pointer,offset,value))
    # A second request after every refusal still copies the exact admitted data.
    check_chunk("successor-after-all-refusals",17,65536,True)
    for i,fd in enumerate(fds):
        st=os.fstat(fd);need((st.st_dev,st.st_ino)==fd_identity[i],"borrowed original descriptors preserved")
        other=os.open(lockdir/("controller.owner.lock" if i==0 else "controller.lock"),os.O_RDWR|os.O_CLOEXEC)
        try:
            try:fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:pass
            else:raise AssertionError("borrowed parent lock was released")
        finally:os.close(other)
    policy_events[:]=[terminal(0)]
    need(lib.runtime_hia_hub_shutdown(ctx)==0 and not policy_events and lib.runtime_hia_hub_destroy(ctx)==0,"actual shutdown and destruction")
    ctx=0
    for fd in fds:os.close(fd)
    result={"schema":"hepta.runtime.borrowed-capture.mechanical-controls.v1","status":"PASS","cases":rows,"case_count":len(rows),"native_policy_boundary_calls":len(calls),"full_192mib_state_compared_for_every_chunk_case":True,"whole_captured_workspace_compared":True,"parent_lock_ownership_preserved":True,"raw_pointer_resolution_component_qualified":True,"actual_installed_owner_qualified":False,"actual_hia_business_qualified":False,"service_large_configuration_qualified":False,"inputs":{str(p.relative_to(a.runtime)):PIN(p.read_bytes()) for p in files},"original_complete_service":PIN(service_raw),"elapsed_seconds":time.monotonic()-started}
    write(a.output/"report.json",result);print(json.dumps({k:v for k,v in result.items() if k!="cases"},sort_keys=True),flush=True)
if __name__=="__main__":
    try:main()
    except BaseException:
        # Native state and the process exit remain in the task's retained log.
        raise
