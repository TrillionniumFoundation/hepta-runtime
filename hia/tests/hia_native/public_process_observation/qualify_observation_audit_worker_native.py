#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Construct native retained workers and execute the original physical controls.

The original HIA images, physical() body and assertions are unchanged. A
recorded exact-inverse adapter changes only private constructor symbol binding.
The separately observed test object uses a raw-syscall synchronization adapter
because the production raw threads never enter libc or foreign TLS.
"""
import argparse
import ast
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import traceback
from types import ModuleType

PREFIX="authoring/public_process_v1/"
TESTS="tests/hia_native/public_process_observation/"
MKDIR_QUALIFIER_SHA="a7f7987830ec8efe2b156946e51e1d5b2cb572f10a8fc43e0832cfcb543e22f5"
SUPPORT_SHA="7d4c0bfae6d7ab4f4e458d415887bba384b8cc22dfe0ed011c4b29800a20ee4a"
PROJECTION_SHA="99ea8502958e55ed48c7ff045e1e5f42420ff2ba201f65cc20bc0782451626b9"

def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def write(path,value):
    path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
def original_item(raw,name,kind):
    text=raw.decode()
    nodes=[n for n in ast.parse(text).body if isinstance(n,kind) and n.name==name]
    assert len(nodes)==1 and not nodes[0].decorator_list
    return ast.get_source_segment(text,nodes[0]).encode()
def replace_once(raw,before,after):
    assert raw.count(before)==1,(before,raw.count(before))
    changed=raw.replace(before,after)
    assert changed.replace(after,before)==raw
    return changed

EXPORTS=r'''
.intel_syntax noprefix
.section .text
.global test_native_service_new
test_native_service_new: jmp runtime_observation_audit_service_new_native
.global test_native_service_free
test_native_service_free: jmp runtime_observation_audit_service_free_native
.global test_native_service_retained
test_native_service_retained: jmp runtime_observation_audit_service_retained_native
.global test_native_start
test_native_start: jmp runtime_observation_audit_start_native
.global test_native_poll
test_native_poll: jmp runtime_observation_audit_poll_native
.global test_native_trace
test_native_trace: jmp runtime_observation_audit_trace_native
.global test_native_drop
test_native_drop: jmp runtime_observation_audit_drop_native
.global test_native_statx_global
test_native_statx_global:
    push rbx
    lea rbx,[rip+.Ltest_process_anchor]
    mov rdi,rbx
    call hia_runtime_statx_native_init
    test eax,eax
    jnz .Ltest_anchor_failed
    mov rax,rbx
    pop rbx
    ret
.Ltest_anchor_failed:
    xor eax,eax
    pop rbx
    ret
.ifdef HIA_OBSERVATION_AUDIT_NATIVE_OBSERVED
.global hia_observation_audit_mkdir_native_observed
.hidden hia_observation_audit_mkdir_native_observed
hia_observation_audit_mkdir_native_observed:
    jmp hia_observation_audit_mkdir_observed
.endif
/* Only the test export object contains storage. The production graph must
 * provide its real process anchor; this factory is not installed qualification. */
.section .bss
.balign 8
.Ltest_process_anchor:
    .skip 32
.section .note.GNU-stack,"",@progbits
'''

OBSERVATION_SUPPORT=r'''
/* Test synchronization only: no production owner or HIA decision lives here.
 * All original observation data and control flow below remain byte-exact after
 * reversing the explicit private synchronization/type substitutions. */
#include <stdatomic.h>
struct native_observer_mutex { _Atomic unsigned int value; };
struct native_observer_condition { _Atomic unsigned int sequence; };
static long native_observer_syscall(long n,long a,long b,long c,long d,long e,long f){
    register long r10 __asm__("r10")=d;
    register long r8 __asm__("r8")=e;
    register long r9 __asm__("r9")=f;
    long result;
    __asm__ volatile("syscall":"=a"(result):"a"(n),"D"(a),"S"(b),"d"(c),
                     "r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");
    return result;
}
static long native_observer_gettid(void){
    return native_observer_syscall(SYS_gettid,0,0,0,0,0,0);
}
static int native_observer_clock(clockid_t clock,struct timespec *value){
    long result=native_observer_syscall(SYS_clock_gettime,clock,(long)value,0,0,0,0);
    return result<0?-1:0;
}
static int native_observer_mutex_lock(struct native_observer_mutex *m){
    unsigned int expected=0;
    if(atomic_compare_exchange_strong_explicit(&m->value,&expected,1,
          memory_order_acquire,memory_order_relaxed))return 0;
    for(;;){
        if(atomic_exchange_explicit(&m->value,2,memory_order_acquire)==0)return 0;
        long result=native_observer_syscall(SYS_futex,(long)&m->value,FUTEX_WAIT_PRIVATE,2,0,0,0);
        if(result!=0&&result!=-EAGAIN&&result!=-EINTR)return (int)-result;
    }
}
static int native_observer_mutex_unlock(struct native_observer_mutex *m){
    unsigned int previous=atomic_exchange_explicit(&m->value,0,memory_order_release);
    if(previous==2){
        long result=native_observer_syscall(SYS_futex,(long)&m->value,FUTEX_WAKE_PRIVATE,1,0,0,0);
        if(result<0)return (int)-result;
    }
    return 0;
}
static int native_observer_broadcast(struct native_observer_condition *c){
    atomic_fetch_add_explicit(&c->sequence,1,memory_order_release);
    long result=native_observer_syscall(SYS_futex,(long)&c->sequence,FUTEX_WAKE_PRIVATE,INT_MAX,0,0,0);
    return result<0?(int)-result:0;
}
/* The original pthread wait is an opaque synchronization call. Preserve
 * that compiler boundary here: the observed GCC 15 IPA specialization otherwise
 * hoists the private released predicate across this acquire/release wait.
 * This changes only test support; the original predicate and deadline stay intact. */
__attribute__((noipa))
static int native_observer_timedwait(struct native_observer_condition *c,
    struct native_observer_mutex *m,const struct timespec *absolute){
    unsigned int before=atomic_load_explicit(&c->sequence,memory_order_acquire);
    int error=native_observer_mutex_unlock(m);
    if(error)return error;
    long result;
    do {
        result=native_observer_syscall(SYS_futex,(long)&c->sequence,
            FUTEX_WAIT_BITSET_PRIVATE|FUTEX_CLOCK_REALTIME,before,(long)absolute,0,FUTEX_BITSET_MATCH_ANY);
    } while(result==-EINTR);
    error=native_observer_mutex_lock(m);
    if(error)return error;
    return result==0||result==-EAGAIN?0:(int)-result;
}
static long native_observer_spurious(void *owner){
    return native_observer_syscall(SYS_futex,(long)((unsigned char*)owner+64),
                                   FUTEX_WAKE_PRIVATE,INT_MAX,0,0,0);
}
void *memcpy(void *dst,const void *src,size_t n){
    volatile unsigned char *d=dst;
    const volatile unsigned char *s=src;
    for(size_t i=0;i<n;i++)d[i]=s[i];
    return dst;
}
void *memset(void *dst,int value,size_t n){
    volatile unsigned char *d=dst;
    for(size_t i=0;i<n;i++)d[i]=(unsigned char)value;
    return dst;
}
'''

def observer_source(original):
    marker=b"static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;\n"
    assert original.count(marker)==1
    replacements=[
        (marker,b"static struct native_observer_mutex lock={0};\n"),
        (b"static pthread_cond_t changed=PTHREAD_COND_INITIALIZER;\n",
         b"static struct native_observer_condition changed={0};\n"),
        (b"pthread_mutex_lock(",b"native_observer_mutex_lock("),
        (b"pthread_mutex_unlock(",b"native_observer_mutex_unlock("),
        (b"pthread_cond_broadcast(",b"native_observer_broadcast("),
        (b"pthread_cond_timedwait(",b"native_observer_timedwait("),
        (b"clock_gettime(CLOCK_REALTIME,",b"native_observer_clock(CLOCK_REALTIME,"),
        (b"syscall(SYS_gettid)",b"native_observer_gettid()"),
        (b"syscall(SYS_futex,(unsigned char*)owner+64,FUTEX_WAKE_PRIVATE,INT_MAX,NULL,NULL,0)",
         b"native_observer_spurious(owner)"),
    ]
    changed=original
    proof=[]
    for before,after in replacements:
        count=changed.count(before)
        assert count>0 and changed.count(after)==0
        changed=changed.replace(before,after)
        proof.append(dict(before=before.decode(),after=after.decode(),count=count))
    at=changed.index(b"static struct native_observer_mutex lock=")
    prefix=OBSERVATION_SUPPORT.encode()
    changed=changed[:at]+prefix+changed[at:]
    inverse=changed.replace(prefix,b"",1)
    for before,after in reversed(replacements):
        inverse=inverse.replace(after,before)
    assert inverse==original
    for forbidden in (b"pthread_mutex_lock(",b"pthread_cond_timedwait(",b"__errno_location("):
        assert forbidden not in changed
    return changed,dict(original=pin(original),derived=pin(changed),whole_inverse_exact=True,
        replacements=proof,mechanical_support=pin(prefix),
        original_realtime_deadline_seconds=10,eintr_keeps_original_absolute_deadline=True,
        original_observation_logic_unchanged=True,production_linked=False)

def adapter(original,guard,args,support,proof):
    source=guard.capture(args.runtime/(TESTS+"qualify_observation_audit_worker.py"))
    runtime=original_item(source,"Runtime",ast.ClassDef)
    changed=runtime
    names=[
        ("runtime_observation_audit_service_new","test_native_service_new"),
        ("runtime_observation_audit_service_free","test_native_service_free"),
        ("runtime_observation_audit_service_retained","test_native_service_retained"),
        ("runtime_observation_audit_start","test_native_start"),
        ("runtime_observation_audit_poll","test_native_poll"),
        ("runtime_observation_audit_drop","test_native_drop"),
        ("runtime_observation_audit_trace","test_native_trace"),
        ("hia_runtime_statx_global","test_native_statx_global"),
        ("mode=ctypes.RTLD_GLOBAL","mode=ctypes.RTLD_LOCAL"),
    ]
    for before,after in names:
        changed=replace_once(changed,before.encode(),after.encode())
    inverse=changed
    for before,after in reversed(names):
        inverse=inverse.replace(after.encode(),before.encode())
    assert inverse==runtime
    path=args.output/"original-runtime-constructor-native-adapter.py"
    path.write_bytes(changed)
    guard.capture(path)
    exec(compile(changed,str(path),"exec"),original.__dict__)
    bound=original.Runtime
    frozen_inputs=[]
    class EvidenceRuntime(bound):
        def begin(self,root,line):
            wire=original.frozen(root,line)
            path=args.output/("input-"+str(len(frozen_inputs))+".bin")
            path.write_bytes(wire)
            guard.capture(path)
            frozen_inputs.append(dict(path=str(path),identity=pin(wire),root=str(root)))
            if root.is_file():
                guard.capture(root)
            return super().begin(root,line)
    original.Runtime=EvidenceRuntime
    physical=original_item(source,"physical",ast.FunctionDef)
    raw=original_item(source,"raw_worker_controls",ast.FunctionDef)
    proof.update(runtime_adapter=dict(original=pin(runtime),derived=pin(changed),
        replacements=names,whole_inverse_exact=True,only_private_symbol_binding_changed=True),
        original_physical_function=pin(physical),original_raw_function=pin(raw))
    return frozen_inputs

def construct(args,guard,util,original,construction,build):
    native=args.metadata_native
    append=args.append_native
    for name,expected in (
        ("statx_metadata_native_bridge.S","05bc2608466ac86c3ca547240eeaedc213f28d3c5a0d29270cedf49faf929f5e"),
        ("statx_availability_native_bridge.S","c35da90361e0658f5a53959f0b4aeea03d4a3a8770e10b75afd8e490f46bab1a"),
        ("statx_metadata_native_bridge.h","652088355210fe44b45a547513a37c7f134badd2e12643c092b4368b16407b53"),
    ):
        assert pin(guard.capture(native/name))["sha256"]==expected
    for name,expected in (
        ("observation_audit_metadata_native_bridge.S","3a895b6160b094e7d830354b3da5ca5b39015da18ad1d6f82036677f7464b9e6"),
        ("observation_audit_metadata_native_bridge.h","b4f8fa35244ba455fd94d8d402a525ed9305bf7bb844061f8b0c9af7f6b87c61"),
    ):
        assert pin(guard.capture(append/name))["sha256"]==expected
    paths={
        "metadata":native/"statx_metadata_native_bridge.S",
        "availability":native/"statx_availability_native_bridge.S",
        "mkdir":args.runtime/(PREFIX+"observation_audit_mkdir_native_bridge.S"),
        "worker":args.runtime/(PREFIX+"observation_audit_worker_native_bridge.S"),
    }
    for name,expected in (
        ("observation_audit_mkdir_native_bridge.S","42c9f11b45fc512eb3e3b9f01ed192aceddc1685fe1ebeba6b1bda96a2761d83"),
        ("observation_audit_mkdir_native_bridge.h","b618d66409016b0edc3cb73bc6d229a01f372147ac53be55edd4151c15ebc985"),
        ("observation_audit_worker_native_bridge.S","78c901907600c2119e72587981e3e2ef04a2edfc9be717cbbb84f231e64c1c32"),
        ("observation_audit_worker_native_bridge.h","868d073206d537cf1b8a8c1c14937f7c4ec6b02e1ecd0f5a31205fb4dba772f3"),
    ):
        assert pin(guard.capture(args.runtime/(PREFIX+name)))["sha256"]==expected
    projection=util.module(append/"observation_audit_metadata_native_projection.py",
        guard,"worker_native_append_projection",PROJECTION_SHA)
    old=guard.capture(args.audit_build/construction["assembly"],construction["assembly_identity"])
    old_bridge=guard.capture(args.runtime/(PREFIX+"observation_audit_metadata_bridge.S"))
    combined,whole=projection.derive_combined(old,old_bridge)
    new_bridge,bridge_proof=projection.derive(old_bridge)
    assert new_bridge==guard.capture(append/"observation_audit_metadata_native_bridge.S")
    assert pin(combined)["sha256"]=="ba92b2bf0a014d32145b24e957f2fb0833ef02a3ffa1ddf27b81a968bedf3a22"
    combined_path=args.output/"combined-native.S"
    combined_path.write_bytes(combined)
    guard.capture(combined_path)
    paths={"append":combined_path,**paths}
    production=[]
    for name,path in paths.items():
        guard.capture(path)
        obj=args.output/("production-"+name+".o")
        build.run("assemble-production-"+name,[build.tools["as"],"--64","-o",obj,path])
        guard.capture(obj)
        production.append(obj)
    elf=args.output/"retained-audit-native.elf"
    build.run("production-link",[build.tools["ld"],"-nostdlib","-static","--no-dynamic-linker",
        "-z","noexecstack","-e","runtime_observation_audit_service_new_native",
        "-Ttext=0x100000","-o",elf,*production])
    raw=guard.capture(elf)
    headers=build.run("production-program-headers",[build.tools["readelf"],"-lW",elf])
    relocations=build.run("production-relocations",[build.tools["readelf"],"-rW",elf])
    dynamic=build.run("production-dynamic",[build.tools["readelf"],"-dW",elf])
    build.run("production-sections",[build.tools["readelf"],"-SW",elf])
    build.run("production-symbols",[build.tools["nm"],"-an",elf])
    assert b"INTERP" not in headers and b"RWE" not in headers and b"GNU_STACK" in headers
    assert b"There are no relocations" in relocations and b"There is no dynamic section" in dynamic
    offset=struct.unpack_from("<Q",raw,40)[0]
    size,count,names=struct.unpack_from("<HHH",raw,58)
    sections=[struct.unpack_from("<IIQQQQIIQQ",raw,offset+i*size) for i in range(count)]
    strings=raw[sections[names][4]:sections[names][4]+sections[names][5]]
    allocated=[(strings[e[0]:].split(b"\0",1)[0].decode(),e[2],e[5])
        for e in sections if e[2]&2 and e[5]]
    assert len(allocated)==1 and allocated[0][0]==".text" and allocated[0][1]==6,allocated
    proof=dict(metadata_projection=whole,metadata_bridge_projection=bridge_proof,
        production_elf=dict(path=str(elf),identity=pin(raw)),
        production_nonempty_allocated_sections=allocated,
        production_has_no_libc_TLS_static_storage=True,
        hia_owners_and_original_append_pump_unchanged=True,
        anchor_translation_units=1,actual_installed_anchor_qualified=False,
        whole_public_execution_graph_qualified=False)
    test_objects=list(production)
    if args.observed:
        before=b"""ja_fdatasync:
    JA_ZEROS 32,4
    mov rdi, [r14 + 24]
    call ja_handle
    mov rdi, rax
    mov eax, 75
    syscall
    jmp ja_kernel_return
"""
        after=before.replace(b"    mov eax, 75\n",b"""    /* Original test-only barrier before the actual syscall. */
    sub rsp, 16
    mov [rsp], rdi
    call hia_observation_audit_sync_observed
    mov rdi, [rsp]
    add rsp, 16
    test rax, rax
    jnz ja_kernel_return
    mov eax, 75
""")
        changed=replace_once(combined,before,after)
        modified_path=args.output/"combined-observed.S"
        modified_path.write_bytes(changed)
        guard.capture(modified_path)
        worker=guard.capture(paths["worker"])
        worker_before=b".Loan_worker_appended:\n    mov [rsp+24],rax\n"
        worker_after=worker_before+b"""    /* Test-only readback while the same worker owns the actual result. */
    mov rdi,[r12+24]
    mov rsi,rax
    mov rdx,[r13+48]
    call hia_observation_audit_return_observed
    mov rax,[rsp+24]
"""
        changed_worker=replace_once(worker,worker_before,worker_after)
        worker_path=args.output/"worker-observed.S"
        worker_path.write_bytes(changed_worker)
        guard.capture(worker_path)
        test_objects=[]
        observed_paths=dict(paths,append=modified_path,worker=worker_path)
        for name,path in observed_paths.items():
            obj=args.output/("observed-"+name+".o")
            defs=["--defsym","HIA_OBSERVATION_AUDIT_NATIVE_OBSERVED=1"] if name in ("mkdir","worker") else []
            build.run("assemble-observed-"+name,[build.tools["as"],"--64",*defs,"-o",obj,path])
            guard.capture(obj)
            test_objects.append(obj)
        observer=guard.capture(args.runtime/(TESTS+"audit_test_observer.c"))
        observer_changed,observer_proof=observer_source(observer)
        observer_path=args.output/"observer-native-test.c"
        observer_path.write_bytes(observer_changed)
        guard.capture(observer_path)
        selected=shutil.which("cc")
        assert selected is not None
        cc=Path(selected).resolve(strict=True)
        build.selected["cc"]=dict(selected=selected,resolved=str(cc),identity=pin(guard.capture(cc)))
        build.tools["cc"]=cc
        obj=args.output/"observer-native-test.o"
        build.run("compile-test-observer",[cc,"-std=c11","-O2","-g0","-fPIC",
            "-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-unwind-tables",
            "-fno-asynchronous-unwind-tables","-Wall","-Wextra","-Werror",
            "-c",observer_path,"-o",obj])
        guard.capture(obj)
        undefined=build.run("test-observer-undefined",[build.tools["nm"],"-u",obj])
        required={line.split()[-1].decode() for line in undefined.splitlines()}
        assert required<={
            "jobs_audit_output","jobs_audit_invoke","jobs_audit_pending_token","_GLOBAL_OFFSET_TABLE_"
        },required
        test_objects.append(obj)
        proof["observed"]=dict(test_only=True,observer=observer_proof,
            observer_undefined_symbols=sorted(required),
            sync_hook=dict(before=pin(combined),after=pin(changed),whole_inverse_exact=True,
                exact_before=before.decode(),exact_after=after.decode()),
            return_hook=dict(before=pin(worker),after=pin(changed_worker),whole_inverse_exact=True,
                exact_before=worker_before.decode(),exact_after=worker_after.decode()))
    exports=args.output/"test-native-exports.S"
    exports.write_text(EXPORTS)
    guard.capture(exports)
    export_object=args.output/"test-native-exports.o"
    defs=["--defsym","HIA_OBSERVATION_AUDIT_NATIVE_OBSERVED=1"] if args.observed else []
    build.run("assemble-test-exports",[build.tools["as"],"--64",*defs,"-o",export_object,exports])
    guard.capture(export_object)
    test_objects.append(export_object)
    library=args.output/"retained-audit-native-test.so"
    build.run("test-library-link",[build.tools["ld"],"-shared","-Bsymbolic","-z","defs",
        "-z","noexecstack","-o",library,*test_objects])
    guard.capture(library)
    dynamic=build.run("test-library-dynamic",[build.tools["readelf"],"-dW",library])
    assert b"NEEDED" not in dynamic
    proof["test_library"]=dict(path=str(library),identity=pin(library.read_bytes()),
        no_libc_dependency=True,test_only_process_anchor_factory=True)
    return library,proof

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","audit-build","metadata-native","append-native","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--observed",action="store_true")
    args=parser.parse_args()
    for name in ("runtime","hepta","cold","audit_build","metadata_native","append_native"):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.absolute()
    args.output.mkdir()
    result=dict(schema="hepta.runtime.observation-audit-worker-native.v1",status="FAIL",
                observed=args.observed)
    images={}
    try:
        path=args.runtime/(TESTS+"qualify_observation_audit_mkdir_native.py")
        raw=path.read_bytes()
        assert pin(raw)["sha256"]==MKDIR_QUALIFIER_SHA
        util=ModuleType("worker_native_input_support")
        util.__file__=str(path)
        exec(compile(raw,str(path),"exec"),util.__dict__)
        guard=util.Guard()
        guard.capture(path,pin(raw))
        guard.capture(Path(__file__))
        assert Path(__file__).read_bytes()==guard.capture(args.runtime/(TESTS+Path(__file__).name))
        for name in ("LD_PRELOAD","LD_AUDIT","LD_LIBRARY_PATH"):
            assert not os.environ.get(name),name
        support=util.module(args.runtime/(TESTS+"finish_support.py"),guard,"worker_native_audit_admission",SUPPORT_SHA)
        compiler,construction,images,original=support.admit_audit(args.runtime,args.hepta,args.cold,
            args.audit_build,args.output,guard)
        current=args.output/"full-compiler-readback/COMPILER_ADMISSION.json"
        current_raw=guard.capture(current)
        assert json.loads(current_raw)==compiler.authority
        build=util.Build(args,guard)
        library,proof=construct(args,guard,util,original,construction,build)
        inputs=adapter(original,guard,args,support,proof)
        proof.update(status="PASS",mode="observed" if args.observed else "production",
            compiler_admission=dict(path=str(current),identity=pin(current_raw)),
            original_audit_construction=dict(path=str(args.audit_build/"CONSTRUCTION.json"),
                identity=pin(guard.raw[(args.audit_build/"CONSTRUCTION.json").absolute()])))
        write(args.output/"CONSTRUCTION.json",proof)
        guard.capture(args.output/"CONSTRUCTION.json")
        rows=original.physical(args,images,library,library,args.observed)
        assert len(rows)==(5 if args.observed else 2)
        raw_rows=[] if args.observed else original.raw_worker_controls(images["worker"])
        if not args.observed:
            assert len(raw_rows)==41
        # Capture actual fixture files and observations after the complete
        # original cleanup checks. Frozen request bytes were captured at begin.
        fixtures={}
        for root,dirs,files in os.walk(args.output):
            for name in files:
                path=Path(root)/name
                if path not in guard.raw:
                    fixtures[str(path)]=pin(guard.capture(path))
        compiler._recheck()
        build.recheck()
        guard.recheck()
        result.update(status="PASS",physical=rows,physical_count=len(rows),
            original_raw_controls=raw_rows,original_raw_count=len(raw_rows),
            construction=proof,frozen_inputs=inputs,terminal_fixtures=fixtures,
            actual_tools=build.selected,commands=build.rows,
            qualification_inputs=guard.identities(),all_inputs_terminal_reread=True,
            same_worker_drives_actual_append_continuation=True,
            original_physical_assertions_and_time_limits_unchanged=True,
            caller_detaches_delivery_only=True,no_libc_or_tls_in_worker=True,
            actual_syscall_sync_and_worker_lifecycle=True,
            actual_persistent_filesystem=True,actual_installed_anchor_qualified=False,
            installed_public_route_qualified=False,whole_public_execution_graph_qualified=False,
            retained_zero_is_not_thread_join=True)
    except BaseException as error:
        result.update(error_type=type(error).__name__,error=str(error),traceback=traceback.format_exc())
        raise
    finally:
        for image in images.values():
            image.close()
        write(args.output/"RESULT.json",result)
    print(json.dumps(dict(status="PASS",output=str(args.output),observed=args.observed,
        physical=result["physical_count"],original_raw=result["original_raw_count"])),flush=True)

if __name__=="__main__":
    main()
