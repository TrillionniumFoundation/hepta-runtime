#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare original ssh_base/std execs, HIA actions and the CI-derived actor."""
import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import struct
import subprocess
import sys
import time
from types import ModuleType

from qualify_binding import pack,sha,word
from qualify_controller_startup import Guarded,native_call,LOADER_PIN
RUST_TEMPLATE="\nuse std::ffi::OsString;\nuse std::io::Write;\nuse std::os::unix::ffi::{OsStrExt,OsStringExt};\nuse std::os::unix::process::{CommandExt,ExitStatusExt};\nuse std::process::{Command,Stdio};\npub struct HostConfig { ssh_target: String }\nstruct Request { command: Command }\n#[allow(non_camel_case_types)]\nmod libc {\n    pub type c_ulong=std::os::raw::c_ulong;\n    pub const PR_SET_PDEATHSIG:i32=1;\n    pub const SIGKILL:i32=9;\n    unsafe extern \"C\" {\n        pub fn getpid()->i32;\n        pub fn getppid()->i32;\n        pub fn prctl(option:i32,...)->i32;\n        pub fn _exit(code:i32)->!;\n    }\n}\n__SSH_BASE__\nfn word(raw:&[u8],at:usize)->usize {u64::from_le_bytes(raw[at..at+8].try_into().unwrap()) as usize}\nfn field(raw:&[u8],at:&mut usize)->OsString {\n    let n=word(raw,*at);*at+=8;let value=OsString::from_vec(raw[*at..*at+n].to_vec());\n    assert_eq!(raw[*at+n],0);*at+=n+1;value\n}\nfn main(){\n    let args:Vec<_>=std::env::args_os().collect();\n    let raw=std::fs::read(&args[1]).unwrap();assert_eq!(&raw[..8],b\"HSDCMD01\");\n    let n=word(&raw,8);let program=OsString::from_vec(raw[64..64+n].to_vec());\n    let argc=word(&raw,16);let envc=word(&raw,24);let mut at=65+n;\n    let argv:Vec<_>=(0..argc).map(|_|field(&raw,&mut at)).collect();\n    let env:Vec<_>=(0..envc).map(|_|field(&raw,&mut at)).collect();assert_eq!(at,raw.len());\n    assert!(argc>=1);\n    let command=if args[4]==\"ssh\" {\n        assert_eq!(program,\"ssh\");assert_eq!(argc,12);\n        let host=HostConfig{ssh_target:argv[10].to_str().unwrap().to_owned()};\n        let mut command=ssh_base(&host);command.arg(&argv[11]);\n        assert_eq!(command.get_args().collect::<Vec<_>>(),argv[1..].iter().map(|a|a.as_os_str()).collect::<Vec<_>>());\n        command\n    } else {let mut command=Command::new(&program);command.arg0(&argv[0]);command.args(&argv[1..]);command};\n    let mut request=Request{command};\n    request.command.env_clear();\n    for item in env {\n        let b=item.as_bytes();let eq=b.iter().position(|c|*c==b'=').unwrap();\n        request.command.env(OsString::from_vec(b[..eq].to_vec()),OsString::from_vec(b[eq+1..].to_vec()));\n    }\n    request.command.current_dir(&args[3]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());\n__PRE_EXEC__\n    let (kind,value,pid,out,err)=match request.command.spawn() {\n        Err(error)=>(1u64,error.raw_os_error().unwrap() as u64,0u64,Vec::new(),Vec::new()),\n        Ok(child)=>{let pid=child.id() as u64;let output=child.wait_with_output().unwrap();\n                    (0u64,output.status.into_raw() as u64,pid,output.stdout,output.stderr)}\n    };\n    let mut output=std::fs::File::create(&args[2]).unwrap();\n    output.write_all(b\"EXORAC01\").unwrap();\n    for value in [kind,value,pid,out.len() as u64,err.len() as u64] {output.write_all(&value.to_le_bytes()).unwrap();}\n    output.write_all(&out).unwrap();output.write_all(&err).unwrap();\n}\n"
FIXED=[b"ssh",b"-T",b"-o",b"BatchMode=yes",b"-o",b"ConnectTimeout=8",
       b"-o",b"StrictHostKeyChecking=yes",b"-o",b"ForwardAgent=no"]

def original_item(text,anchor):
    assert text.count(anchor)==1
    start=text.index(anchor);at=text.index("{",start)+1;depth=1
    while depth:
        if text[at]=="{":depth+=1
        elif text[at]=="}":depth-=1
        at+=1
    return text[start:at]

def build_oracle(runtime,output):
    ssh=(runtime/"src/mcp/runtime/ssh.rs").read_bytes()
    direct=(runtime/"src/mcp/runtime/ssh_direct.rs").read_bytes()
    sys.path.insert(0,str(runtime/"authoring/public_process_v1"))
    from author_exec_path import REFERENCES,AUTHORITIES
    assert sha(ssh)==REFERENCES["src/mcp/runtime/ssh.rs"]
    assert sha(direct)==REFERENCES["src/mcp/runtime/ssh_direct.rs"]
    base=original_item(ssh.decode(),"pub fn ssh_base(")
    pre=original_item(direct.decode(),'\t\t#[cfg(target_os = "linux")]\n\t\t{')
    src=RUST_TEMPLATE.replace("__SSH_BASE__",base).replace("__PRE_EXEC__",pre)
    path=output/"original.rs";path.write_text(src)
    version=subprocess.check_output(["rustc","+1.95.0","-Vv"],text=True)
    assert "commit-hash: "+AUTHORITIES["rust_commit"] in version
    root=Path(subprocess.check_output(["rustc","+1.95.0","--print","sysroot"],text=True).strip())
    std=[]
    for row in AUTHORITIES["rust_std"]:
        path_std=root/"lib/rustlib/src/rust/library"/row["name"]
        raw=path_std.read_bytes()
        assert len(raw)==row["bytes"] and sha(raw)==row["sha256"]
        std.append(row)
    binary=output/"original"
    subprocess.run(["rustc","+1.95.0","--edition=2024","-O",str(path),"-o",str(binary)],check=True)
    return binary,dict(source_sha256=sha(src.encode()),ssh_base_sha256=sha(base.encode()),
        pre_exec_sha256=sha(pre.encode()),rust_version=version,std_sources=std,
        libc_version=subprocess.check_output(["ldd","--version"],text=True).splitlines()[0])

def command(program,argv,environment):
    strings=lambda values:b"".join(pack(len(v))+v+b"\0" for v in values)
    body=program+b"\0"+strings(argv)+strings(environment)
    return b"HSDCMD01"+pack(len(program),len(argv),len(environment),7,64+len(body),0,0)+body

def decode(raw):
    assert raw[:8]==b"EXORAC01" and len(raw)>=48
    kind,value,pid,out,err=struct.unpack_from("<5Q",raw,8)
    assert len(raw)==48+out+err
    return dict(kind=kind,value=value,pid=pid,stdout=raw[48:48+out].hex(),stderr=raw[48+out:].hex())

def trace_execs(path):
    raw=path.read_bytes();events=[]
    for line in raw.splitlines():
        if b"execve(" not in line or b" = " not in line:continue
        head,tail=line.rsplit(b" = ",1)
        strings=re.findall(rb'"((?:\\x[0-9a-fA-F]{2})*)"',head)
        values=[bytes.fromhex(s.replace(b"\\x",b"").decode()) for s in strings]
        if not values:continue
        code=None
        if tail.startswith(b"-1 "):
            name=tail.split()[1].decode();code=getattr(errno,name)
        elif not tail.startswith(b"0"):raise AssertionError(line)
        prefix=line[:line.index(b"execve(")].strip()
        pid=int(prefix.split()[0])
        events.append(dict(pid=pid,path=values[0],argv=values[1:],errno=code))
    assert events and events[0]["errno"] is None
    parent=events[0]["pid"]
    children=[row for row in events if row["pid"]!=parent]
    return children,dict(bytes=len(raw),sha256=sha(raw))

def policy_image(runtime,manifest,admission,source_name="public_process_exec_path_v1.hepta"):
    proof=json.loads(admission.read_bytes())
    profile=json.loads((runtime/"native/public_hia_service_compiler.json").read_bytes())
    assert proof["original_complete_admission_executed"] and proof["compiler"]==profile["compiler"]
    assert proof["source_identity"]["commit"]==profile["source_commit"]
    assert proof["source_identity"]["tree"]==profile["source_tree"]
    assert len(proof["original_physical_phase_readback"])==profile["native_cold"]["phase_count"]
    raw=(runtime/"scripts/hia_native_loader.py").read_bytes();assert sha(raw)==LOADER_PIN
    loader=ModuleType("exec_policy_test_loader")
    exec(compile(raw,str(runtime/"scripts/hia_native_loader.py"),"exec"),loader.__dict__)
    loader.COMPILER_COMMIT=profile["source_commit"]
    meta=json.loads(manifest.read_bytes())
    source=runtime/"authoring/public_process_v1/staged"/source_name
    assert meta["source_sha256"]==sha(source.read_bytes())
    assert meta["compiler_sha256"]==profile["compiler"]["sha256"]
    return loader.NativeModule(manifest,manifest_sha256=sha(manifest.read_bytes()))

BRIDGE_HARNESS=r'''
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <inttypes.h>
static uint64_t response,os_error,reserved,broken_magic,calls,allocations,releases;
extern int64_t ssh_exec_path(void *);
void *bridge_allocate(size_t n){allocations++;return calloc(1,n);}
void bridge_release(void *p){releases++;free(p);}
uint64_t bridge_image(const void *in,uint64_t n,void *out,uint64_t cap,void *work,uint64_t extent){
 (void)in;(void)n;(void)work;(void)extent;
 if(cap!=64||++calls!=1)abort();
 uint64_t raw[8]={0,0,0,0,0,0,os_error,reserved};
 memcpy(raw,broken_magic?"BADMAGIC":"HSEXR001",8);
 memcpy(out,raw,64);return response;
}
int main(void){
 const struct {const char *name;uint64_t returned,error,reserved,magic;int64_t expected;} cases[]={
  {"valid-failed-exec",64,2,0,0,-2},
  {"high-return-word",UINT64_C(0x100000040),2,0,0,-71},
  {"sign-bit-return",UINT64_C(0x8000000000000040),2,0,0,-71},
  {"zero-errno-private-token",64,0,0,0,-4096},
  {"private-token-not-kernel-errno",64,4096,0,0,-71},
  {"reserved-output",64,2,1,0,-71},
  {"wrong-output-magic",64,2,0,1,-71},
 };
 int failed=0;
 for(size_t i=0;i<sizeof cases/sizeof cases[0];i++){
  unsigned char request[1024]={0};
  response=cases[i].returned;os_error=cases[i].error;
  reserved=cases[i].reserved;broken_magic=cases[i].magic;calls=allocations=releases=0;
  int64_t got=ssh_exec_path(request);
  int ok=got==cases[i].expected&&calls==1&&allocations==1&&releases==1;
  printf("{\"case\":\"%s\",\"return_word\":\"%" PRIu64 "\",\"actual\":%" PRId64
         ",\"expected\":%" PRId64 ",\"allocations\":%" PRIu64 ",\"releases\":%" PRIu64
         ",\"passed\":%s}\n",cases[i].name,response,got,cases[i].expected,
         allocations,releases,ok?"true":"false");
  if(!ok)failed=1;
 }
 return failed;
}
'''
BRIDGE_STUBS=r'''
.text
.global ssh_alloc
ssh_alloc:
    push rdi
    call bridge_allocate
    pop rdx
    ret
.global ssh_free
ssh_free:
    jmp bridge_release
.global ssh_copy
ssh_copy:
    jmp memcpy
.global ssh_hia_exec_path
ssh_hia_exec_path:
    jmp bridge_image
.section .note.GNU-stack,"",@progbits
'''
def bridge_controls(runtime,output):
    folder=output/"bridge-controls";folder.mkdir()
    bridge=(runtime/"authoring/public_process_v1/exec_path_bridge.S").read_bytes()
    assert bridge.count(b"    cmp rax, 64\n")==1 and b"    cmp eax, 64\n" not in bridge
    core=(runtime/"asm/ssh_direct/core.S").read_text()
    constants=[]
    for name in ("R_COMMAND","R_COMMAND_LEN","R_ARGV","R_ENVP"):
        matches=re.findall(r"^\.equ "+name+r", ([0-9]+)$",core,re.M)
        assert len(matches)==1 and int(matches[0])<1024,(name,matches)
        constants.append(".equ "+name+", "+matches[0])
    prefix=(".intel_syntax noprefix\n.text\n.global ssh_exec_path\n"+"\n".join(constants)+"\n").encode()
    c=folder/"bridge-harness.c";c.write_text(BRIDGE_HARNESS)
    rows={}
    for label,source,expected in (
        ("full-width",bridge,0),
        ("pre-review-low-word",bridge.replace(b"    cmp rax, 64\n",b"    cmp eax, 64\n",1),1)):
        asm=folder/(label+".S");asm.write_bytes(prefix+source+BRIDGE_STUBS.encode())
        binary=folder/label
        subprocess.run(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror",
            "-Wl,-z,noexecstack",str(c),str(asm),"-o",str(binary)],check=True)
        result=subprocess.run([str(binary)],capture_output=True,timeout=10)
        (folder/(label+".stdout")).write_bytes(result.stdout)
        (folder/(label+".stderr")).write_bytes(result.stderr)
        assert result.returncode==expected and not result.stderr,(label,result)
        values=[json.loads(line) for line in result.stdout.splitlines()]
        assert len(values)==7
        if label=="full-width":assert all(v["passed"] for v in values)
        else:
            failed={v["case"] for v in values if not v["passed"]}
            assert failed=={"high-return-word","sign-bit-return"},failed
        rows[label]=dict(exit_code=result.returncode,cases=values,
            assembly_sha256=sha(asm.read_bytes()),binary_sha256=sha(binary.read_bytes()),
            stdout_sha256=sha(result.stdout),harness_sha256=sha(c.read_bytes()))
    return dict(real_bridge_sha256=sha(bridge),qualified_control_cases=7,
        negative_control_reproduced=True,actor_constructed=False,exec_or_fork_performed=False,
        observations=rows)


def admission_controls(runtime,new_manifest,compiler_admission,evidence):
    sys.path.insert(0,str(runtime/"scripts"))
    from hia_native_ssh_direct_exec_path_build import admit_original
    original_proof,_=admit_original(runtime,evidence)
    loader=ModuleType("original_admission_test_loader")
    raw=(runtime/"scripts/hia_native_loader.py").read_bytes();assert sha(raw)==LOADER_PIN
    exec(compile(raw,str(runtime/"scripts/hia_native_loader.py"),"exec"),loader.__dict__)
    old_manifest=evidence/"archive/capture/build/modules/ssh-request-admission/manifest.json"
    old=loader.NativeModule(old_manifest,manifest_sha256=sha(old_manifest.read_bytes()))
    new=policy_image(runtime,new_manifest,compiler_admission,"public_process_exec_path_admission_v1.hepta")
    def wire(op,a=0,b=0,c=0,seq=0,identity=0x1111,generation=7):
        clock=1000000000 if op==0 else 1 if op in (1,4) else 0
        return b"HSDARQ01"+pack(op,identity,generation,a,b,c,clock,0,seq)+bytes(48)
    records=[]
    try:
        with Guarded(320) as out,Guarded(256) as work:
            prefix=[]
            for image in (old,new):
                ctypes.memset(work.address,0,256);steps=[]
                for request in (wire(0),wire(1),wire(4,b=1,c=1),wire(5)):
                    ctypes.memset(out.address,0xA5,320)
                    code=native_call(image,request,out,work)
                    assert code==320
                    steps.append(dict(input=request.hex(),output=out.read(320).hex(),work=work.read(256).hex()))
                assert word(out.read(320),24)==1 and word(out.read(320),32)==2
                prefix.append((steps,work.read(256)))
            assert prefix[0]==prefix[1]
            before=prefix[0][1];sequence=word(before,104);assert sequence==1
            controls=[
                ("explicit-failure-zero",wire(7,a=1,b=0,seq=sequence),0xffffffff,320),
                *[("explicit-failure-"+str(error),wire(7,a=1,b=error,seq=sequence),320,320)
                  for error in (1,2,13,4095)],
                ("internal-tag-is-not-errno",wire(7,a=1,b=4096,seq=sequence),0xffffffff,0xffffffff),
                ("errno-overflow",wire(7,a=1,b=(1<<64)-1,seq=sequence),0xffffffff,0xffffffff),
                ("missing-success-capability",wire(7,a=0,b=0,c=1,seq=sequence),0xffffffff,0xffffffff),
                ("success-without-child-or-reservation",wire(7,a=0,b=0,c=0,seq=sequence),0xffffffff,0xffffffff),
                ("wrong-effect-sequence",wire(7,a=1,b=0,seq=sequence+1),0xffffffff,0xffffffff),
                ("wrong-request",wire(7,a=1,b=0,seq=sequence,identity=0x2222),0xffffffff,0xffffffff),
                ("wrong-generation",wire(7,a=1,b=0,seq=sequence,generation=8),0xffffffff,0xffffffff),
                ("invalid-failure-tag",wire(7,a=2,b=0,seq=sequence),0xffffffff,0xffffffff),
            ]
            for label,request,old_expected,new_expected in controls:
                results=[]
                for image,expected in ((old,old_expected),(new,new_expected)):
                    ctypes.memmove(work.address,before,256);ctypes.memset(out.address,0xA5,320)
                    code=native_call(image,request,out,work)
                    assert code==expected,(label,code,expected)
                    result=dict(code=code,output=out.read(320).hex(),work=work.read(256).hex())
                    if code==0xffffffff:
                        assert out.read(320)==b"\xa5"*320 and work.read(256)==before,label
                    if code==320:
                        assert word(out.read(320),24)==3 and word(out.read(320),48)==5
                        assert word(out.read(320),56)==word(request,40)
                    results.append(result)
                if old_expected==new_expected:assert results[0]==results[1],label
                records.append(dict(case=label,input=request.hex(),original=results[0],derived=results[1]))
            for label,request in (("zero",wire(7,a=1,b=0,seq=sequence)),
                                  ("positive",wire(7,a=1,b=2,seq=sequence))):
                results=[]
                for image in (old,new):
                    ctypes.memmove(work.address,before,256)
                    with Guarded(319) as tiny:
                        ctypes.memset(tiny.address,0xA5,319)
                        code=native_call(image,request,tiny,work)
                        assert code==0xfffffffe and tiny.read(319)==b"\xa5"*319 and work.read(256)==before
                        results.append(code)
                records.append(dict(case="short-output-before-"+label,returns=results,mutation=False))
    finally:
        old.close();new.close()
    return dict(prefix=prefix[0][0],controls=records,original_archive=original_proof,
        original_manifest_sha256=sha(old_manifest.read_bytes()),
        new_manifest_sha256=sha(new_manifest.read_bytes()),
        physical_fork_or_reap_executed=False)

def zero_failure_reap(trace_path,actual):
    """Bind the private eight-byte failure token to the one actually reaped child."""
    lines=trace_path.read_text().splitlines()
    forks=[]
    for index,line in enumerate(lines):
        match=re.search(r"\bfork\(\)\s+=\s+(\d+)$",line)
        if match:forks.append((index,int(match[1])))
        match=re.search(r"<\.\.\. fork resumed>\)\s+=\s+(\d+)$",line)
        if match:forks.append((index,int(match[1])))
    assert len(forks)==1,forks
    child=forks[0][1];token=r"\x00\x10\x00\x00\x00\x00\x00\x00"
    writes=[(i,line) for i,line in enumerate(lines) if line.lstrip().startswith(str(child)+" ")
            and "write(" in line and token in line and re.search(r", 8\)\s+= 8$",line)]
    reads=[(i,line) for i,line in enumerate(lines) if ("read(" in line or "<... read resumed>" in line)
           and token in line and re.search(r", 8\)\s+= 8$",line)]
    waits=[(i,line) for i,line in enumerate(lines) if
           (("wait4("+str(child)+",") in line or "<... wait4 resumed>" in line)
           and "WEXITSTATUS(s) == 127" in line and re.search(r"=\s*"+str(child)+r"$",line)]
    assert len(writes)==len(reads)==len(waits)==1,(writes,reads,waits)
    assert writes[0][0]<waits[0][0] and reads[0][0]<waits[0][0]
    assert actual["kind"]==1 and actual["value"]==0
    raw=bytes.fromhex(actual["capture"])
    assert word(raw,16)==1 and word(raw,24)==105 and word(raw,32)==0
    return dict(child_pid=child,fork=lines[forks[0][0]],child_failure_write=writes[0][1],
                parent_failure_read=reads[0][1],parent_confirmed_reap=waits[0][1],
                private_token=4096,public_errno=0,failed_spawn_reason=105)

def replay(image,wire,events,result):
    records=[]
    with Guarded(64) as out,Guarded(8192) as work:
        ctypes.memset(work.address,0,work.size)
        i=0
        while True:
            before=work.read(work.size)
            with Guarded(63) as tiny:
                ctypes.memset(tiny.address,0xA5,tiny.size)
                assert native_call(image,wire,tiny,work)==0xfffffffe
                assert tiny.read(tiny.size)==b"\xa5"*tiny.size and work.read(work.size)==before
            ctypes.memset(out.address,0xA5,out.size)
            code=native_call(image,wire,out,work);reply=out.read(64)
            assert code==64 and reply[:8]==b"HSEXR001" and word(reply,56)==0
            kind=word(reply,8)
            row=dict(code=code,reply=reply.hex(),work_sha256=sha(work.read(work.size)))
            records.append(row)
            if kind==0:
                assert i==len(events) and result["kind"]==1
                assert word(reply,48)==result["value"],(word(reply,48),result,events)
                assert native_call(image,wire,out,work)==64 and out.read(64)==reply
                break
            assert kind in (1,2) and i<len(events),(kind,i,events,result)
            start,count=word(reply,32),word(reply,40)
            source=wire if word(reply,24)==0 else work.read(work.size)
            candidate=source[start:start+count]
            assert source[start+count]==0
            actual=events[i];i+=1
            path=b"/bin/sh" if kind==2 else candidate
            assert actual["path"]==path,(actual,path)
            row.update(path_hex=path.hex(),candidate_hex=candidate.hex(),errno=actual["errno"])
            if actual["errno"] is None:
                assert i==len(events) and result["kind"]==0
                break
            ctypes.memmove(work.address+128,pack(word(reply,16),actual["errno"],0),24)
    return records

PROBE_SOURCE=r'''
#define _GNU_SOURCE
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
int main(int argc,char**argv){
 const char *marker=getenv("HIA_TEST_MARKER");
 if(marker){int fd=open(marker,O_WRONLY|O_CREAT|O_APPEND,0600);if(fd<0)return 90;
   char b[96];int n=snprintf(b,sizeof b,"%ld %ld\n",(long)getpid(),(long)getppid());
   if(write(fd,b,n)!=n){return 91;}close(fd);}
 uint64_t n=(uint64_t)argc;if(write(1,&n,8)!=8)return 92;
 for(int i=0;i<argc;i++){n=strlen(argv[i]);if(write(1,&n,8)!=8||write(1,argv[i],n)!=(ssize_t)n)return 93;}
 const char *label=getenv("HIA_TEST_LABEL");if(label){n=strlen(label);if(write(1,&n,8)!=8||write(1,label,n)!=(ssize_t)n)return 94;}
 return 0;
}
'''
def cases(output):
    root=output/"fixtures";root.mkdir()
    good=root/"good";good.mkdir();cwd=root/"cwd";cwd.mkdir();empty=root/"empty";empty.mkdir()
    source=root/"probe.c";source.write_text(PROBE_SOURCE);binary=good/"probe"
    subprocess.run(["cc","-O2","-std=c11","-Wall","-Wextra","-Werror",str(source),"-o",str(binary)],check=True)
    for path in (good/"ssh",cwd/"probe") :shutil.copyfile(binary,path);path.chmod(0o700)
    denied=root/"denied";denied.mkdir();(denied/"probe").write_bytes(b"denied");(denied/"probe").chmod(0o600)
    notdir=root/"notdir";notdir.write_bytes(b"regular")
    directory=root/"directory";directory.mkdir();(directory/"probe").mkdir()
    missing_interpreter=root/"missing-interpreter";missing_interpreter.mkdir()
    (missing_interpreter/"probe").write_bytes(b"#!/hia/no-such-interpreter\n");(missing_interpreter/"probe").chmod(0o700)
    script=root/"script";script.mkdir();(script/"probe").write_bytes(
        b'printf "script:%s:%s\\n" "$0" "$1"\nprintf "%s %s\\n" "$$" "$PPID" >> "$HIA_TEST_MARKER"\nexit 7\n')
    (script/"probe").chmod(0o700)
    loop=root/"loop";loop.mkdir();(loop/"probe").symlink_to("probe")
    nonutf=root/os.fsdecode(b"raw-\xff");nonutf.mkdir();shutil.copyfile(binary,nonutf/"probe");(nonutf/"probe").chmod(0o700)
    g=os.fsencode(good);d=os.fsencode(denied);m=os.fsencode(root/"missing")
    rows=[]
    def add(label,path,program=b"probe",directory=cwd,argv=None,public=False):
        rows.append(dict(label=label,path=path,program=program,cwd=directory,
                         argv=argv or [program,b"fixed argument"],public=public))
    add("configured-ssh",g,b"ssh",empty,FIXED+[b"native-loopback",b"fixed remote command"],True)
    add("first-directory",g)
    add("missing-then-good",m+b":"+g)
    add("empty-path",b"")
    add("leading-empty",b":"+g)
    add("trailing-empty",m+b":")
    add("middle-empty",m+b"::"+g)
    add("only-separators",b"::")
    add("relative-directory",b"../good")
    add("unset-default",None,b"true",empty,[b"true"])
    add("unset-no-cwd",None)
    add("absolute-program",b"",os.fsencode(binary),empty,[b"named-argv-zero",b"argument"])
    add("relative-slash",m,b"../good/probe",cwd,[b"named-argv-zero",b"argument"])
    add("absolute-missing",g,os.fsencode(root/"missing-file"))
    add("absolute-script",m,os.fsencode(script/"probe"),cwd,[b"script-arg0",b"arg"])
    add("noexec-script",os.fsencode(script))
    add("noexec-does-not-reach-good",os.fsencode(script)+b":"+g)
    add("denied-then-good",d+b":"+g)
    add("denied-only",d)
    add("denied-then-missing",d+b":"+m)
    add("missing-then-denied",m+b":"+d)
    add("notdir-then-good",os.fsencode(notdir)+b":"+g)
    add("notdir-only",os.fsencode(notdir))
    add("directory-then-good",os.fsencode(directory)+b":"+g)
    add("missing-interpreter-then-good",os.fsencode(missing_interpreter)+b":"+g)
    add("loop-is-terminal",os.fsencode(loop)+b":"+g)
    add("denied-before-loop",d+b":"+os.fsencode(loop))
    add("long-component-is-terminal",b"x"*256+b":"+g)
    add("oversized-component-before-good",b"x"*4096+b":"+g,directory=empty)
    add("oversized-component-current-dir",b"x"*4096+b":"+g)
    add("oversized-only",b"x"*5000,directory=empty)
    add("nonutf8-directory",os.fsencode(nonutf))
    return rows

def actor_tuple_refusals(args,accepted):
    from hia_native_ssh_direct_exec_path_build import admit_derived_tuple
    source=next(iter(accepted["sources"]))
    cases=[
        ("current-source-mismatch",("sources",source,"sha256"),"0"*64),
        ("compiler-admission-mismatch",("compiler_admission","sha256"),"0"*64),
        ("path-manifest-mismatch",("new_exec_manifest_identity","sha256"),"0"*64),
        ("admission-manifest-mismatch",("new_admission_manifest_identity","sha256"),"0"*64),
        ("crossed-invocation",("ci","run_attempt"),"0"),
        ("object-mismatch",("object","sha256"),"0"*64),
        ("crossed-original-archive",("original","object","sha256"),"0"*64),
        ("changed-mechanical-delta",("source_edits",0,"after","sha256"),"0"*64),
    ]
    rows=[]
    for label,path,value in cases:
        changed=json.loads(json.dumps(accepted));at=changed
        for key in path[:-1]:at=at[key]
        at[path[-1]]=value
        try:
            admit_derived_tuple(args.runtime,args.actor_build,args.original_evidence,
                args.policy_manifest,args.admission_manifest,args.compiler_admission,
                changed,accepted["ci"])
        except ValueError as error:
            rows.append(dict(case=label,rejected=True,diagnostic=str(error),actor_executed=False))
        else:raise AssertionError("crossed actor construction accepted: "+label)
    return rows


def native_worker(library,wire_path,result_path,cwd,library_sha256):
    assert os.environ.get("GITHUB_ACTIONS")=="true","derived actor application remains CI-only"
    assert sha(library.read_bytes())==library_sha256
    os.chdir(cwd);wire=wire_path.read_bytes();lib=ctypes.CDLL(str(library))
    ptr,size=ctypes.c_void_p,ctypes.c_uint64
    lib.ssh_direct_start.argtypes=[ptr,ptr];lib.ssh_direct_start.restype=ptr
    lib.ssh_direct_submit.argtypes=[ptr,ptr,size,ptr,size,ptr];lib.ssh_direct_submit.restype=ptr
    lib.ssh_direct_capture_result.argtypes=[ptr,ptr];lib.ssh_direct_capture_result.restype=ctypes.c_int64
    lib.ssh_direct_request_release.argtypes=[ptr];lib.ssh_direct_request_release.restype=ctypes.c_int64
    for n in ("ssh_direct_shutdown","ssh_direct_join_result"):
        getattr(lib,n).argtypes=[ptr];getattr(lib,n).restype=ctypes.c_int64
    actor=lib.ssh_direct_start(None,None);assert actor and actor<(1<<63)
    source=ctypes.create_string_buffer(wire,len(wire));empty=ctypes.create_string_buffer(1)
    deadline=time.monotonic_ns()+30*10**9;options=(size*8)(deadline&((1<<64)-1),deadline>>64,0,0,0,0,0,0)
    request=lib.ssh_direct_submit(actor,ctypes.addressof(source),len(wire),ctypes.addressof(empty),0,
                                  ctypes.addressof(options))
    assert request and request<(1<<63)
    ctypes.memset(ctypes.addressof(source),0xA5,len(wire));raw=(size*12)()
    end=time.monotonic()+35
    try:
        while lib.ssh_direct_capture_result(request,ctypes.addressof(raw))==1:
            assert time.monotonic()<end;time.sleep(.001)
        copied=bytes(raw);assert copied[:8]==b"HSSRES01" and raw[1]==96 and raw[2]<=1
        out=ctypes.string_at(raw[6],raw[7]) if raw[7] else b""
        err=ctypes.string_at(raw[8],raw[9]) if raw[9] else b""
        if raw[2]:assert raw[3]==105 and not out and not err,(list(raw),out,err)
        result=dict(kind=int(raw[2]),value=int(raw[4] if raw[2] else raw[5]),
                    pid=0,stdout=out.hex(),stderr=err.hex(),capture=bytes(raw).hex())
    finally:
        assert lib.ssh_direct_request_release(request)==0
        end=time.monotonic()+10
        while lib.ssh_direct_shutdown(actor)==1:
            assert time.monotonic()<end;time.sleep(.001)
        assert lib.ssh_direct_join_result(actor)==0
    result_path.write_text(json.dumps(result,sort_keys=True)+"\n")

def run(args):
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
    construction_admission=None;actor_refusals=[]
    if args.actor_build:
        sys.path.insert(0,str(args.runtime/"scripts"))
        from hia_native_ssh_direct_exec_path_build import admit_derived
        construction_admission=admit_derived(args.runtime,args.actor_build,args.original_evidence,
            args.policy_manifest,args.admission_manifest,args.compiler_admission)
        actor_refusals=actor_tuple_refusals(args,construction_admission)
    args.output.mkdir()
    bridge_review=bridge_controls(args.runtime,args.output)
    oracle,authority=build_oracle(args.runtime,args.output)
    controls=admission_controls(args.runtime,args.admission_manifest,args.compiler_admission,args.original_evidence)
    image=policy_image(args.runtime,args.policy_manifest,args.compiler_admission)
    library=None;construction=None
    if args.actor_build:
        obj=args.actor_build/construction_admission["object_path"]
        library=args.output/"derived-actor.so"
        subprocess.run(["cc","-shared","-fPIC","-pthread","-Wl,-z,noexecstack,-Bsymbolic",
                        "-o",str(library),str(obj)],check=True)
        construction=construction_admission
    rows=[]
    try:
        for item in cases(args.output):
            folder=args.output/item["label"];folder.mkdir()
            marker=folder/"marker";environment=[b"LC_ALL=C",b"HIA_TEST_LABEL=stable",
                                               b"HIA_TEST_MARKER="+os.fsencode(marker)]
            if item["path"] is not None:environment.append(b"PATH="+item["path"])
            wire=command(item["program"],item["argv"],environment);request=folder/"command";request.write_bytes(wire)
            result_path=folder/"original.result";trace_path=folder/"original.strace"
            command_line=["strace","-f","-qq","-xx","-s","20000","-e","trace=execve","-o",str(trace_path),
                          str(oracle),str(request),str(result_path),str(item["cwd"]),"ssh" if item["public"] else "generic"]
            subprocess.run(command_line,check=True,timeout=60,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            result=decode(result_path.read_bytes());events,trace_pin=trace_execs(trace_path)
            if result["kind"]==0 and marker.exists():
                lines=marker.read_text().splitlines();assert len(lines)==1 and int(lines[0].split()[0])==result["pid"]
            actions=replay(image,wire,events,result)
            row=dict(case=item["label"],original=result,original_trace=trace_pin,actions=actions)
            if library:
                if marker.exists():marker.unlink()
                native_path=folder/"native.result";native_trace=folder/"native.strace"
                trace_set="execve,clone,clone3,fork,vfork,wait4,waitid,pipe2,read,write,exit,exit_group" if item["label"]=="oversized-only" else "execve"
                subprocess.run(["strace","-f","-qq","-xx","-s","20000","-e","trace="+trace_set,"-o",str(native_trace),
                    sys.executable,"-B",str(Path(__file__).resolve()),"--native-worker",str(library),
                    str(request),str(native_path),str(item["cwd"]),sha(library.read_bytes())],check=True,timeout=60,
                    stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
                actual=json.loads(native_path.read_bytes());native_events,native_pin=trace_execs(native_trace)
                assert {k:actual[k] for k in ("kind","value","stdout","stderr")}=={k:result[k] for k in ("kind","value","stdout","stderr")},(item["label"],result,actual)
                assert [{k:e[k] for k in ("path","argv","errno")} for e in events]==[{k:e[k] for k in ("path","argv","errno")} for e in native_events],(item["label"],events,native_events)
                assert len({e["pid"] for e in native_events})<=1
                if actual["kind"]==0 and marker.exists():
                    lines=marker.read_text().splitlines();assert len(lines)==1
                    assert int(lines[0].split()[0])==native_events[-1]["pid"]
                row.update(native=actual,native_trace=native_pin)
                if item["label"]=="oversized-only":row["zero_errno_physical_reap"]=zero_failure_reap(native_trace,actual)
            rows.append(row)
            (folder/"CASE.json").write_text(json.dumps(row,sort_keys=True,indent=2)+"\n")
            print(json.dumps(dict(case=item["label"],status="PASS",execs=len(events))),flush=True)
    finally:image.close()
    if args.actor_build:
        assert admit_derived(args.runtime,args.actor_build,args.original_evidence,args.policy_manifest,
            args.admission_manifest,args.compiler_admission)==construction_admission
    result=dict(status="PASS",cases=rows,original=authority,admission_controls=controls,bridge_controls=bridge_review,
        policy_manifest_sha256=sha(args.policy_manifest.read_bytes()),
        compiler_admission_sha256=sha(args.compiler_admission.read_bytes()),
        qualifier_sha256=sha(Path(__file__).read_bytes()),actual_ci_actor=bool(library),
        actor_construction=construction,actor_tuple_refusals=actor_refusals,
        real_ssh_network=False,public_route_qualified=False)
    (args.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(status="PASS",cases=len(rows),actual_ci_actor=bool(library))),flush=True)

if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="--native-worker":
        native_worker(*map(Path,sys.argv[2:6]),sys.argv[6]);raise SystemExit()
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","policy-manifest","admission-manifest","compiler-admission","original-evidence","output"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--actor-build",type=Path)
    run(p.parse_args())
