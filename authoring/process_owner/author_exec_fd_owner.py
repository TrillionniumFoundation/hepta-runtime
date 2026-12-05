#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive an explicit exec-FD owner from the complete qualified direct owner.

The original API remains its own unchanged branch. A separately exported
submit_fd accepts an embedding-owner descriptor capability. This file authors
mechanical process/FD custody; all five complete HIA policies are unchanged.
"""
from pathlib import Path
import argparse,hashlib,json,re,subprocess,time
SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda p:dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))
PARTS=['core.S','api.S','spawn.S','ownership.S','io.S','owner.S','future.S']
CAP_DEFS="""
# This extension occupies previously unused request bytes; the original
# future output ends at 1472 and the original allocation remains 8192 bytes.
.equ R_FD_CAP, 1536
.equ R_FD_CAP_SIZE, 1544
.equ R_FD_CAP_ALLOC, 1552
"""
CAP_PRECHECK="""    cmp QWORD PTR [r14+56], 32
    jb .Lsubmit_invalid
    cmp QWORD PTR [r14+48], 0
    je .Lsubmit_invalid
"""
CAP_COPY="""    # Capture every capability byte before this request can be queued.
    mov rdi, QWORD PTR [r14+56]
    call ssh_alloc
    test rax, rax
    js .Lsubmit_allocation_failed
    mov QWORD PTR [r13+R_FD_CAP], rax
    mov QWORD PTR [r13+R_FD_CAP_ALLOC], rdx
    mov rcx, QWORD PTR [r14+56]
    mov QWORD PTR [r13+R_FD_CAP_SIZE], rcx
    mov rdi, rax
    mov rsi, QWORD PTR [r14+48]
    mov rdx, rcx
    call ssh_copy
    mov r15, QWORD PTR [r13+R_FD_CAP]
    mov rax, 0x3130444658455048
    cmp QWORD PTR [r15], rax
    jne .Lsubmit_invalid_owned
    cmp QWORD PTR [r15+24], 0
    jne .Lsubmit_invalid_owned
    mov rax, QWORD PTR [r13+R_FD_CAP_SIZE]
    sub rax, 32
    test rax, 7
    jnz .Lsubmit_invalid_owned
    shr rax, 3
    cmp QWORD PTR [r15+16], rax
    jne .Lsubmit_invalid_owned
    mov rax, QWORD PTR [r15+8]
    cmp rax, 3
    jb .Lsubmit_invalid_owned
    cmp rax, 2147483647
    ja .Lsubmit_invalid_owned
    xor ebx, ebx
.Lsubmit_fd_list:
    cmp rbx, QWORD PTR [r15+16]
    jae .Lsubmit_fd_list_done
    mov rax, QWORD PTR [r15+rbx*8+32]
    cmp rax, 3
    jb .Lsubmit_invalid_owned
    cmp rax, 2147483647
    ja .Lsubmit_invalid_owned
    inc rbx
    jmp .Lsubmit_fd_list
.Lsubmit_fd_list_done:
"""
FD_EXEC="""    mov rbx, QWORD PTR [r13+R_FD_CAP]
    test rbx, rbx
    jz .Lexec_original_path
    # All inherited capabilities remain borrowed from the embedding owner.
    # Only this child's descriptor flags change; no parent's flags or locks do.
    xor r14d, r14d
.Lexec_pass_descriptors:
    cmp r14, QWORD PTR [rbx+16]
    jae .Lexec_captured_image
    mov rdi, QWORD PTR [rbx+r14*8+32]
    mov esi, 2
    xor edx, edx
    mov eax, 72
    syscall
    test rax, rax
    js .Lexec_errno
    inc r14
    jmp .Lexec_pass_descriptors
.Lexec_captured_image:
    mov rdi, QWORD PTR [rbx+8]
    lea rsi, [rip+ssh_empty_path]
    mov rdx, QWORD PTR [r13+R_ARGV]
    mov r10, QWORD PTR [r13+R_ENVP]
    mov r8d, 4096
    mov eax, 322
    syscall
    jmp .Lexec_errno
.Lexec_original_path:
"""
FD_FREE="""    mov rdi, QWORD PTR [r12+R_FD_CAP]
    mov rsi, QWORD PTR [r12+R_FD_CAP_ALLOC]
    call ssh_free
"""

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','predecessor-runtime','predecessor-build','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);old=a.predecessor_runtime.resolve(strict=True);b=a.predecessor_build.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 receipt=json.loads((b/'BUILD.json').read_bytes());assert receipt['original_five_policy_images_byte_exact'] and receipt['whole_original_assembly_inverse_byte_exact']
 sources=json.loads((old/'native/ssh_direct_sources.json').read_bytes())
 assert PIN(old/'native/ssh_direct_sources.json')==receipt['source_manifest']
 for row in sources['files']:
  q=old/row['path'];raw=q.read_bytes();assert PIN(q)=={k:row[k]for k in ['bytes','sha256']}
  assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
 assembly={name:(old/'asm/ssh_direct'/name).read_text()for name in PARTS}
 for row in receipt['exact_assembly_changes']:
  name=Path(row['path']).name;assert assembly[name].count(row['before'])==1;assembly[name]=assembly[name].replace(row['before'],row['after'])
 exec_path=old/'asm/ssh_public_exec_path.S';assert PIN(exec_path)==receipt['exec_path']
 whole='\n'.join(assembly[name]for name in PARTS)+'\n'+exec_path.read_text()+'\n.section .note.GNU-stack,"",@progbits\n'
 assert whole==(b/'owner.S').read_text(),'complete normal predecessor assembly differs'
 original=whole;changes=[]
 def edit(before,after):
  nonlocal whole
  assert whole.count(before)==1,(before,whole.count(before))
  at=whole.index(before);whole=whole[:at]+after+whole[at+len(before):];changes.append({'offset':at,'before':before,'after':after})
 # The old public submit stays exact. Only the explicit second entry can own
 # nonzero extension bytes, so the shared spawn/free changes are inert there.
 begin=whole.index('.global ssh_direct_submit\n')
 end=whole.index('.global ssh_direct_cancel\n',begin)
 retained_submit=whole[begin:end]
 clone=retained_submit
 before="""    cmp QWORD PTR [r14+48], 0
    jne .Lsubmit_invalid
    cmp QWORD PTR [r14+56], 0
    jne .Lsubmit_invalid
"""
 assert clone.count(before)==1;clone=clone.replace(before,CAP_PRECHECK)
 before="""    mov rax, QWORD PTR [r14+40]
    mov QWORD PTR [r13+R_ENTRY_DROP], rax
"""
 assert clone.count(before)==1;clone=clone.replace(before,before+CAP_COPY)
 clone=clone.replace('ssh_direct_submit','ssh_direct_submit_fd').replace('.Lsubmit_', '.Lfd_submit_')
 edit('.global ssh_direct_cancel\n',clone+'.global ssh_direct_cancel\n')
 exec_original="""    mov rdi, QWORD PTR [r13+R_COMMAND]
    add rdi, 64
    mov rsi, QWORD PTR [r13+R_ARGV]
    mov rdx, QWORD PTR [r13+R_ENVP]
    call ssh_public_execvp
"""
 edit(exec_original,FD_EXEC+exec_original)
 before="""    mov rdi, QWORD PTR [r12+R_COMMAND]
    mov rsi, QWORD PTR [r12+R_COMMAND_CAP]
    call ssh_free
"""
 edit(before,FD_FREE+before)
 edit('.equ R_BYTES, 8192\n','.equ R_BYTES, 8192\n'+CAP_DEFS)
 # Retain a complete original branch and verify the entire predecessor bytes,
 # not just selected function hashes.
 assert whole[whole.index('.global ssh_direct_submit\n'):whole.index('.global ssh_direct_submit_fd\n')]==retained_submit
 restored=whole
 for row in reversed(changes):
  at=row['offset'];assert restored[at:at+len(row['after'])]==row['after'];restored=restored[:at]+row['before']+restored[at+len(row['after']):]
 assert restored==original
 # Separate process-global singleton and every internal symbol from Host SSH.
 prefix='process_exec_'
 assert prefix not in whole
 production=whole.replace('ssh_',prefix)+'\n.section .rodata\nprocess_exec_empty_path:\n.byte 0\n.section .note.GNU-stack,"",@progbits\n'
 assert production.rsplit('\n.section .rodata\n',1)[0].replace(prefix,'ssh_')==whole
 (out/'owner.S').write_text(production)
 for label,member in receipt['members'].items():
  image=b/(label+'.bin');assert PIN(image)==member['image']
  (out/(label+'.bin')).write_bytes(image.read_bytes())
 image_source=(b/'images.S').read_text();(out/'images.S').write_text(image_source.replace('ssh_',prefix))
 for name in ['owner.S','images.S']: (out/name).chmod(0o644)
 commands=[]
 def run(label,argv):
  started=time.monotonic();q=subprocess.run(argv,cwd=out,capture_output=True);(out/(label+'.stdout')).write_bytes(q.stdout);(out/(label+'.stderr')).write_bytes(q.stderr)
  commands.append({'argv':argv,'exit_code':q.returncode,'seconds':time.monotonic()-started});assert q.returncode==0,(label,q.stderr.decode());return q.stdout
 run('assemble-owner',['as','--64','-o','owner.o','owner.S'])
 run('assemble-images',['as','--64','-o','images.o','images.S'])
 run('link-owner',['ld','-r','-o','process-exec-owner.o','owner.o','images.o'])
 run('link-native-carrier',['ld','-shared','-Bsymbolic','--no-undefined','--fatal-warnings','--build-id=none','-z','noexecstack','-o','process-exec-owner.so','owner.o','images.o'])
 dyn=run('readelf-dynamic',['readelf','-d','process-exec-owner.so']);rel=run('readelf-relocations',['readelf','-r','process-exec-owner.so'])
 assert b'NEEDED'not in dyn and b'There are no relocations'in rel
 names=run('symbols',['nm','-D','--defined-only','process-exec-owner.so']).decode()
 aliases=[]
 for line in names.splitlines():
  symbol=line.split()[-1]
  if symbol.startswith(prefix):
   old_symbol='ssh_'+symbol[len(prefix):];aliases.extend(['.global '+old_symbol,'.set '+old_symbol+','+symbol])
 assert any('ssh_direct_submit_fd'in x for x in aliases)
 # Aliases are qualification-only, allowing the complete unchanged old
 # application suite to use its original symbol names in an isolated library.
 carrier=production+'\n'+ '\n'.join(aliases)+'\n'
 (out/'retained-carrier.S').write_text(carrier)
 run('assemble-retained',['as','--64','-o','retained-carrier.o','retained-carrier.S'])
 run('link-retained-carrier',['ld','-shared','-Bsymbolic','--no-undefined','--fatal-warnings','--build-id=none','-z','noexecstack','-o','retained-process-exec-owner.so','retained-carrier.o','images.o'])
 report={'schema':'hepta.runtime.process-exec-fd-owner.binding.v1','status':'CONSTRUCTED','predecessor_receipt':{'path':str(b/'BUILD.json'),**PIN(b/'BUILD.json')},'complete_original_sources':sources['files'],'predecessor_author':{'path':'authoring/host_inspection/author_ssh_owner.py',**PIN(old/'authoring/host_inspection/author_ssh_owner.py')},'new_author':{'path':'authoring/process_owner/author_exec_fd_owner.py',**PIN(Path(__file__))},'whole_predecessor_assembly':PIN(b/'owner.S'),'whole_predecessor_inverse_exact':True,'retained_submit_entire_bytes_exact':True,'mechanical_changes':changes,'namespace_bijection':{'old':'ssh_','new':prefix},'five_original_HIA_images_byte_exact':True,'members':receipt['members'],'production_assembly':PIN(out/'owner.S'),'production_object':PIN(out/'process-exec-owner.o'),'qualification_library':PIN(out/'process-exec-owner.so'),'retained_qualification_library':PIN(out/'retained-process-exec-owner.so'),'commands':commands,'runtime_dynamic_dependencies':[],'public_process_business':False,'unclosed':['actual_fd_qualification','complete_retained_lifecycle','persistent110hub']}
 (out/'BUILD.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(json.dumps({k:report[k]for k in ['status','production_object','qualification_library','whole_predecessor_inverse_exact','retained_submit_entire_bytes_exact']}),flush=True)
if __name__=='__main__':main()
