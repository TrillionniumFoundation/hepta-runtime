#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add an explicit growing controller-capture branch; preserve both old APIs."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,re,subprocess,sys,time
SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda p:dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))
GROW_ASM=""".section .text
# Satisfy the exact append span already admitted by the HIA I/O owner.
# request, offset of stream pointer, required complete extent -> 0 or -errno.
process_exec_capture_reserve:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    mov rbx, QWORD PTR [r12+r13+8]
    cmp r14, rbx
    jbe .Lcapture_reserve_ok
    mov rdi, rbx
    add rdi, rdi
    jc .Lcapture_reserve_exact
    cmp rdi, r14
    jae .Lcapture_reserve_allocate
.Lcapture_reserve_exact:
    mov rdi, r14
.Lcapture_reserve_allocate:
    call process_exec_alloc
    test rax, rax
    js .Lcapture_reserve_done
    mov r15, rax
    push rdx
    mov rdi, rax
    mov rsi, QWORD PTR [r12+r13]
    mov rdx, QWORD PTR [r12+r13+16]
    call process_exec_copy
    mov rdi, QWORD PTR [r12+r13]
    mov rsi, rbx
    mov QWORD PTR [r12+r13], r15
    pop rax
    mov QWORD PTR [r12+r13+8], rax
    call process_exec_free
.Lcapture_reserve_ok:
    xor eax, eax
.Lcapture_reserve_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
"""
APPEND_BEFORE="""    mov rdi, QWORD PTR [r13+R_STDERR]
    jmp .Ldrive_append
.Ldrive_append_out:
    mov rdi, QWORD PTR [r13+R_STDOUT]
.Ldrive_append:
    add rdi, QWORD PTR [r13+R_IO_WORK+208]
"""
APPEND_AFTER="""    mov esi, R_STDERR
    jmp .Ldrive_append
.Ldrive_append_out:
    mov esi, R_STDOUT
.Ldrive_append:
    mov rbx, rsi
    mov rdx, QWORD PTR [r13+R_IO_WORK+208]
    add rdx, QWORD PTR [r13+R_IO_WORK+216]
    jc .Ldrive_protocol
    mov rdi, r13
    call process_exec_capture_reserve
    test rax, rax
    js .Ldrive_capture_allocate_failed
    mov rdi, QWORD PTR [r13+rbx]
    add rdi, QWORD PTR [r13+R_IO_WORK+208]
"""
ALLOC_FAIL="""    jmp .Ldrive_return
.Ldrive_capture_allocate_failed:
    neg rax
    mov QWORD PTR [r13+R_KIND], 1
    mov QWORD PTR [r13+R_REASON], 207
    mov QWORD PTR [r13+R_ERRNO], rax
    mov rdi, r13
    call process_exec_cleanup_start
    jmp .Ldrive_progress
.Ldrive_protocol:
"""
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--module-name',default='process-controller-capture-v1')
 for n in ['runtime','hepta','bootstrap','predecessor-build','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();b=a.predecessor_build.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 sys.path.insert(0,str(r));sys.dont_write_bytecode=True
 from scripts.hia_native_build import NativeBuild
 support=r/'authoring/public_publication_v1/source_support.py';sp=importlib.util.spec_from_file_location('controller_capture_support',support);s=importlib.util.module_from_spec(sp);sp.loader.exec_module(s)
 api=s.tools(a.hepta)
 source=r/'native/ssh_capture_io.hepta';old=source.read_bytes();assert SHA(old)=='d703b52577d4e6bc16a4c5a4ae68d72576fbb4b185a0775af6dcaa240e79299d'
 original=api[3](old).as_dict();doc=copy.deepcopy(original);changes=[]
 # Only the separately selected controller I/O image extends its stream size.
 # Every other syscall/clock/cancellation/acknowledgement rule is retained.
 for f in doc['functions']:
  for bi,block in enumerate(f['blocks']):
   for oi,op in enumerate(block['ops']):
    if op['op']=='const'and op.get('attrs',{}).get('value')==8388608:
     assert f['name']in ('f1','f7')
     changes.append(dict(function=f['name'],block=bi,operation=oi,before=8388608,after=2**64-1))
     op['attrs']['value']=2**64-1
 assert len(changes)==3
 doc['module']='runtime_process_controller_capture_io'
 raw,stats=s.checked_program(api,doc)
 restored=copy.deepcopy(api[3](raw).as_dict());restored['module']=original['module']
 for c in changes:
  f=next(f for f in restored['functions']if f['name']==c['function']);op=f['blocks'][c['block']]['ops'][c['operation']]
  assert op['attrs']['value']==c['after'];op['attrs']['value']=c['before']
 assert restored==original
 original_rendered=s.checked_program(api,restored)[0];assert original_rendered==old
 generated=out/'process_controller_capture_io.hepta';generated.write_bytes(raw)
 proof=dict(schema='hepta.runtime.process-controller-capture.author.v1',source=s.identity(raw),**stats,whole_predecessor=s.identity(old),whole_predecessor_inverse_bytes_exact=True,exact_constant_changes=changes,complete_old_policy_retained_by_old_submit=True,domain='captured local native controller, full output; u64 append arithmetic checked before mechanical allocation',source_inputs={'native/ssh_capture_io.hepta':s.identity(old),'authoring/public_publication_v1/source_support.py':s.identity(support.read_bytes())},production_python=False,production_rust=False)
 (out/'process_controller_capture_io_composition.json').write_bytes(s.ENCODE(proof))
 build=NativeBuild(a.hepta,a.bootstrap);manifest=build.compile(a.module_name,generated,standalone=None,buffer_profile='history.v1');m=json.loads(manifest.read_bytes());image=manifest.parent/m['image'];assert SHA(image.read_bytes())==m['image_sha256']
 prior=json.loads((b/'BUILD.json').read_bytes());assert prior['whole_predecessor_inverse_exact']and prior['retained_submit_entire_bytes_exact']and prior['five_original_HIA_images_byte_exact']
 assert PIN(b/'owner.S')==prior['production_assembly']
 whole=(b/'owner.S').read_text();before=whole;asm_changes=[]
 def edit(x,y):
  nonlocal whole
  assert whole.count(x)==1,(x[:90],whole.count(x));at=whole.index(x);whole=whole[:at]+y+whole[at+len(x):];asm_changes.append(dict(offset=at,before=x,after=y))
 begin=whole.index('.global process_exec_direct_submit_fd\n');end=whole.index('.global process_exec_direct_cancel\n',begin)
 bounded=whole[begin:end];clone=bounded.replace('process_exec_direct_submit_fd','process_exec_direct_submit_controller').replace('.Lfd_submit_','.Lcontroller_submit_')
 assert clone.count('lea rdx, [rip+process_exec_hia_io]')==1
 clone=clone.replace('lea rdx, [rip+process_exec_hia_io]','lea rdx, [rip+process_exec_hia_controller_io]')
 assert clone.count('mov edi, 8388608')==2;clone=clone.replace('mov edi, 8388608','mov edi, 8192')
 edit('.global process_exec_direct_cancel\n',clone+'.global process_exec_direct_cancel\n')
 edit(APPEND_BEFORE,APPEND_AFTER)
 edit('.Ldrive_protocol:\n',ALLOC_FAIL.removeprefix('    jmp .Ldrive_return\n'))
 edit('.section .rodata\nprocess_exec_empty_path:',GROW_ASM+'\n.section .rodata\nprocess_exec_empty_path:')
 restored_asm=whole
 for c in reversed(asm_changes):
  at=c['offset'];assert restored_asm[at:at+len(c['after'])]==c['after'];restored_asm=restored_asm[:at]+c['before']+restored_asm[at+len(c['after']):]
 assert restored_asm==before
 assert whole[whole.index('.global process_exec_direct_submit_fd\n'):whole.index('.global process_exec_direct_submit_controller\n')]==bounded
 (out/'owner.S').write_text(whole)
 for label,member in prior['members'].items():
  f=b/(label+'.bin');assert PIN(f)==member['image'];(out/f.name).write_bytes(f.read_bytes())
 (out/'controller-io.bin').write_bytes(image.read_bytes())
 images=(b/'images.S').read_text()+'.section .text\n.balign 16\n.global process_exec_hia_controller_io\nprocess_exec_hia_controller_io:\n.incbin "controller-io.bin"\n.section .note.GNU-stack,"",@progbits\n'
 (out/'images.S').write_text(images)
 commands=[]
 def run(name,argv):
  t=time.monotonic();v=subprocess.run(argv,cwd=out,capture_output=True);(out/(name+'.stdout')).write_bytes(v.stdout);(out/(name+'.stderr')).write_bytes(v.stderr);commands.append(dict(argv=argv,exit_code=v.returncode,seconds=time.monotonic()-t));assert v.returncode==0,(name,v.stderr.decode());return v.stdout
 run('as-owner',['as','--64','-o','owner.o','owner.S']);run('as-images',['as','--64','-o','images.o','images.S'])
 run('link-object',['ld','-r','-o','process-exec-owner.o','owner.o','images.o'])
 run('link-carrier',['ld','-shared','-Bsymbolic','--no-undefined','--fatal-warnings','--build-id=none','-z','noexecstack','-o','process-exec-owner.so','owner.o','images.o'])
 assert b'NEEDED'not in run('dynamic',['readelf','-d','process-exec-owner.so']);assert b'There are no relocations'in run('relocations',['readelf','-r','process-exec-owner.so'])
 syms=run('symbols',['nm','-D','--defined-only','process-exec-owner.so']).decode();aliases=[]
 for line in syms.splitlines():
  symbol=line.split()[-1]
  if symbol.startswith('process_exec_'):
   old_symbol='ssh_'+symbol[len('process_exec_'):];aliases+=['.global '+old_symbol,'.set '+old_symbol+','+symbol]
 (out/'retained-carrier.S').write_text(whole+'\n'+'\n'.join(aliases)+'\n')
 run('as-retained',['as','--64','-o','retained-carrier.o','retained-carrier.S'])
 run('link-retained',['ld','-shared','-Bsymbolic','--no-undefined','--fatal-warnings','--build-id=none','-z','noexecstack','-o','retained-process-exec-owner.so','retained-carrier.o','images.o'])
 result=dict(prior);result.update(schema='hepta.runtime.process-controller-capture.binding.v1',predecessor_receipt={'path':str(b/'BUILD.json'),**PIN(b/'BUILD.json')},new_author={'path':str(Path(__file__)),**PIN(Path(__file__))},whole_predecessor_assembly=PIN(b/'owner.S'),whole_predecessor_inverse_exact=True,retained_submit_entire_bytes_exact=True,retained_submit_fd_entire_bytes_exact=True,mechanical_changes=asm_changes,controller_io={'manifest':str(manifest),'manifest_pin':PIN(manifest),'image':PIN(image),'source':proof['source']},production_assembly=PIN(out/'owner.S'),production_object=PIN(out/'process-exec-owner.o'),qualification_library=PIN(out/'process-exec-owner.so'),retained_qualification_library=PIN(out/'retained-process-exec-owner.so'),commands=commands,unclosed=['actual_controller_capture_qualification','persistent110hub'])
 (out/'BUILD.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
 for f in out.iterdir():
  if f.suffix in ('.hepta','.json','.S'):f.chmod(0o644)
 print(json.dumps({k:result[k]for k in ['status','production_object','qualification_library','controller_io']}),flush=True)
if __name__=='__main__':main()
