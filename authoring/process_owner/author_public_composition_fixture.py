#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain the whole installed110 fixture and expose its original113 descriptor."""
from pathlib import Path
import argparse,hashlib,json,struct,subprocess,sys,time
SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda p:dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','retained-build','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);began=time.monotonic()
 prior=json.loads((a.retained_build/'result.json').read_bytes())
 assert prior['status']=='PASS' and len(prior['members'])==20 and prior['whole_retained_boundary_inverse']
 assert prior['fixture']['sha256']=='31b82a5fde09ca827231023094ce07a2579a3e1bb20aeed57e5da5a602554130'
 assert prior['production_bridge']['sha256']=='e43f0cac3030555252b3c5046fc067bb4e553847201b2ee473f2da63cfd1a51c'
 old=(a.retained_build/'combined.S').read_text();text=old;steps=[]
 def replace(before,after):
  nonlocal text
  assert text.count(before)==1,(before,text.count(before));text=text.replace(before,after,1);steps.append(dict(before=before,after=after))
 replace('    mov rax,[rbx+8]\n    cmp rax,6\n','    mov rax,[rbx+8]\n    cmp rax,7\n    je .Lpfix_host_projection\n    cmp rax,6\n')
 replace('.Lpfix_unbind_probe:\n',""".Lpfix_host_projection:
    cmp qword ptr [rbx+24],0
    jne .Lpfix_invalid
    cmp qword ptr [rbx+16],40
    jne .Lpfix_invalid
    cmp r12,72
    jne .Lpfix_invalid
    mov r15,[rsp]
    mov rdi,[r15+8]
    add rdi,18*64
    lea rsi,[rip+process_fixture_host_descriptor]
    mov ecx,64
    rep movsb
    lea rdi,[rbx+32]
    mov esi,40
    mov r8d,18
    call runtime_grow_owned_flat
    mov r14,rax
    mov rsi,[r15+8]
    add rsi,18*64
    lea rdi,[rip+process_fixture_host_descriptor]
    mov ecx,64
    rep movsb
    mov rax,r14
    jmp .Lpfix_done
.Lpfix_unbind_probe:
""")
 replace('    call runtime_process_hub_bind\n    test rax,rax\n    jnz .Lpfix_invalid\n    xor eax,eax\n',"""    call runtime_process_hub_bind
    test rax,rax
    jnz .Lpfix_invalid
    mov rsi,[rsp]
    mov rsi,[rsi+8]
    add rsi,18*64
    lea rdi,[rip+process_fixture_host_descriptor]
    mov ecx,64
    rep movsb
    xor eax,eax
""")
 replace('    add rdi,18*64\n    mov ecx,64\n    xor eax,eax\n    rep stosb\n.Lpfix_closed:\n',"""    add rdi,18*64
    lea rsi,[rip+process_fixture_host_descriptor]
    mov ecx,64
    rep movsb
.Lpfix_closed:
""")
 replace('process_fixture_request_len: .zero 8\n','process_fixture_request_len: .zero 8\nprocess_fixture_host_descriptor: .zero 64\n')
 inverse=text
 for step in reversed(steps):inverse=inverse.replace(step['after'],step['before'],1)
 assert inverse==old
 (out/'combined.S').write_text(text)
 q=subprocess.run(['as','--64','--fatal-warnings','-o',str(out/'bridge.o'),str(out/'combined.S')],capture_output=True)
 (out/'as.stdout').write_bytes(q.stdout);(out/'as.stderr').write_bytes(q.stderr);assert q.returncode==0,q.stderr
 obj=(out/'bridge.o').read_bytes();entry=b'_start'
 wire=b'HIALNK01'+struct.pack('<3Q',1,len(entry),0)+entry+struct.pack('<Q',len(obj))+obj
 (out/'link.input.bin').write_bytes(wire);sys.path.insert(0,str(r/'scripts'));from hia_native_loader import NativeModule
 lm=Path(prior['native_linker_manifest']);assert SHA(lm.read_bytes())==prior['native_linker_sha256']
 with NativeModule(lm,manifest_sha256=SHA(lm.read_bytes()))as module:elf=module.invoke(wire,output_capacity=8<<20,workspace_capacity=32<<20)
 binary=out/'bridge.elf';binary.write_bytes(elf);binary.chmod(0o500)
 result=dict(schema='hepta.runtime.process-public-composition-fixture.v1',status='PASS',binary=str(binary),binary_sha256=SHA(elf),
  members=prior['members'],whole_retained_boundary_inverse=True,retained={'path':str(a.retained_build/'result.json'),**PIN(a.retained_build/'result.json')},
  whole_retained_assembly=PIN(a.retained_build/'combined.S'),substitutions=steps,
  original_host_projection_descriptor_preserved=True,private_process_descriptor_separate=True,projection_operation=7,
  native_linker_manifest=str(lm),native_linker_sha256=SHA(lm.read_bytes()),actual_installed_gate=False,public_process_business=False,
  elapsed_seconds=time.monotonic()-began)
 (out/'result.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({k:result[k]for k in ['status','binary','binary_sha256','elapsed_seconds']}),flush=True)
if __name__=='__main__':main()
