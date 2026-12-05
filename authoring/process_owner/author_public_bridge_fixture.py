#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Join slot110's unchanged production bridge to the whole actual installed graph."""
from pathlib import Path
import argparse,hashlib,json,struct,subprocess,sys,time
SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda p:dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','prior-build','loader-build','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);t=time.monotonic()
 prior=json.loads((a.prior_build/'result.json').read_bytes());assert prior['status']=='PASS' and len(prior['members'])==20 and prior['public40byte_callable_direct']
 old=(a.prior_build/'combined.S').read_text();text=old;steps=[]
 def replace(before,after):
  nonlocal text
  assert text.count(before)==1,(before[:120],text.count(before))
  text=text.replace(before,after,1);steps.append(dict(before=before,after=after))
 before='    mov rdi, rbx\n    mov rsi, r13\n    mov r8, r14\n    call runtime_grow_owned_flat\n    mov [r12 + 144], rax\n'
 after='    cmp r14,18\n    jne process_fixture_retained_call\n    mov rdi,rbx\n    mov rsi,r13\n    call process_fixture_call\n    jmp process_fixture_current_result\nprocess_fixture_retained_call:\n    mov rdi, rbx\n    mov rsi, r13\n    mov r8, r14\n    call runtime_grow_owned_flat\nprocess_fixture_current_result:\n    mov [r12 + 144], rax\n'
 replace(before,after)
 replace('grow_fixture_finish:\n    call runtime_grow_destroy_flat\n','grow_fixture_finish:\n    call process_fixture_close\n    test rax,rax\n    jnz grow_fixture_fatal\n    call runtime_grow_destroy_flat\n')
 inverse=text
 for step in reversed(steps):inverse=inverse.replace(step['after'],step['before'],1)
 assert inverse==old
 lb=json.loads((a.loader_build/'BUILD.json').read_bytes());assert lb['whole_source_exact']
 loader=(a.loader_build/'loader.S').read_bytes();assert PIN(a.loader_build/'loader.S')==lb['assembly']
 bridge=r/'scripts/runtime_mcp_process_bridge.S';fixture=r/'authoring/process_owner/public_bridge_fixture.S'
 text+='\n.equ RG_PROCESS_HUB,16000\n.equ RG_WORK_HIGH,16008\n'+loader.decode()+'\n.section .text\n'+bridge.read_text()+'\n.section .text\n'+fixture.read_text()
 (out/'combined.S').write_text(text)
 q=subprocess.run(['as','--64','--fatal-warnings','-o',str(out/'bridge.o'),str(out/'combined.S')],capture_output=True);(out/'as.stdout').write_bytes(q.stdout);(out/'as.stderr').write_bytes(q.stderr);assert q.returncode==0,q.stderr
 obj=(out/'bridge.o').read_bytes();entry=b'_start';wire=b'HIALNK01'+struct.pack('<3Q',1,len(entry),0)+entry+struct.pack('<Q',len(obj))+obj
 (out/'link.input.bin').write_bytes(wire);sys.path.insert(0,str(r/'scripts'));from hia_native_loader import NativeModule
 lm=Path(prior['native_linker_manifest']);assert SHA(lm.read_bytes())==prior['native_linker_sha256']
 with NativeModule(lm,manifest_sha256=SHA(lm.read_bytes()))as module:
  elf=module.invoke(wire,output_capacity=8<<20,workspace_capacity=32<<20)
 binary=out/'bridge.elf';binary.write_bytes(elf);binary.chmod(0o500)
 result=dict(schema='hepta.runtime.process-public-installed-fixture.v1',status='PASS',binary=str(binary),binary_sha256=SHA(elf),members=prior['members'],whole_retained_boundary_inverse=True,prior={'path':str(a.prior_build/'result.json'),**PIN(a.prior_build/'result.json')},substitutions=steps,loader={'path':str(a.loader_build/'BUILD.json'),**PIN(a.loader_build/'BUILD.json')},production_bridge={'path':'scripts/runtime_mcp_process_bridge.S',**PIN(bridge)},fixture={'path':'authoring/process_owner/public_bridge_fixture.S',**PIN(fixture)},component_image_explicit_test_input=True,native_linker_manifest=str(lm),native_linker_sha256=SHA(lm.read_bytes()),actual_installed_gate=False,public_process_business=False,elapsed_seconds=time.monotonic()-t)
 (out/'result.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({k:result[k]for k in ['status','binary','binary_sha256','elapsed_seconds']}),flush=True)
if __name__=='__main__':main()
