#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Link the complete owned Process hub with the unchanged native HIA ELF producer."""
from pathlib import Path
import argparse,hashlib,json,struct,subprocess,sys,time
SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda p:dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))
def emit(p,v):p.write_text(json.dumps(v,sort_keys=True,indent=2)+'\n')
def align(x,n):return (x+n-1)&-n
CREATE=r"""
.section .text
.global runtime_process_component_entry
.type runtime_process_component_entry,@function
runtime_process_component_entry:
    mov eax,64
    ret
/* Explicit administrator inputs only: path/span, SHA/span and raw environment. */
.global runtime_process_component_create
.type runtime_process_component_create,@function
runtime_process_component_create:
    push rbx
    sub rsp,128
    mov rbx,rsp
    mov [rbx+48],rdi
    mov [rbx+56],rsi
    mov [rbx+64],rdx
    mov [rbx+72],rcx
    mov [rbx+40],r8
    mov rax,0x3130464348525048
    mov [rbx],rax
    mov qword ptr [rbx+8],1
    lea rax,[rip+process_component_bank_image]
    mov [rbx+16],rax
    mov qword ptr [rbx+24],PROCESS_BANK_BYTES
    lea rax,[rip+process_component_frames_image]
    mov [rbx+32],rax
    xor eax,eax
    mov [rbx+80],rax
    mov [rbx+88],rax
    mov [rbx+96],rax
    mov [rbx+104],rax
    mov [rbx+112],rax
    mov [rbx+120],rax
    mov rdi,rbx
    mov esi,128
    call runtime_process_hub_create
    add rsp,128
    pop rbx
    ret
"""
def parse_object(raw):
 shoff=struct.unpack_from('<Q',raw,40)[0];num=struct.unpack_from('<H',raw,60)[0]
 sections=[struct.unpack_from('<IIQQQQIIQQ',raw,shoff+i*64)for i in range(num)]
 sn=sections[struct.unpack_from('<H',raw,62)[0]];names=raw[sn[4]:sn[4]+sn[5]]
 labels=[names[s[0]:names.index(0,s[0])].decode()for s in sections]
 rx=256;rw=0;positions={}
 for i,s in enumerate(sections):
  if s[2]&2:
   assert s[1] in (1,8) and not(s[2]&1 and s[2]&4)
   if s[2]&1:rw=align(rw,s[8]or 1);positions[i]=rw;rw+=s[5]
   else:rx=align(rx,s[8]or 1);positions[i]=rx;rx+=s[5]
 rw_at=align(rx,4096)
 for i in positions:
  if sections[i][2]&1:positions[i]+=rw_at
 symbols=[];exports={}
 for s in sections:
  if s[1]!=2:continue
  st=sections[s[6]];ss=raw[st[4]:st[4]+st[5]]
  for at in range(s[4],s[4]+s[5],24):
   name,info,other,section,value,size=struct.unpack_from('<IBBHQQ',raw,at)
   text=ss[name:ss.index(0,name)].decode()
   absolute=value if section==65521 else 4194304+positions[section]+value if section in positions else None
   symbols.append((text,absolute,section,value,info,size))
   if section in positions and info>>4 and text:exports[text]=positions[section]+value
 expected=bytearray(rw_at+rw)
 for i,s in enumerate(sections):
  if i in positions and s[1]==1:expected[positions[i]:positions[i]+s[5]]=raw[s[4]:s[4]+s[5]]
 relocs=[]
 for s in sections:
  if s[1]!=4:continue
  for at in range(s[4],s[4]+s[5],24):
   offset,info,addend=struct.unpack_from('<QQq',raw,at);kind=info&0xffffffff;symbol=info>>32
   # The whole complete component is explicitly position independent. No
   # absolute address relocation is admitted by this callable profile.
   assert kind in (2,4),('absolute or unsupported relocation',kind,symbol)
   target=positions[s[7]]+offset;address=symbols[symbol][1];assert address is not None
   value=address+addend-(4194304+target);assert -(1<<31)<=value<(1<<31)
   struct.pack_into('<i',expected,target,value)
   relocs.append(dict(kind=kind,offset=target,symbol=symbols[symbol][0],value=value))
 return sections,labels,positions,exports,relocs,expected,rx,rw_at,rw
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','bootstrap','hub-build','bank-build','frame-manifest','output']:p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--module-name',required=True)
 a=p.parse_args();r=a.runtime.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 sys.path.insert(0,str(r/'scripts'))
 from hia_native_build import NativeBuild
 from hia_native_loader import NativeModule
 b=a.hub_build;meta=json.loads((b/'BUILD.json').read_bytes())
 assert meta['schema']=='hepta.runtime.process-public-hub.binding.v1' and meta['whole_executor_inverse_bytes_exact']
 assert PIN(b/'owner.S')==meta['production_assembly']
 bankmeta=json.loads((a.bank_build/'build.receipt.json').read_bytes());bankfile=a.bank_build/'hia-process-role-bank';bank=bankfile.read_bytes()
 assert SHA(bank)==bankmeta['executable']['sha256']
 fm=json.loads(a.frame_manifest.read_bytes());framefile=a.frame_manifest.parent/fm['image'];frame=framefile.read_bytes()
 assert SHA(frame)==fm['image_sha256'] and fm['source_sha256']==SHA((r/'native/process_observation_frames.hepta').read_bytes())
 assert fm['compiler_commit']=='d3e2c90173cf733e42b299d0c4274df4b593a12f'
 for name in ['child','admission','core','io','future','controller-io']:
  (out/(name+'.bin')).write_bytes((b/(name+'.bin')).read_bytes())
 (out/'bank.bin').write_bytes(bank);(out/'frames.bin').write_bytes(frame)
 source=(b/'owner.S').read_bytes()
 complete=source+b'\n.equ PROCESS_BANK_BYTES, '+str(len(bank)).encode()+b'\n'+CREATE.encode()+b'\n'+(b/'images.S').read_bytes()
 complete+=b'\n.section .text\n.balign 16\n.global process_component_bank_image\nprocess_component_bank_image:\n.incbin "bank.bin"\n.balign 16\n.global process_component_frames_image\nprocess_component_frames_image:\n.incbin "frames.bin"\n.section .note.GNU-stack,"",@progbits\n'
 assert complete[:len(source)]==source
 (out/'hub.S').write_bytes(complete)
 commands=[]
 def run(name,argv):
  t=time.monotonic();q=subprocess.run(argv,cwd=out,capture_output=True)
  (out/(name+'.stdout')).write_bytes(q.stdout);(out/(name+'.stderr')).write_bytes(q.stderr)
  commands.append(dict(argv=argv,exit_code=q.returncode,seconds=time.monotonic()-t));assert q.returncode==0,(name,q.stderr)
  return q.stdout
 run('assemble',['as','--64','--fatal-warnings','-o','hub.o','hub.S'])
 raw=(out/'hub.o').read_bytes()
 sec,labels,positions,exports,relocs,expected,rx,rw_at,rw=parse_object(raw)
 assert rw==32 and set(labels[i]for i in positions if sec[i][2]&1)=={'.data','.bss'}
 builder=NativeBuild(a.hepta,a.bootstrap)
 linker=builder.compile(a.module_name,a.hepta/'examples/hia_bootstrap/elf_static_linker.hepta',standalone=None)
 entry=b'runtime_process_component_entry'
 request=b'HIALNK01'+struct.pack('<3Q',1,len(entry),0)+entry+struct.pack('<Q',len(raw))+raw
 (out/'link.input.bin').write_bytes(request)
 t=time.monotonic()
 with NativeModule(linker,manifest_sha256=SHA(linker.read_bytes()))as module:
  code,got,work=module.invoke_raw(request,output_capacity=len(expected)+4096,workspace_capacity=16<<20,output_fill=0xa5,workspace_fill=0x5a)
 assert code==len(expected),(code,len(expected))
 # Complete ordinary producer header is independently checked, never used as
 # the source of the linked executable.
 header=bytearray(256)
 struct.pack_into('<Q',header,0,282584257676671);struct.pack_into('<Q',header,16,4299030530)
 struct.pack_into('<Q',header,24,4194536);struct.pack_into('<Q',header,32,64);struct.pack_into('<Q',header,52,12888571968)
 struct.pack_into('<7Q',header,64,21474836481,0,4194304,4194304,rx,rx,4096)
 struct.pack_into('<7Q',header,120,25769803777,rw_at,4194304+rw_at,4194304+rw_at,rw,rw,4096)
 struct.pack_into('<Q',header,176,27455186257);struct.pack_into('<Q',header,224,16)
 header[232:238]=(264864245804337).to_bytes(6,'little');header[238]=232
 struct.pack_into('<I',header,239,exports[entry.decode()]-243)
 struct.pack_into('<Q',header,243,260798122312);struct.pack_into('<I',header,251,185533711)
 expected[:256]=header
 assert got[:code]==expected and got[code:]==bytes([0xa5])*4096
 # Every complete policy, frame producer and role bank remains a whole image.
 members={}
 for name,label in [('child','process_exec_hia_child'),('admission','process_exec_hia_admission'),('core','process_exec_hia_core'),('io','process_exec_hia_io'),('future','process_exec_hia_future'),('controller-io','process_exec_hia_controller_io'),('bank','process_component_bank_image'),('frames','process_component_frames_image')]:
  payload=(out/(name+'.bin')).read_bytes();at=exports[label]
  assert got[at:at+len(payload)]==payload
  members[name]=dict(offset=at,**PIN(out/(name+'.bin')))
 elf=out/'process-public-hub.elf';elf.write_bytes(got[:code]);elf.chmod(0o500)
 wanted=['runtime_process_component_create']+meta['exports']
 public={name:dict(offset=exports[name])for name in wanted}
 receipt=dict(schema='hepta.runtime.process-public-hub.native-component.v1',status='ACTUAL_HIA_LINK_PASS',executable=PIN(elf),file=elf.name,exports=public,members=members,
  linker=dict(manifest=str(linker),manifest_pin=PIN(linker),source_pin=PIN(a.hepta/'examples/hia_bootstrap/elf_static_linker.hepta'),input=PIN(out/'link.input.bin'),raw_return=code,seconds=time.monotonic()-t,whole_output_independent_equal=True,output_capacity=len(expected)+4096,workspace_capacity=16<<20),
  mechanical_object=PIN(out/'hub.o'),complete_original_hub_source=PIN(b/'owner.S'),whole_hub_prefix_bytes_exact=True,assembly=PIN(out/'hub.S'),
  relocations=relocs,all_internal_relocations_PC32_or_PLT32=True,preferred_base=4194304,rx_bytes=rx,rw_offset=rw_at,rw_bytes=rw,mapping_bytes=align(len(expected),4096),
  source_bindings=dict(author={'path':'scripts/build_public_process_hub.py',**PIN(Path(__file__))},hub_build={'path':str(b/'BUILD.json'),**PIN(b/'BUILD.json')},bank_build={'path':str(a.bank_build/'build.receipt.json'),**PIN(a.bank_build/'build.receipt.json')},frame_manifest={'path':str(a.frame_manifest),**PIN(a.frame_manifest)}),
  commands=commands,production_python=False,production_rust=False,public_process_business=False)
 emit(out/'component.json',receipt)
 print(json.dumps({k:receipt[k]for k in ['status','executable','rx_bytes','rw_offset','rw_bytes','mapping_bytes','exports']}),flush=True)
if __name__=='__main__':main()
