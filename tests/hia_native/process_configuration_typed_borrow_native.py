#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe the complete strict installed typed borrow ABI and physical memory custody."""
from pathlib import Path
import argparse,ctypes,hashlib,json,mmap,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
SHA=lambda b:hashlib.sha256(b).hexdigest()
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
MASK=(1<<64)-1
HARNESS=""".intel_syntax noprefix
.section .text
.global runtime_typed_borrow_observe
runtime_typed_borrow_observe:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,24
    mov [rsp],rcx
    mov [rsp+8],rsp
    mov ebx,101
    mov ebp,102
    mov r12d,103
    mov r13d,104
    mov r14d,105
    mov r15d,106
    call runtime_configuration_borrow_typed
    mov rdi,[rsp]
    mov [rdi],rax
    mov [rdi+8],rdx
    mov [rdi+16],rcx
    mov [rdi+24],r8
    mov [rdi+32],r9
    mov [rdi+40],r10
    mov [rdi+48],r11
    mov [rdi+56],rbx
    mov [rdi+64],rbp
    mov [rdi+72],r12
    mov [rdi+80],r13
    mov [rdi+88],r14
    mov [rdi+96],r15
    mov rcx,[rsp+8]
    sub rcx,rsp
    mov [rdi+104],rcx
    add rsp,24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
"""
class Borrow:
 def __init__(self,arena,quantum=1<<20,implicit=True):
  self.q=quantum;self.capacity=8*quantum+1048832
  self.memory=mmap.mmap(-1,self.capacity+64);self.base=ctypes.addressof(ctypes.c_ubyte.from_buffer(self.memory))+32
  self.memory[:32]=bytes(range(32));self.memory[-32:]=bytes(range(32))
  self.control=ctypes.create_string_buffer(1088);self.address=ctypes.addressof(self.control)
  self.nodes=[ctypes.create_string_buffer(32) for _ in range(3)]
  self.tokens=(19,23);self.fds=(3,4)
  self.set_control(0,ctypes.addressof(self.nodes[0]));self.set_control(8,30)
  self.set_control(1024,self.base);self.set_control(1032,self.capacity)
  for i,(token,fd) in enumerate([(30,5),(23,4),(19,3)]):
   struct.pack_into("<3Q",self.nodes[i],0,ctypes.addressof(self.nodes[i+1]) if i<2 else 0,token,fd)
  self.memory[32:40]=b"HRCFGO01";self.put(24,1);self.put(32,len(arena));self.put(48,19);self.put(56,23);self.put(65000,0 if implicit else quantum)
  self.offset=1048576+2*quantum+24;at=32+self.offset
  self.memory[at-24:at]=b"HRCFGV01"+PACK(1,len(arena));self.memory[at:at+len(arena)]=arena
  self.arena=arena
 def set_control(self,at,value):struct.pack_into("<Q",self.control,at,value&MASK)
 def put(self,at,value):struct.pack_into("<Q",self.memory,32+at,value&MASK)
 def digest(self):
  return SHA(self.memory),SHA(self.control.raw),[SHA(v.raw) for v in self.nodes]
 def close(self):self.memory.close()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["boundary-root","config-build","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic();rows=[]
 pair=a.boundary_root/"scripts/runtime_mcp_configuration_borrow.S"
 assert len(pair.read_bytes())==1861 and SHA(pair.read_bytes())=="2779e6e35e4e3f5781e0e95f97c9babf8d52dc8882b2d6824471d5f2695bf02d"
 typed=ROOT/"scripts/runtime_mcp_configuration_typed_borrow.S"
 assert SHA(typed.read_bytes())=="7b46f3f1b4ca8f2aec21fa1edefc26cb6abdaa87aec8c29e40b2ae952f517e33"
 (a.output/"observe.S").write_text(HARNESS)
 subprocess.run(["cc","-shared","-fPIC","-Wl,-z,relro,-z,now,-z,noexecstack","-o",str(a.output/"boundary.so"),str(a.output/"observe.S"),str(pair),str(typed)],check=True,capture_output=True)
 library=ctypes.CDLL(str(a.output/"boundary.so"));observe=library.runtime_typed_borrow_observe
 observe.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p];observe.restype=ctypes.c_uint64
 cfg=json.loads(a.config_build.read_bytes());j=Path(cfg["members"]["json"]["manifest"]);value=b'{"state_dir":"/original","hosts":{"one":{"ssh_target":"original","remote_state_dir":"/remote"}}}'
 wire=b"HRCFGJ01"+PACK(2,100,14,len(value))+b"/default-state"+value
 with NativeModule(j,manifest_sha256=SHA(j.read_bytes())) as parser:arena=parser.invoke(wire,output_capacity=1<<20,workspace_capacity=4<<20)
 assert arena[:8]==b"HRCFGA01"
 def run(name,mutate=None,success=False,quantum=1<<20,implicit=True,args=None,fds=(3,4)):
  b=Borrow(arena,quantum,implicit);b.fds=fds
  struct.pack_into("<Q",b.nodes[1],16,fds[1]&MASK);struct.pack_into("<Q",b.nodes[2],16,fds[0]&MASK)
  tokens=b.tokens;address=b.address
  if mutate:mutate(b)
  if args:address,tokens=args(b)
  before=b.digest();result=ctypes.create_string_buffer(b"\xc7"*128,128)
  code=observe(address,*tokens,result);actual=struct.unpack_from("<14Q",result)
  assert actual[7:13]==(101,102,103,104,105,106) and actual[13]==0,(name,"callee/stack custody",actual)
  assert code==actual[0] and b.digest()==before,(name,"complete owned memory changed")
  if success:
   assert actual[:7]==(0,*fds,b.base+b.offset,len(arena),b.offset,b.base),(name,actual)
   assert ctypes.string_at(actual[3],actual[4])==arena
  else:assert code==MASK-21,(name,actual)
  assert result.raw[112:]==b"\xc7"*16
  rows.append(dict(name=name,status="PASS",success=success,quantum=quantum,implicit_quantum=implicit,owner_fd=fds[0],legacy_fd=fds[1],result=list(actual),memory_before=before,memory_after=b.digest()))
  b.close()
 for q in [1<<20,2<<20,8<<20,64<<20]:run("complete-relocated-"+str(q),success=True,quantum=q,implicit=False)
 run("original-zero-default-quantum",success=True)
 for owner in [0,1,2,3,2147483647]:
  for legacy in [0,1,2,4,2147483647]:
   run("fd-domain-"+str(owner)+"-"+str(legacy),success=owner!=legacy,fds=(owner,legacy))
 for index,value in [(24,0),(24,2),(32,0),(32,127),(32,(1<<64)-1),(48,0),(48,20),(56,19),(56,24),(65000,1),(65000,(1<<20)-1),(65000,(1<<20)+1),(65000,1<<61),(65000,1<<63),(65000,1<<21)]:
  run("workspace-"+str(index)+"-"+str(value),lambda b,i=index,v=value:b.put(i,v))
 for index,value in [(0,0),(8,0),(8,18),(1024,0),(1032,0),(1032,63),(1032,65000),(1032,9437439),(1032,(1<<64)-1)]:
  run("control-"+str(index)+"-"+str(value),lambda b,i=index,v=value:b.set_control(i,v))
 run("control-null",args=lambda b:(0,b.tokens))
 for tokens in [(0,23),(19,0),(19,19),(23,19),(20,23),(19,24),(31,23)]:
  run("tokens-"+str(tokens),args=lambda b,t=tokens:(b.address,t))
 for i in range(3):
  for offset,value in [(8,0),(8,31),(8,23),(16,(1<<64)-1),(16,2147483648)]:
   # An unrelated registry entry's descriptor is not part of this borrowed pair.
   success=(i==0 and offset==16) or (i==1 and offset==8 and value==23)
   run("registry-"+str(i)+"-"+str(offset)+"-"+str(value),lambda b,i=i,off=offset,v=value:struct.pack_into("<Q",b.nodes[i],off,v),success=success)
 run("registry-cycle",lambda b:struct.pack_into("<Q",b.nodes[2],0,ctypes.addressof(b.nodes[0])))
 run("missing-owner",lambda b:struct.pack_into("<Q",b.nodes[1],0,0))
 for at,value in [(-8,len(arena)+1),(0,0),(8,len(arena)-1),(16,0),(16,127),(16,len(arena)-63),(16,(1<<64)-1),(24,101)]+[(n,1)for n in range(32,128,8)]:
  run("typed-header-"+str(at),lambda b,at=at,v=value:b.put(b.offset+at,v))
 root=struct.unpack_from("<Q",arena,16)[0]
 run("typed-root-type",lambda b:b.put(b.offset+root,101))
 run("borrow-does-not-depend-on-raw-capture",lambda b:(b.put(65096,0),b.put(65104,0)),success=True)
 report=dict(schema="hepta.runtime.installed-typed-borrow-mechanical.v1",status="PASS",cases=len(rows),controls=rows,
  original_pair_source=dict(path=str(pair),bytes=pair.stat().st_size,sha256=SHA(pair.read_bytes())),typed_source=dict(path=str(typed),bytes=typed.stat().st_size,sha256=SHA(typed.read_bytes())),
  complete_owned_memory_unchanged=True,callee_saved_and_stack_unchanged=True,complete_arena_bytes_equal=True,
  maximum_tested_quantum=64<<20,original_fd_0_1_2_domain_retained=True,simulated_control_registry=True,actual_installed_process_qualified=False,
  elapsed_seconds=time.monotonic()-started)
 (a.output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
 print(json.dumps({k:v for k,v in report.items() if k!="controls"}),flush=True)
if __name__=="__main__":main()
