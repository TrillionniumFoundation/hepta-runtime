#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare the public40-byte callable join with complete unchanged HIA leaf buffers."""
from pathlib import Path
import argparse,ctypes,fcntl,hashlib,json,mmap,os,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
from tests.hia_native.process_configuration_typed_borrow_native import Borrow
from tests.hia_native.process_host_projection_native import host_nodes,frame
SHA=lambda b:hashlib.sha256(b).hexdigest()
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
HARNESS=""".intel_syntax noprefix
.section .text
.global process_host_observe
process_host_observe:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,24
    mov rax,[rsp+88]
    mov [rsp],rax
    mov [rsp+8],rsp
    mov ebx,101
    mov ebp,102
    mov r12d,103
    mov r13d,104
    mov r14d,105
    mov r15,[rsp+80]
    call runtime_process_host_projection_entry
    mov rdi,[rsp]
    mov [rdi],rax
    mov [rdi+8],rbx
    mov [rdi+16],rbp
    mov [rdi+24],r12
    mov [rdi+32],r13
    mov [rdi+40],r14
    mov [rdi+48],r15
    mov rdx,[rsp+8]
    sub rdx,rsp
    mov [rdi+56],rdx
    add rsp,24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
"""
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["boundary-root","config-build","projection-build","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic();rows=[]
 cfg=json.loads(a.config_build.read_bytes());jm=Path(cfg["members"]["json"]["manifest"])
 pure=json.loads(a.projection_build.read_bytes());pm=Path(pure["manifest"]);assert SHA(pm.read_bytes())==pure["manifest_sha256"]
 paths=[ROOT/"scripts/runtime_mcp_process_host_bridge.S",ROOT/"scripts/runtime_mcp_configuration_typed_borrow.S",a.boundary_root/"scripts/runtime_mcp_configuration_borrow.S"]
 bound={str(p):dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes())) for p in paths}
 with NativeModule(jm,manifest_sha256=SHA(jm.read_bytes())) as parser,NativeModule(pm,manifest_sha256=SHA(pm.read_bytes())) as leaf:
  value=b'{"state_dir":"/original","hosts":{"one":{"ssh_target":"original","remote_state_dir":"/remote","protected_argument_substrings":["x"]}}}'
  wire=b"HRCFGJ01"+PACK(2,100,14,len(value))+b"/default-state"+value
  arena=parser.invoke(wire,output_capacity=1<<20,workspace_capacity=4<<20)
  _,node,fields=host_nodes(arena)[0];prefix=(24+len(arena)+15)&-16;needed=prefix+32768+len(arena)
  source=paths[0].read_text();anchor="runtime_process_host_projection_image:\n    .quad 0\n"
  replacement="runtime_process_host_projection_image:\n    .quad "+str(leaf._address)+"\n"
  assert source.count(anchor)==1;private=source.replace(anchor,replacement,1);assert private.replace(replacement,anchor,1)==source
  code=private+"\n.section .text\n"+paths[1].read_text()+"\n.section .text\n"+paths[2].read_text()+"\n"+HARNESS
  (a.output/"observe.S").write_text(code)
  subprocess.run(["as","--64","-o",str(a.output/"observe.o"),str(a.output/"observe.S")],check=True,capture_output=True)
  subprocess.run(["ld","-Ttext=0","-e","process_host_observe","-o",str(a.output/"observe.elf"),str(a.output/"observe.o")],check=True,capture_output=True)
  subprocess.run(["objcopy","-O","binary","-j",".text",str(a.output/"observe.elf"),str(a.output/"observe.flat")],check=True,capture_output=True)
  symbols={name:int(at,16) for at,kind,name in (line.split()for line in subprocess.check_output(["nm","-n",str(a.output/"observe.elf")],text=True).splitlines())}
  raw=(a.output/"observe.flat").read_bytes();fd=os.memfd_create("process-host-observer",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
  os.write(fd,raw);fcntl.fcntl(fd,fcntl.F_ADD_SEALS,15)
  mm=mmap.mmap(fd,len(raw),flags=mmap.MAP_PRIVATE,prot=mmap.PROT_READ|mmap.PROT_EXEC);os.close(fd)
  address=ctypes.pythonapi.PyObject_GetBuffer
  class PyBuffer(ctypes.Structure):
   _fields_=[("buf",ctypes.c_void_p),("obj",ctypes.c_void_p),("length",ctypes.c_ssize_t),("itemsize",ctypes.c_ssize_t),("readonly",ctypes.c_int),("ndim",ctypes.c_int),("format",ctypes.c_void_p),("shape",ctypes.c_void_p),("strides",ctypes.c_void_p),("suboffsets",ctypes.c_void_p),("internal",ctypes.c_void_p)]
  view=PyBuffer();address.argtypes=[ctypes.py_object,ctypes.POINTER(PyBuffer),ctypes.c_int];assert address(mm,ctypes.byref(view),0)==0
  observe=ctypes.CFUNCTYPE(ctypes.c_uint64,*([ctypes.c_void_p,ctypes.c_uint64]*3),ctypes.c_void_p,ctypes.c_void_p)(view.buf+symbols["process_host_observe"])
  guard=bytes(range(16))
  def run(name,*,kind=2,opaque=None,outcap=4096,workcap=None,mutate=None,request=None,preinvalid=False,engine_null=False,q=1<<20):
   b=Borrow(arena,q,implicit=q==1<<20);engine=ctypes.create_string_buffer(192);ep=ctypes.addressof(engine)
   struct.pack_into("<Q",engine,24,b.address);engine[40:48]=b"HRGENG02"
   if mutate:mutate(b,engine)
   opaque=(fields if kind==1 else node)if opaque is None else opaque
   pure_request=frame(arena,opaque,kind)
   req=b"HCFHBQ01"+pure_request[:8]+PACK(opaque,*b.tokens) if request is None else request
   wc=needed if workcap is None else workcap
   s=ctypes.create_string_buffer(guard+req+guard,len(req)+32)
   o=ctypes.create_string_buffer(guard+b"\xc7"*outcap+guard,outcap+32)
   w=ctypes.create_string_buffer(guard+b"\xd1"*wc+guard,wc+32)
   registers=ctypes.create_string_buffer(b"\xa7"*80,80);before=(b.digest(),engine.raw,s.raw)
   ret=observe(ctypes.byref(s,16),len(req),ctypes.byref(o,16),outcap,ctypes.byref(w,16),wc,0 if engine_null else ep,registers)
   assert before==(b.digest(),engine.raw,s.raw),(name,"source/config/engine custody")
   assert o.raw[:16]==guard and o.raw[-16:]==guard and w.raw[:16]==guard and w.raw[-16:]==guard
   values=struct.unpack_from("<8Q",registers)
   assert values==(ret,101,102,103,104,105,0 if engine_null else ep,0) and registers.raw[64:]==b"\xa7"*16,(name,"ABI custody",values)
   actual_o=o.raw[16:-16];actual_w=w.raw[16:-16]
   if preinvalid:
    assert ret==0xffffffff and actual_o==b"\xc7"*outcap and actual_w==b"\xd1"*wc,(name,ret)
   elif outcap<32:
    assert ret==0xfffffffe and actual_o==b"\xc7"*outcap and actual_w==b"\xd1"*wc,(name,ret)
   elif wc<needed:
    assert ret==0xffffffd0 and actual_o==b"HGRWS002"+PACK(1,needed,0)+b"\xc7"*(outcap-32) and actual_w==b"\xd1"*wc,(name,ret)
   else:
    code,expected_o,expected_w=leaf.invoke_raw(pure_request,output_capacity=outcap,workspace_capacity=wc-prefix,output_fill=0xc7,workspace_fill=0xd1)
    expected_work=pure_request+b"\xd1"*(prefix-len(pure_request))+expected_w
    assert (ret,actual_o,actual_w)==(code,expected_o,expected_work),(name,ret,code,SHA(actual_o),SHA(expected_o),SHA(actual_w),SHA(expected_work))
   rows.append(dict(name=name,status="PASS",raw_return=ret,output_bytes=outcap,workspace_bytes=wc,whole_output_sha256=SHA(actual_o),whole_workspace_sha256=SHA(actual_w),source_and_installed_custody_unchanged=True))
   b.close()
  for kind in [1,2]:
   for outcap in [0,1,31,32,63,64,4096]:
    run("output-"+str(kind)+"-"+str(outcap),kind=kind,outcap=outcap)
   for wc in [0,1,needed-1,needed,needed+1024]:
    run("workspace-"+str(kind)+"-"+str(wc),kind=kind,workcap=wc)
  for q in [2<<20,8<<20]:run("relocated-quantum-"+str(q),q=q)
  for v in [0,node+1,len(arena),(1<<64)-1]:run("unbound-node-"+str(v),opaque=v)
  run("selector-domains-distinct",kind=1,opaque=node)
  run("null-engine",engine_null=True,preinvalid=True)
  for field,value in [(24,0),(40,0)]:
   run("engine-"+str(field),mutate=lambda b,e,at=field,v=value:struct.pack_into("<Q",e,at,v),preinvalid=True)
  for at,value in [(24,0),(48,18),(56,24),(32,len(arena)+1)]:
   run("borrow-custody-"+str(at),mutate=lambda b,e,at=at,v=value:b.put(at,v),preinvalid=True)
  normal=b"HCFHBQ01"+b"HCFHPQ02"+PACK(node,19,23)
  for name,wire in [("empty",b""),("short",normal[:-1]),("long",normal+b"x"),("magic",b"X"+normal[1:]),("selector",normal[:8]+b"NOSELECT"+normal[16:]),("swapped",normal[:24]+PACK(23,19)),("owner-zero",normal[:24]+PACK(0,23))]:
   run("wire-"+name,request=wire,preinvalid=True)
  ctypes.pythonapi.PyBuffer_Release(ctypes.byref(view));mm.close()
 assert bound=={str(p):dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))for p in paths}
 report=dict(schema="hepta.runtime.complete-host-public-callable.v1",status="PASS",cases=len(rows),controls=rows,source_bindings=bound,
  whole_original_leaf_output_and_workspace_equal=True,whole_source_and_config_memory_unchanged=True,callee_saved_and_stack_unchanged=True,
  source_address_table_only_private_binding=True,actual_installed_registry=False,public_mcp_route=False,elapsed_seconds=time.monotonic()-start)
 (a.output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps({k:v for k,v in report.items()if k!="controls"}),flush=True)
if __name__=="__main__":main()
