#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualification-only caller of the native HIA raw command owner."""
from pathlib import Path
import ctypes,hashlib,json,struct,sys
WORD=lambda s:int.from_bytes(s.encode(),"little")
PACK=lambda xs:struct.pack("<"+"Q"*len(xs),*xs)
class Command:
 def __init__(self,runtime,manifest,manifest_sha256,children,library,library_sha256):
  sys.path.insert(0,str(Path(runtime)/"scripts"))
  from hia_native_loader import NativeModule
  self.modules=[NativeModule(Path(manifest),manifest_sha256=manifest_sha256)]
  rows=json.loads(Path(children).read_bytes())
  for role in ("canonical","sha","namespace","errno"):self.modules.append(NativeModule(rows[role]["manifest"],manifest_sha256=rows[role]["sha256"]))
  assert hashlib.sha256(Path(library).read_bytes()).hexdigest()==library_sha256
  self.lib=ctypes.CDLL(str(library))
  signatures={"create":([ctypes.c_void_p]*5+[ctypes.c_uint64],ctypes.c_int64),"invoke":([ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),"output":([ctypes.c_void_p],ctypes.c_void_p),"borrow":([ctypes.c_void_p,ctypes.c_void_p],ctypes.c_int64),"release":([ctypes.c_void_p],ctypes.c_int64),"destroy":([ctypes.c_void_p],ctypes.c_int64)}
  for name,(args,ret) in signatures.items():
   f=getattr(self.lib,"host_observation_command_"+name);f.argtypes=args;f.restype=ret;setattr(self,name,f)
  self.ctx=self.create(*(m._address for m in self.modules),0);assert self.ctx>0
 @staticmethod
 def request(argv,env,timeout_ns,stdin=None):
  assert all(isinstance(x,bytes) for x in argv)
  items=[key+b"="+value for key,value in env.items()]
  vec=lambda values:b"".join(PACK([len(value)])+value for value in values)
  args=vec(argv);environ=vec(items);raw=b"" if stdin is None else stdin
  return PACK([WORD("HOBCRQ01"),1,len(argv),len(items),len(args),len(environ),int(stdin is not None),len(raw),timeout_ns,*([0]*7)])+args+environ+raw
 def run(self,wire):
  source=ctypes.create_string_buffer(wire,max(1,len(wire)))
  code=self.invoke(self.ctx,source,len(wire))
  assert source.raw==(wire or b"\0")
  state=struct.unpack("<64Q",ctypes.string_at(self.ctx,512))
  if code!=128:raise AssertionError(("native return",code,"state",state,"workspace",ctypes.string_at(state[13],min(state[14],672)).hex() if state[13] else None))
  output=self.output(self.ctx);assert output
  frame=ctypes.string_at(output,128);words=struct.unpack("<16Q",frame)
  assert words[0]==WORD("HOBCRS01") and words[1]==1 and words[2]<=3 and words[11:]==(0,)*5
  view=(ctypes.c_uint64*2)();assert self.borrow(self.ctx,view)==0
  ptr,capacity=view;assert ptr and capacity==state[14]
  assert words[5]<=capacity and words[6]<=capacity-words[5]
  assert words[7]==words[5]+words[6] and words[8]<=capacity-words[7]
  stdout=ctypes.string_at(ptr+words[5],words[6]);stderr=ctypes.string_at(ptr+words[7],words[8])
  work=ctypes.string_at(ptr,capacity);out=ctypes.string_at(output,state[16])
  assert state[20]==0 and state[21]==0 and state[34]==0 and state[35]==0 and state[50]==0
  assert self.destroy(self.ctx)==-16
  assert self.invoke(self.ctx,source,len(wire))==0xfffffffc
  assert ctypes.string_at(output,128)==frame and ctypes.string_at(ptr,capacity)==work
  assert self.release(self.ctx)==0 and not self.output(self.ctx) and self.borrow(self.ctx,view)==-22
  return {"code":code,"frame":frame,"words":words,"stdout":stdout,"stderr":stderr,"workspace":work,"output":out,"state":state}
 def close(self):
  if self.ctx:assert self.destroy(self.ctx)==0;self.ctx=0
  for module in self.modules:module.close()
  self.modules=[]
