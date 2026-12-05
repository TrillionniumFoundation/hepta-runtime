#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check complete private alias buffers, acknowledgement identity and explicit carrier scope."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,os,struct,sys,time
PACK=lambda *x:struct.pack("<"+"Q"*len(x),*x)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
ASCII=bytes(sum(1<<(c&7)for c in b"\t\n\v\f\r "if c//8==i)for i in range(32))
def put(b,at,value):struct.pack_into("<Q",b,at,value)
def q(b,at):return struct.unpack_from("<Q",b,at)[0]
def request(path=b"/alias",name=b"x",op=1):return PACK(WORD("HGLARQ01"),1,len(path),len(name),17,op,32,0)+path+name+ASCII
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","manifest","library","output"):p.add_argument("--"+n,type=Path,required=True)
 for n in("manifest-sha256","library-sha256"):p.add_argument("--"+n,required=True)
 a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);assert PIN(a.library.read_bytes())["sha256"]==a.library_sha256
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 mod=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);real=FN(mod._address);archive=gzip.open(out/"complete-buffers.bin.gz","xb",compresslevel=1);digest=hashlib.sha256();rows=[];started=time.monotonic()
 def invoke(raw,work,output,label):
  before=[raw,output,work]
  def run():
   buffers=[ctypes.create_string_buffer(b"\x91"*32+b+b"\x73"*32,len(b)+64)for b in before]
   code=int(real(*sum(([ctypes.addressof(b)+32,len(x)]for b,x in zip(buffers,before)),[])))
   assert all(b.raw[:32]==b"\x91"*32 and b.raw[-32:]==b"\x73"*32 for b in buffers)
   result=[b.raw[32:-32]for b in buffers];assert result[0]==raw;return code,result
  code,after=run();assert run()==(code,after)
  record=PACK(code,*map(len,before),*map(len,after))+b"".join(before+after);digest.update(record);archive.write(record);rows.append(dict(label=label,code=code,full_buffers=PIN(record)));return code,after[2],after[1]
 wire=request();initial=bytes(32768);fill=b"\xa5"*2048
 malformed=[]
 for n in range(96):malformed.append(("short-"+str(n),wire[:n]))
 for at,value in((0,0),(8,0),(8,2),(16,2**64-1),(24,2**64-1),(32,2**32),(40,0),(40,3),(48,0),(48,31),(48,33),(56,1)):
  bad=bytearray(wire);put(bad,at,value);malformed.append(("field-"+str(at)+"-"+str(value),bytes(bad)))
 bad=bytearray(wire);bad[64]=0;malformed.append(("path-NUL",bytes(bad)))
 bad=bytearray(wire);bad[64+len(b"/alias")]=0;malformed.append(("name-NUL",bytes(bad)))
 bad=bytearray(wire);bad[-32]|=1;malformed.append(("isspace-NUL",bytes(bad)))
 malformed.append(("snapshot-nonempty-name",request(op=2)))
 for label,raw in malformed:
  code,w,o=invoke(raw,initial,fill,label);assert code==0xffffffff and w==initial and o==fill,(label,code)
 for capacity in(0,1,8,16,207,208,215,216,223):
  code,w,o=invoke(wire,bytes(capacity),fill,"short-work-"+str(capacity));assert code==0xffffffff and w==bytes(capacity)and o==fill
 code,w,o=invoke(wire,bytes(224),fill,"initial-work-growth");assert code==0xffffffef and o==fill and q(w,208)>224
 code,w,o=invoke(wire,initial,fill,"first-open");assert code==0xfffffff0 and q(w,272)==4 and o==fill
 stages=[];state=bytearray(w);reads=0
 while True:
  opcode=q(state,272);stages.append((opcode,bytes(state)))
  ack=bytearray(state);put(ack,320,q(ack,16));put(ack,328,1 if opcode==4 else 0);put(ack,336,0)
  if opcode==5:put(ack,824,4096)
  if opcode==14:
   data=b"x value\ny next\n"if reads==0 else b"";reads+=1;ack[2048:2048+len(data)]=data;put(ack,328,len(data))
  code,w,o=invoke(wire,bytes(ack),fill,"valid-ack-"+str(opcode)+"-"+str(len(stages)));state=bytearray(w)
  if code==0xfffffff0:continue
  assert code==69 and o[:69]==PACK(WORD("HOBLRS01"),1,37,0,WORD("HGFARS01"),1,5,17)+b"value";break
 assert [x[0]for x in stages]==[4,5,14,14,11]
 for stage,(opcode,work)in enumerate(stages):
  base=bytearray(work);put(base,320,q(base,16));put(base,328,1 if opcode==4 else 0)
  variants=[(256,0),(264,q(base,264)+1),(272,999),(320,q(base,320)+1),(336,4096)]
  variants.extend((at,1)for at in range(344,384,8))
  for at,value in variants:
   bad=bytearray(base);put(bad,at,value);code,got,o=invoke(wire,bytes(bad),fill,"bad-ack-"+str(stage)+"-"+str(at));assert code==0xffffffff and got==bytes(bad)and o==fill
  bad=bytearray(base);put(bad,328,1);put(bad,336,4);code,got,o=invoke(wire,bytes(bad),fill,"bad-dual-result-"+str(stage));assert code==0xffffffff and got==bytes(bad)and o==fill
  code,got,o=invoke(request(op=2,name=b""),work,fill,"snapshot-while-pending-"+str(stage));assert code==0xffffffff and got==work and o==fill
 settled=bytes(state)
 for cap in(0,1,31,32,63,64,68):
  code,got,o=invoke(wire,settled,b"\xa5"*cap,"complete-output-growth-"+str(cap));assert code==0xffffffee and o==b"\xa5"*cap and q(got,216)==69
 changed=request(b"/ALIAS");code,got,o=invoke(changed,settled,fill,"immutable-path");assert code==0xffffffff and got==settled and o==fill
 code,got,o=invoke(request(name=b"",op=2),settled,fill,"full-snapshot");assert code<0xffff0000 and o[:8]==b"HOBLRS01"and o[32:40]==b"HGLASP01"
 archive.close();assert PIN(gzip.decompress((out/"complete-buffers.bin.gz").read_bytes()))["sha256"]==digest.hexdigest()
 # Explicit mechanical factories and effect46; the callback only plans ABI effects.
 lib=ctypes.CDLL(str(a.library));apis={}
 for prefix in("host_observation_gnu_alias_","host_observation_gnu_locale_mapping_","host_observation_locale_mapping_","host_python_helper_"):
  api={}
  for name,args,result in(("create",[ctypes.c_void_p,ctypes.c_uint64],ctypes.c_int64),("invoke",[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),("release",[ctypes.c_void_p],ctypes.c_int64),("destroy",[ctypes.c_void_p],ctypes.c_int64)):
   f=getattr(lib,prefix+name);f.argtypes=args;f.restype=result;api[name]=f
  apis[prefix]=api
 mechanical=[]
 def one(prefix,magic,variant,valid=False):
  stage=[0];token=[0];failures=[];events=[]
  def callback(ip,insize,op,outsize,wp,worksize):
   try:
    u=lambda at:ctypes.c_uint64.from_address(wp+at).value
    if stage[0]:
     assert u(320)==u(16);events.append((u(272),u(328),u(336)))
     if stage[0]==1:assert u(336)==0 and u(328)>0;token[0]=u(328)
     if stage[0]==2:assert u(328)==0 and u(336)==25
     if stage[0]==3:
      assert u(328)==u(336)==0;ctypes.memmove(op,PACK(WORD("HOBLRS01"),1,0,0),32);return 32
    if stage[0]==0:
     path=b"/dev/null";ctypes.memmove(wp+4096,path+b"\0",len(path)+1);opcode=4;args=[4096,len(path),os.O_RDONLY|os.O_CLOEXEC,0,0]
    elif stage[0]==1:
     opcode=46;args=[token[0],0x802c542a,1536,44,0]
     if variant=="wrong-token":args[0]+=99
     elif variant=="zero-token":args[0]=0
     elif variant=="wrong-request":args[1]=0x5401
     elif variant=="wrong-size":args[3]=43
     elif variant=="out-of-range":args[2]=worksize-43
     elif variant=="reserved":args[4]=1
     elif variant=="effect45":opcode=45
    else:opcode=11;args=[token[0],0,0,0,0]
    seq=u(16)+1;ctypes.c_uint64.from_address(wp+16).value=seq;ctypes.memmove(wp+256,PACK(WORD("HJAUA001"),seq,opcode,*args,*([0]*8)),128);stage[0]+=1;return 0xfffffff0
   except BaseException as e:failures.append(repr(e));return 0xffffffff
  cb=FN(callback);dummy=mod._address;desc=PACK(WORD(magic),1,ctypes.cast(cb,ctypes.c_void_p).value,*([dummy]*10),0,0,0,*([dummy]*6),0,0,dummy,dummy,*([dummy]*6));b=ctypes.create_string_buffer(desc,256);api=apis[prefix];ctx=api["create"](b,256);assert ctx>0
  inp=ctypes.create_string_buffer(b"abi",3);code=int(api["invoke"](ctx,inp,3));assert not failures,failures
  if valid:assert code==32 and api["release"](ctx)==0
  else:assert code>=0xffff0000 and stage[0]==2,(variant,code,stage)
  assert api["destroy"](ctx)==0
  mechanical.append(dict(prefix=prefix,variant=variant,code=code,events=events))
 one("host_observation_gnu_alias_","HGLAVC01","valid",True)
 for variant in("wrong-token","zero-token","wrong-request","wrong-size","out-of-range","reserved","effect45"):one("host_observation_gnu_alias_","HGLAVC01",variant)
 for prefix,magic in(("host_observation_gnu_locale_mapping_","HGLMVC01"),("host_observation_locale_mapping_","HLOMVC01"),("host_python_helper_","HPCMVC01")):one(prefix,magic,"scope46")
 valid=PACK(WORD("HGLAVC01"),1,*([mod._address]*11),0,0,0,*([mod._address]*6),0,0,*([mod._address]*8));assert len(valid)==256
 factory=apis["host_observation_gnu_alias_"]["create"];factory_controls=0
 for size in(0,1,7,8,15,16,255,257):
  buf=ctypes.create_string_buffer(valid+b"\0");assert factory(buf,size)==-22;factory_controls+=1
 for at,value in((0,WORD("HGLMVC01")),(8,0),(8,2),(16,0)):
  bad=bytearray(valid);put(bad,at,value);buf=ctypes.create_string_buffer(bytes(bad),256);assert factory(buf,256)<0;factory_controls+=1
 report=dict(schema="hepta.runtime.gnu-alias.protocol.v1",status="PASS",complete_buffer_controls=len(rows),mechanical_cases=len(mechanical),factory_controls=factory_controls,full_native_independent_replay=True,whole_corpus_sha256=digest.hexdigest(),rows=rows,mechanical=mechanical,original_factory_scope46_refusals_preserved=True,library=PIN(a.library.read_bytes()),manifest_sha256=a.manifest_sha256,elapsed_seconds=time.monotonic()-started)
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in("status","complete_buffer_controls","mechanical_cases","factory_controls","elapsed_seconds")}),flush=True);mod.close()
if __name__=="__main__":main()
