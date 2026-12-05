#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify owned read-only mappings with actual syscalls and the actual pure HIA reader."""
from pathlib import Path
import argparse,ctypes,errno,gzip,hashlib,json,os,signal,struct,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
U64=lambda p,n:ctypes.c_uint64.from_address(p+n).value
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","manifest","library","output"):p.add_argument("--"+n,type=Path,required=True)
 for n in("manifest-sha256","library-sha256"):p.add_argument("--"+n,required=True)
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 assert PIN(a.library.read_bytes())["sha256"]==a.library_sha256
 reader=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);real=FN(reader._address);lib=ctypes.CDLL(str(a.library));apis={}
 for suffix,args,result in(("create",[ctypes.c_void_p,ctypes.c_uint64],ctypes.c_int64),("invoke",[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),("output",[ctypes.c_void_p],ctypes.c_void_p),("release",[ctypes.c_void_p],ctypes.c_int64),("destroy",[ctypes.c_void_p],ctypes.c_int64)):
  f=getattr(lib,"host_observation_locale_mapping_"+suffix);f.argtypes=args;f.restype=result;apis[suffix]=f
 state={};failures=[];reader_calls=[];events=[];contexts=[];started=time.monotonic();corpus=gzip.open(out/"whole-reader-buffers.bin.gz","xb",compresslevel=1);digest=hashlib.sha256()
 def record(parts):
  data=PACK(len(parts),*[len(b)for b in parts])+b"".join(parts);at=corpus.tell();corpus.write(data);digest.update(data);return at
 def reader_callback(ip,insize,op,outsize,wp,worksize):
  try:
   before=[ctypes.string_at(p,n)for p,n in((ip,insize),(op,outsize),(wp,worksize))];code=int(real(ip,insize,op,outsize,wp,worksize));after=[ctypes.string_at(p,n)for p,n in((ip,insize),(op,outsize),(wp,worksize))]
   copies=[ctypes.create_string_buffer(b"\xb7"*32+b+b"\xd3"*32,len(b)+64)for b in before];other=int(real(ctypes.addressof(copies[0])+32,insize,ctypes.addressof(copies[1])+32,outsize,ctypes.addressof(copies[2])+32,worksize))
   assert code==other and after==[b.raw[32:-32]for b in copies]and after[0]==before[0]
   assert all(b.raw[:32]==b"\xb7"*32 and b.raw[-32:]==b"\xd3"*32 for b in copies)
   at=record([PACK(code),*before,*after]);reader_calls.append(dict(code=code,input_bytes=insize,output_bytes=outsize,work_bytes=worksize,record_offset=at));return code
  except BaseException as e:failures.append(repr(e));return 0xffffffff
 wrapped=FN(reader_callback)
 def root_callback(ip,insize,op,outsize,wp,worksize):
  try:
   if worksize<state["work_min"]:ctypes.c_uint64.from_address(wp+208).value=state["work_min"];return 0xffffffef
   reply=PACK(WORD("HOBLRS01"),1,len(state["reply"]),0)+state["reply"]
   if outsize<len(reply):ctypes.c_uint64.from_address(wp+216).value=len(reply);return 0xffffffee
   if state["waiting"]:
    ack=tuple(U64(wp+256,i)for i in range(0,128,8));assert ack[8]==state["sequence"]
    state["waiting"]=False;state["steps"][state["index"]]["after"](state,ack,wp)
    events.append(dict(label=state["label"],step=state["index"],action=list(ack)));state["index"]+=1
   if state["index"]==len(state["steps"]):
    ctypes.memmove(op,reply,len(reply));return len(reply)
   step=state["steps"][state["index"]];opcode,args,writes=step["before"](state,wp);assert len(args)==5
   for offset,data in writes:assert offset+len(data)<=worksize;ctypes.memmove(wp+offset,data,len(data))
   sequence=U64(wp,16)+1;ctypes.c_uint64.from_address(wp+16).value=sequence;state["sequence"]=sequence;state["waiting"]=True
   action=PACK(WORD("HJAUA001"),sequence,opcode,*args,*([0]*8));assert len(action)==128;ctypes.memmove(wp+256,action,128);return 0xfffffff0
  except BaseException as e:failures.append(repr(e));return 0xffffffff
 root=FN(root_callback);dummy=reader._address
 descriptor=PACK(WORD("HLOMVC01"),1,ctypes.cast(root,ctypes.c_void_p).value,*([dummy]*10),0,0,0,*([dummy]*6),0,0,dummy,dummy,*([dummy]*5),ctypes.cast(wrapped,ctypes.c_void_p).value);assert len(descriptor)==256
 def new():
  raw=ctypes.create_string_buffer(descriptor,256);ctx=apis["create"](raw,256);assert ctx>0 and raw.raw==descriptor;contexts.append(ctx)
  assert U64(ctx,13048)==WORD("HLOMVC01")and U64(ctx,13232)==WORD("HLOMST01")and U64(ctx,13040)==ctypes.cast(wrapped,ctypes.c_void_p).value
  return ctx
 def finish(ctx):
  assert apis["destroy"](ctx)==0;contexts.remove(ctx)
 def run(ctx,label,steps,*,work=16384,extra=None,bad=False):
  state.clear();state.update(label=label,steps=steps,index=0,waiting=False,work_min=work,reply=b"mapped",tokens=[],**(extra or {}));buf=ctypes.create_string_buffer(b"qualification");code=apis["invoke"](ctx,buf,13)
  assert buf.raw==b"qualification\0" and not failures,(label,failures)
  if bad:
   assert code>=0xffff0000 and not apis["output"](ctx),(label,code);return code
  expected=PACK(WORD("HOBLRS01"),1,6,0)+b"mapped";assert code==len(expected)and ctypes.string_at(apis["output"](ctx),code)==expected,(label,code)
  assert apis["destroy"](ctx)==-16 and apis["release"](ctx)==0 and not apis["output"](ctx)
  return dict(state)
 def simple(op,args,*,writes=(),after=None):
  return dict(before=lambda s,w:(op,args(s)if callable(args)else args,list(writes(s)if callable(writes)else writes)),after=after or (lambda s,a,w:(_ for _ in()).throw(AssertionError(a))if a[9]!=0 or a[10]!=0 else None))
 def opened(path):
  data=os.fsencode(path)
  def done(s,a,w):assert a[10]==0 and a[9]>0;s["fd"]=a[9]
  return simple(4,(4096,len(data),os.O_RDONLY|os.O_CLOEXEC,0,0),writes=[(4096,data+b"\0")],after=done)
 def mapped(size,offset=0,expected_errno=0,key="map"):
  def done(s,a,w):
   assert a[10]==expected_errno,(a,expected_errno)
   if not expected_errno:assert a[9]>0;s[key]=a[9];s["tokens"].append(a[9])
   else:assert a[9]==0
  return simple(43,lambda s:(1,s["fd"],size,offset,0),after=done)
 def closed():return simple(11,lambda s:(s["fd"],0,0,0,0))
 def unmapped(key="map"):return simple(43,lambda s:(2,s[key],0,0,0))
 def read_view(control,expected,*,key="map",cap=None,expected_code=None):
  if cap is None:cap=len(expected)+23
  def before(s,w):return 44,(s[key],4096,len(control),8192,cap),[(4096,control),(8192,b"\xa5"*cap)]
  def done(s,a,w):
   target=len(expected)if expected_code is None else expected_code;assert a[9]==target and a[10]==0,(a,target)
   assert ctypes.string_at(w+8192,cap)==(expected+b"\xa5"*(cap-len(expected))if expected_code is None else b"\xa5"*cap)
  return dict(before=before,after=done)
 ordinary=[];fd_before=len(os.listdir("/proc/self/fd"));path=out/"file.bin";data=bytes((i*17+5)%256 for i in range(1048577));path.write_bytes(data)
 for offset,length,start,size in((0,len(data),0,len(data)),(0,4096,17,300),(4096,8192,4095,4097)):
  ctx=new();control=PACK(WORD("HLMVQ001"),1,0,start,size,0,0,0);expected=PACK(WORD("HLMVRS01"),0,size,start,size,0,0,0)+data[offset+start:offset+start+size]
  run(ctx,"raw-file/"+str((offset,length,start,size)),[opened(path),mapped(length,offset),closed(),read_view(control,expected),unmapped()],work=max(16384,8192+len(expected)+23));assert U64(ctx,13200)==0;finish(ctx);ordinary.append("raw")
 ctx=new();saved=run(ctx,"retain-view",[opened(path),mapped(len(data)),closed()]);token=saved["map"];cell=U64(ctx,13200);address=U64(cell,16);assert U64(cell,24)==len(data)
 replacement=out/"replacement";replacement.write_bytes(b"changed");os.replace(replacement,path)
 control=PACK(WORD("HLMVQ001"),1,0,0,64,0,0,0);expected=PACK(WORD("HLMVRS01"),0,64,0,64,0,0,0)+data[:64]
 run(ctx,"replaced-path-keeps-old-map",[read_view(control,expected)],extra={"map":token});ordinary.append("rename")
 child=os.fork()
 if child==0:
  ctypes.c_ubyte.from_address(address).value=0;os._exit(90)
 pid,status=os.waitpid(child,0);assert pid==child and os.WIFSIGNALED(status)and os.WTERMSIG(status)==signal.SIGSEGV;assert ctypes.string_at(address,64)==data[:64];ordinary.append("read-only-kernel")
 run(ctx,"retained-release",[unmapped()],extra={"map":token});finish(ctx)
 path.write_bytes(data)
 for length,offset,error in((0,0,errno.EINVAL),(4096,1,errno.EINVAL)):
  ctx=new();run(ctx,"mmap-errno/"+str((length,offset)),[opened(path),mapped(length,offset,error),closed()]);assert U64(ctx,13200)==0;finish(ctx);ordinary.append("errno")
 ctype_path=Path("/usr/lib/locale/C.utf8/LC_CTYPE");ctype=ctype_path.read_bytes();ctx=new();control=PACK(WORD("HLMVQ001"),1,1,0,len(ctype),0,0,0)
 offset=struct.unpack_from("<I",ctype,64)[0];end=ctype.index(0,offset);maximum_at=struct.unpack_from("<I",ctype,60)[0];maximum=struct.unpack_from("<I",ctype,maximum_at)[0];codeset=ctype[offset:end]
 expected=PACK(WORD("HLMVRS01"),0,len(codeset),0,len(ctype),maximum,0,0)+codeset
 run(ctx,"real-ctype",[opened(ctype_path),mapped(len(ctype)),closed(),read_view(control,expected),unmapped()]);finish(ctx);ordinary.append("real-ctype")
 for cap in(0,1,63,64):
  ctx=new();run(ctx,"reader-output-short/"+str(cap),[opened(path),mapped(len(data)),closed(),read_view(PACK(WORD("HLMVQ001"),1,0,0,100,0,0,0),b"",cap=cap,expected_code=0xfffffffe),unmapped()]);finish(ctx);ordinary.append("short")
 ctx=new();steps=[opened(path)]+[mapped(4096,key="map"+str(i))for i in range(513)]+[closed()];result=run(ctx,"more-than-fd-registry-mapping-count",steps)
 assert len(result["tokens"])==len(set(result["tokens"]))==513
 count=0;at=U64(ctx,13200)
 while at:assert U64(at,24)==4096;count+=1;at=U64(at,0)
 assert count==513;finish(ctx);ordinary.append("dynamic513")
 negatives=[]
 for op,args in[(43,(1,999999,4096,0,0)),(43,(3,0,0,0,0)),(43,(2,0,0,0,0)),(44,(0,0,0,0,0)),(42,(0,0,0,0,0))]:
  ctx=new();run(ctx,"bad-effect/"+str((op,args)),[simple(op,args)],bad=True);finish(ctx);negatives.append([op,*args])
 ctx=new();result=run(ctx,"stale-map-initial",[opened(path),mapped(4096),closed(),unmapped()]);run(ctx,"stale-map-rejected",[simple(44,lambda s:(s["map"],4096,64,8192,64))],extra={"map":result["map"]},bad=True);finish(ctx);negatives.append("stale")
 descriptors=0
 for size in(*range(0,256),257,4096):
  raw=ctypes.create_string_buffer(descriptor,256);assert apis["create"](raw,size)==-22 and raw.raw==descriptor;descriptors+=1
 for offset in(0,8,104,112,120,128,136,144,152,160,168,176,184,192,200,208,216,224,232,240,248):
  value=0 if offset in tuple(range(128,176,8))+tuple(range(192,256,8))else 3;bad=bytearray(descriptor);struct.pack_into("<Q",bad,offset,value);raw=ctypes.create_string_buffer(bytes(bad),256);assert apis["create"](raw,256)==-22 and raw.raw==bytes(bad),(offset,value);descriptors+=1
 assert not contexts and not failures;fd_after=len(os.listdir("/proc/self/fd"));assert fd_after==fd_before;corpus.close()
 report=dict(status="PASS",ordinary_mechanical_cases=len(ordinary),cases=ordinary,negative_controls=len(negatives),descriptor_controls=descriptors,actual_mapping_count_frontier=513,readonly_write_signal="SIGSEGV",actual_pure_hia_reader_calls=len(reader_calls),complete_three_buffer_replays=len(reader_calls),reader_calls=reader_calls,whole_buffers_sha256=digest.hexdigest(),kernel_actions=events,fd_before=fd_before,fd_after=fd_after,library=PIN(a.library.read_bytes()),manifest_sha256=a.manifest_sha256,qualification_parent_is_callback_fixture=True,full_filesystem_locale_policy_qualified=False,elapsed_seconds=time.monotonic()-started)
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in("status","ordinary_mechanical_cases","negative_controls","descriptor_controls","actual_mapping_count_frontier","actual_pure_hia_reader_calls","elapsed_seconds")}),flush=True);reader.close()
if __name__=="__main__":main()
