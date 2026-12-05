#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare complete GNU locale-load effects and result to actual HIA with full replay."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,random,struct,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
Q=lambda b,at=0:struct.unpack_from("<Q",b,at)[0]
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
EFFECT=ctypes.CFUNCTYPE(ctypes.c_int64,*([ctypes.c_uint64]*6))
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","manifest","reader-manifest","reference","output"):p.add_argument("--"+n,type=Path,required=True)
 for n in("manifest-sha256","reader-manifest-sha256","reference-sha256"):p.add_argument("--"+n,required=True)
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 assert PIN(a.reference.read_bytes())["sha256"]==a.reference_sha256
 native=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);reader=NativeModule(a.reader_manifest,manifest_sha256=a.reader_manifest_sha256)
 root_fn=FN(native._address);reader_fn=FN(reader._address);library=ctypes.CDLL(str(a.reference));original=library.original_lc_ctype_load
 original.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,EFFECT];original.restype=ctypes.c_uint64
 source=Path("/usr/lib/locale/C.utf8/LC_CTYPE").read_bytes();(out/"C.utf8-LC_CTYPE.bin").write_bytes(source)
 corpus=gzip.open(out/"whole-buffers.bin.gz","xb",compresslevel=1);digest=hashlib.sha256();rows=[];calls=0;reader_calls=0;growths=0;started=time.monotonic()
 def call(fn,inp,output,work,role):
  nonlocal calls,reader_calls
  before=[bytes(inp),bytes(output),bytes(work)]
  buffers=[ctypes.create_string_buffer(b"\xb7"*32+b+b"\xd3"*32,len(b)+64)for b in before]
  code=int(fn(*sum(([ctypes.addressof(b)+32,len(raw)]for b,raw in zip(buffers,before)),[])));after=[b.raw[32:-32]for b in buffers]
  copies=[ctypes.create_string_buffer(b"\xb7"*32+b+b"\xd3"*32,len(b)+64)for b in before]
  second=int(fn(*sum(([ctypes.addressof(b)+32,len(raw)]for b,raw in zip(copies,before)),[])))
  assert code==second and after==[b.raw[32:-32]for b in copies]and before[0]==after[0],(role,"whole replay")
  assert all(b.raw[:32]==b"\xb7"*32 and b.raw[-32:]==b"\xd3"*32 for b in buffers+copies)
  record=PACK(0 if role=="root"else 1,code,*map(len,before),*map(len,after))+b"".join(before+after);at=corpus.tell();corpus.write(record);digest.update(record)
  if role=="root":calls+=1
  else:reader_calls+=1
  return code,bytearray(after[1]),bytearray(after[2]),at
 class Sim:
  def __init__(self,case,cside):
   self.case=case;self.data=case.get("data",source);self.cside=cside;self.events=[];self.counts={};self.cursor=0;self.fd=0;self.map_size=0;self.cdata=ctypes.create_string_buffer(self.data+b"\0"*4096);self.errors=[]
  def invoke(self,op,values,work=None):
   self.counts[op]=self.counts.get(op,0)+1;index=self.counts[op]
   def write(address,raw):
    if self.cside:ctypes.memmove(address,bytes(raw),len(raw))
    else:assert address+len(raw)<=len(work);work[address:address+len(raw)]=raw
   def event(name,args,error,result):
    self.events.append([name,args,error,result]);return -error if error else result
   if op==4:
    at,size,flags,mode,zero=values;path=ctypes.string_at(at,size)if self.cside else bytes(work[at:at+size]);assert flags==524288 and mode==zero==0
    error=self.case.get("faults",{}).get("open:"+str(index),0)
    if not error:self.fd+=1;self.cursor=0
    return event("open",[path.hex(),flags],error,0 if error else self.fd)
   if op==5:
    fd,where,z1,z2,z3=values;assert fd==self.fd and z1==z2==z3==0
    error=self.case.get("faults",{}).get("stat:"+str(index),0)
    if not error:
     raw=bytearray(144);directory=self.case.get("directory",False)and index==1;mode=0o040700 if directory else self.case.get("mode",0o100600);size=self.case.get("directory_size",4096)if directory else self.case.get("size",len(self.data))
     struct.pack_into("<I",raw,24,mode);struct.pack_into("<Q",raw,48,size);write(where,raw)
    return event("fstat",[fd],error,0)
   if op==11:
    fd,*zeros=values;assert fd==self.fd and not any(zeros);error=self.case.get("faults",{}).get("close:"+str(index),0);return event("close",[fd],error,0)
   if op==43:
    kind,handle,size,offset,reserved=values;assert reserved==0
    if kind==1:
     assert handle==self.fd and offset==0;error=self.case.get("faults",{}).get("mmap:1",22 if size==0 else 0);self.map_size=size
     result=event("mmap",[handle,size,offset],error,0 if error else 1)
     return ctypes.addressof(self.cdata)if self.cside and result>0 else result
    assert kind==2
    if self.cside:assert handle==ctypes.addressof(self.cdata)and size==self.map_size
    else:assert handle==1 and size==offset==0
    error=self.case.get("faults",{}).get("munmap:1",0);return event("munmap",[1,self.map_size],error,0)
   if op==14:
    fd,where,amount,z1,z2=values;assert fd==self.fd and z1==z2==0
    chunks=self.case.get("chunks",[]);choice=chunks[index-1]if index<=len(chunks)else amount
    if choice<0:return event("read",[fd,amount],-choice,0)
    take=min(choice,amount,len(self.data)-self.cursor);assert take>=0
    raw=self.data[self.cursor:self.cursor+take];write(where,raw);self.cursor+=take;return event("read",[fd,amount],0,take)
   raise AssertionError((op,values))
  def callback(self,op,a,b,c,d,e):
   try:return self.invoke(op,[a,b,c,d,e])
   except BaseException as error:self.errors.append(repr(error));return -22
 def one(label,case):
  nonlocal growths
  raw=case.get("data",source);path=case.get("path",b"/locale/test/LC_CTYPE");err=case.get("initial_errno",17);decided=case.get("initial_decided",0);inp=PACK(WORD("HLODRQ01"),1,len(path),err,decided,0,0,0)+path
  outcap=max(131072,len(raw)*4+2048);expected=ctypes.create_string_buffer(b"\xa5"*outcap,outcap);c=Sim(case,True);callback=EFFECT(c.callback);name=ctypes.create_string_buffer(path+b"\0")
  expected_code=int(original(name,err,decided,expected,outcap,callback));assert expected_code<0xffff0000 and not c.errors,(label,c.errors)
  n=Sim(case,False);output=bytearray(b"\xa5"*case.get("outcap",64));work=bytearray(case.get("workcap",512));sequence=0;records=[];codes=[]
  for step in range(10000):
   code,output,work,at=call(root_fn,inp,output,work,"root");records.append(at);codes.append(code)
   if code==0xffffffef:
    needed=Q(work,208);assert needed>len(work)and needed<536870912;work.extend(b"\0"*(needed-len(work)));growths+=1;continue
   if code==0xffffffee:
    needed=Q(work,216);assert needed>len(output)and needed<536870912;output.extend(b"\xa5"*(needed-len(output)));growths+=1;continue
   if code==0xfffffff0:
    action=struct.unpack_from("<16Q",work,256);assert action[0]==WORD("HJAUA001")and action[1]==sequence+1 and not any(action[8:]);sequence=action[1];op=action[2];values=list(action[3:8])
    if op==44:
     token,control_at,control_size,reply_at,reply_cap=values;assert token==1 and control_size==64 and reply_at+reply_cap<=len(work)
     rw=bytearray(b"\x5a"*8192);struct.pack_into("<Q",rw,4088,64);rw[4096:4160]=work[control_at:control_at+64]
     child_code,child_output,child_work,child_at=call(reader_fn,raw[:n.map_size],b"\xa5"*reply_cap,rw,"reader");records.append(child_at);assert child_code==64,(label,"reader",child_code,values)
     result=64+Q(child_output,16);assert result<=reply_cap;work[reply_at:reply_at+result]=child_output[:result]
    else:result=n.invoke(op,values,work)
    error=-result if result<0 else 0;struct.pack_into("<8Q",work,320,sequence,0 if error else result,error,0,0,0,0,0);continue
   assert code<0xffff0000,(label,step,code,n.events,c.events)
   assert code==expected_code,(label,code,expected_code)
   assert bytes(output)==expected.raw[:len(output)],(label,"complete-output",[(i,x,y)for i,(x,y)in enumerate(zip(output,expected.raw))if x!=y][:20],n.events,c.events)
   assert n.events==c.events,(label,"full-effects",n.events,c.events)
   rows.append(dict(label=label,input=PIN(inp),file=PIN(raw),code=code,result=PIN(bytes(output[:code])),whole_output=PIN(bytes(output)),whole_workspace=PIN(bytes(work)),events=n.events,codes=codes,records=records,original_inaccessible_memory_domain=Q(output,48)==2));return
  raise AssertionError((label,"nonterminal",n.events))
 try:
  for err in(0,1,4,17,22,38,4095):
   for decided in(0,1):one("ordinary/"+str((err,decided)),dict(initial_errno=err,initial_decided=decided))
  for directory in(False,True):
   for close_error in(0,4,5,9):one("directory-close/"+str((directory,close_error)),dict(directory=directory,faults={"close:1":close_error,"close:2":close_error}))
  errors=(1,2,4,5,12,13,20,22,24,38,40,75,116,4095)
  for name in("open:1","stat:1","open:2","stat:2"):
   for error in errors:one(name+"/"+str(error),dict(directory=name.endswith(":2"),faults={name:error}))
  for error in errors:
   if error!=38:one("mmap/"+str(error),dict(faults={"mmap:1":error}))
  one("read-fallback-complete",dict(faults={"mmap:1":38}))
  for chunks in([1,2,3,4,5],[65536,65536],[0],[-4],[-5],[1,-4],[1,0],[17,-5],[17,18,19]):one("read-fallback/"+str(chunks),dict(faults={"mmap:1":38},chunks=chunks))
  for n in(0,1,7,8,63,64,351,352,363,364):
   for fallback in(False,True):one("short/"+str((n,fallback)),dict(data=source[:n],faults={"mmap:1":38}if fallback else{}))
  for count in(0,1,85,86,87,88,89,90,96,127,255,256,1024,65536):
   changed=bytearray(source);struct.pack_into("<I",changed,4,count)
   for fallback in(False,True):one("count/"+str((count,fallback)),dict(data=bytes(changed),faults={"mmap:1":38}if fallback else{}))
  for field in(13,17,18,19,30,51,52,53,54,55,56,57,58,59,60,61,66,68,70,71):
   changed=bytearray(source);struct.pack_into("<I",changed,8+field*4,struct.unpack_from("<I",changed,8+field*4)[0]+1)
   for fallback in(False,True):one("word-alignment/"+str((field,fallback)),dict(data=bytes(changed),faults={"mmap:1":38}if fallback else{}))
  bad=bytearray(source);bad[0]^=1
  for error in(0,1,4,5,22):one("bad-data-munmap/"+str(error),dict(data=bytes(bad),faults={"munmap:1":error}))
  for kind in("word","digit"):
   bad=bytearray(source);struct.pack_into("<I",bad,8+(13 if kind=="word"else 41)*4,len(bad))
   for fallback in(False,True):one("separate-unsafe/"+str((kind,fallback)),dict(data=bytes(bad),faults={"mmap:1":38}if fallback else{}))
  rng=random.Random(0x4c434354)
  for i in range(80):
   bad=bytearray(source)
   if i%3:struct.pack_into("<I",bad,8+rng.randrange(89)*4,rng.choice([0,1,7,8,64,len(bad),len(bad)+1,rng.randrange(len(bad))]))
   one("random/"+str(i),dict(data=bytes(bad),directory=bool(i%4==0),initial_errno=rng.randrange(4096),initial_decided=i%2,faults={"mmap:1":38}if i%2 else{}))
  for amount in(4097,65536,1048577):one("wide-filename/"+str(amount),dict(path=b"/"+b"x"*(amount-1),faults={"open:1":36}))
  for tail in(1,1048577):
   one("wide-file-mapped/"+str(tail),dict(data=source+b"\0"*tail))
   one("wide-file-fallback/"+str(tail),dict(data=source+b"\0"*tail,faults={"mmap:1":38},chunks=[65535,65536]))
  report=dict(schema="hepta.runtime.host-locale-load.native.v1",status="PASS",complete_original_cases=len(rows),native_calls=calls,actual_reader_calls=reader_calls,complete_three_buffer_replays=calls+reader_calls,growths=growths,whole_original_function_and_events_compared=True,original_inaccessible_C_memory_cases=sum(x["original_inaccessible_memory_domain"]for x in rows),original_allocator_success_domain=True,actual_filesystem_effects_qualified=False,full_findlocale_qualified=False,manifest_sha256=a.manifest_sha256,reader_manifest_sha256=a.reader_manifest_sha256,reference=PIN(a.reference.read_bytes()),corpus_sha256=digest.hexdigest(),cases=rows,elapsed_seconds=time.monotonic()-started)
  corpus.close();(out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in("status","complete_original_cases","native_calls","actual_reader_calls","complete_three_buffer_replays","growths","elapsed_seconds")}),flush=True)
 except BaseException as error:
  (out/"failure.json").write_text(json.dumps(dict(error=repr(error),cases=rows,native_calls=calls,reader_calls=reader_calls,growths=growths),indent=2)+"\n");raise
 finally:corpus.close();native.close();reader.close()
if __name__=="__main__":main()
