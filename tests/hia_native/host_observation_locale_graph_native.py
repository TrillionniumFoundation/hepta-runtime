#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare complete persistent GNU locale cache graphs to unmodified original C functions."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,random,struct,sys,time
WORD=lambda s:int.from_bytes(s.encode(),"little")
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
Q=lambda b,at=0:struct.unpack_from("<Q",b,at)[0]
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
def request(name,dirs=(b"/locale",),file=b"LC_CTYPE",allocate=1):
 argz=b"".join(x+b"\0"for x in dirs)
 return PACK(WORD("HGLGRQ01"),1,1,len(name),len(argz),len(file),allocate,0)+name+argz+file
def records(raw):
 at=64;rows=[]
 for rank in range(1,Q(raw,32)+1):
  n,decided,data,count=struct.unpack_from("<4Q",raw,at);at+=32;name=raw[at:at+n];at+=n
  successors=list(struct.unpack_from("<"+"Q"*(count+1),raw,at));at+=8*(count+1);assert successors[-1]==0
  rows.append(dict(rank=rank,name=name,decided=decided,data=data,successors=successors[:-1]))
 assert at==len(raw);return rows
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","manifest","reference","output"):p.add_argument("--"+name,type=Path,required=True)
 for name in("manifest-sha256","reference-sha256"):p.add_argument("--"+name,required=True)
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 assert PIN(a.reference.read_bytes())["sha256"]==a.reference_sha256
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);fn=FN(module._address);ref=ctypes.CDLL(str(a.reference))
 create=ref.original_locale_graph_create;create.argtypes=[];create.restype=ctypes.c_void_p
 destroy=ref.original_locale_graph_destroy;destroy.argtypes=[ctypes.c_void_p];destroy.restype=None
 original=ref.original_locale_graph_invoke;original.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];original.restype=ctypes.c_uint64
 corpus=gzip.open(out/"whole-buffers.bin.gz","xb",compresslevel=1);digest=hashlib.sha256();rows=[];calls=0;growths=0;sessions=0;started=time.monotonic()
 def native(raw,output,work):
  nonlocal calls
  before=[bytes(raw),bytes(output),bytes(work)];images=[ctypes.create_string_buffer(b"\xb7"*32+x+b"\xd3"*32,len(x)+64)for x in before]
  code=int(fn(*sum(([ctypes.addressof(x)+32,len(y)]for x,y in zip(images,before)),[])));after=[x.raw[32:-32]for x in images]
  copies=[ctypes.create_string_buffer(b"\xb7"*32+x+b"\xd3"*32,len(x)+64)for x in before]
  again=int(fn(*sum(([ctypes.addressof(x)+32,len(y)]for x,y in zip(copies,before)),[])))
  assert code==again and after==[x.raw[32:-32]for x in copies]and before[0]==after[0]
  assert all(x.raw[:32]==b"\xb7"*32 and x.raw[-32:]==b"\xd3"*32 for x in images+copies)
  record=PACK(code,*map(len,before),*map(len,after))+b"".join(before+after);cursor=corpus.tell();corpus.write(record);digest.update(record);calls+=1
  return code,bytearray(after[1]),bytearray(after[2]),cursor
 class Session:
  def __init__(self):
   nonlocal sessions
   self.context=create();assert self.context;self.work=bytearray(224);self.latest=b"";self.calls=0;sessions+=1
  def close(self):
   if self.context:destroy(self.context);self.context=None
  def call(self,label,raw,outcap=64):
   nonlocal growths
   (out/"current-input.bin").write_bytes(raw);(out/"current-case.json").write_text(json.dumps(dict(label=label,input=PIN(raw),completed=len(rows),native_calls=calls))+"\n")
   expected_capacity=max(1048576,len(raw)*40+len(self.latest)*2+1024)
   expected=ctypes.create_string_buffer(b"\xa5"*expected_capacity,expected_capacity);inp=ctypes.create_string_buffer(raw,max(1,len(raw)))
   want=int(original(self.context,inp,len(raw),expected,expected_capacity));assert want!=0xfffffffe,(label,"reference buffer needs larger observer storage",expected_capacity)
   output=bytearray(b"\xa5"*outcap);traces=[];codes=[]
   for turn in range(100000):
    code,output,self.work,position=native(raw,output,self.work);traces.append(position);codes.append(code)
    if code==0xffffffef:
     needed=Q(self.work,208);assert needed>len(self.work)and needed<=536870912
     self.work.extend(b"\0"*(needed+31-len(self.work)));growths+=1;continue
    if code==0xffffffee:
     needed=Q(self.work,216);assert needed>len(output)and needed<=536870912
     output.extend(b"\xa5"*(needed+17-len(output)));growths+=1;continue
    if code!=want or bytes(output)!=expected.raw[:len(output)]:
     (out/"failing-input.bin").write_bytes(raw);(out/"failing-native-output.bin").write_bytes(output);(out/"failing-original-output.bin").write_bytes(expected.raw[:max(len(output),want if want<0xffff0000 else 0)]);(out/"failing-native-workspace.bin").write_bytes(self.work)
     raise AssertionError((label,code,want,[(i,x,y)for i,(x,y)in enumerate(zip(output,expected.raw))if x!=y][:30]))
    if code<0xffff0000:self.latest=bytes(output[:code])
    rows.append(dict(label=label,input=PIN(raw),code=code,output=PIN(bytes(output)),workspace=PIN(bytes(self.work)),nodes=Q(output,32)if code<0xffff0000 else None,records=traces,codes=codes));self.calls+=1
    return self.latest
   raise AssertionError((label,"nonterminal"))
 active=[]
 try:
  names=[b"",b"C",b"POSIX",b"C.UTF-8",b"C.utf8",b"en_US.UTF-8@TRANSLIT",b"en_US.utf8@translit",b"en_US.utf8@",b"en_US.utf8",b"en_US.8859-1",b"en_US.---",b"en_.@",b"en..@x",b"en_US.@translit",b"_US",b".UTF-8",b"@modifier",b"en@a@b",b"en_A.B.C@M",b"/absolute",b"a/b",b"../x",b"zh_\xe4\xb8\xad\xe5\x9b\xbd.UTF8@x",bytes(range(128,256))+b".123@x"]
  directories=[(b"/locale",),(b"/a",b"/b"),(b"",),(b"/a",b"/a"),(b"/a/",b"/a"),(b"/a:/b",),(b"/a",b"",b"/z"),(b"relative",b"/absolute")]
  for index,dirs in enumerate(directories):
   session=Session();active.append(session)
   for j,name in enumerate(names):
    session.call("matrix/"+str((index,j))+"/absent-lookup",request(name,dirs,allocate=0))
    first=session.call("matrix/"+str((index,j))+"/allocate",request(name,dirs))
    session.call("matrix/"+str((index,j))+"/cached-lookup",request(name,dirs,allocate=0))
    graph=records(first);selected=Q(first,24)
    if selected:
     session.call("matrix/"+str((index,j))+"/failed-cache",PACK(WORD("HGLGRQ01"),1,2,selected,1,0,0,0))
     session.call("matrix/"+str((index,j))+"/failed-repeat",request(name,dirs))
     successors=graph[selected-1]["successors"];target=successors[-1]if successors else selected
     session.call("matrix/"+str((index,j))+"/loaded-data",PACK(WORD("HGLGRQ01"),1,2,target,1,0x100000000+j,0,0))
     if successors:session.call("matrix/"+str((index,j))+"/promote",PACK(WORD("HGLGRQ01"),1,3,selected,target,0,0,0))
     session.call("matrix/"+str((index,j))+"/promoted-repeat",request(name,dirs))
     session.call("matrix/"+str((index,j))+"/data-released",PACK(WORD("HGLGRQ01"),1,2,target,0,0,0,0))
   session.close()
  for dirs in[(b"/a",b"/b"),(b"/a:/b",),(b"/b",b"/a"),(b"/b:/a",)]:
   if len(active)==len(directories):
    collision=Session();active.append(collision)
   collision.call("stringified-key-collision/"+repr(dirs),request(b"xx_YY.UTF-8@M",dirs))
  collision.close()
  rng=random.Random(0x474e5547)
  for group in range(24):
   session=Session();active.append(session)
   for i in range(40):
    language=bytes(rng.choice(b"abcXYZ012_-./")for _ in range(rng.randrange(1,12)))
    name=language+rng.choice([b"",b"_US",b"_",b"_Ab"])+rng.choice([b"",b".utf8",b".UTF-8",b".123",b".",b".-_-",b".iso88591"])+rng.choice([b"",b"@",b"@M",b"@TRANSLIT"])
    dirs=tuple(bytes(rng.choice(b"/abcXYZ0:")for _ in range(rng.randrange(0,12)))for _ in range(rng.randrange(1,5)))
    session.call("random/"+str((group,i)),request(name,dirs,rng.choice([b"LC_CTYPE",b"LC_TIME",b""]),rng.randrange(2)),outcap=97)
   session.close()
  for index,(name,dirs)in enumerate([(b"x_Y.UTF-8@Z",tuple(("/l"+str(i)).encode()for i in range(64))),(b"q"*4097+b".UTF8",(b"/x",)),(b"q"*65537+b".UTF8",(b"/x",)),(b"x_"+b"y"*1048577+b".utf8",(b"/x",)),(b"en_US.UTF-8@"+b"m"*65537,(b"/d",b"/e"))]):
   session=Session();active.append(session);session.call("wide/"+str(index),request(name,dirs));session.call("wide-cached/"+str(index),request(name,dirs,allocate=0));session.close()
  session=Session();active.append(session);valid=request(b"en_US.UTF-8",(b"/x",b"/y"));session.call("negative-base",valid)
  negative=[b""for _ in range(1)]+[valid[:i]for i in range(1,64)]
  for at,value in[(0,0),(8,0),(8,2),(16,0),(16,4),(24,2**64-1),(32,0),(32,2**64-1),(40,2**64-1),(48,2),(56,1)]:
   raw=bytearray(valid);struct.pack_into("<Q",raw,at,value);negative.append(bytes(raw))
  bad=bytearray(valid);bad[64]=0;negative.append(bytes(bad))
  bad=bytearray(valid);bad[-1]=0;negative.append(bytes(bad))
  bad=bytearray(valid);bad[64+len(b"en_US.UTF-8")+len(b"/x\0/y\0")-1]=65;negative.append(bytes(bad))
  for op in(2,3):
   for rank in(0,2**64-1):negative.append(PACK(WORD("HGLGRQ01"),1,op,rank,0,0,0,0))
  negative.extend([PACK(WORD("HGLGRQ01"),1,2,1,2,0,0,0),PACK(WORD("HGLGRQ01"),1,2,1,0,0,1,0),PACK(WORD("HGLGRQ01"),1,3,1,2**64-1,0,0,0),PACK(WORD("HGLGRQ01"),1,3,1,0,1,0,0)])
  for i,raw in enumerate(negative):session.call("invalid/"+str(i),raw,outcap=113)
  session.call("after-all-invalid",valid,97)
  for i in range(32):
   cap=i*7
   code,output,work,_=native(valid,b"\xa5"*113,bytes(cap));assert code==0xffffffff and output==b"\xa5"*113 and work==bytes(cap)
  session.close()
  report=dict(schema="hepta.runtime.gnu-locale-graph.native.v1",status="PASS",whole_original_cases=len(rows),sessions=sessions,native_calls=calls,complete_three_buffer_replays=calls,growths=growths,original_complete_l10nflist_and_explodename=True,all_cache_nodes_names_decided_data_successors_compared=True,original_allocator_success_domain=True,private_invalid_cases=len(negative),manifest_sha256=a.manifest_sha256,reference=PIN(a.reference.read_bytes()),corpus_sha256=digest.hexdigest(),cases=rows,full_findlocale_and_filesystem_qualified=False,elapsed_seconds=time.monotonic()-started)
  corpus.close();(out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in("status","whole_original_cases","sessions","native_calls","complete_three_buffer_replays","growths","elapsed_seconds")}),flush=True)
 except BaseException as error:
  (out/"failure.json").write_text(json.dumps(dict(error=repr(error),cases=rows,native_calls=calls,growths=growths),sort_keys=True,indent=2)+"\n");raise
 finally:
  for session in active:session.close()
  corpus.close();module.close()
if __name__=="__main__":main()
