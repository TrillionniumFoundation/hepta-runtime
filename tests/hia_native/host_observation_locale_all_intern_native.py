#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare all complete GNU category intern values, buffers, private cache and original refusal order."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,random,struct,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
Q=int.from_bytes(b"HLMVQ003","little")
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
def u32(b,at):return struct.unpack_from("<I",b,at)[0]
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","manifest","reference","profile","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
 profile=json.loads(a.profile.read_bytes());cats={r["category"]:r for r in profile["categories"]}
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 mod=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);native=FN(mod._address)
 lib=ctypes.CDLL(str(a.reference),use_errno=True);original=lib.original_all_category_intern
 original.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];original.restype=ctypes.c_uint64
 started=time.monotonic();rows=[];digest=hashlib.sha256();corpus=gzip.open(out/"complete-buffers.bin.gz","xb",compresslevel=1);counts=dict(success=0,original_EINVAL=0,explicit_original_unsafe_mapping=0,short=0,invalid=0)
 def check(raw,cat,label,at=0,n=None,cap=None,control=None,wcap=8192,length_word=64,expected=None):
  if n is None:n=len(raw)-at
  c=u32(raw,at+4)if at<=len(raw)and n>=8 and len(raw)-at>=8 else 0
  if cap is None:cap=160+16*min(c,65536)+17
  if control is None:control=PACK(Q,1,4,at,n,cat,0,0)
  seed=bytearray(b"\x5a"*wcap)
  if wcap>=4096:struct.pack_into("<Q",seed,4088,length_word)
  if wcap>=4096+len(control):seed[4096:4096+len(control)]=control
  work=bytes(seed);fill=b"\xa5"*cap
  if expected is None:
   src=ctypes.create_string_buffer(b"\x91"*32+raw+b"\x73"*32,len(raw)+64);dest=ctypes.create_string_buffer(b"\x91"*32+fill+b"\x73"*32,cap+64)
   want=int(original(ctypes.addressof(src)+32,len(raw),at,n,cat,ctypes.addressof(dest)+32,cap));result=dest.raw[32:-32]
   assert src.raw==b"\x91"*32+raw+b"\x73"*32 and dest.raw[:32]==b"\x91"*32 and dest.raw[-32:]==b"\x73"*32
  else:want,result=expected
  def run():
   before=[raw,fill,work];buffers=[ctypes.create_string_buffer(b"\x91"*32+b+b"\x73"*32,len(b)+64)for b in before]
   code=int(native(*sum(([ctypes.addressof(b)+32,len(v)]for b,v in zip(buffers,before)),[])))
   after=[b.raw[32:-32]for b in buffers]
   assert all(b.raw[:32]==b"\x91"*32 and b.raw[-32:]==b"\x73"*32 for b in buffers)
   return code,after
  code,after=run();assert(code,after)==(want,[raw,result,work]),(label,cat,hex(code),hex(want),[(i,x,y)for i,(x,y)in enumerate(zip(after[1],result))if x!=y][:16],after[2]==work)
  assert run()==(code,after),(label,"independent full buffers")
  if code==64:
   status=struct.unpack_from("<Q",result,8)[0];assert status in(0,1,2),(label,status);counts[["success","original_EINVAL","explicit_original_unsafe_mapping"][status]]+=1
  elif code==0xfffffffe:counts["short"]+=1
  else:assert code==0xffffffff;counts["invalid"]+=1
  record=PACK(code,cat,at,n,len(raw),len(result),len(work),len(control),length_word)+control+raw+result+work;digest.update(record);corpus.write(record)
  rows.append(dict(label=label,category=cat,code=code,input=PIN(raw),output=PIN(result),workspace=PIN(work)))
  return code,result
 def synthetic(cat,count=None,digits=None):
  row=cats[cat];count=row["count"]if count is None else count;head=8+4*count;b=bytearray(head+32);struct.pack_into("<II",b,0,row["magic"],count)
  for i in range(count):struct.pack_into("<I",b,8+4*i,head+4)
  for i in row["word_indices"]:
   if i<count:struct.pack_into("<I",b,8+4*i,head)
  struct.pack_into("<I",b,head,6)
  if cat==0:
   for i in range(10):
    if 41+i>=count:continue
    at=len(b);b+=(bytes([48+i])if digits is None else digits[i])+b"\0";struct.pack_into("<I",b,8+4*(41+i),at)
   if count>14:
    at=len(b);b+=b"UTF-8\0";struct.pack_into("<I",b,8+14*4,at)
  return bytes(b)

 try:
  physical_count=0
  names={0:"LC_CTYPE",1:"LC_NUMERIC",2:"LC_TIME",3:"LC_COLLATE",4:"LC_MONETARY",5:"LC_MESSAGES/SYS_LC_MESSAGES",7:"LC_PAPER",8:"LC_NAME",9:"LC_ADDRESS",10:"LC_TELEPHONE",11:"LC_MEASUREMENT",12:"LC_IDENTIFICATION"}
  for cat,name in names.items():
   raw=(Path("/usr/lib/locale/C.utf8")/name).read_bytes();check(raw,cat,"physical/"+name);physical_count+=1
  archive=Path("/usr/lib/locale/locale-archive").read_bytes();table,slots=u32(archive,8),u32(archive,16);archive_count=0
  for i in range(slots):
   name=u32(archive,table+i*12+4);record=u32(archive,table+i*12+8)
   if not name or not record:continue
   end=archive.index(0,name);label=archive[name:end].decode("ascii")
   for cat in cats:
    at=u32(archive,record+4+cat*8);n=u32(archive,record+8+cat*8)
    check(archive,cat,"archive/"+label+"/"+str(cat),at=at,n=n);check(archive[at:at+n],cat,"category/"+label+"/"+str(cat));archive_count+=1
  rng=random.Random(0x43415447)
  for cat,row in cats.items():
   minimum=row["count"];base=synthetic(cat)
   for n in sorted(set([0,1,2,4,7,8,9,8+minimum*4-1,8+minimum*4,8+minimum*4+1,len(base)-1,len(base)])):
    check(base[:n],cat,"size/"+str(n),cap=160+16*(minimum+4))
   for count in sorted(set([0,1,max(0,minimum-1),minimum,minimum+1,minimum+2,minimum+8,minimum+64])):
    check(synthetic(cat,count),cat,"count/"+str(count))
   for index in range(minimum):
    off=u32(base,8+4*index)
    for value in [0,1,len(base)-1,len(base),len(base)+1,0xffffffff,off+1]:
     b=bytearray(base);struct.pack_into("<I",b,8+4*index,value);check(bytes(b),cat,"field/"+str(index)+"/"+str(value))
   for magic in[0,1,0xffffffff,row["magic"]^1]:
    b=bytearray(base);struct.pack_into("<I",b,0,magic);check(bytes(b),cat,"magic/"+str(magic))
   for index in row["word_indices"]:
    b=bytearray(base);b+=bytes((-len(b))%4);n=len(b);struct.pack_into("<I",b,8+4*index,n)
    check(bytes(b)+struct.pack("<I",0x12345678),cat,"word-tail/"+str(index),n=n)
    check(bytes(b),cat,"word-unsafe/"+str(index),n=n)
   if cat!=0 and row["word_indices"]:
    b=bytearray(synthetic(cat,minimum+1));b+=bytes((-len(b))%4);n=len(b);struct.pack_into("<I",b,8+4*row["word_indices"][0],n)
    check(bytes(b),cat,"unsafe-before-excess-index",n=n)
    check(bytes(b)+bytes(4),cat,"reject-excess-after-readable-word",n=n)
   for k in range(100):
    count=minimum+rng.choice([0,0,0,1,2,32]);b=bytearray(synthetic(cat,count))
    for index in row["word_indices"]:
     if index<count:struct.pack_into("<I",b,u32(b,8+4*index),rng.getrandbits(32))
    prefix=bytes(rng.getrandbits(8)for _ in range(16));suffix=bytes(rng.getrandbits(8)for _ in range(16))
    check(prefix+bytes(b)+suffix,cat,"random/"+str(k),at=16,n=len(b))
   full=160+minimum*16
   for cap in[0,1,63,64,127,159,160,full-1,full,full+1]:
    check(base,cat,"capacity/"+str(cap),cap=cap)
  for count in[1024,65536]:
   check(synthetic(0,count),0,"ctype-extra/"+str(count))
  for width in[0,1,255,256,257,4096,1048577]:
   digits=[bytes([48+i])for i in range(10)];digits[7]=b"x"*width
   check(synthetic(0,digits=digits),0,"ctype-digit/"+str(width))

  base=synthetic(1);cap=160+16*cats[1]["count"]+17;valid=PACK(Q,1,4,0,len(base),1,0,0);controls=0
  for pos,value in[(0,0),(8,0),(8,2),(16,0),(16,3),(16,5),(24,len(base)+1),(24,2**64-1),(32,len(base)+1),(32,2**64-1),(40,6),(40,13),(40,2**64-1),(48,1),(56,1)]:
   b=bytearray(valid);struct.pack_into("<Q",b,pos,value);check(base,1,"invalid-control/"+str(pos)+"/"+str(value),control=bytes(b),expected=(0xffffffff,b"\xa5"*cap));controls+=1
  for n in[0,1,63,65,2**64-1]:
   check(base,1,"control-length/"+str(n),length_word=n,expected=(0xffffffff,b"\xa5"*cap));controls+=1
  for wcap in[0,1,223,4095,4096,4159]:
   check(base,1,"retained-short-work/"+str(wcap),wcap=wcap,expected=(0xfffffffe,b"\xa5"*cap));controls+=1
  for cat in[6,13,2**64-1]:
   check(base,cat,"invalid-category/"+str(cat));controls+=1
  corpus.close()
  report=dict(schema="hepta.runtime.gnu-locale-all-category.native.v1",status="PASS",native_calls=len(rows),complete_three_buffer_replays=len(rows)*2,counts=counts,categories=list(cats),actual_category_files=physical_count,actual_archive_categories=archive_count,private_controls=controls,whole_original_four_functions_and_tables=True,whole_original_normalized_values_and_private_cache=True,explicit_original_unsafe_mapping_domain=True,manifest_sha256=a.manifest_sha256,reference=PIN(a.reference.read_bytes()),profile=PIN(a.profile.read_bytes()),whole_corpus_sha256=digest.hexdigest(),corpus=PIN((out/"complete-buffers.bin.gz").read_bytes()),cases=rows,actual_archive_loader_qualified=False,complete_startup_qualified=False,elapsed_seconds=time.monotonic()-started)
  (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k!="cases"}),flush=True)
 except BaseException as e:
  corpus.close();(out/"failure.json").write_text(json.dumps(dict(error=repr(e),native_calls=len(rows),counts=counts,cases=rows),sort_keys=True,indent=2)+"\n");raise
 finally:
  corpus.close();mod.close()
if __name__=="__main__":main()
