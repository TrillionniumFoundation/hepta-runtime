#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare complete GNU intern structures, full buffers and actual libc file admission."""
from pathlib import Path
import argparse,ctypes,hashlib,json,os,random,struct,subprocess,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
WORDS=[13,17,18,19,30,51,52,53,54,55,56,57,58,59,60,61,66,68,70,71]
Q=int.from_bytes(b"HLMVQ002","little")
PROBE=r"""#define _GNU_SOURCE 1
#include <stdio.h>
#include <locale.h>
#include <langinfo.h>
#include <stdlib.h>
#include <errno.h>
#include <gnu/libc-version.h>
int main(int argc,char **argv){if(argc!=2)return 2;errno=0;const char *v=setlocale(LC_CTYPE,argv[1]);int e=errno;printf("%s\t%d\t%s\t%zu\t%s\n",v?v:"FAIL",e,v?nl_langinfo(CODESET):"",v?MB_CUR_MAX:0,gnu_get_libc_version());return 0;}
"""
def u32(b,at):return struct.unpack_from("<I",b,at)[0]
def synthetic(count=86,digits=None):
 h=8+4*count;b=bytearray(h+32)
 struct.pack_into("<II",b,0,0x20090720,count);struct.pack_into("<I",b,h,6)
 for i in range(count):struct.pack_into("<I",b,8+4*i,h+4)
 for i in WORDS:
  if i<count:struct.pack_into("<I",b,8+4*i,h)
 for i in range(10):
  if 41+i>=count:continue
  text=bytes([48+i])if digits is None else digits[i]
  at=len(b);b+=text+b"\0";struct.pack_into("<I",b,8+4*(41+i),at)
 if count>14:
  at=len(b);b+=b"UTF-8\0";struct.pack_into("<I",b,8+14*4,at)
 return bytes(b)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for k in("runtime","manifest","reference","output"):p.add_argument("--"+k,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);(out/"inputs").mkdir()
 sys.path.insert(0,str(r/"scripts"));from hia_native_loader import NativeModule
 original=ctypes.CDLL(str(a.reference),use_errno=True);call=original.original_lc_ctype_intern
 call.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];call.restype=ctypes.c_uint64
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);rows=[];started=time.monotonic();corpus=(out/"complete-buffers.bin").open("xb")
 counts=dict(success=0,original_EINVAL=0,explicit_original_out_of_mapping_domain=0,short=0,malformed=0)
 def check(data,label,*,at=0,n=None,cap=None,control=None,wcap=8192,length_word=64,expected=None):
  if n is None:n=len(data)-at
  if control is None:control=PACK(Q,1,3,at,n,0,0,0)
  count=u32(data,at+4)if n>=8 else 0
  if cap is None:cap=160+16*min(count,65536)+17
  seed=bytearray(b"\x5a"*wcap)
  if wcap>=4096:struct.pack_into("<Q",seed,4088,length_word)
  if wcap>=4096+len(control):seed[4096:4096+len(control)]=control
  if expected is None:
   source=ctypes.create_string_buffer(data or b"\0");buf=ctypes.create_string_buffer(cap+128);ctypes.memset(ctypes.addressof(buf),0xc7,cap+128);ptr=ctypes.addressof(buf)+64;ctypes.memset(ptr,0xa5,cap)
   want_code=int(call(ctypes.addressof(source),len(data),at,n,ptr,cap));want_output=ctypes.string_at(ptr,cap)
   assert ctypes.string_at(ctypes.addressof(buf),64)==b"\xc7"*64 and ctypes.string_at(ptr+cap,64)==b"\xc7"*64
   assert bytes(source)[:len(data)]==data
  else:want_code,want_output=expected
  with module.session(output_capacity=cap,workspace_capacity=wcap)as session:
   ctypes.memset(session._output,0xa5,cap);ctypes.memmove(session._workspace,bytes(seed),wcap)
   code,output,work=session.invoke_raw(data)
  assert(code,output,work)==(want_code,want_output,bytes(seed)),(label,hex(code),hex(want_code),[(i,x,y)for i,(x,y)in enumerate(zip(output,want_output))if x!=y][:8],work==bytes(seed))
  if code==64:
   status=struct.unpack_from("<Q",output,8)[0];assert status in(0,1,2),("original allocation failure",label,status)
   counts[["success","original_EINVAL","explicit_original_out_of_mapping_domain"][status]]+=1
  elif code==0xfffffffe:counts["short"]+=1
  else:assert code==0xffffffff;counts["malformed"]+=1
  identity=PIN(data);path=out/"inputs"/(identity["sha256"]+".bin")
  if not path.exists():path.write_bytes(data)
  assert PIN(path.read_bytes())==identity
  record=PACK(code,len(output),len(work),len(control),length_word)+control+output+work;pos=corpus.tell();corpus.write(record)
  rows.append(dict(label=label,input=identity,offset=at,logical_extent=n,code=code,output=PIN(output),workspace=PIN(work),complete_record_offset=pos,complete_record_bytes=len(record)))
  return code,output
 try:
  physical=Path("/usr/lib/locale/C.utf8/LC_CTYPE").read_bytes();archive=Path("/usr/lib/locale/locale-archive").read_bytes()
  check(physical,"whole-actual-C.utf8-file")
  table,slots=u32(archive,8),u32(archive,16);locale_rows=[]
  for i in range(slots):
   name=u32(archive,table+i*12+4);record=u32(archive,table+i*12+8)
   if not name or not record:continue
   end=archive.index(0,name);text=archive[name:end];at=u32(archive,record+4);n=u32(archive,record+8)
   check(archive,"whole-archive/"+text.decode(),at=at,n=n)
   check(archive[at:at+n],"whole-category/"+text.decode())
   locale_rows.append(dict(name=text.decode(),offset=at,extent=n))
  for n in range(0,365):check(physical[:n],"short-file/"+str(n),cap=160+16*100)
  for count in list(range(0,96))+[127,255,256,257,1024,65536]:
   check(synthetic(count),"complete-count/"+str(count))
  base=synthetic()
  for index in range(86):
   old=u32(base,8+4*index)
   for value in [0,1,len(base)-1,len(base),len(base)+1,0xffffffff,old+1]:
    b=bytearray(base);struct.pack_into("<I",b,8+4*index,value);check(bytes(b),"field/"+str(index)+"/"+str(value),cap=160+16*100)
  for count in [0,1,85,86,87,88,89,90,91,0xffffffff]:
   b=bytearray(physical);struct.pack_into("<I",b,4,count);check(bytes(b),"real-count/"+str(count),cap=160+16*100)
  for magic in[0,1,0xffffffff]:
   b=bytearray(base);struct.pack_into("<I",b,0,magic);check(bytes(b),"wrong-magic/"+str(magic))
  for index in WORDS:
   b=bytearray(physical);off=8+4*index;struct.pack_into("<I",b,off,u32(b,off)+1);check(bytes(b),"real-unaligned/"+str(index))
  digit_controls=0
  for index in range(10):
   for size in[0,1,2,3,127,128,254,255,256,257,511,512,4096]:
    digits=[bytes([48+i])for i in range(10)];digits[index]=b"x"*size
    check(synthetic(digits=digits),"digit-narrow/"+str(index)+"/"+str(size));digit_controls+=1
  for size in[0,2,255,256,257,4096]:
   check(synthetic(digits=[b"x"*size for _ in range(10)]),"all-digit-equal/"+str(size));digit_controls+=1
  for size in[65536,1048577]:
   digits=[bytes([48+i])for i in range(10)];digits[7]=b"x"*size
   check(synthetic(digits=digits),"wide-digit/"+str(size));digit_controls+=1
  # Original typed pointer entries may point to the category endpoint; they
  # are not globally forced to string termination by the original function.
  for index in [0,7,14,72,85]:
   b=bytearray(base);struct.pack_into("<I",b,8+4*index,len(b));check(bytes(b),"pointer-at-category-end/"+str(index))
  for index in [17,41]:
   b=bytearray(base);b+=bytes((-len(b))%4);logical=len(b);struct.pack_into("<I",b,8+4*index,logical)
   suffix=struct.pack("<I",0x12345678)+b"abc\0";check(bytes(b)+suffix,"read-remaining-map/"+str(index),n=logical)
   check(bytes(b),"explicit-original-out-of-map/"+str(index),n=logical)
  # All normalization values and private cache bytes are compared, not only
  # the selected codeset/MB_CUR_MAX used by the earlier private reader.
  rng=random.Random(0x4c434354);random_cases=0
  for k in range(400):
   count=rng.choice([86,87,88,89,90,96,128,257]);digits=[bytes(rng.randrange(1,256)for _ in range(rng.randrange(0,35)))for _ in range(10)]
   b=bytearray(synthetic(count,digits))
   for index in WORDS:struct.pack_into("<I",b,u32(b,8+4*index),rng.getrandbits(32))
   prefix=bytes(rng.getrandbits(8)for _ in range(16));suffix=bytes(rng.getrandbits(8)for _ in range(16))
   check(prefix+bytes(b)+suffix,"random-complete/"+str(k),at=16,n=len(b));random_cases+=1
  full=160+86*16
  for cap in[0,1,63,64,95,127,159,160,full-1,full,full+1]:
   check(base,"output-capacity/"+str(cap),cap=cap)
  for wcap in[0,1,4095,4096,4159]:
   check(base,"workspace-capacity/"+str(wcap),wcap=wcap,expected=(0xfffffffe,b"\xa5"*(full+17)))
  valid=PACK(Q,1,3,0,len(base),0,0,0);malformed=[]
  for pos,value in[(0,0),(8,0),(8,2),(16,0),(16,2),(16,4),(24,len(base)+1),(24,(1<<64)-1),(32,len(base)+1),(32,(1<<64)-1),(40,1),(48,1),(56,1)]:
   x=bytearray(valid);struct.pack_into("<Q",x,pos,value);malformed.append((bytes(x),64))
  malformed +=[(valid,n)for n in[0,1,63,65,(1<<64)-1]]
  for i,(control,size)in enumerate(malformed):check(base,"malformed/"+str(i),control=control,length_word=size,expected=(0xffffffff,b"\xa5"*(full+17)))
  probe=out/"libc-probe";(out/"libc-probe.c").write_text(PROBE)
  cc=subprocess.run(["cc","-O2","-Wall","-Wextra","-Werror","-o",str(probe),str(out/"libc-probe.c")],capture_output=True);(out/"cc.stdout").write_bytes(cc.stdout);(out/"cc.stderr").write_bytes(cc.stderr);assert cc.returncode==0,cc.stderr
  locale_root=out/"private-locales";locale_root.mkdir();actual=[]
  cases=[]
  for count in[85,86,87,88,89,90,91]:
   b=bytearray(physical);struct.pack_into("<I",b,4,count);cases.append(("count"+str(count),bytes(b)))
  for index in WORDS:
   b=bytearray(physical);off=8+4*index;struct.pack_into("<I",b,off,u32(b,off)+1);cases.append(("unaligned"+str(index),bytes(b)))
  for name,b in cases:
   folder=locale_root/name;folder.mkdir();(folder/"LC_CTYPE").write_bytes(b)
   q=subprocess.run([str(probe),name],env=dict(os.environ,LOCPATH=str(locale_root),LC_ALL="C",LANG="C"),capture_output=True,timeout=10)
   assert q.returncode==0 and not q.stderr,(name,q.returncode,q.stderr)
   parts=q.stdout.decode().strip().split("\t");assert len(parts)==5
   code,body=check(b,"actual-libc/"+name,cap=160+16*100);assert code==64
   status=struct.unpack_from("<Q",body,8)[0];assert (parts[0]!="FAIL")==(status==0),(name,parts,status)
   if status==0:assert parts[2]=="UTF-8"and int(parts[3])==struct.unpack_from("<Q",body,40)[0]==6
   (folder/"original.stdout").write_bytes(q.stdout);actual.append(dict(name=name,returncode=q.returncode,stdout=q.stdout.decode(),input=PIN(b),native_status=status))
  corpus.flush();report=dict(schema="hepta.runtime.host-locale-intern.native.v1",status="PASS",native_calls=len(rows),complete_original_functions=4,whole_original_static_type_table=True,whole_normalized_values_and_all_24_private_cache_bytes=True,counts=counts,actual_archive_locales=len(locale_rows),digit_length_controls=digit_controls,random_complete_cases=random_cases,actual_libc_file_admission=actual,actual_libc_processes=len(actual),manifest_sha256=a.manifest_sha256,original_library=PIN(a.reference.read_bytes()),corpus=PIN((out/"complete-buffers.bin").read_bytes()),cases=rows,elapsed_seconds=time.monotonic()-started,full_GNU_filesystem_policy_qualified=False,unbounded_original_C_memory_reads_are_separate_domain=True)
  (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in("cases","actual_libc_file_admission")}),flush=True)
 except BaseException as e:
  (out/"failure.json").write_text(json.dumps(dict(error=repr(e),native_calls=len(rows),counts=counts,cases=rows),sort_keys=True,indent=2)+"\n");raise
 finally:corpus.close();module.close()
if __name__=="__main__":main()
