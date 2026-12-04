#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare GNU locale data lookup against actual libc and complete original locale files."""
from pathlib import Path
import argparse,ctypes,hashlib,json,locale,os,random,struct,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
Q=int.from_bytes(b"HLOCQ001","little");R=int.from_bytes(b"HLOCR001","little")
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in ("runtime","manifest","output"):p.add_argument("--"+key,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True)
 a=p.parse_args();root=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(exist_ok=False,parents=True)
 sys.path.insert(0,str(root/"scripts"));from hia_native_loader import NativeModule
 source=(root/"native/host_observation_locale_data.hepta").read_bytes()
 archive_path=Path("/usr/lib/locale/locale-archive");archive=archive_path.read_bytes();(out/"locale-archive.bin").write_bytes(archive)
 cpath=Path("/usr/lib/locale/C.utf8/LC_CTYPE");ctype=cpath.read_bytes();(out/"C.utf8-LC_CTYPE.bin").write_bytes(ctype)
 u32=lambda b,at:struct.unpack_from("<I",b,at)[0]
 table,slots=u32(archive,8),u32(archive,16);entries={}
 for i in range(slots):
  at=table+12*i;start=u32(archive,at+4)
  if not start:continue
  end=archive.index(0,start);name=archive[start:end];record=u32(archive,at+8)
  if record:entries[name]=(u32(archive,record+4),u32(archive,record+8),at,record)
 assert len(entries)==u32(archive,12)
 lib=ctypes.CDLL(None,use_errno=True)
 lib.setlocale.argtypes=[ctypes.c_int,ctypes.c_char_p];lib.setlocale.restype=ctypes.c_char_p
 lib.nl_langinfo.argtypes=[ctypes.c_int];lib.nl_langinfo.restype=ctypes.c_char_p
 mb=lib.__ctype_get_mb_cur_max;mb.argtypes=[];mb.restype=ctypes.c_size_t
 prior=lib.setlocale(locale.LC_CTYPE,None)
 def actual(name):
  assert lib.setlocale(locale.LC_CTYPE,b"C")==b"C"
  got=lib.setlocale(locale.LC_CTYPE,name)
  if got is None:return None
  return (bytes(got),bytes(lib.nl_langinfo(14)),int(mb()))
 def norm(name):
  dot=name.find(b".")
  if dot<0 or dot+1==len(name) or name[dot+1:dot+2]==b"@":return name
  end=name.find(b"@",dot+1)
  if end<0:end=len(name)
  chars=bytes(c+32 if 65<=c<=90 else c for c in name[dot+1:end] if 65<=c<=90 or 97<=c<=122 or 48<=c<=57)
  if not any(97<=c<=122 for c in chars):chars=b"iso"+chars
  return name[:dot+1]+chars+name[end:]
 def wire(kind,name,data):return PACK(Q,1,kind,len(name),len(data),0,0,0)+name+data
 def want(status,name=b"",codeset=b"",offset=0,extent=0,maximum=0):
  return PACK(R,status,len(name),len(codeset),offset,extent,maximum,0)+name+codeset
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);calls=[];count=0;started=time.monotonic()
 corpus=(out/"whole-results.bin").open("xb")
 def check(kind,name,data,expected,label,output_capacity=1024,workspace_capacity=2048,expected_code=None):
  nonlocal count
  request=wire(kind,name,data);code,output,work=module.invoke_raw(request,output_capacity=output_capacity,workspace_capacity=workspace_capacity,output_fill=165,workspace_fill=90)
  target=len(expected) if expected_code is None else expected_code
  assert code==target,(label,code,target)
  if expected_code is None:assert output==expected+b"\xa5"*(output_capacity-len(expected)),(label,output[:400].hex(),expected.hex())
  else:assert output==b"\xa5"*output_capacity,(label,"modified refused output")
  if workspace_capacity>=1024:assert work[1024:]==b"\x5a"*(workspace_capacity-1024)
  if workspace_capacity<1024:assert work==b"\x5a"*workspace_capacity
  record=PACK(code,len(output),len(work))+output+work;offset=corpus.tell();corpus.write(record)
  calls.append(dict(label=label,kind=kind,name_hex=name.hex(),input=PIN(request),data=PIN(data),code=code,complete_result_offset=offset,complete_result_bytes=len(record)))
  count+=1
 try:
  records=[]
  queries=set(entries)
  for name in entries:
   dot=name.find(b".")
   if dot>=0:
    prefix=name[:dot+1]
    for spelling in (b"UTF-8",b"u_t_F8",b"UTF8",b"uTf---8",b"utf!8"):
     queries.add(prefix+spelling)
  for name in sorted(queries):
   key=norm(name);assert key in entries
   offset,size,_,_=entries[key];original=actual(name);assert original is not None,name
   canonical,codeset,maximum=original
   assert canonical==name,(name,canonical)
   expected=want(0,name,codeset,offset,size,maximum)
   check(2,name,archive,expected,"archive/"+name.decode())
   data=archive[offset:offset+size];check(1,name,data,want(0,name,codeset,0,size,maximum),"ctype/"+name.decode())
   records.append(dict(name=name.decode(),original_locale=canonical.decode(),codeset=codeset.decode(),mb_cur_max=maximum))
  original=actual(b"C.UTF-8");assert original is not None
  check(1,b"C.UTF-8",ctype,want(0,b"C.UTF-8",original[1],0,len(ctype),original[2]),"physical-C.UTF-8-file")
  for name in [b"not-a-real-locale",b"",b"x"*255,b"x"*256,b"..",b"../C.utf8",b"C.utf8/..",b"/a/../C.utf8",b"a/b",b".",b"en_US.999999",b"en_US.---",b"C.UTF-8",b"C.utf8",b"C",b"POSIX",b"en_US.utf8@nonexistent"]:
   assert norm(name) not in entries
   check(2,name,archive,want(1),"archive-miss/"+name.hex())
  for n in range(0,56):check(2,b"en_US.utf8",archive[:n],want(2),"short-archive/"+str(n))
  for n in range(0,365):check(1,b"C.utf8",ctype[:n],want(2),"short-ctype/"+str(n))
  controls=0
  for field,values in ((0,(0,1)),(4,(0,88,0xffffffff)),(60,(1,len(ctype)-1,len(ctype),0xffffffff)),(64,(len(ctype),len(ctype)+1,0xffffffff))):
   for value in values:
    data=bytearray(ctype);struct.pack_into("<I",data,field,value)
    check(1,b"C.utf8",bytes(data),want(2),"ctype-index/"+str(field)+"/"+str(value));controls+=1
  key=next(iter(entries));offset,size,row,record=entries[key]
  corruptions=[(8,len(archive)),(16,0),(16,1),(16,2),(16,0xffffffff),(20,len(archive)+1),(24,0xffffffff),(32,len(archive)+1),(36,0xffffffff),(row+4,len(archive)+1),(row+8,len(archive)-50)]
  corruptions += [(record+4+i*8,len(archive)+1) for i in range(13) if i!=6]
  for field,value in corruptions:
   data=bytearray(archive);struct.pack_into("<I",data,field,value)
   check(2,key,bytes(data),want(2),"archive-index/"+str(field)+"/"+str(value));controls+=1
  original=actual(b"C.UTF-8");expected=want(0,b"C.UTF-8",original[1],0,len(ctype),original[2])
  for cap in (0,1,63,len(expected)-1,len(expected),len(expected)+1):
   check(1,b"C.UTF-8",ctype,expected,"output/"+str(cap),output_capacity=cap,expected_code=0xfffffffe if cap<len(expected) else None);controls+=1
  for size in (0,1,1023,1024,1025):
   check(1,b"C.UTF-8",ctype,expected,"workspace/"+str(size),workspace_capacity=size,expected_code=0xfffffffe if size<1024 else None);controls+=1
  valid=wire(1,b"C.UTF-8",ctype);invalid=[valid[:n] for n in range(64)]
  for pos,value in ((0,0),(8,0),(8,2),(16,0),(16,3),(24,len(valid)),(32,0),(40,1),(48,1),(56,1)):
   data=bytearray(valid);struct.pack_into("<Q",data,pos,value);invalid.append(bytes(data))
  invalid.append(wire(2,b"bad\0name",archive))
  for i,request in enumerate(invalid):
   code,output,work=module.invoke_raw(request,output_capacity=1024,workspace_capacity=2048,output_fill=165,workspace_fill=90)
   assert code==0xffffffff and output==b"\xa5"*1024 and work==b"\x5a"*2048,("invalid-request",i)
   record_bytes=PACK(code,len(output),len(work))+output+work;at=corpus.tell();corpus.write(record_bytes)
   calls.append(dict(label="invalid-protocol/"+str(i),input=PIN(request),code=code,complete_result_offset=at,complete_result_bytes=len(record_bytes)))
   count+=1;controls+=1
  assert archive_path.read_bytes()==archive and cpath.read_bytes()==ctype
  assert (root/"native/host_observation_locale_data.hepta").read_bytes()==source
  report=dict(schema="hepta.runtime.host-observation-locale-data-native.v1",status="PASS",native_calls=count,
    actual_original_locale_queries=len(records)+2,archive_records=len(entries),ordinary_cases=records,malformed_and_buffer_controls=controls,
    original_archive=dict(path=str(archive_path),**PIN(archive)),original_ctype=dict(path=str(cpath),**PIN(ctype)),manifest_sha256=a.manifest_sha256,
    source=PIN(source),cases=calls,complete_data_fixtures_and_output_workspace_saved=True,elapsed_seconds=time.monotonic()-started,
    path_alias_search_qualified=False,startup_policy_qualified=False,complete_hardware_network_public_qualified=False)
  (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
  print(json.dumps({k:report[k] for k in ("status","native_calls","actual_original_locale_queries","archive_records","malformed_and_buffer_controls","elapsed_seconds")}),flush=True)
 except BaseException as error:
  (out/"failure.json").write_text(json.dumps(dict(status="FAILED",error=repr(error),calls=calls),indent=2)+"\n");raise
 finally:
  assert lib.setlocale(locale.LC_CTYPE,prior)==prior
  corpus.close();module.close()
if __name__=="__main__":main()
