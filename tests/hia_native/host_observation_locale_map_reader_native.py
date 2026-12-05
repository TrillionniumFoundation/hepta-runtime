#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the complete retained libc/file gate, then compare a mapped read-buffer domain."""
from pathlib import Path
import argparse,ast,copy,ctypes,hashlib,importlib.util,json,struct,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
Q=int.from_bytes(b"HLMVQ001","little");R=int.from_bytes(b"HLMVRS01","little")
OLD_Q=int.from_bytes(b"HLOCQ001","little");OLD_R=int.from_bytes(b"HLOCR001","little")
SHORT=0xfffffffe;INVALID=0xffffffff
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for k in("runtime","manifest","retained-manifest","output"):p.add_argument("--"+k,type=Path,required=True)
 for k in("manifest-sha256","retained-manifest-sha256"):p.add_argument("--"+k,required=True)
 a=p.parse_args();root=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 path=root/"tests/hia_native/host_observation_locale_data_native.py";old_test=path.read_bytes()
 assert PIN(old_test)==dict(bytes=8989,sha256="45df12ac1910eb07785f34f0b6e5141766eaf19684d0b4788bf7f2a81cb38356")
 source_text=(root/"authoring/host_observation/locale_data.pseudo").read_text();name_function=copy.deepcopy(next(n for n in ast.parse(source_text).body if isinstance(n,ast.FunctionDef)and n.name=="valid_name"))
 name_function.returns=None
 for argument in name_function.args.args:argument.annotation=None
 name_scope={"byte":lambda s,at:s[at]};exec(compile(ast.fix_missing_locations(ast.Module(body=[name_function],type_ignores=[])),"<whole-retained-name-admission>","exec"),name_scope)
 initial_name=name_scope["valid_name"];(out/"inputs").mkdir()
 sys.path.insert(0,str(root/"scripts"));import hia_native_loader as loader
 OriginalModule=loader.NativeModule;mapped=OriginalModule(a.manifest,manifest_sha256=a.manifest_sha256)
 rows=[];started=time.monotonic();corpus=(out/"whole-buffers.bin").open("xb");native_calls=0;paired=0;old_only=0
 def invoke(data,control,*,outcap=1024,workcap=8192,length_word=None,expected=None,label="mapped"):
  nonlocal native_calls
  seed=bytearray(b"\x5a"*workcap)
  if workcap>=4096:
   struct.pack_into("<Q",seed,4088,len(control) if length_word is None else length_word)
  if workcap>=4096+len(control):seed[4096:4096+len(control)]=control
  with mapped.session(output_capacity=outcap,workspace_capacity=workcap) as session:
   ctypes.memset(session._output,165,outcap)
   ctypes.memmove(session._workspace,bytes(seed),len(seed))
   code,output,work=session.invoke_raw(data)
  if expected is not None:
   want_code,want_output,want_work=expected(bytes(seed))
   assert (code,output,work)==(want_code,want_output,want_work),(label,code,want_code,[(i,x,y)for i,(x,y)in enumerate(zip(output,want_output))if x!=y][:4],[(i,x,y)for i,(x,y)in enumerate(zip(work,want_work))if x!=y][:4])
  source_file=out/"inputs"/(PIN(data)["sha256"]+".bin")
  if not source_file.exists():source_file.write_bytes(data)
  assert PIN(source_file.read_bytes())==PIN(data)
  raw=PACK(len(control),code,len(output),len(work))+control+output+work;at=corpus.tell();corpus.write(raw)
  rows.append(dict(label=label,input=PIN(data),control=PIN(control),code=code,output=PIN(output),workspace=PIN(work),complete_record_offset=at,complete_record_bytes=len(raw)))
  native_calls+=1
  return code,output,work,bytes(seed)
 class ComparedRetainedModule:
  def __init__(self,*args,**kwargs):self.old=OriginalModule(*args,**kwargs)
  def close(self):self.old.close()
  def invoke_raw(self,wire,**kwargs):
   nonlocal paired,old_only
   result=self.old.invoke_raw(wire,**kwargs);code,output,work=result
   if code>=0xffff0000:
    old_only+=1;return result
   assert len(wire)>=64 and struct.unpack_from("<Q",wire)[0]==OLD_Q
   _,version,kind,n,amount,z1,z2,z3=struct.unpack_from("<8Q",wire);assert version==1 and z1==z2==z3==0 and len(wire)==64+n+amount
   magic,status,returned_name,csize,base,extent,maximum,reserved=struct.unpack_from("<8Q",output)
   assert magic==OLD_R and reserved==0 and code==64+returned_name+csize
   if kind==2 and not initial_name(wire,64,n):
    old_only+=1;return result
   name=wire[64:64+n] if kind==2 else b"";original_data=wire[64+n:]
   prefix=bytes((i*31+paired)%256 for i in range(paired%31));suffix=b"\x9d"*23
   data=prefix+original_data+suffix;at=len(prefix);control=PACK(Q,1,kind,at,len(original_data),len(name),0,0)+name
   cap=64+csize+23;wcap=max(8192,4163+2*len(name)+17)
   want=PACK(R,status,csize,at+base if status==0 else 0,extent if status==0 else 0,maximum if status==0 else 0,0,0)+output[64+returned_name:64+returned_name+csize]
   def expected(seed):
    expected_work=bytearray(seed)
    expected_work[16:80]=b"\0"*64
    for pos in (16,32,40,48,64,72):
     value=struct.unpack_from("<Q",work,pos)[0]
     if pos in (32,64) and value:value=value-(64+n)+at
     struct.pack_into("<Q",expected_work,pos,value)
    if kind==2:
     destination=4160+len(name);struct.pack_into("<Q",expected_work,80,destination)
     size=struct.unpack_from("<Q",work,16)[0]
     expected_work[destination:destination+size]=work[512:512+size]
    return 64,want+b"\xa5"*(cap-len(want)),bytes(expected_work)
   invoke(data,control,outcap=cap,workcap=wcap,expected=expected,label="complete-retained/"+str(paired))
   paired+=1
   return result
 try:
  spec=importlib.util.spec_from_file_location("whole_retained_locale_data_gate",path);retained=importlib.util.module_from_spec(spec);spec.loader.exec_module(retained)
  prior_argv=sys.argv;loader.NativeModule=ComparedRetainedModule
  try:
   sys.argv=[str(path),"--runtime",str(root),"--manifest",str(a.retained_manifest),"--manifest-sha256",a.retained_manifest_sha256,"--output",str(out/"complete-retained")]
   retained.main()
  finally:loader.NativeModule=OriginalModule;sys.argv=prior_argv
  old_report=json.loads((out/"complete-retained/report.json").read_bytes());assert old_report["status"]=="PASS" and old_report["native_calls"]==786
  assert paired+old_only==786 and paired>600
  raw_cases=0
  for n in(0,1,63,64,65,4095,4096,4097,65536,1048577):
   data=bytes((i*17+3)%256 for i in range(n))
   for start,size in ((0,n),(n,0),(n//3,n-n//3)):
    control=PACK(Q,1,0,start,size,0,0,0);expected_body=PACK(R,0,size,start,size,0,0,0)+data[start:start+size];cap=len(expected_body)+13
    def expected(seed,body=expected_body,cap=cap):return 64,body+b"\xa5"*(cap-len(body)),seed
    invoke(data,control,outcap=cap,expected=expected,label="raw-span/"+str(n)+"/"+str(start));raw_cases+=1
  ctype=(out/"complete-retained/C.utf8-LC_CTYPE.bin").read_bytes();valid=PACK(Q,1,1,0,len(ctype),0,0,0)
  malformed=[]
  for pos,value in((0,0),(8,0),(8,2),(16,3),(24,len(ctype)+1),(32,len(ctype)+1),(40,1),(48,1),(56,1)):
   c=bytearray(valid);struct.pack_into("<Q",c,pos,value);malformed.append((bytes(c),None))
  for length in(0,1,63,8193):malformed.append((valid,length))
  malformed.append((PACK(Q,1,2,0,len(ctype),3,0,0)+b"a\0b",None))
  for i,(control,length)in enumerate(malformed):
   invoke(ctype,control,length_word=length,expected=lambda seed:(INVALID,b"\xa5"*1024,seed),label="malformed/"+str(i))
  capacities=0
  for cap in(0,1,63,64,65,68):
   code,output,work,seed=invoke(ctype,valid,outcap=cap,label="short-output/"+str(cap));assert code==SHORT and output==b"\xa5"*cap
   if cap<64:assert work==seed
   capacities+=1
  for cap in(0,1,4095,4096,4159):
   code,output,work,seed=invoke(ctype,valid,workcap=cap,label="short-work/"+str(cap));assert code==SHORT and output==b"\xa5"*1024 and work==seed;capacities+=1
  archive=(out/"complete-retained/locale-archive.bin").read_bytes()
  for length in(255,399,3584,8192,65536,1048576):
   name=b"x"*length;control=PACK(Q,1,2,0,len(archive),length,0,0)+name;capacity=4163+2*length
   for delta in(-1,0,1):
    code,output,work,seed=invoke(archive,control,workcap=capacity+delta,label="name-work/"+str(length)+"/"+str(delta))
    if delta<0:assert code==SHORT and output==b"\xa5"*1024 and work==seed
    else:
     assert code==64 and output==PACK(R,1,0,0,0,0,0,0)+b"\xa5"*(1024-64)
     expected_work=bytearray(seed);expected_work[16:80]=b"\0"*64;struct.pack_into("<Q",expected_work,16,length);struct.pack_into("<Q",expected_work,80,4160+length);expected_work[4160+length:4160+length*2]=name
     assert work==bytes(expected_work)
    capacities+=1
  assert path.read_bytes()==old_test
  report=dict(schema="hepta.runtime.host-locale-mapped-reader.native.v1",status="PASS",native_calls=native_calls,retained_complete_cases=old_report["native_calls"],retained_mapped_comparisons=paired,retained_private_header_or_capacity_cases=old_only,retained_original_queries=old_report["actual_original_locale_queries"],raw_span_cases=raw_cases,malformed_controls=len(malformed),capacity_and_wide_name_controls=capacities,retained_test=PIN(old_test),manifest_sha256=a.manifest_sha256,retained_manifest_sha256=a.retained_manifest_sha256,whole_mapped_output_and_workspace_comparisons=True,cases=rows,elapsed_seconds=time.monotonic()-started,filesystem_mapping_effects_qualified=False,full_locale_startup_qualified=False)
  corpus.flush();report["complete_buffer_corpus"]=PIN((out/"whole-buffers.bin").read_bytes());(out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
  print(json.dumps({k:report[k]for k in("status","native_calls","retained_complete_cases","retained_mapped_comparisons","raw_span_cases","malformed_controls","capacity_and_wide_name_controls","elapsed_seconds")}),flush=True)
 except BaseException as e:
  (out/"failure.json").write_text(json.dumps(dict(error=repr(e),native_calls=native_calls,paired=paired,old_only=old_only,cases=rows),indent=2)+"\n");raise
 finally:loader.NativeModule=OriginalModule;mapped.close();corpus.close()
if __name__=="__main__":main()
