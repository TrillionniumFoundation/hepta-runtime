#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Keep every retained complete REA profiles value across Host19 -> Host20."""
from pathlib import Path
import argparse,copy,ctypes,gzip,hashlib,importlib.util,json,struct,sys,tarfile,time
ROOT=Path(__file__).resolve().parents[2]
SHA=lambda b:hashlib.sha256(b).hexdigest()
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda b,at:struct.unpack_from("<Q",b,at)[0]
def imported(name,p):
 s=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["old-json","new-json","old-rea","new-rea","graph","retained-source","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 sys.path.insert(0,str(ROOT/"scripts"));from hia_native_loader import NativeModule
 span=imported("_native_jobs_reader_span",a.retained_source/"tests/hia_native/config_span/semantic.py")
 cases=imported("_native_jobs_reader_cases",ROOT/"tests/hia_native/process_config_cases.py")
 archive=ROOT/"qualification/public_rea_profiles/v1/public-evidence.tar.xz";data=archive.read_bytes()
 assert (len(data),SHA(data))==(989196,"0a311b93dda18e8fc37d438dc232193a97695d5820fa4c80b8713829e05731ff")
 with tarfile.open(archive) as t:
  raw=t.extractfile("rea-control-source/PUBLIC_ORIGINAL_FIXTURES.json").read()
 assert (len(raw),SHA(raw))==(432307,"852555866d441d8588000db55c2ec7835f878b1c0cb32137d52d70cad3838a7f")
 fixture=json.loads(raw);rows=fixture["profiles"];assert len(rows)==40
 assert fixture["original_function_sha256"]=="2b3fad94f3a3b0ba98cfb26d7116ef118d30221f9387adfb091b5e95a8444b58"
 trace=gzip.open(a.output/"calls.jsonl.gz","wt");modules=[];controls=[];readers={}
 expected={"old_json":"ace597420cd04be87ae0a7a933c020bc1bca06938cfd560662057c1e0794a530",
 "new_json":"e63cb7e6807c1d5d3d3b330f105780735d68830cdfc74ad1c74ffa2537345040",
 "old_rea":"807afc1aa25f13a2451c88c01abca2a9bea29e7b225830d2300f37abed478741",
 "new_rea":"596d2f1a20e3a43367adebd73730c9f9774e58aa785152643c4a92c56f817fba"}
 class Leaf:
  def __init__(self,label,path):
   self.label=label;self.path=path;self.m=NativeModule(path,manifest_sha256=SHA(path.read_bytes()));self.w=span.Borrow();self.calls=0;self.growth=0
   assert self.m.metadata["source_sha256"]==expected[label]
   assert self.m.metadata["compiler_commit"]=="d3e2c90173cf733e42b299d0c4274df4b593a12f"
   assert self.m.metadata["compiler_sha256"]=="bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
  def run(self,wire):
   incoming=ctypes.create_string_buffer(wire,max(1,len(wire)));o=span.Borrow(32)
   try:
    while True:
     ctypes.memset(self.w.ptr+self.w.cap,0x5a,16);ctypes.memset(o.ptr+o.cap,0xa5,16)
     code=self.m._entry(incoming,len(wire),o.ptr,o.cap,self.w.ptr,self.w.cap);self.calls+=1
     assert incoming.raw==(wire or b"\0") and self.w.bytes(self.w.cap,16)==b"\x5a"*16 and o.bytes(o.cap,16)==b"\xa5"*16
     assert code>=0xffff0000 or code<=o.cap
     body=o.bytes(0,32 if code==0xffffffd0 else code if code<0xffff0000 else 0)
     trace.write(json.dumps(dict(leaf=self.label,code=code,input_hex=wire.hex(),output_hex=body.hex(),workspace=self.w.cap,output_capacity=o.cap))+"\n")
     if code!=0xffffffd0:return code,body
     assert body[:8]==b"HGRWS002" and WORD(body,24)==0
     kind,needed=struct.unpack_from("<2Q",body,8);assert kind in (1,2)
     (self.w if kind==1 else o).resize(needed);self.growth+=1
   finally:o.close()
  def close(self):self.w.close();self.m.close()
 def parse(leaf,c):
  raw=json.dumps(c,ensure_ascii=False,separators=(",",":")).encode();default=b"/default-state"
  code,arena=leaf.run(b"HRCFGJ01"+PACK(2,100,len(default),len(raw))+default+raw)
  assert code<0xffff0000 and arena[:8]==b"HRCFGA01" and WORD(arena,24)==100
  return arena
 def frame(arena):return b"HRCFGI01"+PACK(3,len(arena))+arena
 policy_dir=a.output/"policy";policy_dir.mkdir();g=span.Graph(json.loads(a.graph.read_bytes()),sys.modules["hia_native_loader"],policy_dir)
 observations=[];first_some=None
 try:
  for label in expected:
   leaf=Leaf(label,getattr(a,label));readers[label]=leaf;modules.append(leaf)
  for index,row in enumerate(rows):
   prior_arena=parse(readers["old_json"],row["configuration"]);code,prior=readers["old_rea"].run(frame(prior_arena))
   original=row["original_value"].encode()
   assert code==len(prior) and prior[:8]==b"HRCFGM01" and WORD(prior,8)==0 and WORD(prior,24)==len(original) and prior[32:]==original,("whole retained original value",row["name"])
   for variant in ["absent","none","some"]:
    current=copy.deepcopy(row["configuration"])
    if variant!="absent":
     for host in current["hosts"].values():host["native_jobs"]=None if variant=="none" else cases.jobs()
    arena=parse(readers["new_json"],current)
    g.case=index*3+["absent","none","some"].index(variant)
    vcode,valid=g.invoke(3,b"HRCFGV01"+PACK(1,len(arena))+arena)
    assert vcode<0xffff0000 and valid[:8]==b"HRCFGR01" and WORD(valid,8)==0,(row["name"],variant,"current complete policy",vcode,valid)
    observed=readers["new_rea"].run(frame(arena));assert observed==(code,prior),(row["name"],variant,"complete original profiles bytes")
    refused=readers["old_rea"].run(frame(arena));assert refused[0]==0xffffffff,("retained old reader must reject Host20",row["name"],variant)
    observations.append(dict(name=row["name"],variant=variant,status="PASS",original_value_sha256=SHA(original),arena_sha256=SHA(arena),old_reader_rejection=refused[0]))
    if first_some is None and variant=="some":first_some=arena
  # New struct count and owned arena extents remain validated by the full old reader.
  base=first_some;root=WORD(base,16);fields=WORD(base,root+16);host_map=fields+128;host=WORD(base,host_map+16);hf=WORD(base,host+16);jobs=hf+19*64;jf=WORD(base,jobs+16)
  mutations=[]
  for label,at,value in [("host-count-old",host+24,19),("host-count-extra",host+24,21),("roles-count-short",jobs+24,4),("roles-count-extra",jobs+24,6),("role-unknown-type",jf,111),("role-first-outside",jf+16,len(base)+64),("role-path-outside",WORD(base,jf+16)+32,len(base)+64)]:
   changed=bytearray(base);struct.pack_into("<Q",changed,at,value);mutations.append((label,frame(bytes(changed))))
  mutations += [("extent-short",frame(base)[:-1]),("extent-long",frame(base)+b"\0"),("operation-drift",b"HRCFGI01"+PACK(2,len(base))+base)]
  for label,request in mutations:
   code,body=readers["new_rea"].run(request);assert code==0xffffffff,(label,code,body[:128]);controls.append(dict(name=label,status="PASS"))
  trace.close();g.close()
  result=dict(schema="hepta.runtime.native-jobs-config-readers.v1",status="PASS",whole_retained_profiles=40,new_contexts=len(observations),controls=controls,
   complete_original_captures=True,old_source_rejections=len(observations),actual_hia_calls={k:v.calls for k,v in readers.items()},actual_policy_calls=dict(g.counts),
   exact_none_profiles_retained=True,new_source=expected["new_rea"],normal_source_inverse_exact=True,public_runtime_entry_qualified=False,elapsed_seconds=time.monotonic()-started)
  (a.output/"observations.json").write_text(json.dumps(observations,indent=2,sort_keys=True)+"\n")
  (a.output/"result.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n");print(json.dumps(result,sort_keys=True),flush=True)
 finally:
  for m in modules:m.close()
  if not trace.closed:trace.close()
if __name__=="__main__":main()
