#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the entire original filesystem glob gate through the new fixed nested child."""
from pathlib import Path
import ctypes,hashlib,json,struct,sys
PACK=lambda xs:struct.pack("<"+"Q"*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),"little")

CALLBACK_ERRORS=[]
NESTED_COUNTERS={"calls":0,"pending_retries":0}
RootCallback=ctypes.CFUNCTYPE(ctypes.c_uint32,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
def nested_glob_root(ip,ni,op,no,wp,nw):
 try:
  NESTED_COUNTERS["calls"]+=1
  at=4096;dest=(at+ni+7)&~7
  def put(at,v):ctypes.c_uint64.from_address(wp+at).value=v
  def get(at):return ctypes.c_uint64.from_address(wp+at).value
  if nw<dest+32:put(208,dest+32);return 0xffffffef
  phase=get(0)
  if phase==4:put(0,0);phase=0
  if phase==0:
   seq=get(16)+1;ctypes.memmove(wp+at,ip,ni);put(0,1);put(16,seq);put(32,32)
   action=PACK([WORD("HJAUA001"),seq,42,17,at,ni,dest,32,0,0,0,0,0,0,0,0])
   ctypes.memmove(wp+256,action,128);return 0xfffffff0
  if phase==1:
   assert get(320)==get(16) and get(336)==0 and ctypes.string_at(wp+344,40)==b"\0"*40
   size=get(328);assert 32<=size<0xffff0000
   if size>get(32):
    NESTED_COUNTERS["pending_retries"]+=1;put(32,size);put(0,2)
   else:put(0,3)
  if get(0)==2:
   size=get(32)
   if nw<dest+size:put(208,dest+size);return 0xffffffef
   seq=get(16)+1;put(16,seq);put(0,1)
   action=PACK([WORD("HJAUA001"),seq,42,17,at,ni,dest,size,0,0,0,0,0,0,0,0])
   ctypes.memmove(wp+256,action,128);return 0xfffffff0
  assert get(0)==3;size=get(32)
  if no<size:put(216,size);return 0xffffffee
  put(0,4);ctypes.memmove(op,wp+dest,size);return size
 except BaseException as e:CALLBACK_ERRORS.append(repr(e));return 0xffffffff
NESTED_ROOT=RootCallback(nested_glob_root)

def main():
 r=Path(sys.argv[sys.argv.index("--runtime")+1]);out=Path(sys.argv[sys.argv.index("--output")+1])
 p=r/"tests/hia_native/host_python_glob_actual.py";raw=p.read_bytes();assert hashlib.sha256(raw).hexdigest()=="418d635555a6eb1dd07c2d1d78d13e5873b6ff860ffb5785456b18162d2b517f"
 extra='("linux_result","mac_result","python_json","python_repr","python_exception","codec_registry","python_glob","locale_map_reader")'
 edits=[
 ('for k in (*ROLES,*EXTRA)}','for k in (*ROLES,*EXTRA,*'+extra+')}'),
 ('getattr(lib,"host_observation_locale_bundle_"+name)','getattr(lib,"host_python_helper_"+name)'),
 ('descriptor=PACK([WORD("HOBLCF02"),2,*[mods[k]._address for k in ROLES],0,0,0,*[mods[k]._address for k in EXTRA],0,0]);assert len(descriptor)==192','descriptor=PACK([WORD("HPCMVC01"),1,ctypes.cast(NESTED_ROOT,ctypes.c_void_p).value,*[mods[k]._address for k in ROLES[1:]],0,0,0,*[mods[k]._address for k in EXTRA],0,0,*[mods[k]._address for k in '+extra+']]);assert len(descriptor)==256')]
 text=raw.decode()
 for before,after in edits:assert text.count(before)==1,(before,text.count(before));text=text.replace(before,after,1)
 inverse=text
 for before,after in reversed(edits):assert inverse.count(after)==1;inverse=inverse.replace(after,before,1)
 assert inverse.encode()==raw
 scope=dict(globals(),__name__="__main__",__file__=str(p));exec(compile(text,str(p),"exec"),scope)
 assert not CALLBACK_ERRORS,CALLBACK_ERRORS
 report=json.loads((out/"report.json").read_bytes());assert report["passed"] and report["actual_native_parent_cases"]==156 and report["malformed_controls"]==76
 assert NESTED_COUNTERS["pending_retries"]==156,NESTED_COUNTERS
 assert p.read_bytes()==raw
 (out/"complete-original-qualification.py").write_bytes(raw);(out/"complete-nested-qualification.py").write_text(text)
 proof={"schema":"hepta.runtime.host-python-helper.nested-glob-retained.v1","passed":True,"complete_original_qualification_inverse_exact":True,"all_156_actual_filesystem_cases":True,"all_76_malformed_controls":True,"all_eight_patterns_and_both_original_FS_codecs":True,"all_original_wide_path_cases":True,"no_original_case_or_buffer_budget_changed":True,"fixed_effect42_only_role17":True,"actual_nested_HIA_glob_and_native_codec":True,"root_callback_is_qualification_only_request_forwarding":True,"nested_counters":NESTED_COUNTERS,"edits":edits,"original_source_sha256":hashlib.sha256(raw).hexdigest(),"derived_source_sha256":hashlib.sha256(text.encode()).hexdigest(),"whole_public_Host_qualified":False}
 (out/"nested-profile.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n");print(json.dumps({k:proof[k]for k in("passed","nested_counters","complete_original_qualification_inverse_exact")}),flush=True)
if __name__=="__main__":main()
