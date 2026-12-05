#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Materialize complete original CPython functions for qualification only."""
from pathlib import Path
import argparse,hashlib,json
HERE=Path(__file__).resolve().parent
SOURCES={"Python/preconfig.c":"7b4168c466712a894119ada9604d3571016d3142","Python/initconfig.c":"4b0d665b9b1c90e56a1c9ddd372d4fc7fde9eff0"}
FUNCTIONS=[("Python/preconfig.c","_Py_GetEnv"),("Python/preconfig.c","_Py_str_to_int"),("Python/initconfig.c","config_get_env"),("Python/initconfig.c","config_init_hash_seed"),("Python/initconfig.c","config_wstr_to_int"),("Python/initconfig.c","config_read_gil"),("Python/initconfig.c","config_init_import_time"),("Python/initconfig.c","config_init_tracemalloc"),("Python/initconfig.c","config_init_int_max_str_digits"),("Python/initconfig.c","config_init_cpu_count"),("Python/initconfig.c","config_init_thread_inherit_context"),("Python/initconfig.c","config_init_context_aware_warnings"),("Python/initconfig.c","config_init_import")]
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def extract(text,name):
 marker="\n"+name+"(";assert text.count(marker)==1;at=text.index(marker);start=text.rfind("\n\n",0,at)+2;opened=text.index("{",at);index=opened;depth=0;state="code"
 while index<len(text):
  c=text[index];nextc=text[index+1:index+2]
  if state=="line":
   if c=="\n":state="code"
  elif state=="comment":
   if c=="*"and nextc=="/":state="code";index+=1
  elif state in ('"',"'"):
   if c=="\\":index+=1
   elif c==state:state="code"
  else:
   if c=="/"and nextc=="/":state="line";index+=1
   elif c=="/"and nextc=="*":state="comment";index+=1
   elif c in ('"',"'"):state=c
   elif c=="{":depth+=1
   elif c=="}":
    depth-=1
    if depth==0:return text[start:index+1]+"\n"
  index+=1
 raise AssertionError("incomplete original function "+name)
def outputs(cpython_source):
 texts={};pins={}
 for name,expected in SOURCES.items():
  raw=(cpython_source/name).read_bytes();assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==expected;tokens=raw.decode();texts[name]=tokens;pins[name]={"git_blob":expected,**pin(raw)}
 pieces=[];functions=[]
 for path,name in FUNCTIONS:
  raw=extract(texts[path],name).encode();pieces.append(raw);functions.append({"name":name,"path":path,**pin(raw)})
 prefix=(HERE/"startup_options_reference_prefix.c").read_bytes();suffix=(HERE/"startup_options_reference_suffix.c").read_bytes()
 raw=prefix+b"\n\n"+b"\n".join(pieces)+b"\n"+suffix
 proof={"schema":"hepta.runtime.host-startup-options.original-c-functions.v1","source":pin(raw),"whole_original_functions":functions,"whole_cpython_inputs":pins,"prefix":pin(prefix),"suffix":pin(suffix),"adapter_only_environment_lookup_no_X_options":True,"filesystem_initialization_is_explicit_precondition":True,"qualification_only_not_production":True}
 return raw,proof
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--cpython-source",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);raw,proof=outputs(a.cpython_source);(a.output/"startup-options-original.c").write_bytes(raw);(a.output/"source-proof.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n");print(json.dumps(proof["source"]))
if __name__=="__main__":main()
