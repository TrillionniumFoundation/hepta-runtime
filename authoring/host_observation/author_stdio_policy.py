#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author CPython standard-stream option selection while preserving complete codec domains."""
from pathlib import Path
import argparse,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
LITERALS={"IO_KEY":"PYTHONIOENCODING","C_LOCALE":"C","POSIX":"POSIX","C_UTF8":"C.UTF-8","C_utf8":"C.utf8","UPPER_UTF8":"UTF-8","UTF8":"utf-8","STRICT":"strict","SURROGATE":"surrogateescape","BACKSLASH":"backslashreplace"}

def literals():
 constants={key:i for i,key in enumerate(LITERALS,1)}
 a=["def stdio_literal_length(which:u64) -> u64:"]
 b=["def stdio_literal_equal(s:readbuf,at:u64,size:u64,which:u64) -> bool:"]
 c=["def stdio_literal_write(o:mutbuf,at:u64,which:u64) -> u64:"]
 for key,text in LITERALS.items():
  raw=text.encode();i=constants[key]
  a+=["    if which=="+str(i)+":","        return "+str(len(raw))]
  tests=["size=="+str(len(raw))]
  for off,byte in enumerate(raw):tests.append("byte(s,at+"+str(off)+")=="+str(byte))
  b+=["    if which=="+str(i)+":","        return "+" and ".join(tests)]
  c+=["    if which=="+str(i)+":"]
  for off,byte in enumerate(raw):c.append("        store(o,at+"+str(off)+","+str(byte)+")")
  c.append("        return at+"+str(len(raw)))
 a.append("    return 0");b.append("    return False");c.append("    return at")
 return "\n\n".join("\n".join(v)for v in(a,b,c))+"\n",constants

def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);path=r/"authoring/public_publication_v1/source_support.py";spec=importlib.util.spec_from_file_location("stdio_policy_support",path);s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
 old=(r/"native/host_observation_codec.hepta").read_bytes();assert s.identity(old)=={"bytes":49031,"sha256":"61a847560f2de6ba4dfcdc2bcb57fb762948db3ece369074cbb41c73334bf7c8"}
 aliases=json.loads((r/"native/host_observation_codec_composition.json").read_bytes())["aliases"]
 roots={("prior_entry" if name=="entry" else "prior_text_entry" if name=="prior_entry" else name):value for name,value in aliases.items()}
 suffix,constants=literals();pseudo=(HERE/"stdio_policy.pseudo").read_text()+suffix
 constants.update(REQUEST=s.WORD("HOBIOQ01"),RESPONSE=s.WORD("HOBIOS01"),CODEC_REQUEST=s.WORD("HOBERQ01"),TEXT_REQUEST=s.WORD("HOBTRQ01"),INVALID=0xffffffff,SHORT=0xfffffffe)
 api=s.tools(hepta);raw,names,proof=s.compile_new(api,old,roots,pseudo,constants,"runtime_host_observation_stdio_policy")
 before=api[3](old).as_dict();after=api[3](raw).as_dict();inverse={row["destination"]:name for name,row in proof["imports_inverse_ast_exact"].items()};assert len(inverse)==len(before["functions"])==13
 restored=[]
 for f in after["functions"]:
  if f["name"] not in inverse:continue
  f=copy.deepcopy(f);f["name"]=inverse[f["name"]]
  for block in f["blocks"]:
   for op in block["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
  restored.append(f)
 restored.sort(key=lambda f:int(f["name"][1:]));document=dict(before);document["functions"]=restored;assert document==before and api[4](document).encode()==old
 proof.update(schema="hepta.runtime.host-observation-stdio-policy.author.v1",aliases=names,whole_predecessor_inverse={**s.identity(old),"functions":13,"exact_complete_bytes":True},author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(pseudo.encode()),original_stdio_selection_profile="GIL-enabled Linux CPython 3.14 with locale coercion; UTF-8/ASCII byte decoding; complete ordered environment and preset string fields",stream_codec_lookup_and_complete_startup_and_public_handlers_qualified=False)
 return {"host_observation_stdio_policy.hepta":raw,"host_observation_stdio_policy_composition.json":s.ENCODE(proof)},proof

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
