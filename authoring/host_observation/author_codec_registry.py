#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add fixed standard CPython codec registry and normalized stream configuration in HIA."""
from pathlib import Path
import argparse,ast,copy,hashlib,importlib.util,json,struct,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def table_source(profile):
 modules=profile["complete_modules"];aliases=profile["complete_aliases"];names=profile["module_order"];keys=profile["keys"]
 assert names==sorted(modules) and keys==sorted(set(aliases)|set(modules)) and profile["dynamic_aliases"]==[]
 ids={key:i+1 for i,key in enumerate(names)};data=bytearray()
 for key in keys:
  raw=key.encode("ascii");alias=aliases.get(key);aid=65535 if alias is None else ids.get(alias,0);mid=ids.get(key,0)
  data+=struct.pack("<3H",len(raw),aid,mid)+raw
 assert len(data)==profile["canonical_offset"]
 for key in names:
  r=modules[key];raw=r["name"].encode("ascii");flags=int(r["is_text_encoding"])|int(r["incrementalencoder"])<<1|int(r["incrementaldecoder"])<<2
  data+=struct.pack("<2H",len(raw),flags)+raw
 assert len(data)==profile["table_bytes"] and hashlib.sha256(data).hexdigest()==profile["table_sha256"]
 padded=bytes(data)+bytes((-len(data))%8+8);chunks=[];calls=[]
 for bank,at in enumerate(range(0,len(padded),256)):
  body=["def registry_table_"+str(bank)+"(w:mutbuf) -> u64:"]
  for offset in range(at,min(at+256,len(padded)),8):
   body.append("    put(w,"+str(1024+offset)+","+str(int.from_bytes(padded[offset:offset+8],"little"))+")")
  body.append("    return 0");chunks.append("\n".join(body));calls.append("    registry_table_"+str(bank)+"(w)")
 chunks.insert(0,"def registry_table(w:mutbuf) -> u64:\n"+"\n".join(calls)+"\n    return 0")
 return "\n\n".join(chunks)+"\n",((1024+len(padded)+255)//256)*256
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);p=r/"authoring/public_publication_v1/source_support.py";spec=importlib.util.spec_from_file_location("codec_registry_support",p);s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
 old=(r/"native/host_observation_stdio_policy.hepta").read_bytes();assert s.identity(old)=={"bytes":140394,"sha256":"d2c7b632d929bb6bb5b5682f1f86454ac0fbc2e09ab96a1ff826e6409f504f4e"}
 aliases=json.loads((r/"native/host_observation_stdio_policy_composition.json").read_bytes())["aliases"];roots={("prior_entry" if k=="entry" else "prior_"+k if k=="prior_entry" else k):v for k,v in aliases.items()}
 raw_profile=(HERE/"codec_registry_profile.json").read_bytes();profile=json.loads(raw_profile);suffix,required=table_source(profile)
 old_pseudo=(HERE/"stdio_policy.pseudo").read_text();nodes=ast.parse(old_pseudo);valid=next(n for n in nodes.body if isinstance(n,ast.FunctionDef)and n.name=="stdio_valid");original_valid=ast.get_source_segment(old_pseudo,valid)
 assert original_valid.count("load(s,8)!=1")==1
 new_valid=original_valid.replace("def stdio_valid(","def registry_stdio_valid(",1).replace("load(s,0)!=REQUEST","load(s,0)!=STDIO_REQUEST",1)
 assert new_valid.replace("def registry_stdio_valid(","def stdio_valid(",1).replace("load(s,0)!=STDIO_REQUEST","load(s,0)!=REQUEST",1)==original_valid
 pseudo=(HERE/"codec_registry.pseudo").read_text()+"\n"+new_valid+"\n\n"+suffix
 constants={"REQUEST":s.WORD("HPCNRQ01"),"RESPONSE":s.WORD("HPCNRS01"),"STDIO_REQUEST":s.WORD("HOBINQ01"),"STDIO_RESPONSE":s.WORD("HOBIOS01"),"FAILURE":s.WORD("HOBIOF01"),"INVALID":0xffffffff,"SHORT":0xfffffffe,"NONE":18446744073709551615,"BACKSLASH":10,"TABLE":1024,"NORM":512,"KEYS":profile["key_count"],"CANONICAL":profile["canonical_offset"],"MAX_KEY":profile["max_key_bytes"],"REQUIRED":required}
 api=s.tools(hepta);raw,names,proof=s.compile_new(api,old,roots,pseudo,constants,"runtime_host_observation_codec_registry")
 before=api[3](old).as_dict();after=api[3](raw).as_dict();inverse={row["destination"]:name for name,row in proof["imports_inverse_ast_exact"].items()};assert len(inverse)==len(before["functions"])==23
 restored=[]
 for f in after["functions"]:
  if f["name"]not in inverse:continue
  f=copy.deepcopy(f);f["name"]=inverse[f["name"]]
  for block in f["blocks"]:
   for op in block["ops"]:
    if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
  restored.append(f)
 restored.sort(key=lambda f:int(f["name"][1:]));doc=dict(before);doc["functions"]=restored;assert doc==before and api[4](doc).encode()==old
 proof.update(schema="hepta.runtime.host-codec-registry.author.v1",aliases=names,author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(pseudo.encode()),registry_profile=s.identity(raw_profile),table_bytes=profile["table_bytes"],table_sha256=profile["table_sha256"],key_count=profile["key_count"],module_count=profile["module_count"],required_workspace=required,whole_predecessor_inverse={**s.identity(old),"functions":23,"exact_complete_bytes":True},new_validation_magic_only_inverse=s.identity(original_valid.encode()),codec_encoder_decoder_effects_and_complete_startup_and_public_host_qualified=False)
 return {"host_observation_codec_registry.hepta":raw,"host_observation_codec_registry_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations","required_workspace")}),flush=True)
if __name__=="__main__":main()
