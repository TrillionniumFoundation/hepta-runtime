#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author retained locale entry plus CPython 3.14 GIL-build core environment options."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def literal_source(literals):
 rows=list(literals.items());lengths=["def option_length(which:u64) -> u64:"];equal=["def option_equal(s:readbuf,at:u64,n:u64,which:u64) -> bool:"];write=["def option_write(o:mutbuf,at:u64,which:u64) -> u64:"]
 for index,(name,text) in enumerate(rows,1):
  raw=text.encode();lengths+=["    if which=="+str(index)+":","        return "+str(len(raw))]
  if not name.startswith("ERR_"):
   tests=[]
   for at in range(0,len(raw)//8*8,8):tests.append("load(s,at+"+str(at)+")=="+str(int.from_bytes(raw[at:at+8],"little")))
   for at in range(len(raw)//8*8,len(raw)):tests.append("byte(s,at+"+str(at)+")=="+str(raw[at]))
   equal+=["    if which=="+str(index)+":","        return n=="+str(len(raw))+" and "+" and ".join(tests)]
  if name.startswith("ERR_"):
   write+=["    if which=="+str(index)+":"]
   for at in range(0,len(raw)//8*8,8):write.append("        put(o,at+"+str(at)+","+str(int.from_bytes(raw[at:at+8],"little"))+")")
   for at in range(len(raw)//8*8,len(raw)):write.append("        store(o,at+"+str(at)+","+str(raw[at])+")")
   write.append("        return at+"+str(len(raw)))
 lengths.append("    return 0");equal.append("    return False");write.append("    return at")
 return "\n\n".join("\n".join(x)for x in(lengths,equal,write))+"\n",{name:i for i,(name,_)in enumerate(rows,1)}
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);p=r/"authoring/public_publication_v1/source_support.py";spec=importlib.util.spec_from_file_location("startup_options_source_support",p);s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
 old=(r/"native/host_observation_startup_policy.hepta").read_bytes();assert s.identity(old)=={"bytes":131738,"sha256":"b498bbec8c82da649ca662d8d20ce506a44e86dd3ae0954dddfc97be94b36a73"}
 aliases=json.loads((r/"native/host_observation_startup_policy_composition.json").read_bytes())["aliases"];roots={name:aliases[name]for name in("load","put","get")};roots["prior_entry"]=aliases["entry"]
 literals=json.loads((HERE/"startup_options_literals.json").read_bytes());suffix,constants=literal_source(literals);pseudo=(HERE/"startup_options.pseudo").read_text()+suffix
 assert [constants[x]for x in("ERR_HASH","ERR_GIL_DISABLED","ERR_GIL","ERR_IMPORT","ERR_TRACE","ERR_INTMAX","ERR_CPU","ERR_THREAD","ERR_CONTEXT","ERR_FROZEN")]==list(range(1,11))
 assert [constants[x]for x in("KEY_IMPORT","KEY_TRACE","KEY_INTMAX","KEY_CPU","KEY_THREAD","KEY_CONTEXT")]==list(range(constants["KEY_IMPORT"],constants["KEY_IMPORT"]+6))
 constants.update(REQUEST=s.WORD("HOBSOQ01"),OLD_REQUEST=s.WORD("HOBSPR01"),RESPONSE=s.WORD("HOBSOR01"),INVALID=0xffffffff,SHORT=0xfffffffe,NONE=18446744073709551615)
 api=s.tools(hepta);raw,names,proof=s.compile_new(api,old,roots,pseudo,constants,"runtime_host_observation_startup_options")
 old_document=api[3](old).as_dict();assert len(proof["imports_inverse_ast_exact"])==len(old_document["functions"])
 proof.update(schema="hepta.runtime.host-observation-startup-options.author.v1",aliases=names,author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(pseudo.encode()),literals=s.identity((HERE/"startup_options_literals.json").read_bytes()),whole_locale_predecessor_functions_preserved=True,old_request_domain="HOBSPR01",new_request_domain="HOBSOQ01/64 environment vector; GIL-enabled CPython 3.14 option profile",native_filesystem_locale_resolution_and_complete_startup_qualified=False)
 return {"host_observation_startup_options.hepta":raw,"host_observation_startup_options_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({k:proof[k]for k in("source","functions","blocks","operations")}),flush=True)
if __name__=="__main__":main()
