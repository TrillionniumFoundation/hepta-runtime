#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author exact cpuinfo, meminfo and power-supply field selection and Python JSON quoting."""
from pathlib import Path
import argparse,ast,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
MEMORY=["MemAvailable","MemTotal","SwapFree","SwapTotal"]
SUPPLY=["POWER_SUPPLY_CAPACITY","POWER_SUPPLY_NAME","POWER_SUPPLY_ONLINE","POWER_SUPPLY_POWER_NOW","POWER_SUPPLY_STATUS","POWER_SUPPLY_TYPE"]
def generated():
 lines=["def field_index(s:readbuf,at:u64,end:u64,mode:u64) -> u64:"]
 for mode,values in ((2,MEMORY),(3,SUPPLY)):
  lines.append("    if mode=="+str(mode)+":")
  for index,name in enumerate(values):
   data=name.encode();full=len(data)//8*8
   checks=["load(s,at+"+str(i)+")=="+str(int.from_bytes(data[i:i+8],"little")) for i in range(0,full,8)]
   checks += ["byte(s,at+"+str(i)+")=="+str(data[i]) for i in range(full,len(data))]
   cond=" and ".join(checks)
   lines+=["        if end-at=="+str(len(name))+":","            if "+cond+":","                return "+str(index)]
 lines+=["    return 6","","def field_name(o:mutbuf,at:u64,mode:u64,which:u64,write:u64) -> u64:"]
 for mode,values in ((2,MEMORY),(3,SUPPLY)):
  lines.append("    if mode=="+str(mode)+":")
  for index,name in enumerate(values):
   raw=('"'+name+'"').encode()
   lines+=["        if which=="+str(index)+":","            if write!=0:"]
   for i,c in enumerate(raw):lines.append("                store(o,at+"+str(i)+","+str(c)+")")
   lines.append("            return at+"+str(len(raw)))
 lines+=["    return at"]
 return "\n".join(lines)+"\n"
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True)
 spec=importlib.util.spec_from_file_location("host_observation_fields_support",r/"authoring/public_publication_v1/source_support.py")
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 original=(r/"src/mcp/runtime/inspect.rs").read_bytes()
 assert support.SHA(original)=="be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2"
 mark=b'const HARDWARE_CODE: &str = r#"';start=original.index(mark)+len(mark);end=original.index(b'"#;',start);tree=ast.parse(original[start:end])
 tuples=[sorted(ast.literal_eval(n)) for n in ast.walk(tree) if isinstance(n,ast.Tuple) and all(isinstance(x,ast.Constant) and isinstance(x.value,str) for x in n.elts)]
 assert MEMORY in tuples and SUPPLY in tuples
 source=(r/"native/host_observation_text.hepta").read_bytes()
 assert support.SHA(source)=="310ed788abd5961f5efef0ede4e0f109a9543ba92454dabf92adecc479228878"
 meta=json.loads((r/"native/host_observation_text_composition.json").read_bytes())
 roots={n:meta["aliases"][n] for n in ("load","get","put","decode","whitespace")}
 pseudo=(HERE/"fields.pseudo").read_text()+"\n"+generated()
 raw,names,proof=support.compile_new(support.tools(hepta),source,roots,pseudo,
  {"REQUEST":support.WORD("HOBFRQ01"),"RESPONSE":support.WORD("HOBFRS01"),"INVALID":0xffffffff,"SHORT":0xfffffffe,"FAULT":0xfffffffc},"runtime_host_observation_fields")
 proof.update(schema="hepta.runtime.host-observation-fields.author.v1",aliases=names,
  complete_original_inspection=support.identity(original),memory_fields=MEMORY,power_supply_fields=SUPPLY,
  original_fields_ast_verified=True,json_ensure_ascii=True,hardware_network_public_qualified=False,
  author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
 return {"host_observation_fields.hepta":raw,"host_observation_fields_composition.json":support.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for n,raw in files.items():(a.output/n).write_bytes(raw)
 print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")},sort_keys=True))
if __name__=="__main__":main()
