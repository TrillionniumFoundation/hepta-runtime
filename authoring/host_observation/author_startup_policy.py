#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author CPython-compatible locale selection policy over explicit, resolved native locale observations."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def literal_source(literals):
 rows=list(literals.items());lengths=['def literal_length(which:u64) -> u64:'];equal=['def literal_equal(s:readbuf,at:u64,n:u64,which:u64) -> bool:'];write=['def literal_write(o:mutbuf,at:u64,which:u64) -> u64:']
 for index,(name,text) in enumerate(rows,1):
  raw=text.encode();lengths += ['    if which=='+str(index)+':','        return '+str(len(raw))]
  tests=[]
  for at in range(0,len(raw)//8*8,8):tests.append('load(s,at+'+str(at)+')=='+str(int.from_bytes(raw[at:at+8],'little')))
  for at in range(len(raw)//8*8,len(raw)):tests.append('byte(s,at+'+str(at)+')=='+str(raw[at]))
  if name not in ('COERCE_PREFIX','COERCE_SUFFIX','LEGACY_WARNING','INVALID_UTF8'):
   equal += ['    if which=='+str(index)+':','        return n=='+str(len(raw))+' and '+' and '.join(tests)]
  write += ['    if which=='+str(index)+':']
  for at in range(0,len(raw)//8*8,8):write.append('        put(o,at+'+str(at)+','+str(int.from_bytes(raw[at:at+8],'little'))+')')
  for at in range(len(raw)//8*8,len(raw)):write.append('        store(o,at+'+str(at)+','+str(raw[at])+')')
  write.append('        return at+'+str(len(raw)))
 lengths.append('    return 0');equal.append('    return False');write.append('    return at')
 return '\n\n'.join('\n'.join(x) for x in (lengths,equal,write))+'\n',{name:index for index,(name,_) in enumerate(rows,1)}
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);p=r/"authoring/public_publication_v1/source_support.py"
 spec=importlib.util.spec_from_file_location("observation_startup_policy_support",p);s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
 old=(r/"native/host_observation_text.hepta").read_bytes()
 assert s.SHA(old)=="310ed788abd5961f5efef0ede4e0f109a9543ba92454dabf92adecc479228878"
 aliases=json.loads((r/"native/host_observation_text_composition.json").read_bytes())["aliases"];roots={name:aliases[name] for name in ("load","put","get")}
 literals=json.loads((HERE/"startup_literals.json").read_bytes())
 suffix,constants=literal_source(literals);pseudo=(HERE/"startup_policy.pseudo").read_text()+suffix
 constants.update(REQUEST=s.WORD("HOBSPR01"),RESPONSE=s.WORD("HOBSPS01"),INVALID=0xffffffff,SHORT=0xfffffffe)
 raw,names,proof=s.compile_new(s.tools(hepta),old,roots,pseudo,constants,"runtime_host_observation_startup_policy")
 proof.update(schema="hepta.runtime.host-observation-startup-policy.author.v1",aliases=names,author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(pseudo.encode()),literal_source=s.identity((HERE/"startup_literals.json").read_bytes()),
  actual_locale_data_lookup_required=True,raw_other_codeset_preserved=True,complete_startup_integration_qualified=False,complete_hardware_network_public_qualified=False)
 return {"host_observation_startup_policy.hepta":raw,"host_observation_startup_policy_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in ("runtime","hepta","output"):p.add_argument("--"+key,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({key:proof[key] for key in ("source","functions","blocks","operations")}))
if __name__=="__main__":main()
