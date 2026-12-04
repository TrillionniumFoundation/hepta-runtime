#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author byte-domain GNU LC_CTYPE and archive lookup; no libc call is emitted."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def outputs(runtime,hepta):
 r=runtime.resolve(strict=True);p=r/"authoring/public_publication_v1/source_support.py"
 spec=importlib.util.spec_from_file_location("observation_locale_support",p);s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
 old=(r/"native/host_observation_text.hepta").read_bytes()
 assert s.SHA(old)=="310ed788abd5961f5efef0ede4e0f109a9543ba92454dabf92adecc479228878"
 aliases=json.loads((r/"native/host_observation_text_composition.json").read_bytes())["aliases"]
 roots={name:aliases[name] for name in ("load","put","get")}
 pseudo=(HERE/"locale_data.pseudo").read_text()
 raw,names,proof=s.compile_new(s.tools(hepta),old,roots,pseudo,{"REQUEST":s.WORD("HLOCQ001"),"RESPONSE":s.WORD("HLOCR001"),"INVALID":0xffffffff,"SHORT":0xfffffffe},"runtime_host_observation_locale_data")
 proof.update(schema="hepta.runtime.host-observation-locale-data.author.v1",aliases=names,author=s.identity(Path(__file__).read_bytes()),pseudo=s.identity(pseudo.encode()),
  input="64-byte HLOCQ001 + exact locale name + whole LC_CTYPE data or whole archive",actual_startup_policy_qualified=False,complete_hardware_network_public_qualified=False)
 return {"host_observation_locale_data.hepta":raw,"host_observation_locale_data_composition.json":s.ENCODE(proof)},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in ("runtime","hepta","output"):p.add_argument("--"+key,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime,a.hepta);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({key:proof[key] for key in ("source","functions","blocks","operations")}))
if __name__=="__main__":main()
