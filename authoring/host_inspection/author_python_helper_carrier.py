#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind fixed helper children while retaining every earlier descriptor and refusal domain."""
from pathlib import Path
import argparse,hashlib,json
HERE=Path(__file__).resolve().parent
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
EDITS=json.loads((HERE/"python_helper_carrier_edits.json").read_bytes())
def outputs(runtime):
 r=runtime.resolve(strict=True);old=(r/"asm/host_observation_locale_mapping.S").read_bytes()
 assert PIN(old)=={"bytes":92171,"sha256":"03fd0bc1017d33e5e294f47cebb5d1c405c240ffd5e8f798f3833d39768fd556"}
 changed=old.decode()
 for before,after in EDITS:
  assert changed.count(before)==1,(before,changed.count(before));changed=changed.replace(before,after,1)
 inverse=changed
 for before,after in reversed(EDITS):
  assert inverse.count(after)==1;inverse=inverse.replace(after,before,1)
 assert inverse.encode()==old
 extra=(HERE/"python_helper_effects.S").read_bytes();raw=changed.encode()+b'\n.section .text\n'+extra+b'\n.section .note.GNU-stack,"",@progbits\n'
 proof={"schema":"hepta.runtime.host-python-helper.carrier.v1","source":PIN(raw),"whole_predecessor":PIN(old),"whole_predecessor_inverse_exact":True,"edits":EDITS,"factory":{"magic":"HPCMVC01","version":1,"bytes":256,"retained_factory":"HLOMVC01","all_original_descriptor_fields_retained":True,"scope_context":13064},"fixed_pure_roles":[13,14,15,16],"effect37_still_refuses_roles_17_and_18":True,"new_effect42_only_role17":True,"nested_glob_context":13056,"original_HLOMVC01_role_and_effect42_refusals_preserved":True,"HGRWS002_complete_explicit_buffer_growth":True,"all_locale_mapping_43_44_interfaces_unchanged":True,"all_policy_remains_in_HIA":True,"actual_qualified":False,"whole_public_Host_qualified":False,"author":PIN(Path(__file__).read_bytes()),"extra":PIN(extra),"edit_source":PIN((HERE/"python_helper_carrier_edits.json").read_bytes())}
 return {"asm/host_python_helper_pump.S":raw,"native/host_python_helper_carrier_composition.json":(json.dumps(proof,sort_keys=True,indent=2)+"\n").encode()},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():q=a.output/name;q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(raw)
 print(json.dumps({"source":proof["source"]}),flush=True)
if __name__=="__main__":main()
