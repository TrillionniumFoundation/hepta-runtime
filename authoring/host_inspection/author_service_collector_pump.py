#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain the entire fixed observation carrier and add service result children."""
from pathlib import Path
from hashlib import sha256
import argparse,json
def pin(raw):return{'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
EDITS=[
 ['    cmp rax, 37\n    ja ja_invoke_bad\n','    cmp rax, 39\n    ja ja_invoke_bad\n'],
 ['    .long ba_child_call - ja_effect_table\n','    .long ba_child_call - ja_effect_table\n    .long sc_service_child - ja_effect_table\n    .long sc_service_child - ja_effect_table\n']]
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--runtime',type=Path,required=True);p.add_argument('--bundle-runtime',type=Path);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 r=a.runtime;root=a.bundle_runtime or r;old=(root/'asm/host_observation_bundle.S').read_bytes()
 assert pin(old)=={'bytes':68787,'sha256':'06194ca562280aceb8187f75d827ae637d0caba58af6ddb3fc911273fe5adfa8'}
 changed=old.decode()
 for before,after in EDITS:assert changed.count(before)==1;changed=changed.replace(before,after)
 restored=changed
 for before,after in reversed(EDITS):assert restored.count(after)==1;restored=restored.replace(after,before)
 assert restored.encode()==old and 'host_service_retained_'not in changed
 relocated=changed.replace('host_observation_bundle_','host_service_retained_')
 assert relocated.replace('host_service_retained_','host_observation_bundle_')==changed
 extra=(r/'authoring/host_inspection/service_collector_effects.S').read_bytes()
 raw=relocated.encode()+b'\n.section .text\n'+extra+b'\n.section .note.GNU-stack,"",@progbits\n'
 proof={'schema':'hepta.runtime.host-service-collector.carrier.v1','source':pin(raw),'retained_bundle':pin(old),'edits':EDITS,'whole_predecessor_inverse':True,'symbol_relocation':['host_observation_bundle_','host_service_retained_'],'fixed_new_children':{'38':'Linux service result','39':'launchd service result'},'effect_38_39_arguments':['zero','request_offset','request_extent','reply_offset','reply_capacity'],'pure_workspace_requirement':'complete request extent plus 2048','constructor':'HSCFC001 144 bytes, retained 128-byte configuration and two fixed service result entries','production_public_and_whole_locale_qualified':False,'author':pin(Path(__file__).read_bytes()),'new_effects':pin(extra)}
 a.output.mkdir(parents=True,exist_ok=False)
 (a.output/'host_service_collector_pump.S').write_bytes(raw);(a.output/'host_service_collector_pump_composition.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 assert(root/'asm/host_observation_bundle.S').read_bytes()==old
 print(json.dumps({'source':proof['source']}),flush=True)
if __name__=='__main__':main()
