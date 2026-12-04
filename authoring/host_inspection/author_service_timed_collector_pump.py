#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add only clock_nanosleep to the complete retained service observation carrier."""
from pathlib import Path
from hashlib import sha256
import argparse,json
def pin(raw):return{'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
EDITS=[
 ['    cmp rax, 39\n    ja ja_invoke_bad\n','    cmp rax, 40\n    ja ja_invoke_bad\n'],
 ['    .long sc_service_child - ja_effect_table\n    .long sc_service_child - ja_effect_table\n','    .long sc_service_child - ja_effect_table\n    .long sc_service_child - ja_effect_table\n    .long pt_clock_nanosleep - ja_effect_table\n']]
RENAMES=[('host_service_retained_','host_service_timed_retained_'),('host_service_collector_','host_service_timed_collector_')]
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime;old=(r/'asm/host_service_collector_pump.S').read_bytes()
 assert pin(old)=={'bytes':72124,'sha256':'15486221c4895d2943b63d71fe87c42ddf159b9f08bd51b0a94346fdfe82ad0f'}
 changed=old.decode()
 for before,after in EDITS:assert changed.count(before)==1;changed=changed.replace(before,after,1)
 inverse=changed
 for before,after in reversed(EDITS):assert inverse.count(after)==1;inverse=inverse.replace(after,before,1)
 assert inverse.encode()==old
 for before,after in RENAMES:assert after not in changed;changed=changed.replace(before,after)
 inverse=changed
 for before,after in reversed(RENAMES):inverse=inverse.replace(after,before)
 for before,after in reversed(EDITS):inverse=inverse.replace(after,before,1)
 assert inverse.encode()==old
 extra=(r/'authoring/host_inspection/python_command_sleep_effect.S').read_bytes()
 raw=changed.encode()+b'\n.section .text\n'+extra+b'\n.section .note.GNU-stack,"",@progbits\n'
 proof={'schema':'hepta.runtime.host-service-timed-carrier.v1','source':pin(raw),'predecessor':pin(old),'whole_predecessor_inverse':True,'edits':EDITS,'symbol_relocations':RENAMES,
  'new_effect':{'number':40,'operation':'clock_nanosleep','clock':'CLOCK_MONOTONIC','flags':'TIMER_ABSTIME','arguments':['timespec offset','16','0','0','0'],'HIA_decides_deadline_and_EINTR_retry':True},
  'constructor':'unchanged HSCFC001 144-byte fixed-entry descriptor','business_policy_in_assembly':False,'public_host_qualified':False,'author':pin(Path(__file__).read_bytes()),'effect_source':pin(extra)}
 a.output.mkdir(parents=True,exist_ok=False);(a.output/'host_service_timed_collector_pump.S').write_bytes(raw);(a.output/'host_service_timed_collector_pump_composition.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 assert(r/'asm/host_service_collector_pump.S').read_bytes()==old
 print(json.dumps({'source':proof['source']}),flush=True)
if __name__=='__main__':main()
