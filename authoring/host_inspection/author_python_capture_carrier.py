#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add child-only raw FD primitives and the fixed Python-capture response ABI."""
from pathlib import Path
import argparse,hashlib,json
HERE=Path(__file__).resolve().parent
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
EDITS=[
("    cmp rax, 40\n    ja ja_invoke_bad\n","    cmp rax, 41\n    ja ja_invoke_bad\n"),
("    .long pt_clock_nanosleep - ja_effect_table\n","    .long pt_clock_nanosleep - ja_effect_table\n    .long pc_fd_effect - ja_effect_table\n"),
("    mov rcx, 0x3130535243424f48 /* HOBCRS01 */\n    cmp [rdx], rcx\n    je ca_command_result\n","    mov rcx, 0x3130535243504f48 /* HOPCRS01 */\n    cmp [rdx], rcx\n    je pc_command_result\n    mov rcx, 0x3130535243424f48 /* HOBCRS01 */\n    cmp [rdx], rcx\n    je ca_command_result\n"),
("    mov rcx,0x3130535243424f48 /* HOBCRS01 */\n    cmp [rdx],rcx\n    jne ja_invoke_bad\n    mov rax,[rdx + 48]\n","    mov rcx,0x3130535243424f48 /* HOBCRS01 */\n    cmp [rdx],rcx\n    je pc_bundle_command_extent\n    mov rcx,0x3130535243504f48 /* HOPCRS01 */\n    cmp [rdx],rcx\n    jne ja_invoke_bad\npc_bundle_command_extent:\n    mov rax,[rdx + 48]\n"),
("    mov rax,0x3130505243424f48 /* HOBCRP01: packed raw buffers */\n    mov [rdx],rax\n","    mov rax,0x3130505243424f48 /* HOBCRP01: packed raw buffers */\n    mov rcx,0x3130535243504f48 /* HOPCRS01 */\n    cmp [r13],rcx\n    jne pc_bundle_command_packed\n    mov rax,0x3130505243504f48 /* HOPCRP01 */\npc_bundle_command_packed:\n    mov [rdx],rax\n")]
def outputs(runtime):
 r=runtime.resolve(strict=True);old=(r/"asm/host_observation_locale_service.S").read_bytes()
 assert PIN(old)=={"bytes":78917,"sha256":"f3b778d7c70e3ff04b5bdb6761f33ef3cea2982fa082dcd711bfce4f594ea750"}
 changed=old.decode()
 for before,after in EDITS:assert changed.count(before)==1,(before,changed.count(before));changed=changed.replace(before,after,1)
 inverse=changed
 for before,after in reversed(EDITS):assert inverse.count(after)==1;inverse=inverse.replace(after,before,1)
 assert inverse.encode()==old
 extra=(HERE/"python_capture_effects.S").read_bytes();raw=changed.encode()+b'\n.section .text\n'+extra+b'\n.section .note.GNU-stack,"",@progbits\n'
 meta={"schema":"hepta.runtime.host-python-capture.carrier.v1","source":PIN(raw),"retained_complete_carrier":PIN(old),"whole_predecessor_inverse_exact":True,"edits":EDITS,"child_raw_effect":41,"old_descriptor_domains_and_all_old_result_admission_unchanged":True,"raw_FD_effect_requires_actual_child_and_HOPCRQ01":True,"request":"HOPCRQ01/128","response":"HOPCRS01/128","packed_response":"HOPCRP01/128","all_close_retry_error_time_and_format_policy_in_HIA":True,"actual_qualified":False,"author":PIN(Path(__file__).read_bytes()),"extra":PIN(extra)}
 return {"asm/host_python_capture_pump.S":raw,"native/host_python_capture_carrier_composition.json":(json.dumps(meta,sort_keys=True,indent=2)+"\n").encode()},meta
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,meta=outputs(a.runtime);a.output.mkdir(parents=True,exist_ok=False)
 for name,data in files.items():
  to=a.output/name;to.parent.mkdir(parents=True,exist_ok=True);to.write_bytes(data)
 print(json.dumps({"source":meta["source"]}),flush=True)
if __name__=="__main__":main()
