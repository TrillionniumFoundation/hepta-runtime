#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind six fixed observation children without moving their business policy into assembly."""
from pathlib import Path
import argparse,hashlib,json
HERE=Path(__file__).resolve().parent
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
EDITS=[["    cmp rax, 36\n    ja ja_invoke_bad\n","    cmp rax, 37\n    ja ja_invoke_bad\n"],["    mov rcx, 0x3130535243424f48 /* HOBCRS01 */\n","    mov rcx, 0x313053524c424f48 /* HOBLRS01 */\n    cmp [rdx],rcx\n    je ba_result\n    mov rcx, 0x3130535243424f48 /* HOBCRS01 */\n"],["ja_result_ready:\n    mov [r15 + JA_EXTENT], rax\n","ja_result_ready:\n    cmp qword ptr [r15 + BA_PENDING],0\n    jne ja_invoke_bad\n    mov [r15 + JA_EXTENT], rax\n"],["    call ca_cleanup_child\n    mov rbp,rax\n","    call ca_cleanup_child\n    mov rbp,rax\n    call ba_cleanup_children\n    test rbp,rbp\n    cmovz rbp,rax\n"],["    mov r13d, 11\nja_destroy_pair:\n","    mov r13d, 14\nja_destroy_pair:\n"],["    .quad CA_ARGV, CA_ENV\n","    .quad CA_ARGV, CA_ENV\n    .quad BA_REQUEST, BA_RESULT, BA_PURE_WORK\n"],["    .long ca_getuid - ja_effect_table\n","    .long ca_getuid - ja_effect_table\n    .long ba_child_call - ja_effect_table\n"]]
def outputs(runtime):
 r=runtime.resolve(strict=True);old=(r/"asm/host_observation_system_io.S").read_bytes()
 assert PIN(old)=={"bytes":59042,"sha256":"30f73eeb2d1420366984a0b1e4936d90258f9e977e818fe8395e07856d18d1f8"}
 text=old.decode()
 for before,after in EDITS:
  assert text.count(before)==1,(before,text.count(before));text=text.replace(before,after,1)
 inverse=text
 for before,after in reversed(EDITS):
  assert inverse.count(after)==1;inverse=inverse.replace(after,before,1)
 assert inverse.encode()==old
 assert "host_observation_bundle_base_" not in text
 retained=text.replace("host_observation_system_io_","host_observation_bundle_base_")
 assert retained.replace("host_observation_bundle_base_","host_observation_system_io_")==text
 extra=(HERE/"bundle_effects.S").read_text()
 source=(retained+"\n.section .text\n"+extra+"\n.section .note.GNU-stack,\"\",@progbits\n").encode()
 proof={"schema":"hepta.runtime.host-observation-bundle.carrier.v1","source":PIN(source),"predecessor":PIN(old),
  "whole_predecessor_inverse":True,"edits":EDITS,"fixed_roles":{1:"system-io",2:"raw-command",3:"text",4:"fields",5:"number-lexeme",6:"number-value"},
  "effect37":"role,input_offset,input_extent,output_offset,output_capacity; complete required extent in action result",
  "retained_child_result_until_complete_delivery":True,"packed_command_frame":"HOBCRP01 with frame-relative stdout/stderr offsets",
  "production_public_qualified":False,"author":PIN(Path(__file__).read_bytes()),"extra":PIN(extra.encode())}
 return {"asm/host_observation_bundle.S":source,"native/host_observation_bundle_carrier_composition.json":(json.dumps(proof,sort_keys=True,indent=2)+"\n").encode()},proof
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
 files,proof=outputs(a.runtime);a.output.mkdir(parents=True,exist_ok=False)
 for n,raw in files.items():dest=a.output/n;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
 print(json.dumps({"source":proof["source"]}))
if __name__=="__main__":main()
