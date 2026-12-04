#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add fixed locale children while preserving the complete original observation carrier."""
from pathlib import Path
import argparse,hashlib,json
HERE=Path(__file__).resolve().parent
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
EDITS=[["    dec rax\n    cmp rax,5\n    ja ja_invoke_bad\n    mov rdi,[r14 + 32]\n","    dec rax\n    cmp rax,5\n    jbe la_role_admitted\n    cmp rax,11\n    ja ja_invoke_bad\n    mov rcx,0x323054534c424f48 /* HOBLST02 */\n    cmp [r15 + LA_MAGIC],rcx\n    jne ja_invoke_bad\nla_role_admitted:\n    mov rdi,[r14 + 32]\n"],["ba_pure_begin:\n    sub rax,3\n    mov rax,[r15 + BA_TEXT + rax * 8]\n","ba_pure_begin:\n    cmp rax,6\n    ja la_pure_selected\n    sub rax,3\n    mov rax,[r15 + BA_TEXT + rax * 8]\n    jmp la_pure_address\nla_pure_selected:\n    sub rax,7\n    mov rax,[r15 + LA_ENTRIES + rax * 8]\nla_pure_address:\n"],["    cmp eax,0xfffffffe\n    je ba_pure_grow\n    cmp eax,0xffff0000\n","    cmp eax,0xfffffffe\n    je la_pure_short\n    cmp qword ptr [r15 + BA_PENDING],7\n    jb la_pure_raw\n    cmp eax,0xffffffef\n    je la_pure_grow_work\n    cmp eax,0xffffffee\n    je la_pure_grow_output\nla_pure_raw:\n    cmp eax,0xffff0000\n"]]
def outputs(runtime):
 r=runtime.resolve(strict=True);old=(r/"asm/host_observation_bundle.S").read_bytes()
 assert PIN(old)=={"bytes":68787,"sha256":"06194ca562280aceb8187f75d827ae637d0caba58af6ddb3fc911273fe5adfa8"}
 text=old.decode()
 for before,after in EDITS:
  assert text.count(before)==1,(before,text.count(before));text=text.replace(before,after,1)
 inverse=text
 for before,after in reversed(EDITS):
  assert inverse.count(after)==1;inverse=inverse.replace(after,before,1)
 assert inverse.encode()==old
 extra=(HERE/"locale_bundle_effects.S").read_text()
 source=(text+"\n.section .text\n"+extra+"\n.section .note.GNU-stack,\"\",@progbits\n").encode()
 proof={"schema":"hepta.runtime.host-observation-locale-bundle.carrier.v1","source":PIN(source),"predecessor":PIN(old),
  "whole_predecessor_inverse":True,"edits":EDITS,"fixed_new_roles":{7:"locale-data",8:"locale-paths",9:"locale-alias",10:"locale-charset",11:"startup-policy",12:"codec"},
  "legacy_descriptor_and_six_roles_retained":True,"new_descriptor":"HOBLCF02/192; first128 same fields with explicit version2; six pointers128..168; zero176/184",
  "new_context_fields":{"magic":12792,"entries":[12800,12808,12816,12824,12832,12840]},
  "reserved_service_fields_untouched":[12440,12448],"effect37_retained_result_protocol_unchanged":True,
  "explicit_pure_growth_work208_output216":True,"production_public_qualified":False,"author":PIN(Path(__file__).read_bytes()),"extra":PIN(extra.encode())}
 return {"asm/host_observation_locale_bundle.S":source,"native/host_observation_locale_bundle_carrier_composition.json":(json.dumps(proof,sort_keys=True,indent=2)+"\n").encode()},proof
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
 files,proof=outputs(a.runtime);a.output.mkdir(parents=True,exist_ok=False)
 for n,raw in files.items():dest=a.output/n;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
 print(json.dumps({"source":proof["source"]}))
if __name__=="__main__":main()
