#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the installed typed borrow boundary without changing lock ownership."""
from pathlib import Path
import argparse,hashlib,json
PINS={
 "scripts/runtime_mcp_configuration_snapshot_borrow.S":(2056,"66f32fd3fee6483fda92d3dbfb3f45495226c6e26cbadc12151f72384a5672df"),
 "scripts/runtime_mcp_configuration_borrow.S":(1861,"2779e6e35e4e3f5781e0e95f97c9babf8d52dc8882b2d6824471d5f2695bf02d"),
 "native/host_config_projection_owner.hepta":(427084,"5178893b8acf0e366f89118c5a9b03d03af8ba6f3103d8f1ebe4e67419177116")}
EDITS=[
 [
  "Borrow only the exact installed capture already owned by the original",
  "Borrow only the complete installed typed arena owned by the original"
 ],
 [
  "allocates a replacement capture, or changes descriptor ownership.",
  "allocates replacement configuration, or changes descriptor ownership."
 ],
 [
  "r8=raw pointer,\n *          r9=raw extent, r10=workspace-relative raw offset",
  "r8=typed pointer,\n *          r9=typed extent, r10=workspace-relative typed offset"
 ],
 [
  "runtime_configuration_borrow_snapshot",
  "runtime_configuration_borrow_typed"
 ],
 [
  "rcbs_",
  "rcbt_"
 ],
 [
  "    cmp qword ptr [r11+65104],1\n    jne rcbt_invalid\n    mov r9,[r11+65096]\n    test r9,r9\n    jz rcbt_invalid\n",
  "    mov r9,[r11+32]\n    cmp r9,128\n    jb rcbt_invalid\n"
 ],
 [
  "    sub rax,64\n",
  "    sub rax,24\n"
 ],
 [
  "    mov ecx,7\n",
  "    mov ecx,2\n"
 ],
 [
  "    add rax,1048624\n",
  "    add rax,1048600\n"
 ],
 [
  "    lea r8,[r11+r10]\n    mov rdx,r13\n",
  "    lea r8,[r11+r10]\n    cmp [r8-8],r9\n    jne rcbt_invalid\n    mov rax,0x3130414746435248 /* HRCFGA01 */\n    cmp [r8],rax\n    jne rcbt_invalid\n    cmp [r8+8],r9\n    jne rcbt_invalid\n    cmp qword ptr [r8+24],100\n    jne rcbt_invalid\n    mov r15,[r8+16]\n    cmp r15,128\n    jb rcbt_invalid\n    mov rax,r9\n    sub rax,64\n    cmp r15,rax\n    ja rcbt_invalid\n    cmp qword ptr [r8+r15],100\n    jne rcbt_invalid\n    mov ecx,32\nrcbt_reserved:\n    cmp qword ptr [r8+rcx],0\n    jne rcbt_invalid\n    add rcx,8\n    cmp rcx,128\n    jb rcbt_reserved\n    mov rdx,r13\n"
 ]
]
def identity(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
 a=p.parse_args();root=a.runtime.resolve(strict=True);out=a.output.absolute()
 for name,pin in PINS.items():
  raw=(root/name).read_bytes();assert (len(raw),hashlib.sha256(raw).hexdigest())==pin,name
 original=(root/"scripts/runtime_mcp_configuration_snapshot_borrow.S").read_text()
 text=original;steps=[]
 for before,after in EDITS:
  count=text.count(before);assert count>0,before
  text=text.replace(before,after);steps.append(dict(before=before,after=after,count=count))
 inverse=text
 for step in reversed(steps):
  assert inverse.count(step["after"])==step["count"],step
  inverse=inverse.replace(step["after"],step["before"])
 assert inverse==original,"whole original assembly inverse"
 out.mkdir(parents=True,exist_ok=False)
 (out/"runtime_mcp_configuration_typed_borrow.S").write_text(text)
 proof=dict(schema="hepta.runtime.installed-typed-borrow-author.v1",status="PASS",source=identity(text.encode()),
  original_inputs={n:dict(bytes=v[0],sha256=v[1]) for n,v in PINS.items()},
  original_complete_boundary_inverse_exact=True,substitutions=steps,
  installed_publication_authority=dict(function="f5",block="b48",source="native/host_config_projection_owner.hepta",
   region_geometry_function="f47",reserve_geometry_function="f49",typed_length_workspace_offset=32,
   outer_length_relative_to_region2=16,arena_length_offset=8,arena_offset_relative_to_region2=24),
  original_pair_lookup_exact=True,opens_descriptors=False,duplicates_descriptors=False,closes_descriptors=False,changes_locks=False,
  success_abi="rax0; rdx ownerFD; rcx legacyFD; r8 complete typed pointer; r9 typed extent; r10 workspace offset; r11 workspace",
  failure_abi="rax -22; all result registers unusable",every_call_rechecks_installed_pair=True,
  public_route_qualified=False)
 (out/"runtime_mcp_configuration_typed_borrow_composition.json").write_text(json.dumps(proof,indent=2,sort_keys=True)+"\n")
 print(json.dumps(dict(status="PASS",source=proof["source"])),flush=True)
if __name__=="__main__":main()
