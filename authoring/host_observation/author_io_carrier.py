#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive owned observation storage/effects while retaining the complete original audit boundary."""
from pathlib import Path
import argparse,hashlib,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
EDITS=[["    mov rcx, 0x31304d4746435248 /* HRCFGM01 */\n    cmp [rdx], rcx\n    jne ja_invoke_bad\n","    mov rcx, 0x3130535249424f48 /* HOBIRS01 */\n    cmp [rdx], rcx\n    je ja_observation_result\n    mov rcx, 0x31304d4746435248 /* HRCFGM01 */\n    cmp [rdx], rcx\n    jne ja_invoke_bad\n"],["ja_result_error:\n","/* A separate complete raw-observation response. Original audit result\n * admission remains intact above. This branch does not interpret file data. */\nja_observation_result:\n    cmp eax, 64\n    jb ja_invoke_bad\n    mov rcx, [rdx + 8]\n    dec rcx\n    cmp rcx, 4\n    ja ja_invoke_bad\n    cmp qword ptr [rdx + 16], 1\n    ja ja_invoke_bad\n    lea rcx, [rax - 64]\n    cmp [rdx + 32], rcx\n    jne ja_invoke_bad\n    cmp qword ptr [rdx + 40], 0\n    jne ja_invoke_bad\n    cmp qword ptr [rdx + 48], 0\n    jne ja_invoke_bad\n    cmp qword ptr [rdx + 56], 0\n    jne ja_invoke_bad\n    cmp qword ptr [r15 + JA_LIVE], 0\n    jne ja_invoke_bad\n    cmp qword ptr [rdx + 16], 0\n    jne ja_observation_error\n    cmp qword ptr [rdx + 24], 0\n    jne ja_invoke_bad\n    jmp ja_result_ready\nja_observation_error:\n    cmp eax, 64\n    jne ja_invoke_bad\n    mov rcx, [rdx + 24]\n    dec rcx\n    cmp rcx, 4094\n    ja ja_invoke_bad\n    jmp ja_result_ready\nja_result_error:\n"],["    cmp rax, 22\n    ja ja_invoke_bad\n","    cmp rax, 23\n    ja ja_invoke_bad\n"],["ja_mkdir:\n","/* The sole new effect writes the exact Linux utsname structure. */\nja_uname:\n    cmp qword ptr [r14 + 32], 390\n    jne ja_invoke_bad\n    JA_ZEROS 40,3\n    mov rdi, [r14 + 24]\n    mov esi, 390\n    call ja_span\n    mov rdi, rax\n    mov eax, 63\n    syscall\n    jmp ja_kernel_return\nja_mkdir:\n"],["    .long ja_namespace - ja_effect_table, ja_errno - ja_effect_table\n","    .long ja_namespace - ja_effect_table, ja_errno - ja_effect_table\n    .long ja_uname - ja_effect_table\n"]]
def outputs(runtime):
 r=runtime.resolve(strict=True)
 pump=(r/"asm/jobs_audit_pump.S").read_bytes();canonical=(r/"asm/jobs_audit_canonical.S").read_bytes()
 assert PIN(pump)=={"bytes":28694,"sha256":"521e18f1f521208699b4e746d868f30b812e6adfa670e305cdcb25e5540e3ffd"}
 text=pump.decode()
 for before,after in EDITS:
  assert text.count(before)==1; text=text.replace(before,after,1)
 restored=text
 for before,after in reversed(EDITS):
  assert restored.count(after)==1;restored=restored.replace(after,before,1)
 assert restored.encode()==pump
 joined=text+"\n"+canonical.decode()
 assert "host_observation_" not in joined
 new=joined.replace("jobs_audit_","host_observation_")
 assert new.replace("host_observation_","jobs_audit_")==joined
 raw=new.encode()
 proof={"schema":"hepta.runtime.host-observation-io.carrier.v1","source":PIN(raw),
  "original_sources":{"asm/jobs_audit_pump.S":PIN(pump),"asm/jobs_audit_canonical.S":PIN(canonical)},
  "exact_edits":EDITS,"whole_original_sources_inverse":True,"symbol_prefix":["jobs_audit_","host_observation_"],
  "new_effect":{"opcode":23,"name":"uname","workspace_output_bytes":390},
  "old_closed_effects_retained":22,"old_audit_result_admission_retained":True,
  "new_response":"HOBIRS01: 64-byte complete raw observation header and payload",
  "no_business_decoding_in_assembly":True,"hardware_network_public_qualified":False,
  "author":PIN(Path(__file__).read_bytes())}
 return {"asm/host_observation_io.S":raw,"native/host_observation_io_carrier_composition.json":(json.dumps(proof,sort_keys=True,indent=2)+"\n").encode()},proof
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
 files,proof=outputs(a.runtime);a.output.mkdir(parents=True,exist_ok=False)
 for n,raw in files.items():dest=a.output/n;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
 print(json.dumps({"source":proof["source"]}),flush=True)
if __name__=="__main__":main()
