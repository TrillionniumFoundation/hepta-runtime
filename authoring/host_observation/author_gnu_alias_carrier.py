#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the explicit GNU locale-alias FILE scope from the whole frozen GNU mapping carrier."""
from pathlib import Path
import argparse,hashlib,json
SHA=lambda x:hashlib.sha256(x).hexdigest()
def identity(x):return dict(bytes=len(x),sha256=SHA(x))
ORIGINAL=dict(bytes=100539,sha256="b5b9c441048b42bb095e35894e45e5d1476332c68ed201b5829109767d742f34")
EXTENSION=r"""
.section .text
.equ GA_SCOPE,13248
/* Exact TCGETS2 raw observation of a context-owned descriptor. All FILE
 * classification, errno preservation and read/cache policy remains in HIA. */
ga_isatty_effect:
    mov rax,0x31304356414c4748 /* HGLAVC01 */
    cmp [r15 + GA_SCOPE],rax
    jne ja_invoke_bad
    mov ecx,2150388778
    cmp qword ptr [r14 + 32],rcx
    jne ja_invoke_bad
    cmp qword ptr [r14 + 48],44
    jne ja_invoke_bad
    JA_ZEROS 56,1
    mov rdi,[r14 + 24]
    call ja_handle
    mov r12,rax
    mov rdi,[r14 + 40]
    mov esi,44
    call ja_span
    mov rdx,rax
    mov rdi,r12
    mov rsi,[r14 + 32]
    mov eax,16
    syscall
    jmp ja_kernel_return

.global host_observation_gnu_alias_create
host_observation_gnu_alias_create:
    JA_SAVE
    sub rsp,256
    test rdi,rdi
    jz ga_create_invalid
    cmp rsi,256
    jne ga_create_invalid
    mov rax,0x31304356414c4748 /* HGLAVC01 */
    cmp [rdi],rax
    jne ga_create_invalid
    mov rsi,rdi
    mov rdi,rsp
    mov ecx,32
    cld
    rep movsq
    mov rax,0x313043564d4c4748 /* whole prior HGLMVC01 */
    mov [rsp],rax
    mov rdi,rsp
    mov esi,256
    call host_observation_gnu_locale_mapping_create
    test rax,rax
    js ga_create_done
    mov r15,rax
    mov rdx,0x31304356414c4748
    mov [r15 + GA_SCOPE],rdx
    jmp ga_create_done
ga_create_invalid:
    mov rax,-22
ga_create_done:
    add rsp,256
    JA_RETURN
.global host_observation_gnu_alias_invoke
host_observation_gnu_alias_invoke:
    jmp host_observation_gnu_locale_mapping_invoke
.global host_observation_gnu_alias_output
host_observation_gnu_alias_output:
    jmp host_observation_gnu_locale_mapping_output
.global host_observation_gnu_alias_release
host_observation_gnu_alias_release:
    jmp host_observation_gnu_locale_mapping_release
.global host_observation_gnu_alias_destroy
host_observation_gnu_alias_destroy:
    jmp host_observation_gnu_locale_mapping_destroy

.section .note.GNU-stack,"",@progbits
"""
def outputs(runtime):
 r=runtime.resolve(strict=True);raw=(r/"asm/host_observation_gnu_locale_mapping.S").read_bytes();assert identity(raw)==ORIGINAL
 old=raw.decode();pairs=[
  ("    cmp rax, 44\n    ja ja_invoke_bad\n","    cmp rax, 46\n    ja ja_invoke_bad\n"),
  ("    .long lm_reader_effect - ja_effect_table\nja_dot:\n","    .long lm_reader_effect - ja_effect_table\n    .long ja_invoke_bad - ja_effect_table /* effect45 belongs to another explicit scope */\n    .long ga_isatty_effect - ja_effect_table\nja_dot:\n")]
 current=old
 for before,after in pairs:
  assert current.count(before)==1;current=current.replace(before,after)
 current+=EXTENSION
 inverse=current[:-len(EXTENSION)]
 for before,after in reversed(pairs):
  assert inverse.count(after)==1;inverse=inverse.replace(after,before)
 assert inverse.encode()==raw
 result=current.encode();proof=dict(schema="hepta.runtime.gnu-alias.carrier.v1",prior_path="asm/host_observation_gnu_locale_mapping.S",prior=ORIGINAL,source=identity(result),author=identity(Path(__file__).read_bytes()),whole_original_source_inverse=True,changes=[dict(before=identity(a.encode()),after=identity(b.encode()),old=a,new=b)for a,b in pairs],appendix=identity(EXTENSION.encode()),scope="HGLAVC01/version1/exact256",scope_offset=13248,context_bytes=16384,new_effect=dict(opcode=46,arguments=["owned descriptor token","TCGETS2 0x802c542a","workspace offset",44,0],syscall="ioctl"),all_policy_in_HIA=True,old_effect45_rejected=True)
 return {"host_observation_gnu_alias.S":result,"host_observation_gnu_alias_composition.json":(json.dumps(proof,sort_keys=True,indent=2)+"\n").encode()},proof
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();files,proof=outputs(a.runtime);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps(proof["source"]),flush=True)
if __name__=="__main__":main()
