#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add a distinct GNU mapped-page profile while preserving the complete helper."""
from pathlib import Path
import argparse,hashlib,json
HERE=Path(__file__).resolve().parent
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
BEFORE="""    mov rdi,[r12 + 16]
    mov rsi,[r12 + 24]
    mov rdx,r13
    mov rcx,[r14 + 56]
"""
AFTER="""    mov rdi,[r12 + 16]
    mov rsi,[r12 + 24]
    mov rax,0x313043564d4c4748 /* explicit HGLMVC01 page extent */
    cmp [r15 + GL_SCOPE],rax
    jne gl_reader_extent_done
    add rsi,4095
    jc ja_invoke_bad
    and rsi,-4096
gl_reader_extent_done:
    mov rdx,r13
    mov rcx,[r14 + 56]
"""
def outputs(runtime):
 r=runtime.resolve(strict=True);old=(r/"asm/host_python_helper_pump.S").read_bytes()
 assert pin(old)==dict(bytes=98753,sha256="d58fa57b005e66eb93afc811cea3da033294c59d75c6f243967231671c436e8f")
 text=old.decode();assert text.count(BEFORE)==1;text=text.replace(BEFORE,AFTER,1)
 assert text.count(AFTER)==1 and text.replace(AFTER,BEFORE,1).encode()==old
 extra=(HERE/"gnu_locale_mapping_effects.S").read_bytes()
 raw=text.encode()+b'\n.section .text\n'+extra+b'\n.section .note.GNU-stack,"",@progbits\n'
 proof=dict(schema="hepta.runtime.gnu-locale-mapped-page.carrier.v1",source=pin(raw),retained_whole_helper=pin(old),whole_predecessor_inverse_exact=True,edit=[BEFORE,AFTER],extra=pin(extra),author=pin(Path(__file__).read_bytes()),factory=dict(magic="HGLMVC01",version=1,bytes=256,retained_factory="HPCMVC01",scope_context=13240),original_factory_domains_unchanged=True,page_bytes=4096,mmap_kernel_length_and_owned_logical_extent_unchanged=True,reader_available_extent_only_for_new_scope="ceil(logical_extent/4096)*4096",control_logical_extent_unchanged=True,original_munmap_policy_unchanged=True,new_effects=[],all_policy_in_HIA=True,full_findlocale_and_codec_qualified=False)
 return {"asm/host_observation_gnu_locale_mapping.S":raw,"native/host_observation_gnu_locale_mapping_composition.json":(json.dumps(proof,sort_keys=True,indent=2)+"\n").encode()},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","output"):p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():path=a.output/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
 print(json.dumps({"source":proof["source"],"whole_predecessor_inverse_exact":True}),flush=True)
if __name__=="__main__":main()
