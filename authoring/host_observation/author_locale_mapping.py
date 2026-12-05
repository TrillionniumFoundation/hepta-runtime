#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extend the complete frozen capture carrier with explicit read-only mappings."""
from pathlib import Path
import argparse,hashlib,json
HERE=Path(__file__).resolve().parent
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
EDITS=[
("    cmp rax, 41\n    ja ja_invoke_bad\n","    cmp rax, 44\n    ja ja_invoke_bad\n"),
("    .long pc_fd_effect - ja_effect_table\n","    .long pc_fd_effect - ja_effect_table\n    .long ja_invoke_bad - ja_effect_table /* reserved effect42 */\n    .long lm_mapping_effect - ja_effect_table\n    .long lm_reader_effect - ja_effect_table\n"),
("    call ba_cleanup_children\n    test rbp,rbp\n    cmovz rbp,rax\n","    call ba_cleanup_children\n    test rbp,rbp\n    cmovz rbp,rax\n    call lm_cleanup_mappings\n    test rbp,rbp\n    cmovz rbp,rax\n"),
("    mov r13d, 14\nja_destroy_pair:","    mov r13d, 15\nja_destroy_pair:"),
("    .quad BA_REQUEST, BA_RESULT, BA_PURE_WORK\n","    .quad BA_REQUEST, BA_RESULT, BA_PURE_WORK\n    .quad LM_WORK\n")]
def outputs(runtime):
 r=runtime.resolve(strict=True);old=(r/"asm/host_python_capture_pump.S").read_bytes()
 assert PIN(old)=={"bytes":84353,"sha256":"e597f8c629dc1937b05bfab6bfabb037d085c321c556b19ade5b3095693f8c67"}
 changed=old.decode()
 for before,after in EDITS:
  assert changed.count(before)==1,(before,changed.count(before));changed=changed.replace(before,after,1)
 inverse=changed
 for before,after in reversed(EDITS):
  assert inverse.count(after)==1;inverse=inverse.replace(after,before,1)
 assert inverse.encode()==old
 extra=(HERE/"locale_mapping_effects.S").read_bytes();raw=changed.encode()+b'\n.section .text\n'+extra+b'\n.section .note.GNU-stack,"",@progbits\n'
 meta={"schema":"hepta.runtime.host-locale-mapping.carrier.v1","source":PIN(raw),"retained_complete_carrier":PIN(old),"whole_predecessor_inverse_exact":True,"edits":EDITS,"mapping_effect":43,"reader_effect":44,"reserved_refused_effect":42,"old_constructor_and_role_domains_unchanged":True,"factory":{"magic":"HLOMVC01","version":1,"bytes":256,"whole_retained_prefix_bytes":208,"fixed_roles":{str(k):208+(k-13)*8 for k in range(13,19)}},"mapping_context":{"head":13200,"next_token":13208,"reader_work_pair":13216,"scope":13232,"reader_entry":13040},"map_only_PROT_READ_MAP_PRIVATE":True,"no_new_semantic_file_size_or_mapping_count_limit":True,"mapping_release_retry_policy_in_HIA":True,"failed_munmap_retains_owned_mapping_or_cell":True,"actual_qualified":False,"author":PIN(Path(__file__).read_bytes()),"extra":PIN(extra)}
 return {"asm/host_observation_locale_mapping.S":raw,"native/host_observation_locale_mapping_composition.json":(json.dumps(meta,sort_keys=True,indent=2)+"\n").encode()},meta
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,meta=outputs(a.runtime);a.output.mkdir(parents=True,exist_ok=False)
 for name,data in files.items():
  to=a.output/name;to.parent.mkdir(parents=True,exist_ok=True);to.write_bytes(data)
 print(json.dumps({"source":meta["source"]}),flush=True)
if __name__=="__main__":main()
