#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add explicitly scoped Popen raw mechanics, preserving the complete helper carrier."""
from pathlib import Path
import argparse,hashlib,json
HERE=Path(__file__).resolve().parent
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
EDITS=[
("    jne ja_destroy_busy\n    call ja_cleanup_descriptors","    jne ja_destroy_busy\n    call pn_destroy_preflight\n    test rax,rax\n    jnz pn_destroy_refused\n    call ja_cleanup_descriptors"),
("    cmp rax, 44\n    ja ja_invoke_bad","    cmp rax, 45\n    ja ja_invoke_bad"),
("    .long lm_reader_effect - ja_effect_table\nja_dot:","    .long lm_reader_effect - ja_effect_table\n    .long pn_effect - ja_effect_table\nja_dot:"),
("ja_cleanup_descriptors:\n    JA_SAVE\n    call ca_cleanup_child\n    mov rbp,rax","ja_cleanup_descriptors:\n    JA_SAVE\n    call pn_cleanup\n    mov rbp,rax\n    call ca_cleanup_child\n    test rbp,rbp\n    cmovz rbp,rax"),
("    mov rcx, 0x313053524d435048 /* HPCMRS01 */","    mov rcx, 0x313053524e505048 /* HPPNRS01 */\n    cmp [rdx],rcx\n    je pn_command_result\n    mov rcx, 0x313053524d505048 /* HPPMRS01 */\n    cmp [rdx],rcx\n    je pn_helper_result\n    mov rcx, 0x313053524d435048 /* HPCMRS01 */"),
("    mov rcx,0x3130535243504f48 /* HOPCRS01 */\n    cmp [rdx],rcx\n    jne ja_invoke_bad\npc_bundle_command_extent:","    mov rcx,0x3130535243504f48 /* HOPCRS01 */\n    cmp [rdx],rcx\n    je pc_bundle_command_extent\n    mov rcx,0x313053524e505048 /* HPPNRS01 */\n    cmp [rdx],rcx\n    jne ja_invoke_bad\n    mov rbp,rax\n    call pn_scope\n    mov rax,rbp\npc_bundle_command_extent:"),
("    cmp [r13],rcx\n    jne pc_bundle_command_packed\n    mov rax,0x3130505243504f48 /* HOPCRP01 */","    cmp [r13],rcx\n    je pn_packed_original\n    mov rcx,0x313053524e505048 /* HPPNRS01 */\n    cmp [r13],rcx\n    jne pc_bundle_command_packed\n    mov rax,0x313050524e505048 /* HPPNRP01 */\n    jmp pc_bundle_command_packed\npn_packed_original:\n    mov rax,0x3130505243504f48 /* HOPCRP01 */"),
("    mov rax,0x3130515243504f48 /* HOPCRQ01 */\n    cmp [rdx],rax\n    jne ja_invoke_bad\n    mov rax,[r14 + 24]","    mov rax,0x3130515243504f48 /* HOPCRQ01 */\n    cmp [rdx],rax\n    je pn_fd_admitted\n    mov rax,0x313051524e505048 /* HPPNRQ01 */\n    cmp [rdx],rax\n    jne ja_invoke_bad\n    call pn_scope\npn_fd_admitted:\n    mov rax,[r14 + 24]"),
]
def outputs(runtime):
 r=runtime.resolve(strict=True);old=(r/"asm/host_python_helper_pump.S").read_bytes()
 assert PIN(old)=={"bytes":98753,"sha256":"d58fa57b005e66eb93afc811cea3da033294c59d75c6f243967231671c436e8f"}
 changed=old.decode()
 for before,after in EDITS:
  assert changed.count(before)==1,(before,changed.count(before));changed=changed.replace(before,after,1)
 inverse=changed
 for before,after in reversed(EDITS):
  assert inverse.count(after)==1;inverse=inverse.replace(after,before,1)
 assert inverse.encode()==old
 text=old.decode()
 command=text[text.index("pc_command_result:"):text.index("\n.global host_python_capture_create")]
 original_command=command
 command=command.replace("pc_command","pn_command").replace("pc_command_result:", "pn_command_result:")
 command=command.replace("pn_command_result:\n","pn_command_result:\n    mov rbp,rax\n    call pn_scope\n    mov rax,rbp\n",1)
 command=command.replace("0x3130515243504f48 /* HOPCRQ01 */","0x313051524e505048 /* HPPNRQ01 */").replace("cmp rcx,3\n","cmp rcx,4\n").replace("cmp rcx,254\n","cmp rcx,511\n").replace("cmp rcx,40\n","cmp rcx,44\n")
 back=command.replace("pn_command_result:\n    mov rbp,rax\n    call pn_scope\n    mov rax,rbp\n","pn_command_result:\n",1).replace("0x313051524e505048 /* HPPNRQ01 */","0x3130515243504f48 /* HOPCRQ01 */").replace("cmp rcx,4\n","cmp rcx,3\n").replace("cmp rcx,511\n","cmp rcx,254\n").replace("cmp rcx,44\n","cmp rcx,40\n").replace("pn_command","pc_command")
 assert back==original_command
 borrow=text[text.index(".global host_python_capture_borrow"):text.index('\n.section .note.GNU-stack',text.index(".global host_python_capture_borrow"))]
 original_borrow=borrow
 borrow=borrow.replace("host_python_capture_borrow","host_python_popen_borrow").replace("pc_borrow","pn_borrow").replace("0x3130535243504f48 /* HOPCRS01 */","0x313053524e505048 /* HPPNRS01 */")
 assert borrow.replace("host_python_popen_borrow","host_python_capture_borrow").replace("pn_borrow","pc_borrow").replace("0x313053524e505048 /* HPPNRS01 */","0x3130535243504f48 /* HOPCRS01 */")==original_borrow
 helper=text[text.index("ph_helper_result:"):text.index("\n/* Reconstruct the original complete",text.index("ph_helper_result:"))]
 original_helper=helper
 helper=helper.replace("ph_helper","pn_helper").replace("call ph_scope","call pn_scope").replace("0x313051524d435048 /* HPCMRQ01 */","0x313051524d505048 /* HPPMRQ01 */")
 assert helper.replace("pn_helper","ph_helper").replace("call pn_scope","call ph_scope").replace("0x313051524d505048 /* HPPMRQ01 */","0x313051524d435048 /* HPCMRQ01 */")==original_helper
 clones=("\n"+command+"\n"+borrow+"\n"+helper).encode()
 extra=(HERE/"python_popen_effects.S").read_bytes()
 raw=changed.encode()+b'\n.section .text\n'+extra+clones+b'\n.section .note.GNU-stack,"",@progbits\n'
 proof={"schema":"hepta.runtime.host-python-popen.carrier.v1","source":PIN(raw),"whole_predecessor":PIN(old),"whole_predecessor_inverse_exact":True,"edits":EDITS,"scope":"HPPNVC01","factory_bytes":272,"constructor_namespace_entry_offset":256,"whole_command_borrow_helper_admissions_inverse_exact":True,"scope_context":13400,"effect":45,"all_original_effects_and_factories_unchanged":True,"vfork_private_full_context_and_all_15_owned_buffer_pairs":True,"vfork_private_stack_bytes":8388608,"native_input_output_work_limits_unchanged":True,"no_automatic_orphan_wait_or_kill":True,"active_orphans_retain_context_until_HIA_retirement":True,"destroy_preflight_preserves_whole_root_and_command_context_while_owned_orphans_exist":True,"all_fallback_and_lifetime_policy_in_HIA":True,"actual_qualified":False,"whole_public_Host_qualified":False,"author":PIN(Path(__file__).read_bytes()),"extra":PIN(extra)}
 return {"asm/host_python_popen_pump.S":raw,"native/host_python_popen_carrier_composition.json":(json.dumps(proof,sort_keys=True,indent=2)+"\n").encode()},proof
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();files,proof=outputs(a.runtime);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():
  q=a.output/name;q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(raw);q.chmod(0o644)
 print(json.dumps({"source":proof["source"]}),flush=True)
if __name__=="__main__":main()
