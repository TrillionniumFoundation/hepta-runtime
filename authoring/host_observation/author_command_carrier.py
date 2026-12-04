#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive a resource-owned command carrier with complete inverse to retained observation IO."""
from pathlib import Path
import argparse,hashlib,json
HERE=Path(__file__).resolve().parent
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
EDITS=[["    mov rcx, 0x3130535249424f48 /* HOBIRS01 */\n","    mov rcx, 0x3130535243424f48 /* HOBCRS01 */\n    cmp [rdx], rcx\n    je ca_command_result\n    mov rcx, 0x3130535249424f48 /* HOBIRS01 */\n"],["    cmp rax, 23\n    ja ja_invoke_bad\n","    cmp rax, 36\n    ja ja_invoke_bad\n"],["ja_invoke_abort:\n","ja_invoke_abort:\n    mov [r15 + JA_NATIVE_RETURN],rax\n    call ca_child_abort\n    mov rax,[r15 + JA_NATIVE_RETURN]\n"],["ja_cleanup_descriptors:\n    JA_SAVE\n    xor ebp, ebp\n","ja_cleanup_descriptors:\n    JA_SAVE\n    call ca_cleanup_child\n    mov rbp,rax\n"],["    mov r13d, 9\nja_destroy_pair:\n","    mov r13d, 11\nja_destroy_pair:\n"],["    .quad JA_CANONICAL_CONTEXT, JA_CANONICAL_CONTEXT + 16, JA_CANONICAL_CONTEXT + 32\n","    .quad JA_CANONICAL_CONTEXT, JA_CANONICAL_CONTEXT + 16, JA_CANONICAL_CONTEXT + 32\n    .quad CA_ARGV, CA_ENV\n"],["    .long ja_uname - ja_effect_table\n","    .long ja_uname - ja_effect_table\n    .long ca_pipe - ja_effect_table, ca_fork - ja_effect_table\n    .long ca_fcntl - ja_effect_table, ca_dup_stdio - ja_effect_table\n    .long ca_close_range - ja_effect_table, ca_exec - ja_effect_table\n    .long ca_exit - ja_effect_table, ca_monotonic - ja_effect_table\n    .long ca_poll - ja_effect_table, ca_wait - ja_effect_table\n    .long ca_kill - ja_effect_table, ca_default_signal - ja_effect_table\n    .long ca_getuid - ja_effect_table\n"]]
def outputs(runtime):
 r=runtime.resolve(strict=True);old=(r/"asm/host_observation_io.S").read_bytes()
 assert PIN(old)=={"bytes":45290,"sha256":"cdbc34eb860954f35572fe9a3b7e67203f058f7926c780edc48b1a9dd1a91501"}
 text=old.decode()
 for before,after in EDITS:
  assert text.count(before)==1; text=text.replace(before,after,1)
 inverse=text
 for before,after in reversed(EDITS):
  assert inverse.count(after)==1;inverse=inverse.replace(after,before,1)
 assert inverse.encode()==old
 extra=(HERE/"command_effects.S").read_text();joined=text+"\n.section .text\n"+extra+"\n.section .note.GNU-stack,\"\",@progbits\n"
 assert "host_observation_command_" not in joined
 source=joined.replace("host_observation_","host_observation_command_").encode()
 assert source.decode().replace("host_observation_command_","host_observation_")==joined
 proof={"schema":"hepta.runtime.host-observation-command.carrier.v1","source":PIN(source),
  "predecessor":PIN(old),"whole_original_boundary_inverse":True,"edits":EDITS,
  "new_effects":{24:"pipe2 owned pair",25:"fork owned child",26:"fcntl flags",27:"child dup2 stdio",28:"child close_range CLOEXEC",29:"child execve",30:"child exit",31:"monotonic clock",32:"poll owned handles",33:"wait4 owned child",34:"kill owned child",35:"restore child signals",36:"getuid"},
  "raw_stdout_stderr_borrow":True,"business_decoding_in_assembly":False,"production_public_qualified":False,
  "author":PIN(Path(__file__).read_bytes()),"effect_source":PIN(extra.encode())}
 return {"asm/host_observation_command.S":source,"native/host_observation_command_carrier_composition.json":(json.dumps(proof,sort_keys=True,indent=2)+"\n").encode()},proof
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
 files,proof=outputs(a.runtime);a.output.mkdir(parents=True,exist_ok=False)
 for n,raw in files.items():dest=a.output/n;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
 print(json.dumps({"source":proof["source"]}),flush=True)
if __name__=="__main__":main()
