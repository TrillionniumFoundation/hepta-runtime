#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add complete installed RuntimeConfig and hosts-map serialization, preserving both Host selectors."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
PINS={
 "native/process_host_projection.hepta":(193759,"537763b9bddf3d7b1aae3eb9551a02c4b05483f3910d4dc1cbd8f5c0a519d903"),
 "scripts/runtime_mcp_process_host_bridge.S":(3302,"bff331f28e755259b5d90f48709f80c7f2e43be225a41db9d5f591190b97653e"),
 "src/mcp/runtime/config.rs":(29552,"229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc"),
 "authoring/public_publication_v1/source_support.py":(10613,"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8")}
BRIDGE_BEFORE="""    mov rax,0x3130514248464348 /* HCFHBQ01 */
    cmp [rdi],rax
    jne rph_invalid
"""
BRIDGE_AFTER="""    mov rax,0x3130514243464348 /* HCFCBQ01 */
    cmp [rdi],rax
    jne rph_hosts_map_selector
    mov rax,0x3130515043464348 /* HCFCPQ01 */
    cmp [rdi+8],rax
    jne rph_invalid
    jmp rph_configuration_zero_selector
rph_hosts_map_selector:
    mov rax,0x313051424d464348 /* HCFMBQ01 */
    cmp [rdi],rax
    jne rph_original_host_selector
    mov rax,0x313051504d464348 /* HCFMPQ01 */
    cmp [rdi+8],rax
    jne rph_invalid
rph_configuration_zero_selector:
    cmp qword ptr [rdi+16],0
    jne rph_invalid
    jmp rph_selector_ready
rph_original_host_selector:
"""+BRIDGE_BEFORE

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","hepta","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute()
 for n,pin in PINS.items():
  b=(r/n).read_bytes();assert(len(b),hashlib.sha256(b).hexdigest())==pin,n
 spec=importlib.util.spec_from_file_location("complete_config_projection_support",r/"authoring/public_publication_v1/source_support.py")
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 api=support.tools(a.hepta);assemble,render=api[3:]
 raw=(r/"native/process_host_projection.hepta").read_bytes();before=assemble(raw).as_dict();seed=copy.deepcopy(before)
 retained=copy.deepcopy(seed["functions"][0]);retained["name"]="f"+str(len(seed["functions"]));seed["functions"].append(retained)
 aliases={"entry":"f0","get":"f38","put":"f39","read_word":"f40","schema_init":"f32","node":"f24","serialize":"f26","validate_arena":"f6","growth":"f51","retained_host_entry":retained["name"]}
 pseudo=(HERE/"configuration_projection.pseudo").read_text()
 constants=dict(INVALID=0xffffffff,CONFIGURATION_REQUEST=support.WORD("HCFCPQ01"),HOSTS_REQUEST=support.WORD("HCFMPQ01"),RESPONSE=support.WORD("HCFHPR01"))
 generated,names,proof=support.compile_delta(api,render(seed).encode(),aliases,pseudo,constants,"runtime_process_configuration_projection")
 after=assemble(generated).as_dict();now={f["name"]:f for f in after["functions"]}
 for f in before["functions"][1:]:assert now[f["name"]]==f,f["name"]
 inverse=copy.deepcopy(after);inverse["module"]=before["module"];inverse["functions"]=copy.deepcopy(after["functions"][:len(before["functions"])])
 inverse["functions"][0]=copy.deepcopy(now[retained["name"]]);inverse["functions"][0]["name"]="f0"
 assert inverse==before and render(inverse).encode()==raw,"whole Host predecessor inverse"
 bridge=(r/"scripts/runtime_mcp_process_host_bridge.S").read_text();assert bridge.count(BRIDGE_BEFORE)==1
 joined=bridge.replace(BRIDGE_BEFORE,BRIDGE_AFTER,1)
 assert joined.replace(BRIDGE_AFTER,BRIDGE_BEFORE,1)==bridge,"whole mechanical bridge inverse"
 proof.update(schema="hepta.runtime.complete-config-projection-author.v1",aliases=names,
  whole_predecessor_program_inverse_exact=True,retained_entry=retained["name"],prior_source=support.identity(raw),
  prior_host_selectors_unchanged=["HCFHPQ01","HCFHPQ02"],new_request=dict(magic="HCFCPQ01",header_bytes=24,opaque_offset=8,opaque=0,arena_length_offset=16,payload="complete HRCFGA01 RuntimeConfig schema100 arena"),
  new_response=dict(magic="HCFHPR01",raw_return=64,header_bytes=64,status=0,payload_length_offset=16,opaque=0,root_node_offset=32,kind_offset=40,kind=3,reserved_offsets=[48,56],payload="exact original complete RuntimeConfig Serialize JSON"),
  hosts_request=dict(magic="HCFMPQ01",header_bytes=24,opaque_offset=8,opaque=0,arena_length_offset=16,payload="complete installed schema100 arena",selected_node="root field table + 2*64, exact type300 hosts map"),
  hosts_response=dict(magic="HCFHPR01",raw_return=64,header_bytes=64,payload_length_offset=16,opaque=0,selected_map_node_offset=32,kind_offset=40,kind=4,reserved_offsets=[48,56],payload="exact complete original hosts BTreeMap Serialize JSON",unrelated_non_utf8_state_path_does_not_serialize=True),
  original_complete_arena_validation_exact="f6",original_complete_serializer_exact="f26",new_payload_cap=None,public_slot=113,
  borrowing=dict(magic="HCFCBQ01",bytes=40,selector="HCFCPQ01",opaque=0,owner_token_offset=24,legacy_token_offset=32,strict_pair_lookup_on_every_call=True),
  hosts_borrowing=dict(magic="HCFMBQ01",bytes=40,selector="HCFMPQ01",opaque=0,owner_token_offset=24,legacy_token_offset=32,strict_pair_lookup_on_every_call=True),
  original_inputs={n:dict(bytes=v[0],sha256=v[1])for n,v in PINS.items()},author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()),
  mechanical_successor=dict(path="scripts/runtime_mcp_process_configuration_bridge.S",**support.identity(joined.encode()),whole_inverse_exact=True,replacement=dict(before=BRIDGE_BEFORE,after=BRIDGE_AFTER)),public_method_qualified=False)
 out.mkdir(parents=True,exist_ok=False)
 for name,data in [("process_configuration_projection.hepta",generated),("process_configuration_projection_composition.json",support.ENCODE(proof)),("runtime_mcp_process_configuration_bridge.S",joined.encode())]:
  p=out/name;p.write_bytes(data);p.chmod(0o644)
 print(json.dumps({k:proof[k]for k in ["source","functions","blocks","operations","whole_predecessor_program_inverse_exact"]}),flush=True)
if __name__=="__main__":main()
