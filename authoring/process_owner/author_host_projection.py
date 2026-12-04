#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Project a complete original HostConfig from a verified installed typed arena."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
PINS={
 "native/process_config_identity.hepta":(183330,"7fd2065667fbd95299b84ebae97a1377d1e31ab63289eb1b5b9d322bf213bba7"),
 "src/mcp/runtime/config.rs":(29552,"229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc"),
 "authoring/public_publication_v1/source_support.py":(10613,"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8")}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","hepta","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute()
 for name,pin in PINS.items():
  raw=(r/name).read_bytes()
  assert (len(raw),hashlib.sha256(raw).hexdigest())==pin,name
 spec=importlib.util.spec_from_file_location("complete_host_projection_support",r/"authoring/public_publication_v1/source_support.py")
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 api=support.tools(a.hepta);assemble,render=api[3:]
 raw=(r/"native/process_config_identity.hepta").read_bytes()
 before=assemble(raw).as_dict();old={f["name"]:copy.deepcopy(f) for f in before["functions"]}
 seed=copy.deepcopy(before);clones={}
 aliases={"entry":"f0","emit":"f1","schema_init":"f32","get":"f38","put":"f39","node":"f24","read_word":"f40","validate_arena":"f6","serialize":"f26"}
 for original,alias in [("f0","retained_entry"),("f1","retained_emit")]:
  f=copy.deepcopy(old[original]);f["name"]="f"+str(len(seed["functions"]));seed["functions"].append(f)
  clones[f["name"]]=original;aliases[alias]=f["name"]
 pseudo=(HERE/"host_projection.pseudo").read_text()
 constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,GROW=0xffffffd0,GROW_MAGIC=support.WORD("HGRWS002"),FIELD_REQUEST=support.WORD("HCFHPQ01"),NODE_REQUEST=support.WORD("HCFHPQ02"),RESPONSE=support.WORD("HCFHPR01"))
 generated,names,proof=support.compile_delta(api,render(seed).encode(),aliases,pseudo,constants,before["module"])
 after=assemble(generated).as_dict();now={f["name"]:f for f in after["functions"]};changed={"f0","f1"}
 for name,f in old.items():
  if name not in changed:assert now[name]==f,name
 for name,original in clones.items():
  f=copy.deepcopy(now[name]);f["name"]=original
  assert f==old[original],(name,original)
 inverse=copy.deepcopy(after)
 inverse["functions"]=[copy.deepcopy(old[f["name"]]) if f["name"] in changed else f for f in after["functions"] if f["name"] in old]
 assert render(inverse).encode()==raw,"complete original inverse"
 proof["retained_exact_functions"]={k:v for k,v in proof["retained_exact_functions"].items() if k not in changed}
 proof.update(schema="hepta.runtime.complete-host-projection-author.v1",aliases=names,
  baseline_path="native/process_config_identity.hepta",baseline=support.identity(raw),
  original_target_commit="f3986ecaa99efcd38c99728113cc3406167ffbb3",
  original_inputs={n:dict(bytes=v[0],sha256=v[1]) for n,v in PINS.items()},
  whole_original_program_inverse_exact=True,changed_functions=sorted(changed),retained_clones=clones,
  original_complete_typed_arena_validator_exact="f6",original_complete_serializer_exact="f26",
  original_serialization_modes_unchanged=[0,1,2],new_emission_mode=3,
  request=dict(header_bytes=24,magic_to_selector={"HCFHPQ01":"f54 field_table_offset","HCFHPQ02":"HRCFHOST mapentry node"},
   opaque_offset=8,arena_length_offset=16,payload="complete HRCFGA01 RuntimeConfig schema100 arena"),
  response=dict(magic="HCFHPR01",header_bytes=64,raw_return=64,payload_length_offset=16,original_opaque_offset=24,matched_host_node_offset=32,selector_kind_offset=40,reserved_offsets=[48,56],payload="exact original complete HostConfig Serialize JSON"),
  growth=dict(raw_return=0xffffffd0,magic="HGRWS002",header_bytes=32,kind_offset=8,workspace_kind=1,output_kind=2,required_offset=16,reserved_offset=24),
  public_slot=113,host_physical_fields=list(range(1,21)),original_declaration_order=[20,*range(1,20)],
  original_none_serialization_unchanged=True,new_payload_cap=None,
  borrowing_authority_required="original installed owner strict token pair; original query4/5 node or private f54 field-table identity",
  author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()),
  public_call_chain_qualified=False)
 out.mkdir(parents=True,exist_ok=False)
 (out/"process_host_projection.hepta").write_bytes(generated)
 (out/"process_host_projection_composition.json").write_bytes(support.ENCODE(proof))
 print(json.dumps({k:proof[k] for k in ["source","functions","blocks","operations"]}),flush=True)
if __name__=="__main__":main()
