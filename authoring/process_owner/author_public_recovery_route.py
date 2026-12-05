#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the explicit public recovery route and preserve every Q001 source byte."""
from pathlib import Path
import argparse,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
PINS={
"native/process_hub_frames.hepta":"760a26d6dccf73f52588f2977d3c74eec553947c0ab3eaa00f7466b3520fd042",
"native/process_hub_frames_composition.json":"c00dff4ad9fc894ee5a66457172bc486d5a85f867ffba3399605244bd614463f",
"native/process_public_gateway.hepta":"8347d8202617f08ed5ee3e51d5f61ebc351243fa660df7c323dd453f81601db6",
"native/process_public_gateway_composition.json":"93bc1d81cceddeec63e9fe9d8de37dc945ada3862150d4fcfeb1435622f9913c",
"scripts/runtime_mcp_process_bridge.S":"e43f0cac3030555252b3c5046fc067bb4e553847201b2ee473f2da63cfd1a51c",
"scripts/build_public_process_hub.py":"341eb40da6e67dd60a6f84ad4b266ad9ae0dc97098122aec581ae97ea01d6569"}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","hepta","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 sp=importlib.util.spec_from_file_location("process_recovery_support",r/"authoring/public_publication_v1/source_support.py")
 s=importlib.util.module_from_spec(sp);sp.loader.exec_module(s);api=s.tools(a.hepta);assemble,render=api[3:]
 inputs={}
 def capture(path):
  raw=(r/path).read_bytes()
  if path in PINS:assert s.SHA(raw)==PINS[path],path
  inputs[path]=s.identity(raw);return raw
 raw=capture("native/process_hub_frames.hepta");comp=capture("native/process_hub_frames_composition.json");prior=json.loads(comp)
 before=assemble(raw).as_dict();old={f["name"]:f for f in before["functions"]};n=len(old)
 assert set(old)=={"f"+str(i)for i in range(n)}
 seed=copy.deepcopy(before);aliases=dict(prior["aliases"]);clones=[]
 for label,origin in [("retained_request","request"),("recovery_request","request"),("retained_business","business")]:
  original=old[aliases[origin]];clone=copy.deepcopy(original);clone["name"]="f"+str(len(seed["functions"]))
  if label=="recovery_request":
   changes=[]
   for block in clone["blocks"]:
    for op in block["ops"]:
     if op["op"]=="const"and op["attrs"].get("value")==s.WORD("HPRWQ001"):
      op["attrs"]["value"]=s.WORD("HPRWQ002");changes.append(1)
   assert len(changes)==1
  inverse=copy.deepcopy(clone);inverse["name"]=original["name"]
  if label=="recovery_request":
   for block in inverse["blocks"]:
    for op in block["ops"]:
     if op["op"]=="const"and op["attrs"].get("value")==s.WORD("HPRWQ002"):op["attrs"]["value"]=s.WORD("HPRWQ001")
  assert inverse==original
  aliases[label]=clone["name"];clones.append((label,original["name"],clone));seed["functions"].append(clone)
 pseudo=capture("authoring/process_owner/recovery_frames.pseudo").decode()
 result,names,proof=s.compile_delta(api,render(seed).encode(),aliases,pseudo,{"RECOVERY_REQUEST":s.WORD("HPRWQ002")},"runtime_process_recovery_frames")
 after=assemble(result).as_dict();now={f["name"]:f for f in after["functions"]};replaced={prior["aliases"]["request"],prior["aliases"]["business"]}
 for name,fn in old.items():
  if name not in replaced:assert now[name]==fn,name
 for label,origin,clone in clones:assert now[clone["name"]]==clone,label
 inverse=copy.deepcopy(after);inverse["module"]=before["module"];inverse["functions"]=[copy.deepcopy(old[f["name"]])if f["name"]in replaced else f for f in after["functions"]if f["name"]in old]
 assert inverse==before and render(inverse).encode()==raw
 proof.update(schema="hepta.runtime.process-recovery-frames.author.v1",aliases=names,original=s.identity(raw),original_composition=s.identity(comp),whole_original_program_inverse_exact=True,clones=[{"alias":label,"function":clone["name"],"whole_predecessor_function":origin}for label,origin,clone in clones],old_public_request="HPRWQ001: entire original header, command, capability, controller mode1 and buffers",new_public_request="HPRWQ002: otherwise identical header, complete controller mode2",response=prior["response"],growth=prior["growth"],parent_lock_and_directory_admission_unchanged=True,public_process_business=False)
 (out/"process_recovery_frames.hepta").write_bytes(result);(out/"process_recovery_frames_composition.json").write_bytes(s.ENCODE(proof))
 gateway=capture("native/process_public_gateway.hepta");gc=capture("native/process_public_gateway_composition.json");gp=json.loads(gc);gb=assemble(gateway).as_dict();ga=copy.deepcopy(gb);ga["module"]="runtime_process_public_recovery_gateway";anchors=[]
 for fn in ga["functions"]:
  for bi,block in enumerate(fn["blocks"]):
   for oi,op in enumerate(block["ops"]):
    if op["op"]=="const"and op["attrs"].get("value")==s.WORD("HPRWQ001"):
     assert fn["name"]==gp["aliases"]["prepare_worker"];op["attrs"]["value"]=s.WORD("HPRWQ002");anchors.append((fn["name"],bi,oi))
 assert len(anchors)==1
 inverse=copy.deepcopy(ga);inverse["module"]=gb["module"]
 for fn in inverse["functions"]:
  for block in fn["blocks"]:
   for op in block["ops"]:
    if op["op"]=="const"and op["attrs"].get("value")==s.WORD("HPRWQ002"):op["attrs"]["value"]=s.WORD("HPRWQ001")
 assert inverse==gb and render(inverse).encode()==gateway
 graw=render(ga).encode();gp.update(schema="hepta.runtime.process-public-recovery-gateway.author.v1",source=s.identity(graw),whole_predecessor=s.identity(gateway),whole_predecessor_composition=s.identity(gc),whole_predecessor_program_inverse_exact=True,only_business_wire_change={"function":anchors[0][0],"from":"HPRWQ001","to":"HPRWQ002","controller_mode":2},source_qualified_public_methods=[],public_process_business=False)
 (out/"process_public_recovery_gateway.hepta").write_bytes(graw);(out/"process_public_recovery_gateway_composition.json").write_bytes(s.ENCODE(gp))
 bridge=capture("scripts/runtime_mcp_process_bridge.S")
 old_anchor=b"    mov rax,0x3130305157525048 /* HPRWQ001 */\n    cmp [rdi],rax\n    jne p110_invalid\n    cmp qword ptr [rdi+8],1\n"
 new_anchor=b"    mov rax,0x3130305157525048 /* HPRWQ001: complete predecessor */\n    cmp [rdi],rax\n    je p110_recovery_request_admitted\n    mov rax,0x3230305157525048 /* HPRWQ002: explicit public recovery */\n    cmp [rdi],rax\n    jne p110_invalid\np110_recovery_request_admitted:\n    cmp qword ptr [rdi+8],1\n"
 assert bridge.count(old_anchor)==1 and b"p110_recovery_request_admitted"not in bridge
 derived_bridge=bridge.replace(old_anchor,new_anchor);assert derived_bridge.replace(new_anchor,old_anchor)==bridge
 (out/"runtime_mcp_process_recovery_bridge.S").write_bytes(derived_bridge)
 driver=capture("scripts/build_public_process_hub.py")
 old_path=b"native/process_hub_frames.hepta";new_path=b"native/process_recovery_frames.hepta"
 assert driver.count(old_path)==1;derived_driver=driver.replace(old_path,new_path);assert derived_driver.replace(new_path,old_path)==driver
 (out/"build_public_process_recovery_hub.py").write_bytes(derived_driver)
 summary=dict(schema="hepta.runtime.process-public-recovery-route.author.v1",whole_source_inputs=inputs,frame_program=proof["source"],gateway_program=gp["source"],bridge=dict(source=s.identity(derived_bridge),predecessor=s.identity(bridge),whole_source_inverse_exact=True,only_change="Explicit Q001 or Q002 admission; unchanged version1 and complete owned lifetime"),normal_component_builder=dict(source=s.identity(derived_driver),predecessor=s.identity(driver),whole_source_inverse_exact=True,only_change="Require complete normally compiled Q002 frame producer source"),controller="Normally built process_public_transition complete19-member graph; Q001 selects originalmode1, Q002 explicitmode2",public_process_business=False)
 (out/"process_public_recovery_route_composition.json").write_bytes(s.ENCODE(summary))
 for q in out.iterdir():q.chmod(0o644)
 print(json.dumps({"frames":proof["source"],"gateway":gp["source"],"bridge":s.identity(derived_bridge),"whole_inverses":True}),flush=True)
if __name__=="__main__":main()
