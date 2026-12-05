#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Preserve Q001/Q002 and add record-first status/wait source composition."""
from pathlib import Path
import argparse,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
PINS={'native/process_recovery_frames.hepta': '2986dccffb1394f0ceab6ef3e11336227b509dd14fbee7c20ef6335bcdfb060b', 'native/process_recovery_frames_composition.json': 'd21ce95e38f012fd1164bc9078fa070c233823e8794cb18e318a244ae06b5813', 'native/process_public_recovery_gateway.hepta': '5497c0dd44b620345c85172e6afc3190bf3ca780727562eb15e401985009996f', 'native/process_public_recovery_gateway_composition.json': '20fbbc18c422d50ced248673877da83465cce47fe9a795763d9f00359a8a1525', 'scripts/runtime_mcp_process_recovery_bridge.S': '832d63ce621ae1c18d6cb87e3827621096d88bf4bbccab4e5cba53bd894ec419', 'scripts/build_public_process_recovery_hub.py': 'b749a89c897d8f5ce9e9b7f96545fcf3cc5fcb1961e03ff44ab7e13aa17e1089', 'scripts/build_public_process_recovery.py': '4c4363b8f60df0e4b1ffd0d7371f485d014ea91650ac462857610ca79dca15dd', 'authoring/public_publication_v1/source_support.py': '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8', 'src/mcp/runtime/jobs.rs': 'f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c'}

def literal(name,text):
 raw=text.encode();lines=["def "+name+"(w:mutbuf,at:u64) -> u64:"]
 for i,v in enumerate(raw):lines.append("    store(w,at+"+str(i)+","+str(v)+")")
 lines.append("    return "+str(len(raw)));return "\n".join(lines)+"\n"

def exact(name,text):
 raw=text.encode();lines=["def "+name+"(s:readbuf,at:u64) -> bool:"]
 for i,v in enumerate(raw):lines.extend(["    if byte(s,at+"+str(i)+")!="+str(v)+":","        return False"])
 lines.append("    return True");return "\n".join(lines)+"\n"

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ["runtime","hepta","output"]:p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location("process_observation_source_support",r/"authoring/public_publication_v1/source_support.py")
 s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(a.hepta);assemble,render=api[3:]
 inputs={}
 def capture(path):
  raw=(r/path).read_bytes()
  if path in PINS:assert s.SHA(raw)==PINS[path],path
  inputs[path]=s.identity(raw);return raw
 capture("authoring/process_owner/author_public_observation_route.py")
 capture("authoring/public_publication_v1/source_support.py")
 capture("asm/process_observation_hub.S");capture("authoring/process_owner/author_observation_hub.py")
 # The complete original frame functions are retained. Only the dispatch roots
 # are wrapped; every private request clone has an explicit one-constant inverse.
 raw=capture("native/process_recovery_frames.hepta");cp=capture("native/process_recovery_frames_composition.json");prior=json.loads(cp)
 before=assemble(raw).as_dict();old={f["name"]:f for f in before["functions"]}
 seed=copy.deepcopy(before);aliases=dict(prior["aliases"]);clones=[]
 for label,origin,magic in [("observation_retained_request","request",None),("observation_retained_business","business",None),("reference_request","retained_request","HPRWQ003"),("observation_request","retained_request","HPRWQ004")]:
  original=old[aliases[origin]];clone=copy.deepcopy(original);clone["name"]="f"+str(len(seed["functions"]));anchors=[]
  if magic:
   for bi,block in enumerate(clone["blocks"]):
    for oi,op in enumerate(block["ops"]):
     if op["op"]=="const"and op["attrs"].get("value")==s.WORD("HPRWQ001"):
      op["attrs"]["value"]=s.WORD(magic);anchors.append((bi,oi))
   assert len(anchors)==1,(label,anchors)
  inverse=copy.deepcopy(clone);inverse["name"]=original["name"]
  for bi,oi in anchors:inverse["blocks"][bi]["ops"][oi]["attrs"]["value"]=s.WORD("HPRWQ001")
  assert inverse==original
  aliases[label]=clone["name"];clones.append((label,original["name"],clone,magic));seed["functions"].append(clone)
 constants=dict(REFERENCE_WORKER=s.WORD("HPRWQ003"),OBSERVATION_WORKER=s.WORD("HPRWQ004"))
 pseudo=capture("authoring/process_owner/observation_frames.pseudo").decode()
 frames,names,fp=s.compile_delta(api,render(seed).encode(),aliases,pseudo,constants,"runtime_process_observation_frames")
 after=assemble(frames).as_dict();now={f["name"]:f for f in after["functions"]};replaced={prior["aliases"][x]for x in ["request","business"]}
 for name,f in old.items():
  if name not in replaced:assert now[name]==f,name
 for label,origin,clone,magic in clones:assert now[clone["name"]]==clone,label
 inverse=copy.deepcopy(after);inverse["module"]=before["module"];inverse["functions"]=[copy.deepcopy(old[f["name"]])if f["name"]in replaced else f for f in after["functions"]if f["name"]in old]
 assert inverse==before and render(inverse).encode()==raw
 fp.update(schema="hepta.runtime.process-observation-frames.author.v1",aliases=names,whole_predecessor=s.identity(raw),whole_predecessor_composition=s.identity(cp),whole_predecessor_program_inverse_exact=True,request_domains={"HPRWQ001":1,"HPRWQ002":2,"HPRWQ003":3,"HPRWQ004":4},retained_frame_domain="Whole version1 80-byte request, all length/FD/environment/capability checks, all output bytes and growth rules; only explicit mode3/4 selected for new tags",internal_tool_segment="Retained complete JSON process_start segment; mode3/4 use the explicit binary profile for operation dispatch before the original tool selector",response=prior["response"],growth=prior["growth"],public_process_business=False)
 (out/"process_observation_frames.hepta").write_bytes(frames);(out/"process_observation_frames_composition.json").write_bytes(s.ENCODE(fp))
 # The old public Process start gateway is kept byte-for-byte behind one root
 # clone. New status/wait functions use its original SDK and buffer/child helpers.
 raw=capture("native/process_public_recovery_gateway.hepta");cp=capture("native/process_public_recovery_gateway_composition.json");prior=json.loads(cp)
 before=assemble(raw).as_dict();old={f["name"]:f for f in before["functions"]};seed=copy.deepcopy(before);aliases=dict(prior["aliases"])
 origin=old[aliases["entry"]];clone=copy.deepcopy(origin);clone["name"]="f"+str(len(seed["functions"]));seed["functions"].append(clone);aliases["retained_entry"]=clone["name"]
 inverse=copy.deepcopy(clone);inverse["name"]=origin["name"];assert inverse==origin
 # Region7 holds the complete captured record across the second controller.
 # Keep the old0..6 allocator whole; only this new clone admits its eighth row.
 allocator=old[aliases["reserve"]];allocation=copy.deepcopy(allocator)
 allocation["name"]="f"+str(len(seed["functions"]));anchors=[]
 for bi,block in enumerate(allocation["blocks"]):
  for oi,op in enumerate(block["ops"]):
   if op["op"]=="const"and op["attrs"].get("value")==6:
    anchors.append((bi,oi));op["attrs"]["value"]=7
 assert len(anchors)==1,anchors
 undo=copy.deepcopy(allocation);undo["name"]=allocator["name"]
 for bi,oi in anchors:undo["blocks"][bi]["ops"][oi]["attrs"]["value"]=6
 assert undo==allocator
 seed["functions"].append(allocation);aliases["obs_reserve"]=allocation["name"]
 jobs=capture("src/mcp/runtime/jobs.rs")
 invalid="invalid job id "+chr(96)
 assert (invalid+"{id}"+chr(96)).encode()in jobs
 pseudo=capture("authoring/process_owner/observation_gateway.pseudo").decode()+"\n"+exact("obs_status_name","process_status")+exact("obs_wait_name","process_wait")+literal("obs_invalid_id",invalid)
 constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,DELIVERY=0xffffffcd,FIRST_ERROR=0xffff0000,MAXIMUM=2**64-1,INVALID_ID_BYTES=len(invalid))
 for name,value in [("REQUEST_MAGIC","HRLYRQ01"),("OBS_STATE","HPOGST01"),("ACTION_MAGIC","HPRGAC01"),("OBS_TYPED_REQUEST","HPRPPQ03"),("OBS_TYPED_RESULT","HPRPXR03"),("TYPED_REQUEST","HPRPRQ01"),("TYPED_RESULT","HPRPRS01"),("CONFIG_REQUEST","HRCFGQ01"),("CONFIG_RESULT","HRCFGM01"),("HOST_SELECTION","HRCFHOST"),("HELD_RESULT","HRCFLT01"),("WORKER_RESULT","HPRBR001"),("REFERENCE_WORKER","HPRWQ003"),("OBSERVATION_WORKER","HPRWQ004"),("REFERENCE_PROFILE","HPRLQ001"),("OBSERVATION_PROFILE","HPRORQ01"),("REFERENCE_RESULT","HPRRF001"),("VALUE_RESULT","HJVPRS01")]:constants[name]=s.WORD(value)
 gateway,names,gp=s.compile_delta(api,render(seed).encode(),aliases,pseudo,constants,"runtime_process_public_observation_gateway")
 after=assemble(gateway).as_dict();now={f["name"]:f for f in after["functions"]}
 for name,f in old.items():
  if name!=prior["aliases"]["entry"]:assert now[name]==f,name
 assert now[clone["name"]]==clone
 assert now[allocation["name"]]==allocation
 inverse=copy.deepcopy(after);inverse["module"]=before["module"];inverse["functions"]=[copy.deepcopy(origin)if f["name"]==origin["name"]else f for f in after["functions"]if f["name"]in old]
 assert inverse==before and render(inverse).encode()==raw
 gp.update(record_region_allocator=dict(clone=allocation["name"],predecessor=allocator["name"],single_constant_inverse=[6,7],whole_function_inverse_exact=True,unchanged_original_region_domain="0..6",new_record_region=7))
 gp.update(schema="hepta.runtime.process-public-observation-gateway.author.v1",aliases=names,whole_predecessor=s.identity(raw),whole_predecessor_composition=s.identity(cp),whole_predecessor_program_inverse_exact=True,retained_entry_clone=clone["name"],original_jobs=s.identity(jobs),request_domains=["process_start: entire old Q002 route","process_status: typed method2 then record-first binding","process_wait: typed method4 and original default10/clamp30"],action=prior["action"],response=prior["response"],config_query_order=[17,6,"110/Q003 entire local record",4,"113 complete record.host Host","114 known Value compact","110/Q004 captured-record observation","114 known Value pretty"],record_source="Complete first result copied into gateway-owned region7; never re-read by the second frame",query17="Complete extent80+raw length, complete HRCFGM01/HRCFLT01 validation; distinct nonzero opaque tokens at56/64",typed_order="Entire original from_value declaration, invalid id predicate, local record, record.host configuration, full record binding, requested host equality",mechanical_integration_condition="First110 response copied; delivery node returned; terminal future reset; strict parent/control/token pair revalidated before second110. This source does not manufacture those mechanical actions.",public_process_business=False,public_frontend_route_qualified=False,observation_controller_qualified=False)
 (out/"process_public_observation_gateway.hepta").write_bytes(gateway);(out/"process_public_observation_gateway_composition.json").write_bytes(s.ENCODE(gp))
 bridge=capture("scripts/runtime_mcp_process_recovery_bridge.S")
 old_anchor=b"    mov rax,0x3230305157525048 /* HPRWQ002: explicit public recovery */\n    cmp [rdi],rax\n    jne p110_invalid\np110_recovery_request_admitted:\n"
 new_anchor=b"    mov rax,0x3230305157525048 /* HPRWQ002: complete explicit recovery */\n    cmp [rdi],rax\n    je p110_recovery_request_admitted\n    mov rax,0x3330305157525048 /* HPRWQ003: complete local record */\n    cmp [rdi],rax\n    je p110_recovery_request_admitted\n    mov rax,0x3430305157525048 /* HPRWQ004: captured-record observation */\n    cmp [rdi],rax\n    jne p110_invalid\np110_recovery_request_admitted:\n"
 assert bridge.count(old_anchor)==1
 derived=bridge.replace(old_anchor,new_anchor);assert derived.replace(new_anchor,old_anchor)==bridge
 response_before=b'    cmp qword ptr [r14+8],1\n    ja p110_invalid_active\n    cmp qword ptr [r14+24],0\n'
 response_after=b'    cmp qword ptr [r14+8],1\n    jbe p110_record_kind_admitted\n    cmp qword ptr [r14+8],2\n    jne p110_invalid_active\n    cmp qword ptr [r12+56],80\n    jb p110_invalid_active\n    mov rax,[r12+48]\n    test rax,rax\n    jz p110_invalid_active\n    mov rdx,0x3330305157525048 /* original immutable HPRWQ003 */\n    cmp [rax],rdx\n    jne p110_invalid_active\np110_record_kind_admitted:\n    cmp qword ptr [r14+24],0\n'
 assert derived.count(response_before)==1
 derived=derived.replace(response_before,response_after)
 assert derived.replace(response_after,response_before).replace(new_anchor,old_anchor)==bridge
 (out/"runtime_mcp_process_observation_bridge.S").write_bytes(derived)
 source=capture("scripts/build_public_process_recovery_hub.py");oldpath=b"native/process_recovery_frames.hepta";newpath=b"native/process_observation_frames.hepta"
 assert source.count(oldpath)==1
 driver=source.replace(oldpath,newpath);assert driver.replace(newpath,oldpath)==source
 (out/"build_public_process_observation_hub.py").write_bytes(driver)
 original=capture("scripts/build_public_process_recovery.py");driver=original
 swaps=[
 (b"author_public_recovery_route.py",b"author_public_observation_route.py"),
 (b"recovery_frames.pseudo",b"observation_frames.pseudo"),
 (b"process_public_recovery_route_composition.json",b"process_public_observation_route_composition.json"),
 (b"process_recovery_frames.hepta",b"process_observation_frames.hepta"),
 (b"process_public_recovery_gateway.hepta",b"process_public_observation_gateway.hepta"),
 (b"build_public_process_recovery_hub.py",b"build_public_process_observation_hub.py"),
 (b"hepta.runtime.process-public-recovery.normal-build.v1",b"hepta.runtime.process-public-observation.normal-build.v1"),
 (b'  component_author=capture(r/"scripts/build_public_process_observation_hub.py")\n',b'  component_author=capture(r/"scripts/build_public_process_observation_hub.py")\n  hub_meta=json.loads((a.hub_build/"BUILD.json").read_bytes())\n  assert hub_meta["response_domain_successor"]["whole_predecessor_inverse_exact"]\n  assert hub_meta["boundary"]=={"path":"asm/process_observation_hub.S",**PIN(capture(r/"asm/process_observation_hub.S"))}\n')]
 for beforepath,afterpath in swaps:
  assert driver.count(beforepath)==1,(beforepath,driver.count(beforepath));driver=driver.replace(beforepath,afterpath)
 inverse=driver
 for beforepath,afterpath in reversed(swaps):inverse=inverse.replace(afterpath,beforepath)
 assert inverse==original
 (out/"build_public_process_observation.py").write_bytes(driver)
 proof=dict(schema="hepta.runtime.process-public-observation-route.author.v1",whole_source_inputs=inputs,frame_program=fp["source"],gateway_program=gp["source"],bridge=dict(source=s.identity(derived),predecessor=s.identity(bridge),whole_source_inverse_exact=True,only_change="Q003/Q004 tags plus kind2 only for exact immutable Q003; complete old0/1 and tuple/reset/borrow/cancel lifetime untouched"),normal_drivers_whole_source_inverse_exact=True,normal_hub_builder=s.identity((out/"build_public_process_observation_hub.py").read_bytes()),normal_public_builder=s.identity(driver),public_process_business=False,public_frontend_route_qualified=False)
 (out/"process_public_observation_route_composition.json").write_bytes(s.ENCODE(proof))
 for q in out.iterdir():q.chmod(0o644)
 print(json.dumps({"frames":fp["source"],"gateway":gp["source"],"gateway_stats":{k:gp[k]for k in ["functions","blocks","operations"]},"whole_inverses":True}),flush=True)
if __name__=="__main__":main()
