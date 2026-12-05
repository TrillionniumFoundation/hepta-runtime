#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally build the explicit public recovery frame, gateway, role bank and owned hub."""
from pathlib import Path
import argparse,hashlib,json,re,subprocess,sys,time,traceback
SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda p:dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))
ENC=lambda v:(json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","hepta","bridge-source","bootstrap","native-build","hub-build","controller-build","output"]:p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--module-prefix",required=True);a=p.parse_args()
 assert re.fullmatch("[A-Za-z][A-Za-z0-9_-]{0,40}",a.module_prefix)
 r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);start=time.monotonic();inputs={};steps=[]
 def capture(path):
  path=path.resolve(strict=True);pin=PIN(path)
  if str(path)in inputs:assert inputs[str(path)]==pin,str(path)
  inputs[str(path)]=pin;return path
 def run(name,argv):
  t=time.monotonic();q=subprocess.run([str(x)for x in argv],cwd=r,capture_output=True)
  (out/(name+".stdout")).write_bytes(q.stdout);(out/(name+".stderr")).write_bytes(q.stderr)
  row=dict(name=name,argv=list(map(str,argv)),returncode=q.returncode,elapsed_seconds=time.monotonic()-t,stdout=PIN(out/(name+".stdout")),stderr=PIN(out/(name+".stderr")));steps.append(row)
  assert q.returncode==0,(name,q.returncode,q.stderr.decode(errors="replace"))
 report=dict(schema="hepta.runtime.process-public-observation.normal-build.v1",status="RUNNING",public_process_business=False,public_frontend_route_qualified=False)
 try:
  capture(Path(__file__))
  author=capture(r/"authoring/process_owner/author_public_observation_route.py");capture(r/"authoring/process_owner/observation_frames.pseudo")
  run("source-author",[sys.executable,author,"--runtime",r,"--hepta",a.hepta,"--output",out/"source"])
  for generated in (out/"source").iterdir():
   target=r/("scripts"if generated.suffix in [".py",".S"]else"native")/generated.name
   capture(target);assert generated.read_bytes()==target.read_bytes(),target
  relation=json.loads((out/"source/process_public_observation_route_composition.json").read_bytes())
  for path,pin in relation["whole_source_inputs"].items():assert PIN(capture(r/path))==pin,path
  native=capture(r/"scripts/hia_native_build.py");capture(r/"scripts/hia_native_loader.py")
  modules={}
  for label,source in [("frames","process_observation_frames.hepta"),("gateway","process_public_observation_gateway.hepta")]:
   name=a.module_prefix+"-"+label
   run(label,[sys.executable,native,"--hepta",a.hepta,"--build-root",a.native_build,"--source",r/"native"/source,"--name",name,"--transport","image","--buffer-profile","batch-plan.v1"])
   manifest=capture(a.native_build/"modules"/name/"manifest.json");v=json.loads(manifest.read_bytes())
   assert v["source_sha256"]==SHA((r/"native"/source).read_bytes())
   image=capture(manifest.parent/v["image"]);assert SHA(image.read_bytes())==v["image_sha256"]
   modules[label]=dict(path=str(manifest),**PIN(manifest))
  actor=capture(a.controller_build/"build.receipt.json")
  actor_meta=json.loads(actor.read_bytes());assert actor_meta["status"]=="CONSTRUCTED"and actor_meta["whole_native_packer_and_independent_complete_elf_equal"]
  for path,pin in actor_meta["whole_source_inputs"].items():assert PIN(capture(Path(path)))==pin,path
  assert PIN(capture(Path(actor_meta["executable"])))==actor_meta["executable_pin"]
  bank_author=capture(r/"scripts/build_process_role_bank.py")
  run("bank",[sys.executable,bank_author,"--runtime",r,"--hepta",a.bridge_source,"--bootstrap",a.bootstrap,"--controller-build",a.controller_build,"--output",out/"bank"])
  component_author=capture(r/"scripts/build_public_process_observation_hub.py")
  hub_meta=json.loads((a.hub_build/"BUILD.json").read_bytes())
  assert hub_meta["response_domain_successor"]["whole_predecessor_inverse_exact"]
  assert hub_meta["boundary"]=={"path":"asm/process_observation_hub.S",**PIN(capture(r/"asm/process_observation_hub.S"))}
  run("component",[sys.executable,component_author,"--runtime",r,"--hepta",a.hepta,"--bootstrap",a.native_build,"--hub-build",a.hub_build,"--bank-build",out/"bank","--frame-manifest",modules["frames"]["path"],"--output",out/"component","--module-name",a.module_prefix+"-linker"])
  loader_author=capture(r/"authoring/process_owner/author_component_loader.py");capture(r/"scripts/runtime_mcp_process_component.S")
  run("loader",[sys.executable,loader_author,"--runtime",r,"--component",out/"component","--output",out/"loader"])
  component=json.loads((out/"component/component.json").read_bytes())
  for key in ["hub_build","bank_build"]:
   binding=component["source_bindings"][key];assert PIN(capture(Path(binding["path"])))=={n:binding[n]for n in ["bytes","sha256"]}
  for path,pin in list(inputs.items()):assert PIN(Path(path))==pin,path
  report.update(status="PASS",manifests=modules,controller_receipt={"path":str(actor),**PIN(actor)},bank_receipt={"path":str(out/"bank/build.receipt.json"),**PIN(out/"bank/build.receipt.json")},component={"path":str(out/"component/component.json"),**PIN(out/"component/component.json")},loader={"path":str(out/"loader/BUILD.json"),**PIN(out/"loader/BUILD.json")},executable=component["executable"],normal_HIA_linker=True,whole_preexisting_executor_hub_source_retained=True,production_python=False,production_rust=False,elapsed_seconds=time.monotonic()-start)
 except BaseException as ex:report.update(status="FAILED",error=repr(ex),traceback=traceback.format_exc());raise
 finally:
  report.update(whole_source_inputs=inputs,steps=steps);(out/"build.receipt.json").write_bytes(ENC(report));print(json.dumps({k:v for k,v in report.items()if k not in ["whole_source_inputs","steps","traceback"]}),flush=True)
if __name__=="__main__":main()
