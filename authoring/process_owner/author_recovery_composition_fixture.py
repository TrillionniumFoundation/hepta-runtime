#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Install the two-version Process bridge into the complete retained physical graph."""
from pathlib import Path
import argparse,hashlib,json,struct,subprocess,sys,time
SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda p:dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","retained-build","loader-build","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);start=time.monotonic()
 previous=a.retained_build/"result.json";prior=json.loads(previous.read_bytes())
 assert prior["status"]=="PASS"and len(prior["members"])==20 and prior["whole_retained_boundary_inverse"]and prior["original_host_projection_descriptor_preserved"]
 old=(r/"scripts/runtime_mcp_process_bridge.S").read_bytes();new=(r/"scripts/runtime_mcp_process_recovery_bridge.S").read_bytes()
 assert SHA(old)=="e43f0cac3030555252b3c5046fc067bb4e553847201b2ee473f2da63cfd1a51c"
 assert SHA(new)=="832d63ce621ae1c18d6cb87e3827621096d88bf4bbccab4e5cba53bd894ec419"
 source=(a.retained_build/"combined.S").read_bytes();assert source.count(old)==1
 retained_bridge_report=Path(prior["retained"]["path"]);assert PIN(retained_bridge_report)=={k:prior["retained"][k]for k in ["bytes","sha256"]}
 retained_bridge=json.loads(retained_bridge_report.read_bytes());retained_loader_report=Path(retained_bridge["loader"]["path"])
 assert PIN(retained_loader_report)=={k:retained_bridge["loader"][k]for k in ["bytes","sha256"]}
 retained_loader=json.loads(retained_loader_report.read_bytes());old_loader_path=retained_loader_report.parent/"loader.S";old_loader=old_loader_path.read_bytes()
 current_loader_path=a.loader_build/"loader.S";new_loader=current_loader_path.read_bytes();current_loader=json.loads((a.loader_build/"BUILD.json").read_bytes())
 assert retained_loader["whole_source_exact"]and current_loader["whole_source_exact"]
 assert PIN(old_loader_path)==retained_loader["assembly"]and PIN(current_loader_path)==current_loader["assembly"]
 assert retained_loader["source"]==current_loader["source"]
 assert source.count(old_loader)==1
 result=source.replace(old,new).replace(old_loader,new_loader)
 assert result.count(new)==1 and result.count(new_loader)==1 and result.replace(new,old).replace(new_loader,old_loader)==source
 (out/"combined.S").write_bytes(result)
 q=subprocess.run(["as","--64","--fatal-warnings","-o",str(out/"bridge.o"),str(out/"combined.S")],capture_output=True)
 (out/"as.stdout").write_bytes(q.stdout);(out/"as.stderr").write_bytes(q.stderr);assert q.returncode==0,q.stderr
 obj=(out/"bridge.o").read_bytes();entry=b"_start";wire=b"HIALNK01"+struct.pack("<3Q",1,len(entry),0)+entry+struct.pack("<Q",len(obj))+obj
 (out/"link.input.bin").write_bytes(wire);sys.path.insert(0,str(r/"scripts"));from hia_native_loader import NativeModule
 lm=Path(prior["native_linker_manifest"]);assert SHA(lm.read_bytes())==prior["native_linker_sha256"]
 with NativeModule(lm,manifest_sha256=SHA(lm.read_bytes()))as module:elf=module.invoke(wire,output_capacity=8<<20,workspace_capacity=32<<20)
 binary=out/"bridge.elf";binary.write_bytes(elf);binary.chmod(0o500)
 report=dict(schema="hepta.runtime.process-public-recovery-installed-fixture.v1",status="PASS",binary=str(binary),binary_sha256=SHA(elf),members=prior["members"],whole_retained_boundary_inverse=True,original_host_projection_descriptor_preserved=True,private_process_descriptor_separate=True,projection_operation=7,
  retained={"path":str(previous),**PIN(previous)},whole_retained_assembly=PIN(a.retained_build/"combined.S"),production_bridge={"path":"scripts/runtime_mcp_process_recovery_bridge.S",**PIN(r/"scripts/runtime_mcp_process_recovery_bridge.S")},retained_bridge=PIN(r/"scripts/runtime_mcp_process_bridge.S"),
  loader={"path":str(a.loader_build/"BUILD.json"),**PIN(a.loader_build/"BUILD.json")},retained_loader={"path":str(retained_loader_report),**PIN(retained_loader_report)},whole_mapper_source_unchanged=True,native_linker_manifest=str(lm),native_linker_sha256=SHA(lm.read_bytes()),actual_installed_gate=False,public_process_business=False,elapsed_seconds=time.monotonic()-start)
 (out/"result.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in ["status","binary","binary_sha256","elapsed_seconds"]}),flush=True)
if __name__=="__main__":main()
