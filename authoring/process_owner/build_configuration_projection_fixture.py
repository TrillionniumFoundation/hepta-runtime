#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind the full configuration successor to the original complete installed graph."""
from pathlib import Path
import argparse,copy,hashlib,json,struct,subprocess,sys,time
SHA=lambda b:hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","prior-fixture","projection-build","output"]:p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--prior-sha256",required=True);a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);start=time.monotonic()
 prior=a.prior_fixture.read_bytes();assert SHA(prior)==a.prior_sha256
 data=json.loads(prior);assert data["status"]=="PASS" and len(data["members"])==20 and data["public40byte_callable_direct"]
 build=json.loads(a.projection_build.read_bytes());assert build["status"]=="PASS"
 manifest=Path(build["manifest"]);assert SHA(manifest.read_bytes())==build["manifest_sha256"];native=json.loads(manifest.read_bytes())
 source=a.runtime/"native/process_configuration_projection.hepta"
 assert SHA(source.read_bytes())==native["source_sha256"]==build["source_sha256"]
 image=manifest.parent/native["image"];assert SHA(image.read_bytes())==native["image_sha256"]
 bindings={str(a.prior_fixture):dict(bytes=len(prior),sha256=SHA(prior)),str(a.projection_build):dict(bytes=a.projection_build.stat().st_size,sha256=SHA(a.projection_build.read_bytes()))}
 for member in data["members"]:
  m=Path(member["manifest"]);assert SHA(m.read_bytes())==member["manifest_sha256"]
  v=json.loads(m.read_bytes());s=Path(member["source"]);assert SHA(s.read_bytes())==member["source_sha256"]==v["source_sha256"]
  im=m.parent/v["image"];assert SHA(im.read_bytes())==member["image_sha256"]==v["image_sha256"]
  for q in [m,s,im]:bindings[str(q)]=dict(bytes=q.stat().st_size,sha256=SHA(q.read_bytes()))
 original_path=a.prior_fixture.parent/"combined.S";original=original_path.read_text();text=original;changes=[]
 def replace(old,new):
  nonlocal text
  assert text.count(old)==1,(old[:100],text.count(old));text=text.replace(old,new,1);changes.append(dict(before=old,after=new))
 def private(raw):
  before=raw
  for name in ["runtime_process_host_projection_entry","runtime_process_host_projection_image"]:raw=raw.replace(".global "+name+"\n","")
  raw=raw.replace("runtime_process_host_projection_image:\n    .quad 0\n","runtime_process_host_projection_image:\n    .quad process_host_projection_image\n",1)
  restored=raw.replace("runtime_process_host_projection_image:\n    .quad process_host_projection_image\n","runtime_process_host_projection_image:\n    .quad 0\n",1)
  for name in ["runtime_process_host_projection_entry","runtime_process_host_projection_image"]:restored=restored.replace(name+":\n",".global "+name+"\n"+name+":\n",1)
  assert restored==before
  return raw
 old=a.runtime/"scripts/runtime_mcp_process_host_bridge.S";new=a.runtime/"scripts/runtime_mcp_process_configuration_bridge.S"
 assert SHA(old.read_bytes())=="bff331f28e755259b5d90f48709f80c7f2e43be225a41db9d5f591190b97653e"
 replace(private(old.read_text()),private(new.read_text()))
 target=next(x for x in data["members"]if x["name"]=="complete-host-projection")
 previous=Path(target["manifest"]);meta=json.loads(previous.read_bytes());oldimage=previous.parent/meta["image"]
 replace('    .incbin "'+str(oldimage)+'"\n','    .incbin "'+str(image)+'"\n')
 inverse=text
 for row in reversed(changes):assert inverse.count(row["after"])==1;inverse=inverse.replace(row["after"],row["before"],1)
 assert inverse==original,"whole installed predecessor inverse"
 for q in [Path(__file__),source,old,new,original_path,manifest,image]:bindings[str(q)]=dict(bytes=q.stat().st_size,sha256=SHA(q.read_bytes()))
 (out/"combined.S").write_text(text);subprocess.run(["as","--64","-o",str(out/"bridge.o"),str(out/"combined.S")],check=True,capture_output=True)
 obj=(out/"bridge.o").read_bytes();entry=b"_start";wire=b"HIALNK01"+struct.pack("<3Q",1,len(entry),0)+entry+struct.pack("<Q",len(obj))+obj
 (out/"link.input.bin").write_bytes(wire);sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 lm=Path(data["native_linker_manifest"]);assert SHA(lm.read_bytes())==data["native_linker_sha256"]
 with NativeModule(lm,manifest_sha256=SHA(lm.read_bytes()))as linker:elf=linker.invoke(wire,output_capacity=8<<20,workspace_capacity=32<<20)
 executable=out/"bridge.elf";executable.write_bytes(elf);executable.chmod(0o500)
 header=subprocess.check_output(["readelf","-lW",str(executable)]);(out/"readelf.stdout").write_bytes(header)
 assert b"INTERP"not in header and b"RWE"not in header and b"GNU_STACK"in header
 for name,pin in bindings.items():assert len(Path(name).read_bytes())==pin["bytes"]and SHA(Path(name).read_bytes())==pin["sha256"],name
 current=copy.deepcopy(data);item=next(x for x in current["members"]if x["name"]=="complete-host-projection")
 item.update(manifest=str(manifest),manifest_sha256=SHA(manifest.read_bytes()),source=str(source),source_sha256=SHA(source.read_bytes()),image_sha256=SHA(image.read_bytes()),fresh_compile=True)
 current.update(schema="hepta.runtime.complete-config-projection.installed-fixture.v1",binary=str(executable),binary_sha256=SHA(elf),source_bindings=bindings,whole_prior_boundary_inverse=True,
  predecessor_manifest=str(a.prior_fixture),predecessor_sha256=SHA(prior),substitutions=changes,public_callable_source=dict(path=str(new),bytes=new.stat().st_size,sha256=SHA(new.read_bytes())),
  original_Host_domain_retained=True,new_configuration_domain="HCFCBQ01 -> HCFCPQ01 -> complete original RuntimeConfig Serialize",new_hosts_map_domain="HCFMBQ01 -> HCFMPQ01 -> complete original hosts map Serialize",actual_borrow_qualified=False,elapsed_seconds=time.monotonic()-start)
 (out/"result.json").write_text(json.dumps(current,sort_keys=True,indent=2)+"\n")
 print(json.dumps(dict(status="PASS",binary=str(executable),binary_sha256=SHA(elf),elapsed_seconds=current["elapsed_seconds"])),flush=True)
if __name__=="__main__":main()
