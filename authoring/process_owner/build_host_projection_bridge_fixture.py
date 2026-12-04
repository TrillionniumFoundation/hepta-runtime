#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally qualify the public callable against the same complete installed graph."""
from pathlib import Path
import argparse,hashlib,json,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2]
SHA=lambda b:hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","boundary-root","retained-source","base-build","hepta","native-build","output"]:p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--base-sha256",required=True)
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 prior=out/(out.name+"-original")
 author=a.runtime/"authoring/process_owner/build_host_projection_fixture.py"
 args=[sys.executable,str(author)]
 for n in ["runtime","boundary_root","retained_source","base_build","hepta","native_build"]:args+=["--"+n.replace("_","-"),str(getattr(a,n))]
 args+=["--base-sha256",a.base_sha256,"--output",str(prior)]
 subprocess.run(args,check=True)
 data=json.loads((prior/"result.json").read_bytes());assert data["status"]=="PASS" and len(data["members"])==20
 original=(prior/"combined.S").read_text();text=original;changes=[]
 def replace(old,new):
  nonlocal text
  assert text.count(old)==1,(old[:100],text.count(old))
  text=text.replace(old,new,1);changes.append(dict(before=old,after=new))
 start=text.index("    cmp r14,18\n    jne process_host_fixture_original_call\n")
 end=text.index("process_host_fixture_result:\n",start)+len("process_host_fixture_result:\n")
 replace(text[start:end],"    mov rdi, rbx\n    mov rsi, r13\n    mov r8, r14\n    call runtime_grow_owned_flat\n    mov [r12 + 144], rax\n")
 replace("    .quad process_host_projection_image\n","    .quad runtime_process_host_projection_entry\n")
 bridge=a.runtime/"scripts/runtime_mcp_process_host_bridge.S";code=bridge.read_text();private=code
 for name in ["runtime_process_host_projection_entry","runtime_process_host_projection_image"]:private=private.replace(".global "+name+"\n","")
 anchor="runtime_process_host_projection_image:\n    .quad 0\n";bind="runtime_process_host_projection_image:\n    .quad process_host_projection_image\n"
 assert private.count(anchor)==1;private=private.replace(anchor,bind,1)
 restored=private.replace(bind,anchor,1)
 for name in ["runtime_process_host_projection_entry","runtime_process_host_projection_image"]:restored=restored.replace(name+":\n",".global "+name+"\n"+name+":\n",1)
 assert restored==code,"whole production callable restoration"
 inverse=text
 for row in reversed(changes):inverse=inverse.replace(row["after"],row["before"],1)
 assert inverse==original,"whole original installed fixture restoration"
 text+="\n.section .text\n"+private
 (out/"combined.S").write_text(text)
 subprocess.run(["as","--64","-o",str(out/"bridge.o"),str(out/"combined.S")],capture_output=True,check=True)
 obj=(out/"bridge.o").read_bytes();entry=b"_start";wire=b"HIALNK01"+struct.pack("<3Q",1,len(entry),0)+entry+struct.pack("<Q",len(obj))+obj
 (out/"link.input.bin").write_bytes(wire);sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 lm=Path(data["native_linker_manifest"]);assert SHA(lm.read_bytes())==data["native_linker_sha256"]
 with NativeModule(lm,manifest_sha256=SHA(lm.read_bytes())) as linker:elf=linker.invoke(wire,output_capacity=8<<20,workspace_capacity=32<<20)
 binary=out/"bridge.elf";binary.write_bytes(elf);binary.chmod(0o500)
 header=subprocess.run(["readelf","-lW",str(binary)],capture_output=True,check=True).stdout;(out/"readelf.stdout").write_bytes(header)
 assert b"INTERP"not in header and b"RWE"not in header and b"GNU_STACK"in header
 data.update(schema="hepta.runtime.installed-complete-host-public-callable-fixture.v1",binary=str(binary),binary_sha256=SHA(elf),
  predecessor_manifest=str(prior/"result.json"),predecessor_sha256=SHA((prior/"result.json").read_bytes()),public40byte_callable_direct=True,
  public_callable_source=dict(path=str(bridge),bytes=len(code.encode()),sha256=SHA(code.encode())),whole_prior_boundary_inverse=True,
  substitutions=changes,actual_borrow_qualified=False,elapsed_seconds=time.monotonic()-started)
 (out/"result.json").write_text(json.dumps(data,indent=2,sort_keys=True)+"\n")
 print(json.dumps(dict(status="PASS",binary=str(binary),binary_sha256=SHA(elf),elapsed_seconds=data["elapsed_seconds"])),flush=True)
if __name__=="__main__":main()
