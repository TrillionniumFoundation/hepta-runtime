#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Join the complete retained config graph to its real typed borrow and HIA Host leaf."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,re,struct,subprocess,sys,time
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
SHA=lambda b:hashlib.sha256(b).hexdigest()
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def pin(path):
 raw=path.read_bytes();return dict(bytes=len(raw),sha256=SHA(raw))
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","boundary-root","retained-source","base-build","hepta","native-build","output"]:p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--base-sha256",required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);q=a.retained_source.resolve(strict=True);u=a.boundary_root.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 assert SHA(a.base_build.read_bytes())==a.base_sha256
 prior=json.loads(a.base_build.read_bytes());assert prior["status"]=="PASS" and prior["current_host20_leaf_profile"] and len(prior["members"])==19
 producer=r/"scripts/hia_native_config_span_build.py";assert SHA(producer.read_bytes())=="95ce28672acb629e8d02cc5d21ae8380b7d1fc3c95abe03ca567b33fed1f5276"
 original=load("_host_complete_borrow_boundary",producer);old_bind=original.source_check(q)
 members=copy.deepcopy(prior["members"]);images={};configuration={};bindings={str(a.base_build):pin(a.base_build)}
 for row in members:
  mp=Path(row["manifest"]);assert SHA(mp.read_bytes())==row["manifest_sha256"]
  md=json.loads(mp.read_bytes());source=mp.parent/md["source"];ip=mp.parent/md["image"]
  assert SHA(source.read_bytes())==row["source_sha256"]==md["source_sha256"]
  assert SHA(ip.read_bytes())==row["image_sha256"]==md["image_sha256"]
  assert md["compiler_commit"]=="d3e2c90173cf733e42b299d0c4274df4b593a12f" and md["compiler_sha256"]=="bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
  for pp in [mp,source,ip]:bindings[str(pp)]=pin(pp)
  if row["name"].startswith("config-"):configuration[row["name"][7:]]=ip
  else:images[row["slot"]]=ip
 images[11]=configuration["owner"]
 declarations=json.loads((q/"tests/hia_native/config_span/graph_sources.json").read_bytes())
 baseline,allocator=original.boundary_source(q,declarations,images,configuration)
 subprocess.run([sys.executable,str(r/"authoring/process_owner/author_host_projection.py"),"--runtime",str(r),"--hepta",str(a.hepta),"--output",str(out/"projection-author")],check=True)
 for suffix in [".hepta","_composition.json"]:
  name="process_host_projection"+suffix
  assert (out/"projection-author"/name).read_bytes()==(r/"native"/name).read_bytes()
 subprocess.run([sys.executable,str(r/"authoring/process_owner/author_typed_borrow.py"),"--runtime",str(u),"--output",str(out/"borrow-author")],check=True)
 assert (out/"borrow-author/runtime_mcp_configuration_typed_borrow.S").read_bytes()==(r/"scripts/runtime_mcp_configuration_typed_borrow.S").read_bytes()
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 native=NativeBuild(a.hepta,a.native_build);native.bootstrap()
 label=re.sub("[^A-Za-z0-9_-]","-",out.name)[:60]
 manifest=native.compile(label+"-host-projection",r/"native/process_host_projection.hepta",standalone=None,buffer_profile="batch-plan.v1")
 md=json.loads(manifest.read_bytes());ip=manifest.parent/md["image"]
 members.append(dict(name="complete-host-projection",slot=18,public_slot=113,manifest=str(manifest),manifest_sha256=SHA(manifest.read_bytes()),source=str(manifest.parent/md["source"]),source_sha256=md["source_sha256"],image_sha256=md["image_sha256"]))
 text=baseline;steps=[]
 def replace(before,after):
  nonlocal text
  assert text.count(before)==1,("source anchor",before[:160],text.count(before))
  text=text.replace(before,after,1);steps.append(dict(before=before,after=after))
 replace(".equ RG_SLOTS, 18\n",".equ RG_SLOTS, 19\n")
 match=re.search(r"grow_fixture_images:\n(?:    \.quad [^\n]+\n){18}",text);assert match
 replace(match.group(),match.group()+"    .quad process_host_projection_image\n")
 replace("    mov rax, [rdx + 8]\n    cmp rax, 7\n    jb runtime_grow_bad\n    cmp rax, 8\n    ja runtime_grow_bad\n","    mov rax, [rdx + 8]\n    cmp rax, 1\n    jb runtime_grow_bad\n    cmp rax, 18\n    ja runtime_grow_bad\n")
 replace("    mov r13, [rbx + 32]\n    cmp ebp, 10\n","    mov r13, [rbx + 32]\n    cmp ebp,18\n    je process_grow_host_result\n    cmp ebp, 10\n")
 replace("    mov rdi, rbx\n    mov rsi, r13\n    mov r8, r14\n    call runtime_grow_owned_flat\n    mov [r12 + 144], rax\n","    cmp r14,18\n    jne process_host_fixture_original_call\n    mov rdi,rbx\n    mov rsi,r13\n    mov rdx,[r12+248]\n    call process_host_borrow_prepare\n    cmp rax,-4095\n    jae process_host_fixture_bad\n    mov [r12+32],rax\n    mov [r12+40],r8\n    mov rdi,rax\n    mov rsi,rdx\n    mov r8d,18\n    call runtime_grow_owned_flat\n    mov [r12+144],rax\n    mov rdi,[r12+32]\n    mov rsi,[r12+40]\n    add rsi,4096\n    mov eax,11\n    syscall\n    test rax,rax\n    jnz grow_fixture_fatal\n    jmp process_host_fixture_result\nprocess_host_fixture_bad:\n    mov eax,RG_INVALID\n    mov [r12+144],rax\n    mov rdx,[r15+8]\n    mov [rdx+18*64+48],rax\n    mov qword ptr [rdx+18*64+56],0\n    jmp process_host_fixture_result\nprocess_host_fixture_original_call:\n    mov rdi, rbx\n    mov rsi, r13\n    mov r8, r14\n    call runtime_grow_owned_flat\n    mov [r12 + 144], rax\nprocess_host_fixture_result:\n")
 # The new pure leaf cannot issue child actions; append its zero action table entry.
 start=text.index("runtime_grow_action_magics:\n");end=text.index("runtime_grow_context_targets:\n",start)
 action=text[start:end];replace(action,action+"    .quad 0\n")
 inverse=text
 for row in reversed(steps):
  assert inverse.count(row["after"])==1,row["after"][:80]
  inverse=inverse.replace(row["after"],row["before"],1)
 assert inverse==baseline,"whole original boundary inverse"
 pair=u/"scripts/runtime_mcp_configuration_borrow.S";typed=r/"scripts/runtime_mcp_configuration_typed_borrow.S"
 assert pin(pair)==dict(bytes=1861,sha256="2779e6e35e4e3f5781e0e95f97c9babf8d52dc8882b2d6824471d5f2695bf02d")
 extra=(HERE/"host_projection_fixture.S").read_text()
 for pp in [pair,typed]:
  raw=pp.read_text();exports=re.findall(r"^\.global ([A-Za-z_][A-Za-z_0-9]*)$",raw,re.M)
  private=raw
  for name in exports:private=private.replace(".global "+name+"\n","")
  restored=private
  for name in exports:restored=restored.replace(name+":\n",".global "+name+"\n"+name+":\n",1)
  assert restored==raw,"whole borrow export-only inverse"
  extra+="\n.section .text\n"+private;bindings[str(pp)]=pin(pp)
 extra+="\n.section .text\n.balign 16\nprocess_host_projection_image:\n    .incbin "+json.dumps(str(ip))+"\n"
 text+="\n.section .text\n"+extra
 (out/"combined.S").write_text(text);(out/"boundary-proof.json").write_text(json.dumps(dict(whole_original_boundary_inverse=True,baseline=pin(a.base_build),original_boundary=dict(bytes=len(baseline.encode()),sha256=SHA(baseline.encode())),substitutions=steps,extra_source=dict(bytes=len(extra.encode()),sha256=SHA(extra.encode()))),indent=2,sort_keys=True)+"\n")
 subprocess.run(["as","--64","-o",str(out/"bridge.o"),str(out/"combined.S")],capture_output=True,check=True)
 obj=(out/"bridge.o").read_bytes();entry=b"_start";wire=b"HIALNK01"+struct.pack("<3Q",1,len(entry),0)+entry+struct.pack("<Q",len(obj))+obj
 (out/"link.input.bin").write_bytes(wire)
 from hia_native_loader import NativeModule
 linker=Path(prior["native_linker_manifest"]);assert SHA(linker.read_bytes())==prior["native_linker_sha256"]
 with NativeModule(linker,manifest_sha256=SHA(linker.read_bytes())) as link:elf=link.invoke(wire,output_capacity=8<<20,workspace_capacity=32<<20)
 binary=out/"bridge.elf";binary.write_bytes(elf);binary.chmod(0o500)
 header=subprocess.run(["readelf","-lW",str(binary)],capture_output=True,check=True).stdout;(out/"readelf.stdout").write_bytes(header)
 assert b"INTERP" not in header and b"RWE" not in header and b"GNU_STACK" in header
 native._recheck();assert original.source_check(q)==old_bind
 assert {name:pin(Path(name)) for name in bindings}==bindings
 result=dict(schema="hepta.runtime.installed-complete-host-fixture.v1",status="PASS",binary=str(binary),binary_sha256=SHA(elf),members=members,
  baseline_manifest=str(a.base_build),baseline_sha256=a.base_sha256,whole_original_boundary_inverse=True,original_allocator_sha256=allocator,
  private_projector_slot=18,public_projector_slot=113,private_request="HCFHBQ01, selector-magic, original-opaque, original-owner-token, original-legacy-token; exactly40 bytes",
  original_controls_retained=True,source_bindings=bindings,native_linker_manifest=str(linker),native_linker_sha256=SHA(linker.read_bytes()),
  actual_borrow_qualified=False,public_process_business_qualified=False,elapsed_seconds=time.monotonic()-started)
 (out/"result.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n");print(json.dumps(dict(status="PASS",binary=str(binary),binary_sha256=SHA(elf),members=len(members),elapsed_seconds=result["elapsed_seconds"])),flush=True)
if __name__=="__main__":main()
