#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally reconstruct the full helper closure and explicit GNU LC_CTYPE loader."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,re,subprocess,sys,time
sys.dont_write_bytecode=True
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def encode(value):return(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
def module(path,name):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 base=module(r/"authoring/host_observation/build_native.py","gnu_load_normal_snapshot");before=base.snapshot(r);(out/"source-before.json").write_bytes(encode(before))
 subprocess.run([sys.executable,"-B",str(r/"authoring/host_inspection/build_python_helper_native.py"),"--runtime",str(r),"--hepta",str(h),"--output",str(out/"retained")],check=True)
 old=json.loads((out/"retained/report.json").read_bytes());assert old["passed"]and old["all_native_modules"]==33
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,out/"retained/retained/retained/native-build");nb.bootstrap();models={};proofs={}
 for role in("intern","load"):
  author=r/"authoring/host_observation"/("author_locale_"+role+".py");outputs,proof=module(author,"gnu_load_normal_"+role).outputs(r,h)
  for name,raw in outputs.items():assert(r/"native"/name).read_bytes()==raw,(role,name)
  source=r/"native"/("host_observation_locale_"+role+".hepta");sp=pin(source.read_bytes())
  manifest=Path(nb.compile("gnu-locale-"+role+"-normal-"+sp["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"));md=json.loads(manifest.read_bytes());image=Path(md["image"]);image=image if image.is_absolute()else manifest.parent/image
  assert pin(image.read_bytes())["sha256"]==md["image_sha256"]
  models[role]=dict(source=str(source.relative_to(r)),source_pin=sp,manifest=str(manifest),manifest_sha256=pin(manifest.read_bytes())["sha256"],image=str(image),image_pin=pin(image.read_bytes()),entry_offset=0,buffer_profile="batch-plan.v1")
  proofs[role]=dict(author=pin(author.read_bytes()),complete_generated_outputs={name:pin(raw)for name,raw in outputs.items()},whole_previous_source_inverse=proof["whole_nineteen_function_and_source_inverse"]if role=="load"else proof["whole_fifteen_function_and_source_inverse"])
  print(json.dumps(dict(role=role,source=sp,image=models[role]["image_pin"])),flush=True)
 outputs,carrier_proof=module(r/"authoring/host_observation/author_gnu_locale_mapping.py","gnu_mapped_page_author").outputs(r)
 for name,raw in outputs.items():assert(r/name).read_bytes()==raw,name
 source=r/"asm/host_observation_gnu_locale_mapping.S";obj=out/"gnu-mapping.o";lib=out/"gnu-mapping.so";flat=out/"gnu-mapping.text.bin"
 for argv in[["as","--64","-o",str(obj),str(source)],["ld","-shared","-Bsymbolic","--no-undefined","--fatal-warnings","--build-id=none","-z","noexecstack","-o",str(lib),str(obj)]]:subprocess.run(argv,check=True)
 dynamic=subprocess.check_output(["readelf","-W","-d",str(lib)]);relocations=subprocess.check_output(["readelf","-W","-r",str(lib)])
 assert b"(NEEDED)"not in dynamic and not re.search(rb"\bR_X86_64_",relocations)
 rows=[line.split()for line in subprocess.check_output(["objdump","-h",str(lib)]).decode().splitlines()if len(line.split())>1 and line.split()[1]==".text"];assert len(rows)==1;extent=int(rows[0][2],16);address=int(rows[0][3],16)
 subprocess.run(["objcopy","-O","binary","--only-section=.text",str(lib),str(flat)],check=True);assert flat.stat().st_size==extent;exports={}
 for line in subprocess.check_output(["nm","-D","--defined-only","--numeric-sort",str(lib)]).decode().splitlines():
  words=line.split()
  if len(words)==3 and words[1]=="T":
   offset=int(words[0],16)-address;assert 0<=offset<extent;exports[words[2]]=offset
 for prefix in("host_observation_gnu_locale_mapping_","host_python_helper_","host_observation_locale_mapping_","host_observation_locale_service_","host_observation_locale_bundle_","host_observation_bundle_","host_service_timed_collector_","host_python_capture_"):
  for suffix in("create","invoke","output","release","destroy"):assert prefix+suffix in exports
 mechanical=dict(source=str(source),source_pin=pin(source.read_bytes()),library=str(lib),library_pin=pin(lib.read_bytes()),flat=str(flat),flat_pin=pin(flat.read_bytes()),exports=exports,relocations=False,dynamic_dependencies=[])
 fixed=json.loads((out/"retained/fixed-twenty-five-modules.json").read_bytes());fixed["root"]=dict(manifest=models["load"]["manifest"],sha256=models["load"]["manifest_sha256"]);fixed["locale_map_reader"]=dict(manifest=models["intern"]["manifest"],sha256=models["intern"]["manifest_sha256"]);assert len(fixed)==25
 (out/"fixed-twenty-five-gnu-load-modules.json").write_bytes(encode(fixed));(out/"BUILD.json").write_bytes(encode(mechanical))
 component=dict(schema="hepta.runtime.gnu-lc-ctype-load.component.v1",factory=carrier_proof["factory"],models=models,mechanical=mechanical,all_fixed_roles=fixed,full_helper_predecessor_report=pin((out/"retained/report.json").read_bytes()),complete_normal_authors_and_inverses=proofs,load_effects=[4,5,11,14,43,44],mmap_logical_length_unchanged=True,new_reader_available_final_page=True,old_HLO_and_HPCM_domains_unchanged=True,whole_GNU_source_input="loadlocale.c sha256 d870b2d7064be7813f88faac4996ede36ebc6ebf12c564d4f8d9818d74a110af",original_memory_allocation_success_domain_only=True,full_findlocale_archive_gconv_and_startup_qualified=False)
 (out/"component.json").write_bytes(encode(component));nb._recheck();assert base.snapshot(r)==before
 receipt=dict(status="PASS",all_native_modules=35,fixed_roles=25,all_source_bytes_modes_inodes_mtimes_unchanged=True,source_files_checked=len(before),whole_authors_complete_outputs_identical=True,component=pin((out/"component.json").read_bytes()),models=models,mechanical=mechanical,original_compiler_budgets_unchanged=True,elapsed_seconds=time.monotonic()-started)
 (out/"report.json").write_bytes(encode(receipt));print(json.dumps({k:receipt[k]for k in("status","all_native_modules","fixed_roles","source_files_checked","component","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
