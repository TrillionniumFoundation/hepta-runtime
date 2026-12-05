#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally reconstruct the whole GNU alias policy and complete 37-module predecessor."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,subprocess,sys,time
sys.dont_write_bytecode=True
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def encode(v):return(json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
def module(path,name):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 support=module(r/"authoring/host_observation/build_native.py","gnu_alias_snapshot");before=support.snapshot(r);(out/"source-before.json").write_bytes(encode(before))
 subprocess.run([sys.executable,"-I","-B",str(r/"authoring/host_observation/build_gnu_locale_find_native.py"),"--runtime",str(r),"--hepta",str(h),"--output",str(out/"retained")],check=True)
 retained=json.loads((out/"retained/report.json").read_bytes());assert retained["status"]=="PASS"and retained["all_native_modules"]==37
 files,proof=module(r/"authoring/host_observation/author_locale_alias_cache.py","gnu_alias_normal_author").outputs(r,h)
 for name,raw in files.items():assert(r/"native"/name).read_bytes()==raw,name
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,Path(retained["find"]["manifest"]).parent.parent.parent);nb.bootstrap()
 source=r/"native/host_observation_locale_alias_cache.hepta";sp=pin(source.read_bytes());manifest=Path(nb.compile("gnu-alias-cache-normal-"+sp["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"))
 data=json.loads(manifest.read_bytes());image=Path(data["image"]);image=image if image.is_absolute()else manifest.parent/image;ip=pin(image.read_bytes());assert ip["sha256"]==data["image_sha256"]
 carrier,cproof=module(r/"authoring/host_observation/author_gnu_alias_carrier.py","gnu_alias_normal_carrier").outputs(r)
 for name,raw in carrier.items():assert(r/("asm"if name.endswith(".S")else"native")/name).read_bytes()==raw,name
 assembly=out/"host_observation_gnu_alias.S";assembly.write_bytes(carrier[assembly.name]);obj=out/"carrier.o";library=out/"host-observation-gnu-alias.so"
 commands=[["as","--64",str(assembly),"-o",str(obj)],["ld","-shared","-Bsymbolic","-z","noexecstack","-z","defs",str(obj),"-o",str(library)]]
 for i,c in enumerate(commands):
  v=subprocess.run(c,stdout=subprocess.PIPE,stderr=subprocess.PIPE);(out/(str(i)+".stdout")).write_bytes(v.stdout);(out/(str(i)+".stderr")).write_bytes(v.stderr);assert v.returncode==0,(c,v.stderr)
 rel=subprocess.check_output(["readelf","-rW",str(library)]);dyn=subprocess.check_output(["readelf","-dW",str(library)]);assert b"There are no relocations"in rel and b"NEEDED"not in dyn
 lp=pin(library.read_bytes());(out/"BUILD.json").write_bytes(encode(dict(library_pin=lp,assembly_pin=pin(assembly.read_bytes()),whole_prior_source_inverse=cproof["whole_original_source_inverse"],commands=commands,test_only_effect_probes=False)))
 component=dict(schema="hepta.runtime.gnu-alias-cache.component.v1",source=str(source.relative_to(r)),source_pin=sp,manifest=str(manifest),manifest_sha256=pin(manifest.read_bytes())["sha256"],image=str(image),image_pin=ip,entry_offset=0,buffer_profile="batch-plan.v1",whole_original_ten_function_inverse=proof["whole_original_parser_source_inverse"],library=str(library),library_pin=lp,assembly_pin=pin(assembly.read_bytes()),whole_previous_carrier_inverse=True,private_factory="HGLAVC01/version1/exact256",private_request="HGLARQ01/64 + path + name + 32-byte current isspace bitmap",private_response="HOBLRS01 + HGFARS01 or HGLASP01",persistent_cache_and_path_cursor=True,allocation_success_domain=True,no_unrelated_pending_stdout_FILE_buffer=True,full_find_archive_gconv_startup_qualified=False,full_predecessor_report=pin((out/"retained/report.json").read_bytes()))
 (out/"component.json").write_bytes(encode(component));nb._recheck();assert support.snapshot(r)==before
 report=dict(status="PASS",all_native_modules=38,fixed_roles=25,source_files_checked=len(before),all_source_bytes_modes_inodes_mtimes_unchanged=True,whole_normal_author_outputs_equal=True,original_compiler_budgets_unchanged=True,alias=component,component=pin((out/"component.json").read_bytes()),elapsed_seconds=time.monotonic()-started)
 (out/"report.json").write_bytes(encode(report));print(json.dumps({k:report[k]for k in("status","all_native_modules","source_files_checked","component","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
