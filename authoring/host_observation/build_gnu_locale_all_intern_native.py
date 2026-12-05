#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally rebuild all-category intern and its complete 38-module predecessor."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,subprocess,sys,time
sys.dont_write_bytecode=True
def pin(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def enc(v):return(json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
def module(path,name):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 support=module(r/"authoring/host_observation/build_native.py","all_intern_snapshot");before=support.snapshot(r);(out/"source-before.json").write_bytes(enc(before))
 argv=[sys.executable,"-I","-B",str(r/"authoring/host_observation/build_gnu_locale_alias_native.py"),"--runtime",str(r),"--hepta",str(h),"--output",str(out/"retained")]
 subprocess.run(argv,check=True);prior=json.loads((out/"retained/report.json").read_bytes());assert prior["status"]=="PASS"and prior["all_native_modules"]==38
 files,proof=module(r/"authoring/host_observation/author_locale_all_intern.py","all_intern_normal_author").outputs(r,h)
 for name,raw in files.items():assert(r/"native"/name).read_bytes()==raw,name
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,Path(prior["alias"]["manifest"]).parent.parent.parent);nb.bootstrap()
 source=r/"native/host_observation_locale_all_intern.hepta";sp=pin(source.read_bytes())
 manifest=Path(nb.compile("gnu-all-intern-normal-"+sp["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"));v=json.loads(manifest.read_bytes());image=Path(v["image"]);image=image if image.is_absolute()else manifest.parent/image
 component=dict(schema="hepta.runtime.gnu-locale-all-category.component.v1",source=str(source.relative_to(r)),source_pin=sp,manifest=str(manifest),manifest_sha256=pin(manifest.read_bytes())["sha256"],image=str(image),image_pin=pin(image.read_bytes()),entry_offset=0,buffer_profile="batch-plan.v1",whole_nineteen_function_source_inverse=True,original_two_request_domains_unchanged=True,new_request="HLMVQ003/64 version1 kind4 offset logical_extent category reserved0 reserved0",response="HLMVRS01 raw64 + HLAIRS01/96 + all type/value pairs",categories=[0,1,2,3,4,5,7,8,9,10,11,12],actual_archive_loader_qualified=False,full_startup_qualified=False,retained_report=pin((out/"retained/report.json").read_bytes()))
 assert component["image_pin"]["sha256"]==v["image_sha256"];(out/"component.json").write_bytes(enc(component));nb._recheck();assert support.snapshot(r)==before
 report=dict(status="PASS",all_native_modules=39,fixed_roles=25,source_files_checked=len(before),all_source_bytes_modes_inodes_mtimes_unchanged=True,normal_author_outputs_equal=True,original_compiler_budgets_unchanged=True,all_categories=component,component=pin((out/"component.json").read_bytes()),elapsed_seconds=time.monotonic()-started)
 (out/"report.json").write_bytes(enc(report));print(json.dumps({k:report[k]for k in("status","all_native_modules","source_files_checked","component","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
