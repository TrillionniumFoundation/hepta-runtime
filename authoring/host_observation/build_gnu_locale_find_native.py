#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally reconstruct complete GNU finder policy and the frozen 36-module predecessor."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,subprocess,sys,time
sys.dont_write_bytecode=True
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def encode(value):return(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
def module(path,name):
 spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 support=module(r/"authoring/host_observation/build_native.py","gnu_find_snapshot");before=support.snapshot(r);(out/"source-before.json").write_bytes(encode(before))
 subprocess.run([sys.executable,"-I","-B",str(r/"authoring/host_observation/build_gnu_locale_graph_native.py"),"--runtime",str(r),"--hepta",str(h),"--output",str(out/"retained")],check=True)
 retained=json.loads((out/"retained/report.json").read_bytes());assert retained["status"]=="PASS"and retained["all_native_modules"]==36
 files,proof=module(r/"authoring/host_observation/author_locale_find.py","gnu_find_author_normal").outputs(r,h)
 for name,raw in files.items():assert(r/"native"/name).read_bytes()==raw,name
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,Path(retained["graph"]["manifest"]).parent.parent.parent);nb.bootstrap()
 source=r/"native/host_observation_locale_find.hepta";sp=pin(source.read_bytes());manifest=Path(nb.compile("gnu-locale-find-normal-"+sp["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"))
 data=json.loads(manifest.read_bytes());image=Path(data["image"]);image=image if image.is_absolute()else manifest.parent/image;ip=pin(image.read_bytes());assert ip["sha256"]==data["image_sha256"]
 component=dict(schema="hepta.runtime.gnu-locale-find.component.v1",source=str(source.relative_to(r)),source_pin=sp,manifest=str(manifest),manifest_sha256=pin(manifest.read_bytes())["sha256"],image=str(image),image_pin=ip,entry_offset=0,buffer_profile="batch-plan.v1",normal_author=pin((r/"authoring/host_observation/author_locale_find.py").read_bytes()),whole_twenty_seven_function_source_inverse=proof["whole_twenty_seven_function_and_source_inverse"],generated_outputs={name:pin(raw)for name,raw in files.items()},full_predecessor_report=pin((out/"retained/report.json").read_bytes()),persistent_owned_state=True,private_protocol="HGFIRQ01/HGFIRS01 version1 find/remove, HGFIA001 asynchronous child actions, original graph plus independent whole snapshots",original_allocator_success_domain=True,full_findlocale_control_policy_included=True,actual_filesystem_alias_archive_gconv_qualified=False)
 (out/"component.json").write_bytes(encode(component));nb._recheck();assert support.snapshot(r)==before
 report=dict(status="PASS",all_native_modules=37,fixed_roles=25,source_files_checked=len(before),all_source_bytes_modes_inodes_mtimes_unchanged=True,whole_normal_author_outputs_equal=True,original_compiler_budgets_unchanged=True,component=pin((out/"component.json").read_bytes()),find=component,elapsed_seconds=time.monotonic()-started)
 (out/"report.json").write_bytes(encode(report));print(json.dumps({k:report[k]for k in("status","all_native_modules","source_files_checked","component","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
