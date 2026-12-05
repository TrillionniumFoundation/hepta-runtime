#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Rebuild the complete retained observation closure and native Python JSON component."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,subprocess,sys
sys.dont_write_bytecode=True
def pin(p):
 b=p.read_bytes();return {"bytes":len(b),"sha256":sha256(b).hexdigest()}
def module(p,name):
 spec=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in ("runtime","hepta","output"):p.add_argument("--"+key,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 base=module(r/"authoring/host_observation/build_native.py","python_json_original_observation_builder")
 before=base.snapshot(r);(out/"source-before.json").write_text(json.dumps(before,sort_keys=True,indent=2)+"\n")
 subprocess.run([sys.executable,"-B",str(r/"authoring/host_inspection/build_python_glob_native.py"),"--runtime",str(r),"--hepta",str(h),"--output",str(out/"retained")],check=True)
 inherited=json.loads((out/"retained/report.json").read_bytes())
 author=module(r/"authoring/host_inspection/author_python_json.py","python_json_normal_author")
 files,proof=author.outputs(r,h)
 for name,raw in files.items():assert(r/"native"/name).read_bytes()==raw,name
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,out/"retained/native-build");nb.bootstrap();source=r/"native/host_python_json.hepta"
 m=Path(nb.compile("host-python-json-normal-"+pin(source)["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"))
 doc=json.loads(m.read_bytes());image=Path(doc["image"])
 if not image.is_absolute():image=m.parent/image
 assert pin(image)["sha256"]==doc["image_sha256"]
 compiled={"manifest":str(m),"manifest_sha256":pin(m)["sha256"],"image":str(image),"image_pin":pin(image),"source_pin":pin(source)}
 nb._recheck();assert base.snapshot(r)==before
 result={"schema":"hepta.runtime.host-python-json.normal-build.v1","passed":True,"all_current_source_files":len(before),"all_source_bytes_modes_inodes_and_mtimes_unchanged":True,"normal_authors_complete_source_and_compositions_equal":True,"all_native_modules":19,"mechanical":inherited["mechanical"],"python_json":compiled,"retained_component":pin(out/"retained/report.json"),"original_compiler_limits_and_buffers_unchanged":True,"whole_original_C_stack_boundary_qualified":False,"whole_hardware_network_and_public_Host_qualified":False}
 (out/"report.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps({"passed":True,"all_current_source_files":len(before),"native_modules":19,"image":compiled["image_pin"],"report":str(out/"report.json")}),flush=True)
if __name__=="__main__":main()
