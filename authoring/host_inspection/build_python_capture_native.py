#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally rebuild the complete retained locale/service closure and native command capture."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,subprocess,sys
sys.dont_write_bytecode=True
def module(p,name):
 spec=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def pin(p):
 b=p.read_bytes();return {"bytes":len(b),"sha256":sha256(b).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 base=module(r/"authoring/host_observation/build_native.py","capture_source_snapshot");before=base.snapshot(r)
 (out/"source-before.json").write_text(json.dumps(before,sort_keys=True,indent=2)+"\n")
 retained=module(r/"authoring/host_observation/build_locale_service_native.py","capture_retained_locale_service")
 retained_receipt=retained.build(r,r,h,out/"native-build",out/"retained")
 old=json.loads((out/"retained/component.json").read_bytes())
 author=module(r/"authoring/host_inspection/author_python_capture.py","capture_complete_author");files,proof=author.outputs(r,h)
 for name,raw in files.items():assert(r/"native"/name).read_bytes()==raw,name
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,out/"native-build");nb.bootstrap();source=r/"native/host_python_capture.hepta"
 manifest=Path(nb.compile("host-python-capture-normal-"+pin(source)["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"));doc=json.loads(manifest.read_bytes());image=Path(doc["image"])
 if not image.is_absolute():image=manifest.parent/image
 assert pin(image)["sha256"]==doc["image_sha256"]
 current={"manifest":str(manifest),"manifest_sha256":pin(manifest)["sha256"],"image":str(image),"image_pin":pin(image),"source_pin":pin(source)}
 subprocess.run([sys.executable,"-B",str(r/"scripts/host_python_capture_build_pump.py"),"--runtime",str(r),"--output",str(out/"carrier")],check=True)
 carrier=json.loads((out/"carrier/BUILD.json").read_bytes());fixed=dict(old["fixed_nineteen_roles"]);fixed["command"]={"manifest":str(manifest),"sha256":pin(manifest)["sha256"]}
 (out/"fixed-nineteen-capture-modules.json").write_text(json.dumps(fixed,sort_keys=True,indent=2)+"\n")
 nb._recheck();assert base.snapshot(r)==before
 report={"schema":"hepta.runtime.host-python-capture.normal-build.v1","passed":True,"all_current_source_files":len(before),"all_source_bytes_modes_inodes_and_mtimes_unchanged":True,"normal_authors_complete_source_and_compositions_equal":True,"all_native_modules":len(old["modules"])+1,"python_capture":current,"mechanical":carrier,"retained_component":pin(out/"retained/component.json"),"retained_receipt":retained_receipt,"original_compiler_limits_and_buffers_unchanged":True,"whole_Popen_constructor_failure_lifetime_qualified":False,"arbitrary_absolute_path_posix_spawn_fault_domain_qualified":False,"whole_public_Host_qualified":False}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({"passed":True,"native_modules":report["all_native_modules"],"source_files":len(before),"image":current["image_pin"],"report":str(out/"report.json")}),flush=True)
if __name__=="__main__":main()
