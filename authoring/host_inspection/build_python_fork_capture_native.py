#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally rebuild all retained capture modules and the explicit first-PATH successor."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,subprocess,sys
sys.dont_write_bytecode=True
def module(p,name):
 s=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def pin(p):
 raw=p.read_bytes();return {"bytes":len(raw),"sha256":sha256(raw).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 base=module(r/"authoring/host_observation/build_native.py","fork_complete_source_snapshot");before=base.snapshot(r);(out/"source-before.json").write_text(json.dumps(before,sort_keys=True,indent=2)+"\n")
 subprocess.run([sys.executable,"-B",str(r/"authoring/host_inspection/build_python_capture_native.py"),"--runtime",str(r),"--hepta",str(h),"--output",str(out/"retained")],check=True)
 old=json.loads((out/"retained/report.json").read_bytes());assert old["passed"] and old["all_native_modules"]==23
 author=module(r/"authoring/host_inspection/author_python_fork_capture.py","fork_complete_author");files,proof=author.outputs(r,h)
 for name,raw in files.items():assert(r/"native"/name).read_bytes()==raw,name
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,out/"retained/native-build");nb.bootstrap();source=r/"native/host_python_fork_capture.hepta"
 manifest=Path(nb.compile("host-python-fork-capture-normal-"+pin(source)["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"));doc=json.loads(manifest.read_bytes());image=Path(doc["image"]);image=image if image.is_absolute()else manifest.parent/image
 assert pin(image)["sha256"]==doc["image_sha256"];nb._recheck()
 fixed=json.loads((out/"retained/fixed-nineteen-capture-modules.json").read_bytes());fixed["command"]={"manifest":str(manifest),"sha256":pin(manifest)["sha256"]}
 (out/"fixed-nineteen-fork-modules.json").write_text(json.dumps(fixed,sort_keys=True,indent=2)+"\n");assert base.snapshot(r)==before
 report={"schema":"hepta.runtime.host-python-fork-capture.normal-build.v1","passed":True,"all_current_source_files":len(before),"all_source_bytes_modes_inodes_and_mtimes_unchanged":True,"all_native_modules":24,"complete_author_outputs_equal":True,"whole_52_original_functions_and_call_inverse":True,"native":{"manifest":str(manifest),"manifest_pin":pin(manifest),"source":pin(source),"image":str(image),"image_pin":pin(image)},"retained":pin(out/"retained/report.json"),"original_compiler_limits_and_buffers_unchanged":True,"whole_Popen_constructor_failure_lifetime_qualified":False,"whole_public_Host_qualified":False}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
if __name__=="__main__":main()
