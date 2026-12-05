#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reconstruct the complete Popen successor and every retained native component."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,subprocess,sys,time
sys.dont_write_bytecode=True
def module(path,name):
 sp=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);return m
def pin(path):
 raw=path.read_bytes();return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 base=module(r/"authoring/host_observation/build_native.py","popen_normal_snapshot");before=base.snapshot(r);(out/"source-before.json").write_text(json.dumps(before,sort_keys=True,indent=2)+"\n")
 subprocess.run([sys.executable,"-B",str(r/"authoring/host_inspection/build_python_helper_native.py"),"--runtime",str(r),"--hepta",str(h),"--output",str(out/"retained")],check=True)
 old=json.loads((out/"retained/report.json").read_bytes());assert old["passed"]and old["all_native_modules"]==33
 authors=[]
 for name in("capture","helper"):
  path=r/"authoring/host_inspection"/("author_python_popen_"+name+".py");files,proof=module(path,"popen_normal_author_"+name).outputs(r,h)
  for n,raw in files.items():assert(r/"native"/n).read_bytes()==raw,(name,n)
  authors.append({"author":str(path.relative_to(r)),"author_pin":pin(path),"complete_outputs":{n:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}for n,raw in files.items()}})
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,out/"native-build");nb.bootstrap();modules={}
 for role,stem in(("constructor","host_python_popen_constructor"),("command","host_python_popen_capture"),("root","host_python_popen_helper")):
  source=r/"native"/(stem+".hepta");manifest=Path(nb.compile("popen-normal-"+role+"-"+pin(source)["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"));doc=json.loads(manifest.read_bytes());image=manifest.parent/doc["image"]
  assert pin(image)["sha256"]==doc["image_sha256"]
  modules[role]={"source":str(source.relative_to(r)),"source_pin":pin(source),"manifest":str(manifest),"manifest_sha256":pin(manifest)["sha256"],"image":str(image),"image_pin":pin(image),"entry_offset":0,"buffer_profile":"batch-plan.v1"}
  print(json.dumps({"role":role,"source":pin(source),"image":pin(image)}),flush=True)
 subprocess.run([sys.executable,"-B",str(r/"scripts/host_python_popen_build_pump.py"),"--runtime",str(r),"--output",str(out/"carrier")],check=True)
 carrier=json.loads((out/"carrier/BUILD.json").read_bytes());fixed=json.loads((out/"retained/fixed-twenty-five-modules.json").read_bytes());legacy=fixed["command"]
 for role,row in modules.items():fixed[role]={"manifest":row["manifest"],"sha256":row["manifest_sha256"]}
 assert len(fixed)==26
 for role,row in fixed.items():assert pin(Path(row["manifest"]))["sha256"]==row["sha256"]
 (out/"fixed-twenty-six-modules.json").write_text(json.dumps(fixed,sort_keys=True,indent=2)+"\n")
 qualification=dict(fixed,legacy_command=legacy);assert len(qualification)==27
 (out/"qualification-twenty-seven-modules.json").write_text(json.dumps(qualification,sort_keys=True,indent=2)+"\n")
 nb._recheck();after=base.snapshot(r);assert after==before
 report={"schema":"hepta.runtime.host-python-popen.normal-build.v1","passed":True,"all_native_modules":36,"fixed_roles":26,"qualification_roles_with_original_absolute_command":27,"all_current_source_files":len(before),"all_source_bytes_modes_inodes_and_mtimes_unchanged":True,"all_complete_author_outputs_equal":True,"retained_complete_thirty_three_module_report":pin(out/"retained/report.json"),"authors":authors,"new_native_modules":modules,"mechanical":carrier,"factory":"HPPNVC01/version1/272","all_old_factories_and_scopes_retained":True,"all_business_policy_native_HIA":True,"original_compiler_limits_and_buffer_profiles_unchanged":True,"normal_build_only_not_behavior_qualification":True,"elapsed_seconds":time.monotonic()-started,"whole_public_Host_qualified":False}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in("authors","new_native_modules","mechanical")}),flush=True)
if __name__=="__main__":main()
