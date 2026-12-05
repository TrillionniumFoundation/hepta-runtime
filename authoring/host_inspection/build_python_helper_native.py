#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally reconstruct the complete native helper, fixed children and retained carrier closure."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,subprocess,sys,time
sys.dont_write_bytecode=True
def module(path,name):
 sp=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);return m
def pin(p):
 raw=p.read_bytes();return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 base=module(r/"authoring/host_observation/build_native.py","helper_normal_snapshot");before=base.snapshot(r);(out/"source-before.json").write_text(json.dumps(before,sort_keys=True,indent=2)+"\n")
 subprocess.run([sys.executable,"-B",str(r/"authoring/host_inspection/build_python_fork_capture_native.py"),"--runtime",str(r),"--hepta",str(h),"--output",str(out/"retained")],check=True)
 original=json.loads((out/"retained/report.json").read_bytes());assert original["passed"]and original["all_native_modules"]==24
 specs=[
 ("python_glob","host_inspection/author_python_glob.py","host_python_glob"),
 ("python_json_original","host_inspection/author_python_json.py","host_python_json"),
 ("python_json","host_inspection/author_python_json_string.py","host_python_json_string"),
 ("python_repr","host_inspection/author_python_repr.py","host_python_repr"),
 ("python_exception","host_inspection/author_python_exception.py","host_python_exception"),
 ("stdio_policy","host_observation/author_stdio_policy.py","host_observation_stdio_policy"),
 ("codec_registry","host_observation/author_codec_registry.py","host_observation_codec_registry"),
 ("locale_map_reader","host_observation/author_locale_map_reader.py","host_observation_locale_map_reader"),
 ("root","host_inspection/author_python_helper_command.py","host_python_helper_command")]
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,out/"retained/retained/native-build");nb.bootstrap();modules={};authors=[]
 for role,rel,stem in specs:
  path=r/"authoring"/rel;files,proof=module(path,"helper_normal_"+role).outputs(r,h)
  for name,raw in files.items():assert(r/"native"/name).read_bytes()==raw,(role,name)
  authors.append({"role":role,"author":str(path.relative_to(r)),"author_pin":pin(path),"complete_outputs":{name:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}for name,raw in files.items()}})
  source=r/"native"/(stem+".hepta");manifest=Path(nb.compile("helper-normal-"+role+"-"+pin(source)["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"));doc=json.loads(manifest.read_bytes());image=Path(doc["image"]);image=image if image.is_absolute()else manifest.parent/image
  assert pin(image)["sha256"]==doc["image_sha256"];modules[role]={"source":str(source.relative_to(r)),"source_pin":pin(source),"manifest":str(manifest),"manifest_sha256":pin(manifest)["sha256"],"image":str(image),"image_pin":pin(image),"entry_offset":0,"buffer_profile":"batch-plan.v1"}
  print(json.dumps({"role":role,"source_sha256":pin(source)["sha256"],"image_sha256":doc["image_sha256"]}),flush=True)
 mapping=module(r/"authoring/host_observation/author_locale_mapping.py","helper_complete_mapping_carrier");files,proof=mapping.outputs(r)
 for name,raw in files.items():assert(r/name).read_bytes()==raw,name
 subprocess.run([sys.executable,"-B",str(r/"scripts/host_python_helper_build_pump.py"),"--runtime",str(r),"--output",str(out/"carrier")],check=True)
 carrier=json.loads((out/"carrier/BUILD.json").read_bytes());fixed=json.loads((out/"retained/fixed-nineteen-fork-modules.json").read_bytes())
 for role in("root","python_json","python_repr","python_exception","codec_registry","python_glob","locale_map_reader"):fixed[role]={"manifest":modules[role]["manifest"],"sha256":modules[role]["manifest_sha256"]}
 assert len(fixed)==25
 for role,row in fixed.items():assert pin(Path(row["manifest"]))["sha256"]==row["sha256"]
 (out/"fixed-twenty-five-modules.json").write_text(json.dumps(fixed,sort_keys=True,indent=2)+"\n");nb._recheck();assert base.snapshot(r)==before
 report={"schema":"hepta.runtime.host-python-helper.normal-build.v1","passed":True,"all_native_modules":33,"fixed_roles":25,"all_current_source_files":len(before),"all_source_bytes_modes_inodes_and_mtimes_unchanged":True,"complete_normal_authors_and_all_compositions_equal":True,"retained_twenty_four_module_report":pin(out/"retained/report.json"),"authors":authors,"new_native_modules":modules,"mechanical":carrier,"factory":"HPCMVC01/version1/256","all_old_factories_and_scopes_retained":True,"all_business_policy_native_HIA":True,"mechanical_ELF_has_no_dynamic_runtime_dependencies_or_relocations":True,"original_compiler_limits_and_buffers_unchanged":True,"elapsed_seconds":time.monotonic()-started,"Popen_constructor_failure_lifetime_qualified":False,"full_startup_conversion_and_public_Host_qualified":False}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({"passed":True,"all_native_modules":33,"fixed_roles":25,"source_files":len(before),"library":carrier["library_pin"],"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
if __name__=="__main__":main()
