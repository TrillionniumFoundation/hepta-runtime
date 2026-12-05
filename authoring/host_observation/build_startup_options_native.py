#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce native startup-option and retained locale/codec modules from complete sources."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,subprocess,sys,time
sys.dont_write_bytecode=True
def module(path,name):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def encode(value):return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
def build(runtime,hepta,cache,output,cpython_source=None):
 r=runtime.resolve(strict=True);h=hepta.resolve(strict=True);out=output.absolute();out.mkdir(parents=True,exist_ok=False);tick=time.monotonic()
 retained=module(r/"authoring/host_observation/build_native.py","startup_options_retained_snapshot")
 before=retained.snapshot(r);(out/"source-before.json").write_bytes(encode(before));authors=[]
 for role in ("startup_policy","codec","startup_options"):
  path=r/"authoring/host_observation"/("author_"+role+".py")
  files,proof=module(path,"normal_startup_options_"+role).outputs(r,h)
  for name,raw in files.items():assert (r/"native"/name).read_bytes()==raw,("whole author output differs",name)
  authors.append({"path":str(path.relative_to(r)),"pin":pin(path.read_bytes()),"outputs":{name:pin(raw)for name,raw in files.items()}})
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,cache.resolve());nb.bootstrap();modules={}
 for role in ("startup_policy","codec","startup_options"):
  source=r/"native"/("host_observation_"+role+".hepta");sp=pin(source.read_bytes())
  manifest=Path(nb.compile("normal-startup-options-"+role+"-"+sp["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"));doc=json.loads(manifest.read_bytes());image=Path(doc["image"])
  if not image.is_absolute():image=manifest.parent/image
  ip=pin(image.read_bytes());assert ip["sha256"]==doc["image_sha256"]
  modules[role]={"source":str(source.relative_to(r)),"source_pin":sp,"manifest":str(manifest),"manifest_sha256":pin(manifest.read_bytes())["sha256"],"image":str(image),"image_pin":ip,"entry_offset":0,"buffer_profile":"batch-plan.v1"}
 reference=None
 if cpython_source is not None:
  path=r/"authoring/host_observation/author_startup_options_reference.py";raw,proof=module(path,"normal_startup_options_original_reference").outputs(cpython_source.resolve(strict=True));directory=out/"qualification-original";directory.mkdir();source=directory/"startup-options-original.c";source.write_bytes(raw);library=directory/"startup-options-original.so"
  argv=["/usr/bin/cc","-std=c11","-O2","-shared","-fPIC","-o",str(library),str(source)];done=subprocess.run(argv,capture_output=True);(directory/"compile.stdout").write_bytes(done.stdout);(directory/"compile.stderr").write_bytes(done.stderr);assert done.returncode==0,done.stderr
  (directory/"source-proof.json").write_bytes(encode(proof));reference={"source":pin(raw),"library":str(library),"library_pin":pin(library.read_bytes()),"whole_original_functions":len(proof["whole_original_functions"]),"qualification_only_not_production":True}
 nb._recheck();assert retained.snapshot(r)==before,"Frozen source identity changed"
 component={"schema":"hepta.runtime.host-observation-startup-options.component.v1","modules":modules,"authors":authors,"qualification_reference":reference,"old_locale_request_preserved":"HOBSPR01","new_core_request":"HOBSOQ01","public_startup_IO_codecs_and_native_filesystem_resolution_qualified":False}
 (out/"component.json").write_bytes(encode(component));receipt={"status":"PASS","native_modules":3,"source_files_checked":len(before),"all_source_bytes_modes_inodes_mtimes_unchanged":True,"complete_normal_author_outputs_equal":True,"component":pin((out/"component.json").read_bytes()),"elapsed_seconds":time.monotonic()-tick}
 (out/"build.receipt.json").write_bytes(encode(receipt));return receipt
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("runtime","hepta","build","output"):p.add_argument("--"+name,type=Path,required=True)
 p.add_argument("--cpython-source",type=Path);a=p.parse_args();print(json.dumps(build(a.runtime,a.hepta,a.build,a.output,a.cpython_source),sort_keys=True),flush=True)
if __name__=="__main__":main()
