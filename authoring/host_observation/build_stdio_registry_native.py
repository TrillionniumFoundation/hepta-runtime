#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce complete HIA standard-stream selection and fixed codec-name modules."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,subprocess,sys,sysconfig,time
sys.dont_write_bytecode=True
def module(path,name):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def encode(v):return (json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
def build(runtime,hepta,cache,output,cpython_source=None):
 r=runtime.resolve(strict=True);h=hepta.resolve(strict=True);out=output.absolute();out.mkdir(parents=True,exist_ok=False);tick=time.monotonic()
 retained=module(r/"authoring/host_observation/build_native.py","stdio_registry_snapshot");before=retained.snapshot(r);(out/"source-before.json").write_bytes(encode(before));authors=[]
 for role in("codec","stdio_policy","codec_registry"):
  path=r/"authoring/host_observation"/("author_"+role+".py");files,proof=module(path,"normal_stdio_registry_"+role).outputs(r,h)
  for name,raw in files.items():assert (r/"native"/name).read_bytes()==raw,("whole author output differs",name)
  authors.append({"path":str(path.relative_to(r)),"pin":pin(path.read_bytes()),"outputs":{name:pin(raw)for name,raw in files.items()}})
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,cache.resolve());nb.bootstrap();modules={}
 for role in("codec","stdio_policy","codec_registry"):
  source=r/"native"/("host_observation_"+role+".hepta");sp=pin(source.read_bytes());manifest=Path(nb.compile("normal-stdio-registry-"+role+"-"+sp["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"));doc=json.loads(manifest.read_bytes());image=Path(doc["image"])
  if not image.is_absolute():image=manifest.parent/image
  ip=pin(image.read_bytes());assert ip["sha256"]==doc["image_sha256"]
  modules[role]={"source":str(source.relative_to(r)),"source_pin":sp,"manifest":str(manifest),"manifest_sha256":pin(manifest.read_bytes())["sha256"],"image":str(image),"image_pin":ip,"entry_offset":0,"buffer_profile":"batch-plan.v1"}
 reference=None
 if cpython_source is not None:
  path=r/"authoring/host_observation/author_stdio_reference.py";raw,proof=module(path,"normal_stdio_original_reference").outputs(cpython_source.resolve(strict=True));directory=out/"qualification-original";directory.mkdir();source=directory/"stdio-original.c";source.write_bytes(raw);library=directory/"reference.so";live=r/"authoring/host_observation/stdio_live_config.c";live_library=directory/"actual.so";include=sysconfig.get_path("include")
  for src,dest,label in [(source,library,"original"),(live,live_library,"actual")]:
   argv=["/usr/bin/cc","-std=c11","-O2","-shared","-fPIC","-I"+include,"-o",str(dest),str(src)];done=subprocess.run(argv,capture_output=True);(directory/(label+"-compile.stdout")).write_bytes(done.stdout);(directory/(label+"-compile.stderr")).write_bytes(done.stderr);assert done.returncode==0,done.stderr
  (directory/"source-proof.json").write_bytes(encode(proof));reference={"source":pin(raw),"library":str(library),"library_pin":pin(library.read_bytes()),"actual_library":str(live_library),"actual_library_pin":pin(live_library.read_bytes()),"whole_original_functions":len(proof["whole_original_functions"]),"qualification_only_not_production":True}
 nb._recheck();assert retained.snapshot(r)==before,"Frozen source identity changed"
 component={"schema":"hepta.runtime.host-observation-stdio-registry.component.v1","modules":modules,"authors":authors,"qualification_reference":reference,"retained_requests":["HOBTRQ01","HOBERQ01","HOBIOQ01"],"new_lookup_request":"HPCNRQ01","new_normalized_stdio_request":"HOBINQ01","normalized_stdio_failure":"HOBIOF01","full_startup_stream_conversion_and_native_locale_filesystem_qualified":False}
 (out/"component.json").write_bytes(encode(component));receipt={"status":"PASS","native_modules":3,"source_files_checked":len(before),"all_source_bytes_modes_inodes_mtimes_unchanged":True,"complete_normal_author_outputs_equal":True,"component":pin((out/"component.json").read_bytes()),"elapsed_seconds":time.monotonic()-tick};(out/"build.receipt.json").write_bytes(encode(receipt));return receipt
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","hepta","build","output"):p.add_argument("--"+name,type=Path,required=True)
 p.add_argument("--cpython-source",type=Path);a=p.parse_args();print(json.dumps(build(a.runtime,a.hepta,a.build,a.output,a.cpython_source),sort_keys=True),flush=True)
if __name__=="__main__":main()
