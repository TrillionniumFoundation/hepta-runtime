#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally reproduce the complete observation closure and fixed locale children."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,re,subprocess,sys,time
sys.dont_write_bytecode=True
ROLES=("locale_data","locale_paths","locale_alias","locale_charset","startup_policy","codec")
def load(path,name):
 spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def encode(v):return (json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
def build(runtime,hepta,cache,output):
 r=runtime.resolve(strict=True);h=hepta.resolve(strict=True);out=output.absolute();out.mkdir(parents=True,exist_ok=False)
 base=load(r/"authoring/host_observation/build_native.py","locale_observation_retained_normal_builder")
 before=base.snapshot(r);(out/"source-before.json").write_bytes(encode(before));started=time.monotonic()
 retained=base.build(r,h,cache,out/"retained")
 base_component=json.loads((out/"retained/component.json").read_bytes())
 authors=[]
 for role in ROLES:
  path=r/"authoring/host_observation"/("author_"+role+".py")
  files,proof=load(path,"normal_locale_"+role).outputs(r,h)
  for name,raw in files.items():
   if (r/"native"/name).read_bytes()!=raw:raise RuntimeError("Whole normal locale author mismatch: "+name)
  authors.append({"path":str(path.relative_to(r)),"author":pin(path.read_bytes()),"outputs":{str(Path("native")/name):pin(raw) for name,raw in files.items()}})
 carrier_author=r/"authoring/host_observation/author_locale_bundle_carrier.py"
 files,proof=load(carrier_author,"normal_locale_carrier").outputs(r)
 for name,raw in files.items():
  if (r/name).read_bytes()!=raw:raise RuntimeError("Whole normal carrier mismatch: "+name)
 authors.append({"path":str(carrier_author.relative_to(r)),"author":pin(carrier_author.read_bytes()),"outputs":{name:pin(raw) for name,raw in files.items()}})
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,cache.resolve());nb.bootstrap();modules=dict(base_component["modules"])
 for role in ROLES:
  source=r/"native"/("host_observation_"+role+".hepta");sp=pin(source.read_bytes())
  manifest=Path(nb.compile("host-observation-locale-normal-"+role+"-"+sp["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"))
  doc=json.loads(manifest.read_bytes());image=Path(doc["image"])
  if not image.is_absolute():image=manifest.parent/image
  ip=pin(image.read_bytes());assert ip["sha256"]==doc["image_sha256"]
  modules[role]={"manifest":str(manifest),"manifest_sha256":pin(manifest.read_bytes())["sha256"],"source":str(source.relative_to(r)),"source_pin":sp,"image":str(image),"image_pin":ip,"entry_offset":0,"buffer_profile":"batch-plan.v1"}
  print("NATIVE",role,sp["sha256"],flush=True)
 source=r/"asm/host_observation_locale_bundle.S";obj=out/"locale-bundle.o";lib=out/"locale-bundle.so";flat=out/"locale-bundle.text.bin"
 subprocess.run(["as","--64","-o",str(obj),str(source)],check=True)
 subprocess.run(["ld","-shared","-Bsymbolic","--no-undefined","--fatal-warnings","--build-id=none","-z","noexecstack","-o",str(lib),str(obj)],check=True)
 reloc=subprocess.check_output(["readelf","-W","-r",str(lib)]).decode();dyn=subprocess.check_output(["readelf","-W","-d",str(lib)]).decode()
 assert not re.search(r"\bR_X86_64_",reloc) and "(NEEDED)" not in dyn
 text=[row.split() for row in subprocess.check_output(["objdump","-h",str(lib)]).decode().splitlines() if len(row.split())>1 and row.split()[1]==".text"];assert len(text)==1
 extent=int(text[0][2],16);address=int(text[0][3],16)
 subprocess.run(["objcopy","-O","binary","--only-section=.text",str(lib),str(flat)],check=True);assert flat.stat().st_size==extent
 exports={}
 for row in subprocess.check_output(["nm","-D","--defined-only","--numeric-sort",str(lib)]).decode().splitlines():
  words=row.split()
  if len(words)==3 and words[1]=="T":
   offset=int(words[0],16)-address;assert 0<=offset<extent;exports[words[2]]=offset
 for prefix in ["host_observation_bundle_","host_observation_locale_bundle_"]:
  for suffix in ["create","invoke","output","release","destroy"]:assert prefix+suffix in exports
 mechanical={"source":str(source.relative_to(r)),"source_pin":pin(source.read_bytes()),"library":str(lib),"library_pin":pin(lib.read_bytes()),"flat":str(flat),"flat_pin":pin(flat.read_bytes()),"exports":exports,"relocations":False,"dynamic_dependencies":[]}
 nb._recheck();assert base.snapshot(r)==before,"Frozen whole input bytes/modes/identity changed"
 component={"schema":"hepta.runtime.host-observation-locale.component.v1","runtime_head":subprocess.check_output(["git","-C",str(r),"rev-parse","HEAD"]).decode().strip(),
 "compiler_head":subprocess.check_output(["git","-C",str(h),"rev-parse","HEAD"]).decode().strip(),"retained_component":pin((out/"retained/component.json").read_bytes()),
 "modules":modules,"mechanical":mechanical,"authors":authors,"descriptor":"HOBLCF02/192","fixed_roles":{1:"system_io",2:"command",3:"text",4:"fields",5:"number_lexeme",6:"number_value",7:"locale_data",8:"locale_paths",9:"locale_alias",10:"locale_charset",11:"startup_policy",12:"codec"},
 "effect37_retained_result_protocol_unchanged":True,"root_entry_supplied_by_caller":True,"actual_native_filesystem_locale_resolution_qualified":False,"complete_startup_qualified":False,"public_host_qualified":False}
 (out/"component.json").write_bytes(encode(component))
 receipt={"status":"PASS","source_files_checked":len(before),"source_before":pin((out/"source-before.json").read_bytes()),"normal_authors_complete_outputs_equal":True,
 "normal_native_modules":len(modules),"normal_mechanical_boundaries":5,"retained_receipt":retained,"component":pin((out/"component.json").read_bytes()),
 "runtime_frozen_bytes_modes_inodes_mtimes_unchanged":True,"elapsed_seconds":time.monotonic()-started,"complete_startup_qualified":False,"public_host_qualified":False}
 (out/"build.receipt.json").write_bytes(encode(receipt));return receipt
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in ("runtime","hepta","build","output"):p.add_argument("--"+key,type=Path,required=True)
 a=p.parse_args();print(json.dumps(build(a.runtime,a.hepta,a.build,a.output),sort_keys=True),flush=True)
if __name__=="__main__":main()
