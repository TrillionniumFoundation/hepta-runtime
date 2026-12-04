#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Rebuild observation HIA components and the fixed-child boundary from a frozen source tree."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,os,re,stat,subprocess,sys,time
sys.dont_write_bytecode=True
PURE_AUTHORS=("text","number_lexeme","number_value","fields","io","command","system_io")
CARRIERS=("io","command","system_io","bundle")
RETAINED={"canonical":"local_canonical","sha":"binary_codec","namespace":"jobs_audit_namespace","errno":"directory_errno"}
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def encode(value):return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
def load(path,name):
 spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
def snapshot(root):
 names=subprocess.check_output(["git","-C",str(root),"ls-files","-c","--others","--exclude-standard","-z"]).split(b"\0")
 rows=[]
 for name in sorted(set(x for x in names if x)):
  relative=os.fsdecode(name);p=root/relative;info=p.lstat()
  if stat.S_ISREG(info.st_mode):raw=p.read_bytes();kind="file"
  elif stat.S_ISLNK(info.st_mode):raw=os.fsencode(os.readlink(p));kind="symlink"
  else:raise RuntimeError("Non-source file type: "+relative)
  rows.append({"path":relative,"kind":kind,"mode":stat.S_IMODE(info.st_mode),"device":info.st_dev,"inode":info.st_ino,"nlink":info.st_nlink,"mtime_ns":info.st_mtime_ns,**pin(raw)})
 return rows
def build(runtime,hepta,cache,output):
 r=runtime.resolve(strict=True);h=hepta.resolve(strict=True);out=output.absolute();out.mkdir(parents=True,exist_ok=False)
 before=snapshot(r);(out/"source-before.json").write_bytes(encode(before));started=time.monotonic();authors=[]
 for name in PURE_AUTHORS:
  path=r/"authoring/host_observation"/("author_"+name+".py")
  files,proof=load(path,"observation_build_"+name).outputs(r,h)
  for relative,raw in files.items():
   dest=r/"native"/relative
   if dest.read_bytes()!=raw:raise RuntimeError("Normal HIA author does not reproduce complete source: "+str(dest))
  authors.append({"author":str(path.relative_to(r)),**pin(path.read_bytes()),"complete_outputs":{str(Path("native")/n):pin(v) for n,v in files.items()}})
 for name in CARRIERS:
  path=r/"authoring/host_observation"/("author_"+name+"_carrier.py")
  files,proof=load(path,"observation_carrier_"+name).outputs(r)
  for relative,raw in files.items():
   if (r/relative).read_bytes()!=raw:raise RuntimeError("Normal mechanical author does not reproduce complete source: "+relative)
  authors.append({"author":str(path.relative_to(r)),**pin(path.read_bytes()),"complete_outputs":{n:pin(v) for n,v in files.items()}})
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,cache.resolve());nb.bootstrap();modules={}
 for role in (*PURE_AUTHORS,*RETAINED):
  name="host_observation_"+role if role in PURE_AUTHORS else RETAINED[role]
  src=r/"native"/(name+".hepta");source_pin=pin(src.read_bytes())
  label="host-observation-normal-"+role+"-"+source_pin["sha256"][:12]
  manifest=Path(nb.compile(label,src,standalone=None,buffer_profile="batch-plan.v1"))
  document=json.loads(manifest.read_bytes());image=Path(document["image"])
  if not image.is_absolute():image=manifest.parent/image
  assert pin(image.read_bytes())["sha256"]==document["image_sha256"]
  modules[role]={"manifest":str(manifest),"manifest_sha256":pin(manifest.read_bytes())["sha256"],"source":str(src.relative_to(r)),"source_pin":source_pin,"image":str(image),"image_pin":pin(image.read_bytes()),"entry_offset":0,"buffer_profile":"batch-plan.v1"}
  print("NATIVE",role,source_pin["sha256"],flush=True)
 mechanical={}
 for name in CARRIERS:
  source=r/"asm"/("host_observation_"+name+".S");obj=out/(name+".o");lib=out/(name+".so");flat=out/(name+".text.bin")
  subprocess.run(["as","--64","-o",str(obj),str(source)],check=True)
  subprocess.run(["ld","-shared","-Bsymbolic","--no-undefined","--fatal-warnings","--build-id=none","-z","noexecstack","-o",str(lib),str(obj)],check=True)
  relocations=subprocess.check_output(["readelf","-W","-r",str(lib)]).decode();dynamic=subprocess.check_output(["readelf","-W","-d",str(lib)]).decode()
  assert not re.search(r"\bR_X86_64_",relocations) and "(NEEDED)" not in dynamic
  sections=subprocess.check_output(["objdump","-h",str(lib)]).decode().splitlines();text=[row.split() for row in sections if len(row.split())>1 and row.split()[1]==".text"];assert len(text)==1
  extent=int(text[0][2],16);address=int(text[0][3],16)
  subprocess.run(["objcopy","-O","binary","--only-section=.text",str(lib),str(flat)],check=True);assert flat.stat().st_size==extent
  exports={}
  for line in subprocess.check_output(["nm","-D","--defined-only","--numeric-sort",str(lib)]).decode().splitlines():
   fields=line.split()
   if len(fields)==3 and fields[1]=="T":
    offset=int(fields[0],16)-address;assert 0<=offset<extent;exports[fields[2]]=offset
  prefix="host_observation_bundle_" if name=="bundle" else "host_observation_" if name=="io" else "host_observation_"+name+"_"
  for symbol in ("create","invoke","output","release","destroy"):assert prefix+symbol in exports
  mechanical[name]={"source":str(source.relative_to(r)),"source_pin":pin(source.read_bytes()),"library":str(lib),"library_pin":pin(lib.read_bytes()),"flat":str(flat),"flat_pin":pin(flat.read_bytes()),"exports":exports,"relocations":False,"dynamic_dependencies":[]}
 nb._recheck();after=snapshot(r);assert after==before,"Frozen input bytes/modes/identity changed"
 component={"schema":"hepta.runtime.host-observation.component.v1","runtime_head":subprocess.check_output(["git","-C",str(r),"rev-parse","HEAD"]).decode().strip(),
  "compiler_head":subprocess.check_output(["git","-C",str(h),"rev-parse","HEAD"]).decode().strip(),"modules":modules,"mechanical":mechanical,"authors":authors,
  "bundle_descriptor":"HOBLCF01/128","effect":37,"fixed_roles":{1:"system_io",2:"command",3:"text",4:"fields",5:"number_lexeme",6:"number_value"},
  "root_entry_supplied_by_caller":True,"whole_source_unchanged":True,"complete_hardware_network_public_qualified":False}
 (out/"component.json").write_bytes(encode(component))
 receipt={"status":"PASS","normal_authors_complete_outputs_equal":True,"normal_native_modules":len(modules),"normal_mechanical_boundaries":len(mechanical),
  "source_files_checked":len(before),"source_before":pin((out/"source-before.json").read_bytes()),"component":pin((out/"component.json").read_bytes()),"elapsed_seconds":time.monotonic()-started,
  "runtime_frozen_bytes_modes_inodes_mtimes_unchanged":True,"complete_hardware_network_public_qualified":False}
 (out/"build.receipt.json").write_bytes(encode(receipt));return receipt
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","build","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();print(json.dumps(build(a.runtime,a.hepta,a.build,a.output),sort_keys=True),flush=True)
if __name__=="__main__":main()
