#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally build the complete locale and timed-service closure without modifying sources."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,re,subprocess,sys,time
sys.dont_write_bytecode=True
def module(path,name):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def encode(value):return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
def build(runtime,service_runtime,hepta,cache,output):
 r=runtime.resolve(strict=True);sr=service_runtime.resolve(strict=True);h=hepta.resolve(strict=True);out=output.absolute();out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 base=module(r/"authoring/host_observation/build_native.py","combined_retained_observation_builder")
 snapshots={str(x):base.snapshot(x) for x in dict.fromkeys((r,sr))};(out/"source-before.json").write_bytes(encode(snapshots))
 locale=module(r/"authoring/host_observation/build_locale_native.py","combined_retained_locale_builder")
 locale_receipt=locale.build(r,h,cache,out/"locale");inherited=json.loads((out/"locale/component.json").read_bytes());authors=[]
 for author,stem in [("author_service_collector.py","host_service_collector"),("author_python_command.py","host_python_command"),("author_service_python_collector.py","host_service_python_collector")]:
  destination=out/(stem+"-author");path=sr/"authoring/host_inspection"/author
  subprocess.run([sys.executable,"-B",str(path),"--runtime",str(sr),"--hepta",str(h),"--output",str(destination)],check=True)
  pairs={}
  for suffix in [".hepta","_composition.json"]:
   name=stem+suffix;raw=(destination/name).read_bytes();assert raw==(sr/"native"/name).read_bytes();pairs["native/"+name]=pin(raw)
  authors.append({"author":str(path),"pin":pin(path.read_bytes()),"outputs":pairs})
 mechanical_author=sr/"authoring/host_inspection/author_service_timed_collector_pump.py";dest=out/"timed-carrier-author"
 subprocess.run([sys.executable,"-B",str(mechanical_author),"--runtime",str(sr),"--output",str(dest)],check=True)
 pairs={}
 for name in ["host_service_timed_collector_pump.S","host_service_timed_collector_pump_composition.json"]:
  path=sr/("asm" if name.endswith(".S") else "native")/name;raw=(dest/name).read_bytes();assert raw==path.read_bytes();pairs[str(path.relative_to(sr))]=pin(raw)
 authors.append({"author":str(mechanical_author),"pin":pin(mechanical_author.read_bytes()),"outputs":pairs})
 combined_author=r/"authoring/host_observation/author_locale_service_carrier.py"
 files,proof=module(combined_author,"combined_carrier_author").outputs(r,sr)
 for name,raw in files.items():assert raw==(r/name).read_bytes()
 authors.append({"author":str(combined_author),"pin":pin(combined_author.read_bytes()),"outputs":{n:pin(b) for n,b in files.items()}})
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,cache.resolve());nb.bootstrap();modules=dict(inherited["modules"]);added={}
 for role,stem in [("legacy_collector","host_service_collector"),("command","host_python_command"),("root","host_service_python_collector"),("linux_result","host_service_status_result"),("mac_result","host_service_launchd_result")]:
  source=sr/"native"/(stem+".hepta");sp=pin(source.read_bytes())
  manifest=Path(nb.compile("combined-locale-service-"+role+"-"+sp["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"));doc=json.loads(manifest.read_bytes());image=Path(doc["image"])
  if not image.is_absolute():image=manifest.parent/image
  ip=pin(image.read_bytes());assert ip["sha256"]==doc["image_sha256"]
  row={"manifest":str(manifest),"manifest_sha256":pin(manifest.read_bytes())["sha256"],"source":str(source),"source_pin":sp,"image":str(image),"image_pin":ip,"entry_offset":0,"buffer_profile":"batch-plan.v1"}
  added[role]=row;modules["service_"+role]=row;print("NATIVE_SERVICE",role,sp["sha256"],flush=True)
 fixed={}
 for role,old in [("system_io","system_io"),("text","text"),("fields","fields"),("lexeme","number_lexeme"),("value","number_value"),("canonical","canonical"),("sha","sha"),("namespace","namespace"),("errno","errno")]:
  row=inherited["modules"][old];fixed[role]={"manifest":row["manifest"],"sha256":row["manifest_sha256"]}
 for role in ["root","command","linux_result","mac_result"]:
  row=added[role];fixed[role]={"manifest":row["manifest"],"sha256":row["manifest_sha256"]}
 for role in locale.ROLES:
  row=inherited["modules"][role];fixed[role]={"manifest":row["manifest"],"sha256":row["manifest_sha256"]}
 assert len(fixed)==19 and len(modules)==22;(out/"fixed-nineteen-modules.json").write_bytes(encode(fixed))
 source=r/"asm/host_observation_locale_service.S";obj=out/"locale-service.o";lib=out/"locale-service.so";flat=out/"locale-service.text.bin"
 subprocess.run(["as","--64","-o",str(obj),str(source)],check=True);subprocess.run(["ld","-shared","-Bsymbolic","--no-undefined","--fatal-warnings","--build-id=none","-z","noexecstack","-o",str(lib),str(obj)],check=True)
 reloc=subprocess.check_output(["readelf","-Wr",str(lib)]).decode();dynamic=subprocess.check_output(["readelf","-Wd",str(lib)]).decode();assert not re.search(r"\bR_X86_64_",reloc) and "(NEEDED)"not in dynamic
 sections=[line.split() for line in subprocess.check_output(["objdump","-h",str(lib)]).decode().splitlines() if len(line.split())>1 and line.split()[1]==".text"];assert len(sections)==1;extent=int(sections[0][2],16);address=int(sections[0][3],16)
 subprocess.run(["objcopy","-O","binary","--only-section=.text",str(lib),str(flat)],check=True);assert flat.stat().st_size==extent;exports={}
 for line in subprocess.check_output(["nm","-D","--defined-only","--numeric-sort",str(lib)]).decode().splitlines():
  words=line.split()
  if len(words)==3 and words[1]=="T":
   offset=int(words[0],16)-address;assert 0<=offset<extent;exports[words[2]]=offset
 for prefix in ["host_observation_bundle_","host_service_timed_collector_","host_observation_locale_bundle_","host_observation_locale_service_"]:
  for suffix in ["create","invoke","output","release","destroy"]:assert prefix+suffix in exports
 mechanical={"source":str(source),"source_pin":pin(source.read_bytes()),"library":str(lib),"library_pin":pin(lib.read_bytes()),"flat":str(flat),"flat_pin":pin(flat.read_bytes()),"exports":exports,"relocations":False,"dynamic_dependencies":[]}
 (out/"BUILD.json").write_bytes(encode(mechanical));nb._recheck()
 for path,before in snapshots.items():assert base.snapshot(Path(path))==before,("Frozen input changed",path)
 component={"schema":"hepta.runtime.host-observation-locale-service.component.v1","modules":modules,"fixed_nineteen_roles":fixed,"mechanical":mechanical,"authors":authors,"locale_component":pin((out/"locale/component.json").read_bytes()),"descriptor":"HOLSVC01/208 version1","retained_descriptors":["HOBLCF01/128","HSCFC001/144","HOBLCF02/192"],"whole_timed_and_locale_predecessors_reproduced":True,"locale_resolution_and_complete_startup_qualified":False,"native_remote_deployment_and_public_host_qualified":False}
 (out/"component.json").write_bytes(encode(component));receipt={"status":"PASS","source_files_checked":{k:len(v) for k,v in snapshots.items()},"normal_authors_complete_outputs_equal":True,"native_modules":len(modules),"fixed_native_entries":len(fixed),"complete_inputs_bytes_modes_inodes_mtimes_unchanged":True,"component":pin((out/"component.json").read_bytes()),"retained_locale_receipt":locale_receipt,"elapsed_seconds":time.monotonic()-started}
 (out/"build.receipt.json").write_bytes(encode(receipt));return receipt
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ["runtime","service-runtime","hepta","build","output"]:p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();print(json.dumps(build(a.runtime,a.service_runtime,a.hepta,a.build,a.output),sort_keys=True),flush=True)
if __name__=="__main__":main()
