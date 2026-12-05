#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally derive the pure mapped reader and complete fixed mechanical carrier."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,re,subprocess,sys,time
sys.dont_write_bytecode=True
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def encode(value):return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
def module(path,name):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def build(runtime,hepta,cache,output):
 r=runtime.resolve(strict=True);h=hepta.resolve(strict=True);out=output.absolute();out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 base=module(r/"authoring/host_observation/build_native.py","mapping_frozen_source_identity");before=base.snapshot(r);(out/"source-before.json").write_bytes(encode(before))
 reader=module(r/"authoring/host_observation/author_locale_map_reader.py","mapping_reader_author");files,reader_proof=reader.outputs(r,h)
 for name,raw in files.items():
  assert (r/"native"/name).read_bytes()==raw,name
  (out/name).write_bytes(raw)
 carrier=module(r/"authoring/host_observation/author_locale_mapping.py","mapping_complete_carrier_author");files,carrier_proof=carrier.outputs(r)
 for name,raw in files.items():assert(r/name).read_bytes()==raw,name
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,cache.resolve());nb.bootstrap();source=r/"native/host_observation_locale_map_reader.hepta";sp=pin(source.read_bytes())
 manifest=Path(nb.compile("locale-map-reader-normal-"+sp["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"));metadata=json.loads(manifest.read_bytes());image=manifest.parent/metadata["image"];assert pin(image.read_bytes())["sha256"]==metadata["image_sha256"]
 source=r/"asm/host_observation_locale_mapping.S";obj=out/"locale-mapping.o";library=out/"locale-mapping.so";flat=out/"locale-mapping.text.bin"
 for command in[["as","--64","-o",str(obj),str(source)],["ld","-shared","-Bsymbolic","--no-undefined","--fatal-warnings","--build-id=none","-z","noexecstack","-o",str(library),str(obj)]]:subprocess.run(command,check=True)
 dynamic=subprocess.check_output(["readelf","-W","-d",str(library)]);relocations=subprocess.check_output(["readelf","-W","-r",str(library)]);assert b"(NEEDED)"not in dynamic and not re.search(rb"\bR_X86_64_",relocations)
 rows=[line.split()for line in subprocess.check_output(["objdump","-h",str(library)]).decode().splitlines()if len(line.split())>1 and line.split()[1]==".text"];assert len(rows)==1;extent=int(rows[0][2],16);address=int(rows[0][3],16)
 subprocess.run(["objcopy","-O","binary","--only-section=.text",str(library),str(flat)],check=True);assert flat.stat().st_size==extent;exports={}
 for line in subprocess.check_output(["nm","-D","--defined-only","--numeric-sort",str(library)]).decode().splitlines():
  words=line.split()
  if len(words)==3 and words[1]=="T":
   offset=int(words[0],16)-address;assert 0<=offset<extent;exports[words[2]]=offset
 for prefix in("host_observation_bundle_","host_observation_locale_bundle_","host_observation_locale_service_","host_observation_locale_mapping_","host_service_timed_collector_","host_python_capture_"):
  for suffix in("create","invoke","output","release","destroy"):assert prefix+suffix in exports
 native=dict(manifest=str(manifest),manifest_sha256=pin(manifest.read_bytes())["sha256"],source_pin=sp,image=str(image),image_pin=pin(image.read_bytes()),entry_offset=0,buffer_profile="batch-plan.v1")
 mechanical=dict(source=str(source),source_pin=pin(source.read_bytes()),library=str(library),library_pin=pin(library.read_bytes()),flat=str(flat),flat_pin=pin(flat.read_bytes()),exports=exports,relocations=False,dynamic_dependencies=[])
 component=dict(schema="hepta.runtime.host-locale-mapping.component.v1",reader=native,mechanical=mechanical,factory=carrier_proof["factory"],mapping_control=reader_proof["mapping_control"],whole_capture_carrier_inverse_exact=carrier_proof["whole_predecessor_inverse_exact"],whole_locale_data_inverse=reader_proof["whole_predecessor_inverse"],fixed_other_role_images_owned_by_embedding_component=True,actual_filesystem_locale_policy_qualified=False,full_startup_qualified=False)
 (out/"component.json").write_bytes(encode(component));(out/"BUILD.json").write_bytes(encode(mechanical));nb._recheck();assert base.snapshot(r)==before
 receipt=dict(status="PASS",all_source_bytes_modes_inodes_mtimes_unchanged=True,source_files_checked=len(before),whole_authors_complete_outputs_identical=True,native_modules=1,component=pin((out/"component.json").read_bytes()),native=native,mechanical=mechanical,elapsed_seconds=time.monotonic()-started);(out/"build.receipt.json").write_bytes(encode(receipt));return receipt
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","hepta","build","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();receipt=build(a.runtime,a.hepta,a.build,a.output);print(json.dumps({k:receipt[k]for k in("status","source_files_checked","native_modules","component","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
