#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Rebuild the complete retained observation component and its ASCII/filesystem successor."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,stat,sys,time
sys.dont_write_bytecode=True
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
ENCODE=lambda v:(json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
def load(path,name):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def build(runtime,hepta,cache,output):
 r=runtime.resolve(strict=True);h=hepta.resolve(strict=True);o=output.absolute();o.mkdir(parents=True,exist_ok=False)
 inventory=r/"native/host_observation_codec_sources.json";raw=inventory.read_bytes();doc=json.loads(raw)
 assert doc["schema"]=="hepta.runtime.host-observation-codec.sources.v1"
 parent=r/"native/host_observation_sources.json";assert PIN(parent.read_bytes())==doc["retained_source_inventory"]
 prior=json.loads(parent.read_bytes())
 for item in [*doc["sources"],*prior["sources"],*prior["retained_inputs"]]:
  path=r/item["path"];info=path.lstat()
  assert stat.S_ISREG(info.st_mode) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o644
  assert PIN(path.read_bytes())=={k:item[k] for k in ("bytes","sha256")},item["path"]
 retained=load(r/"authoring/host_observation/build_native.py","whole_original_observation_builder")
 before=retained.snapshot(r);started=time.monotonic()
 original_receipt=retained.build(r,h,cache,o/"retained")
 author=load(r/"authoring/host_observation/author_codec.py","normal_observation_codec_author")
 files,proof=author.outputs(r,h)
 for name,value in files.items():assert (r/"native"/name).read_bytes()==value
 sys.path.insert(0,str(r/"scripts"));from hia_native_build import NativeBuild
 nb=NativeBuild(h,cache.resolve());nb.bootstrap()
 source=r/"native/host_observation_codec.hepta"
 manifest=Path(nb.compile("host-observation-codec-normal-"+PIN(source.read_bytes())["sha256"][:12],source,standalone=None,buffer_profile="batch-plan.v1"))
 native=json.loads(manifest.read_bytes());image=Path(native["image"])
 if not image.is_absolute():image=manifest.parent/image
 assert PIN(image.read_bytes())["sha256"]==native["image_sha256"];nb._recheck()
 assert retained.snapshot(r)==before
 component={"schema":"hepta.runtime.host-observation-codec.component.v1","source_inventory":PIN(raw),
  "retained_component":PIN((o/"retained/component.json").read_bytes()),"retained_component_path":str(o/"retained/component.json"),
  "codec":{"manifest":str(manifest),"manifest_sha256":PIN(manifest.read_bytes())["sha256"],"source":str(source.relative_to(r)),
           "source_pin":PIN(source.read_bytes()),"image":str(image),"image_pin":PIN(image.read_bytes()),"entry_offset":0,"buffer_profile":"batch-plan.v1"},
  "whole_predecessor_inverse":proof["whole_predecessor_inverse"],"startup_locale_policy_qualified":False,"complete_hardware_network_public_qualified":False}
 (o/"component.json").write_bytes(ENCODE(component))
 receipt={"status":"PASS","retained_build":original_receipt,"codec":component["codec"],"component":PIN((o/"component.json").read_bytes()),
          "normal_authors_complete_outputs_equal":True,"runtime_frozen_bytes_modes_inodes_mtimes_unchanged":True,
          "elapsed_seconds":time.monotonic()-started}
 (o/"build.receipt.json").write_bytes(ENCODE(receipt));return receipt
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in ("runtime","hepta","build","output"):p.add_argument("--"+key,type=Path,required=True)
 a=p.parse_args();print(json.dumps(build(a.runtime,a.hepta,a.build,a.output),sort_keys=True),flush=True)
if __name__=="__main__":main()
