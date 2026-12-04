#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose two complete retained carriers without adding business policy to ASM."""
from pathlib import Path
import argparse,hashlib,importlib.util,json
HERE=Path(__file__).resolve().parent
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def outputs(runtime,service_runtime):
 r=runtime.resolve(strict=True);sr=service_runtime.resolve(strict=True)
 old=(sr/"asm/host_service_timed_collector_pump.S").read_bytes()
 assert PIN(old)=={"bytes":73159,"sha256":"b0107d01e0ff07ce2490c6611bb0ac9ebe7bffa39ef2f2257496473a1c0ae4d7"}
 path=HERE/"author_locale_bundle_carrier.py";spec=importlib.util.spec_from_file_location("retained_locale_carrier",path);locale=importlib.util.module_from_spec(spec);spec.loader.exec_module(locale)
 produced,proof=locale.outputs(r)
 assert produced["asm/host_observation_locale_bundle.S"]==(r/"asm/host_observation_locale_bundle.S").read_bytes()
 assert PIN(produced["asm/host_observation_locale_bundle.S"])=={"bytes":72138,"sha256":"f607d4023145d2df48c9eafc3b6ce7368e3219d261ba913950f2ae58dbb80357"}
 edits=[]
 for before,after in locale.EDITS:
  after=after.replace("    jb la_pure_raw\n","    jb la_pure_raw\n    cmp qword ptr [r15 + BA_PENDING],12\n    ja la_pure_raw\n")
  edits.append([before,after])
 changed=old.decode()
 for before,after in edits:
  assert changed.count(before)==1;(before,after)
  changed=changed.replace(before,after,1)
 inverse=changed
 for before,after in reversed(edits):assert inverse.count(after)==1;inverse=inverse.replace(after,before,1)
 assert inverse.encode()==old
 extra=(HERE/"locale_bundle_effects.S").read_text()
 bounded=extra.replace("    jb ba_pure_grow\n","    jb ba_pure_grow\n    cmp qword ptr [r15 + BA_PENDING],12\n    ja ba_pure_grow\n")
 assert bounded.replace("    cmp qword ptr [r15 + BA_PENDING],12\n    ja ba_pure_grow\n","")==extra
 moved=bounded.replace("host_observation_bundle_","host_service_timed_retained_")
 assert moved.replace("host_service_timed_retained_","host_observation_bundle_")==bounded
 constructor=(HERE/"locale_service_constructor.S").read_bytes()
 raw=changed.encode()+b'\n.section .text\n'+moved.encode()+b'\n.section .text\n'+constructor+b'\n.section .note.GNU-stack,"",@progbits\n'
 meta={"schema":"hepta.runtime.host-observation-locale-service.carrier.v1","source":PIN(raw),"retained_timed_carrier":PIN(old),"retained_locale_carrier":PIN(produced["asm/host_observation_locale_bundle.S"]),
 "whole_timed_predecessor_inverse":True,"whole_locale_extension_inverse":True,"edits":edits,"locale_growth_domain":[7,12],"original_service_growth_unchanged":True,
 "service_effects_and_slots_unchanged":{"effects":[38,39,40],"slots":[12440,12448]},"old_descriptors_retained":["HOBLCF01/128","HSCFC001/144","HOBLCF02/192"],
 "combined_descriptor":"HOLSVC01/208 version1; original locale192 fields, Linux entry192, launchd entry200",
 "business_policy_in_assembly":False,"public_host_qualified":False,"author":PIN(Path(__file__).read_bytes()),"constructor":PIN(constructor),"locale_extra":PIN(extra.encode())}
 return {"asm/host_observation_locale_service.S":raw,"native/host_observation_locale_service_composition.json":(json.dumps(meta,sort_keys=True,indent=2)+"\n").encode()},meta
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("runtime","service-runtime","output"):p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();files,meta=outputs(a.runtime,a.service_runtime);a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():dest=a.output/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
 print(json.dumps({"source":meta["source"]}))
if __name__=="__main__":main()
