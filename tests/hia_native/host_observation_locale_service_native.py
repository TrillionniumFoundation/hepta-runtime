#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay the complete six-child observer through the combined 208-byte constructor."""
from pathlib import Path
import hashlib,json,sys
root=Path(__file__).resolve().parents[2]
source=root/"tests/hia_native/host_observation_locale_bundle_native.py";raw=source.read_bytes()
assert len(raw)==10721 and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="9727b4a1f19776d677e78168436ce4e65b9b5a2b"
edits=[
 ('for prefix in ("host_observation_bundle_","host_observation_locale_bundle_"):','for prefix in ("host_observation_bundle_","host_observation_locale_bundle_","host_observation_locale_service_"):'),
 ('[apis["host_observation_locale_bundle_"+k] for k in ("create","invoke","output","release","destroy")]','[apis["host_observation_locale_service_"+k] for k in ("create","invoke","output","release","destroy")]'),
 ('descriptor=PACK(WORD("HOBLCF02"),2,*[mods[k]._address for k in OLD],0,0,0,*[addresses[k] for k in NEW],0,0);assert len(descriptor)==192','descriptor=PACK(WORD("HOLSVC01"),1,*[mods[k]._address for k in OLD],0,0,0,*[addresses[k] for k in NEW],0,0,mods["linux_result"]._address,mods["mac_result"]._address);assert len(descriptor)==208'),
 ('ctx=create(descriptor_raw,192);','ctx=create(descriptor_raw,208);'),
 ('assert U64(ctx,12440)==U64(ctx,12448)==0','assert U64(ctx,12440)==mods["linux_result"]._address and U64(ctx,12448)==mods["mac_result"]._address'),
 ('for size in (*range(0,192),193,256):','for size in (*range(0,208),209,256):'),
 ('for offset in (0,8,104,112,120,128,136,144,152,160,168,176,184):','for offset in (0,8,104,112,120,128,136,144,152,160,168,176,184,192,200):'),
 ('values=(0,) if 128<=offset<=168 else (3,0xffffffffffffffff)','values=(0,) if 128<=offset<=168 or offset in (192,200) else (3,0xffffffffffffffff)'),
 ('buffer=ctypes.create_string_buffer(bytes(bad),192);assert create(buffer,192)==-22','buffer=ctypes.create_string_buffer(bytes(bad),208);assert create(buffer,208)==-22'),
 ('apis["host_observation_bundle_create"](descriptor_raw,192)==-22','apis["host_observation_bundle_create"](descriptor_raw,208)==-22')]
text=raw.decode()
for before,after in edits:assert text.count(before)==1,before;text=text.replace(before,after,1)
inverse=text
for before,after in reversed(edits):assert inverse.count(after)==1,after;inverse=inverse.replace(after,before,1)
assert inverse.encode()==raw
exec(compile(text,str(source),"exec"),{"__name__":"__main__","__file__":str(Path(__file__).resolve())})
out=Path(sys.argv[sys.argv.index("--output")+1]);report=json.loads((out/"report.json").read_bytes())
assert report["successful_parent_calls"]==30 and report["negative_lifetime_controls"]==24 and report["descriptor_controls"]==234
assert report["independent_complete_native_buffer_replays"]==58
(out/"whole_observer_inverse.json").write_text(json.dumps({"whole_original_bytes":len(raw),"whole_original_sha256":hashlib.sha256(raw).hexdigest(),"changes":edits,"inverse_equal":True,"descriptor":"HOLSVC01/208","whole_original_six_child_case_bodies_preserved":True,"service_slots_preserved_and_checked":[12440,12448]},sort_keys=True,indent=2)+"\n")
