#!/usr/bin/env python3
"""Add fixed native component addresses to the complete original HIA pack driver."""
from pathlib import Path
import argparse,hashlib,json
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
ENCODE=lambda v:(json.dumps(v,sort_keys=True,indent=2)+"\n").encode()
PRIOR="scripts/text_editor_create_private_pack.py"
CURRENT="scripts/public_hia_owner_pack.py"
EXPECTED={"bytes":6507,"sha256":"8e83ddc5348aac1373dc6bef16b2f61aee9ef8b5d6a095cc17a5d944bed35c49"}
EDITS=json.loads("[[\"def pack(out,native,physical,configuration,images,view_images,view_slots,execute,source_root,*,create_images,body_images,authority_images,batch_images,extract_images):\",\"def pack(out,native,physical,configuration,images,view_images,view_slots,execute,source_root,*,create_images,body_images,authority_images,batch_images,extract_images, hia_images, certificate_port):\"],[\"    raw_images=[image.read_bytes() for image in ordered]\\n\",\"    if len(hia_images)!=4:raise ValueError('fixed HIA service table differs')\\n    for slot,image in enumerate(hia_images):\\n        patches.append((1,256+symbols['runtime_hia_owner_images']+slot*8,indices[image]))\\n    patches.append((1,256+symbols['runtime_certificate_port_image'],indices[certificate_port]))\\n    raw_images=[image.read_bytes() for image in ordered]\\n\"]]")
def outputs(root):
    raw=(root/PRIOR).read_bytes()
    if PIN(raw)!=EXPECTED:raise ValueError("Complete original native pack driver differs")
    text=raw.decode()
    for old,new in EDITS:
        if text.count(old)!=1:raise ValueError("Fixed component patch-table anchor differs")
        text=text.replace(old,new,1)
    inverse=text
    for old,new in reversed(EDITS):
        if inverse.count(new)!=1:raise ValueError("Complete native pack inverse anchor differs")
        inverse=inverse.replace(new,old,1)
    if inverse.encode()!=raw:raise ValueError("Complete original native pack inverse differs")
    current=text.encode()
    proof={"schema":"hepta.runtime.public-native-component-pack.v1","author":PIN(Path(__file__).read_bytes()),
      "prior":{"path":PRIOR,**PIN(raw)},"current":{"path":CURRENT,**PIN(current)},"edits":EDITS,
      "whole_original_inverse_exact":True,"original_native_elf_linker_retained":True,
      "original_native_image_packer_retained":True,"all_original_patch_tables_retained":True,
      "added_hia_component_address_slots":4,"added_certificate_address_slots":1,
      "public_route_qualified":False}
    return {CURRENT:current,"native/public_hia_owner_pack_composition.json":ENCODE(proof)}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();result=outputs(a.runtime.resolve(strict=True));a.output.mkdir(parents=True,exist_ok=False)
    for name,raw in result.items():
        dest=a.output/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
    print(json.dumps({n:PIN(b) for n,b in result.items()},sort_keys=True))
if __name__=="__main__":main()
