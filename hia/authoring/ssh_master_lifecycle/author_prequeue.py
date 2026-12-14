#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive explicit HIA caller cancellation before physical worker admission."""
import argparse,hashlib,json,os
from pathlib import Path
from types import ModuleType
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
OWNER_AUTHOR=dict(bytes=4953,sha256="00924567de15aee991962b72e90c37fc1356c1ab15fc0b58b1be1e44a7175639")
OWNER_PSEUDO=dict(bytes=23343,sha256="40fb4bfb3544b898b933ca9e4d5a01628a25453542a134f0c0676995c5fea68c")
def derive(root):
    folder=Path(root)/"authoring/ssh_master_lifecycle"
    original=(folder/"owner.pseudo").read_bytes();assert pin(original)==OWNER_PSEUDO
    prefix="def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:\n"
    extension="    if length(s)>=8 and read64(s,0)==PREQUEUE:\n        return prequeue(s,o,w)\n"
    assert original.decode().startswith(prefix) and extension not in original.decode()
    extra=(folder/"master_prequeue.pseudo").read_bytes()
    text=original.decode().replace(prefix,prefix+extension,1)+"\n"+extra.decode()
    inverse=text[:-(len(extra.decode())+1)].replace(prefix+extension,prefix,1)
    assert inverse.encode()==original
    return text,dict(schema="hepta.runtime.master-prequeue-pseudo-source-relation.v1",
        original=OWNER_PSEUDO,extra=pin(extra),entry_before=prefix,entry_after=prefix+extension,
        complete_original_inverse_exact=True,original_entry_body_preserved_exact=True,all_other_original_function_bodies_unchanged=True,
        derived=pin(text.encode()))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();a.runtime=a.runtime.resolve(strict=True);a.output=a.output.absolute()
    a.output.mkdir(parents=True,exist_ok=False)
    folder=a.runtime/"authoring/ssh_master_lifecycle"
    original=(folder/"author_owner.py").read_bytes();assert pin(original)==OWNER_AUTHOR
    owner=ModuleType("exact_original_owner_author");exec(compile(original,"author_owner.py","exec"),owner.__dict__)
    support_raw=(a.runtime/"authoring/public_publication_v1/source_support.py").read_bytes()
    assert pin(support_raw)["sha256"]==owner.SUPPORT
    support=ModuleType("exact_original_owner_source_support");exec(compile(support_raw,"source_support.py","exec"),support.__dict__)
    source=(a.runtime/"native/ssh_capture_future.hepta").read_bytes()
    assert pin(source)["sha256"]==owner.IMPORT
    constants=owner.constants();constants.update(PREQUEUE=int.from_bytes(b"HSMPQ001","little"),KEEP=0xffffffde,STAMP=0xffffffdd,
        PREQUEUE_RECEIPT=int.from_bytes(b"HSPQC001","little"))
    pseudo,relation=derive(a.runtime)
    raw,aliases,proof=support.compile_new(support.tools(a.hepta),source,
        dict(read64="f4",get="f5",put="f6"),pseudo,constants,"runtime_master_prequeue")
    proof.update(schema="hepta.runtime.master-prequeue.author.v1",aliases=aliases,constants=constants,
        author=pin(Path(__file__).read_bytes()),original_author=OWNER_AUTHOR,pseudo_relation=relation,
        source_support=pin(support_raw),runtime_python_required=False,runtime_rust_required=False,
        admission_and_cancel_linearization_native_required=True,accepted_ticket_discard_permitted=False,
        explicit_unspawned_cancellation_receipt_offset=180224,original_dynamic_data_upper_bound=172032,
        fabricated_kernel_receipt_permitted=False,actual_native_qualified=False,
        complete_master_passenger_composition=False,public_hub_integrated=False,production_activated=False)
    for name,data in (("master_prequeue.hepta",raw),("master_prequeue_composition.json",(json.dumps(proof,sort_keys=True,indent=2)+"\n").encode()),
        ("derived_owner_prequeue.pseudo",pseudo.encode())):(a.output/name).write_bytes(data)
    print(json.dumps({key:proof[key] for key in ("source","functions","blocks","operations")}))
if __name__=="__main__":
    os.umask(0o022);main()
