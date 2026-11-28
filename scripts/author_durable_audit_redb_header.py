# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the original redb v3 commit-slot and layout selection semantics."""
from pathlib import Path
import argparse,hashlib,json
SELF=Path(__file__).resolve(strict=True);EXECUTED=SELF.read_bytes();SHA=lambda v:hashlib.sha256(v).hexdigest()
ORIGINAL={
 "src/tree_store/page_store/header.rs":"10731897a270c20b812bd5499e185aa2817065029ab9ff4d722e0435e4b3b625",
 "src/tree_store/page_store/layout.rs":"0b559f9a739c6960bfdc0fd84c03f3bd8e083a824a74f9ea41b162f1fb99d670",
 "src/tree_store/page_store/base.rs":"ce2ae1188b5bad2babe2f7b7df19d82adc2b8baff6b41b957e978437686938c4",
 "src/tree_store/btree_base.rs":"0d35219601045d3af599067746e0c232d7cefdf57c528978de30580fd0aaa005",
}
def main():
 p=argparse.ArgumentParser();p.add_argument("--hepta",type=Path,required=True);p.add_argument("--runtime",type=Path,default=SELF.parents[1]);p.add_argument("--redb-source",type=Path,required=True);a=p.parse_args();r=a.runtime.resolve(strict=True)
 names=["scripts/author_durable_audit_redb_header.py","scripts/durable_audit_redb_header_source.py.txt","scripts/durable_audit_redb_xxh3_license.txt","scripts/author_durable_common.py","native/durable_audit_redb_xxh3.hepta"]
 before={n:(r/n).read_bytes()for n in names};assert before[names[0]]==EXECUTED
 original={n:(a.redb_source/n).read_bytes()for n in ORIGINAL}
 for n,h in ORIGINAL.items():assert SHA(original[n])==h,n
 cp=r/names[3];common={"__file__":str(cp),"__name__":"_captured_durable_redb_header_author"};exec(compile(before[names[3]],str(cp),"exec"),common)
 rec=common["compile_source"](r,a.hepta,"durable_audit_redb_header",before[names[1]].decode(),dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,REQUEST=int.from_bytes(b"HRAHDQ01","little"),RESPONSE=int.from_bytes(b"HRAHDR01","little")),[("native/durable_audit_redb_xxh3.hepta","beb2f98c9a7ec798315b7051f10a3cc7613e206d951f6970ef2315a8ff441eba",dict(hash128="f1",read32="f12",get="f16",put="f17",read64="f18"))])
 for n,v in before.items():assert(r/n).read_bytes()==v,n
 for n,v in original.items():assert(a.redb_source/n).read_bytes()==v,n
 rec.update(actual_sources={n:dict(bytes=len(v),sha256=SHA(v))for n,v in before.items()},original_redb_sources={n:dict(bytes=len(v),sha256=SHA(v))for n,v in original.items()},domain="Fixed original Audit redb default 4096-byte page geometry; complete header parsing/finalize and nonrepairing transaction-slot admission with verbatim corrupted-slot serialization",workspace_bytes=2048,input_bytes=352,output_bytes=512,tree_pages_qualified=False,transactions_qualified=False,public_archive_qualified=False)
 (r/"native/durable_audit_redb_header_composition.json").write_text(json.dumps(rec,sort_keys=True,indent=2)+"\n");print(json.dumps(rec,sort_keys=True))
if __name__=="__main__":main()
