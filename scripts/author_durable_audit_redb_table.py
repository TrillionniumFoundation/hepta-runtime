# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the original InternalTableDefinition and five Audit table schemas."""
from pathlib import Path
import argparse,hashlib,json
SELF=Path(__file__).resolve(strict=True);EXECUTED=SELF.read_bytes();SHA=lambda v:hashlib.sha256(v).hexdigest()
ORIGINAL={
 "src/tree_store/table_tree_base.rs":"506252bc6576fe98bbea58beb509939b126219db36e37731abce941eec358b30",
 "src/types.rs":"05218a8310cb2826ac8ca550dd2d4744ece3b2854522366ada456b2c79c5d057",
 "src/tree_store/page_store/base.rs":"ce2ae1188b5bad2babe2f7b7df19d82adc2b8baff6b41b957e978437686938c4",
}

def main():
 p=argparse.ArgumentParser();p.add_argument("--hepta",type=Path,required=True);p.add_argument("--runtime",type=Path,default=SELF.parents[1]);p.add_argument("--redb-source",type=Path,required=True);a=p.parse_args();r=a.runtime.resolve(strict=True)
 names=["scripts/author_durable_audit_redb_table.py","scripts/durable_audit_redb_table_source.py.txt","scripts/durable_audit_redb_xxh3_license.txt","scripts/author_durable_common.py","native/durable_audit_redb_xxh3.hepta"]
 before={n:(r/n).read_bytes()for n in names};assert before[names[0]]==EXECUTED
 original={n:(a.redb_source/n).read_bytes()for n in ORIGINAL}
 for n,h in ORIGINAL.items():assert SHA(original[n])==h,n
 cp=r/names[3];common={"__file__":str(cp),"__name__":"_captured_durable_redb_table_author"};exec(compile(before[names[3]],str(cp),"exec"),common)
 rec=common["compile_source"](r,a.hepta,"durable_audit_redb_table",before[names[1]].decode(),dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,REQUEST=int.from_bytes(b"HRTBDQ01","little"),RESPONSE=int.from_bytes(b"HRTBDR01","little"),BYTES_NAME4=int.from_bytes(b"&[u8","little"),STR_NAME4=int.from_bytes(b"&str","little")),[("native/durable_audit_redb_xxh3.hepta","beb2f98c9a7ec798315b7051f10a3cc7613e206d951f6970ef2315a8ff441eba",dict(read32="f12",get="f16",put="f17",read64="f18"))])
 for n,v in before.items():assert(r/n).read_bytes()==v,n
 for n,v in original.items():assert(a.redb_source/n).read_bytes()==v,n
 rec.update(actual_sources={n:dict(bytes=len(v),sha256=SHA(v))for n,v in before.items()},original_redb_sources={n:dict(bytes=len(v),sha256=SHA(v))for n,v in original.items()},domain="Original redb typed table-definition normalization and ordered five Audit table schema checks; malformed definition is a distinct fatal domain",workspace_bytes=0,input_header_bytes=32,output_header_bytes=192,tree_transactions_qualified=False,transactions_qualified=False,public_archive_qualified=False)
 (r/"native/durable_audit_redb_table_composition.json").write_text(json.dumps(rec,sort_keys=True,indent=2)+"\n");print(json.dumps(rec,sort_keys=True))
if __name__=="__main__":main()
