# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the exact pinned redb XXH3 checksum as portable scalar HIA."""
from pathlib import Path
import argparse,hashlib,json,re
SELF=Path(__file__).resolve(strict=True);EXECUTED=SELF.read_bytes();SHA=lambda x:hashlib.sha256(x).hexdigest()
ORIGINAL="70090eb9b698cae809c63f1c938e81f97115d0494489ebdba92af4566c774844"
def main():
 p=argparse.ArgumentParser();p.add_argument("--hepta",type=Path,required=True);p.add_argument("--runtime",type=Path,default=SELF.parents[1]);p.add_argument("--redb-source",type=Path,required=True);a=p.parse_args();r=a.runtime.resolve(strict=True)
 names=["scripts/author_durable_audit_redb_xxh3.py","scripts/durable_audit_redb_xxh3_source.py.txt","scripts/durable_audit_redb_xxh3_license.txt","scripts/author_durable_common.py","native/durable_audit_record_io.hepta"]
 initial={n:(r/n).read_bytes()for n in names};assert initial[names[0]]==EXECUTED
 original=a.redb_source.resolve(strict=True)/"src/tree_store/page_store/xxh3.rs";raw=original.read_bytes();assert SHA(raw)==ORIGINAL
 secret_decl=raw.decode().split("const DEFAULT_SECRET: [u8; 192] = [",1)[1].split("];",1)[0]
 secret=bytes(int(x,16)for x in re.findall(r"0x([0-9a-fA-F]{2})",secret_decl));assert len(secret)==192
 source=initial[names[1]].decode()+"\ndef secret(w:mutbuf) -> u64:\n"
 for i in range(24):source+="    put(w, "+str(128+i*8)+", "+str(int.from_bytes(secret[i*8:i*8+8],"little"))+")\n"
 source+="    return 0\n"
 common_path=r/names[3];common={"__file__":str(common_path),"__name__":"_captured_durable_redb_xxh3_author"};exec(compile(initial[names[3]],str(common_path),"exec"),common)
 constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,REQUEST=int.from_bytes(b"HRAH3Q01","little"),RESPONSE=int.from_bytes(b"HRAH3R01","little"),MASK32=(1<<32)-1,MAXWORD=(1<<64)-1,P0=0x9E3779B185EBCA87,P1=0xC2B2AE3D27D4EB4F,P2=0x165667B19E3779F9,P3=0x85EBCA77C2B2AE63,P4=0x27D4EB2F165667C5)
 rec=common["compile_source"](r,a.hepta,"durable_audit_redb_xxh3",source,constants,[("native/durable_audit_record_io.hepta","0e7e9dcb4f77b2f31ce64c85e3bd765995c79d0e6b8bb7c6da17ed0fc05bfbdf",dict(get="f23",put="f24",read64="f25"))])
 assert original.read_bytes()==raw
 for n,b in initial.items():assert(r/n).read_bytes()==b,n
 rec.update(original=dict(path="redb-4.4.0/src/tree_store/page_store/xxh3.rs",bytes=len(raw),sha256=ORIGINAL,crate_sha256="39178e0a867f9e3eaa6292a4ab1dd3613f2519c5b564341e1e7b29b270736cc4"),actual_sources={n:dict(bytes=len(b),sha256=SHA(b))for n,b in initial.items()},domain="Complete scalar hash128_with_seed; redb checksum is seed zero; no database transaction or public qualification",workspace_bytes=512,output_bytes=32,input_byte_cap=None)
 (r/"native/durable_audit_redb_xxh3_composition.json").write_text(json.dumps(rec,sort_keys=True,indent=2)+"\n");print(json.dumps(rec,sort_keys=True))
if __name__=="__main__":main()
