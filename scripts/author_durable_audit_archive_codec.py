# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author exact Entry, FileStamp, and compact HAR1 typed semantics."""
from pathlib import Path
import argparse,hashlib,json
SELF=Path(__file__).resolve(strict=True);EXECUTED=SELF.read_bytes();SHA=lambda raw:hashlib.sha256(raw).hexdigest()
ORIGINAL={"src/mcp/runtime/request_archive_codec.rs":"8201e82a69debf0243f9145f2b6fac8dfac5ec417cbe4f3f14b35f1a8c3a6e94","src/mcp/runtime/request_archive_codec_tests.rs":"7abd426b562fc6a7dcffa5003b309767dcbfecdeb691bd60e8105e3dfde65976"}
BLOBS={"src/mcp/runtime/request_archive_index.rs":"822a864449a35d493e25c1029ec6472c95a1a592","src/mcp/runtime/request_archive_cold.rs":"ed9be98ee4ce8952c8f75e4794c97cd7adf0cfe0"}
def main():
 p=argparse.ArgumentParser();p.add_argument("--hepta",type=Path,required=True);p.add_argument("--runtime",type=Path,default=SELF.parents[1]);a=p.parse_args();r=a.runtime.resolve(strict=True)
 names=["scripts/author_durable_audit_archive_codec.py","scripts/durable_audit_archive_codec_source.py.txt","scripts/author_durable_common.py","native/durable_audit_record.hepta",*ORIGINAL,*BLOBS]
 before={n:(r/n).read_bytes()for n in names};assert before[names[0]]==EXECUTED
 for n,h in ORIGINAL.items():assert SHA(before[n])==h,n
 for n,h in BLOBS.items():
  raw=before[n];assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==h,n
 source=before[names[1]].decode()
 words=[b"record",b"stamp",b"device",b"inode",b"mode",b"uid",b"links",b"length",b"modified",b"changed"]
 source+="\ndef name_length(code:u64) -> u64:\n"
 for i,v in enumerate(words,1):source+=f"    if code == {i}:\n        return {len(v)}\n"
 source+="    return 0\n\ndef name_byte(code:u64, at:u64) -> u64:\n"
 for i,v in enumerate(words,1):
  source+=f"    if code == {i}:\n"
  for j,ch in enumerate(v):source+=f"        if at == {j}:\n            return {ch}\n"
  source+="        return 0\n"
 source+="    return 0\n"
 cp=r/names[2];common={"__file__":str(cp),"__name__":"_captured_durable_archive_codec_author"};exec(compile(before[names[2]],str(cp),"exec"),common)
 rec=common["compile_source"](r,a.hepta,"durable_audit_archive_codec",source,dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,REQUEST=int.from_bytes(b"HRAACQ01","little"),RESPONSE=int.from_bytes(b"HRAACR01","little")),[("native/durable_audit_record.hepta","895398a3db54c49ad33df7f7c45fea31bc21d2e47b809fb9dbdfbcd399319a5a",dict(parse_record="f2",valid_identifier="f6",valid_tool="f7",unsigned="f12",string_info="f13",copy_string="f14",whitespace="f16",decoded="f19",get="f20",put="f21",read64="f22"))])
 for n,raw in before.items():assert(r/n).read_bytes()==raw,n
 rec.update(actual_sources={n:dict(bytes=len(raw),sha256=SHA(raw))for n,raw in before.items()},domain="Exact typed Entry and FileStamp JSON plus compact HAR1 encode/view/decode; original Record parser functions imported whole without its read_record entry bound",workspace_bytes=16384,typed_header_bytes=240,input_byte_cap=None,redb_transaction_migration_qualified=False,public_archive_qualified=False)
 (r/"native/durable_audit_archive_codec_composition.json").write_text(json.dumps(rec,sort_keys=True,indent=2)+"\n");print(json.dumps(rec,sort_keys=True))
if __name__=="__main__":main()
