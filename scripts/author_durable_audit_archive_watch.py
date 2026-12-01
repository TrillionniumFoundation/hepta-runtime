# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the closed HIA content-watch construction and query owner."""
from pathlib import Path
import argparse,hashlib,json
SELF=Path(__file__).resolve(strict=True);EXECUTED=SELF.read_bytes();SHA=lambda v:hashlib.sha256(v).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument("--hepta",type=Path,required=True);p.add_argument("--runtime",type=Path,default=SELF.parents[1]);a=p.parse_args();root=a.runtime.resolve(strict=True)
 names=["scripts/author_durable_audit_archive_watch.py","scripts/durable_audit_archive_watch_source.py.txt","scripts/author_durable_common.py","native/durable_audit_record_io.hepta","native/durable_audit_content_watch.hepta","src/mcp/runtime/namespace_version.rs","src/mcp/runtime/request_archive_store.rs"]
 before={n:(root/n).read_bytes()for n in names};assert before[names[0]]==EXECUTED
 pins={"native/durable_audit_content_watch.hepta":"f444078906ad47c8c863272732968e36520694267b8098d9b71f72147f225ca7","src/mcp/runtime/namespace_version.rs":"7dd63c53bc1a85995a353bedc9643e7e4eb864cc7a5603dc331f0b4dd12576db","src/mcp/runtime/request_archive_store.rs":"efecc499d8032f06230e5048dfe2daf65d74560ab171aed707c187653e511c48"}
 for n,pin in pins.items():assert SHA(before[n])==pin,n
 cp=root/names[2];common={"__file__":str(cp),"__name__":"_captured_archive_watch_author"};exec(compile(before[names[2]],str(cp),"exec"),common)
 constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,YIELD=0xffffffe0,MAXWORD=(1<<64)-1,HIGH=1<<63)
 for k,v in[("REQUEST",b"HRAAWMQ1"),("RESPONSE",b"HRAAWMR1"),("STATE",b"HRAAWMW1"),("ACTION",b"HRAAWMA1"),("WATCH_REQUEST",b"HRAAWQ01"),("WATCH_RESPONSE",b"HRAAWR01"),("SCOPE_REQUEST",b"HRAAWSQ1"),("NEXT_RESPONSE",b"HRAAWN02")]:constants[k]=int.from_bytes(v,"little")
 result=common["compile_source"](root,a.hepta,"durable_audit_archive_watch",before[names[1]].decode(),constants,[("native/durable_audit_record_io.hepta","0e7e9dcb4f77b2f31ce64c85e3bd765995c79d0e6b8bb7c6da17ed0fc05bfbdf",dict(get="f23",put="f24",read64="f25",zeros="f16",equal="f17",equal_inputs="f18"))])
 for n,v in before.items():assert(root/n).read_bytes()==v,n
 result.update(schema="hepta.runtime.durable-archive-watch-source.v1",actual_sources={n:dict(bytes=len(v),sha256=SHA(v))for n,v in before.items()},workspace_bytes=4096,output_bytes=64,domain="Closed HIA composite constructor and retained content queries; actual shared serial allocation; original unavailable-watch handling and flat retry policy",public_durable_qualified=False)
 (root/"native/durable_audit_archive_watch_composition.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
