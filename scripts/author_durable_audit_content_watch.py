# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author original bounded namespace/content watch policy from full source pins."""
from pathlib import Path
import argparse,hashlib,json
SELF=Path(__file__).resolve(strict=True);EXECUTED=SELF.read_bytes();SHA=lambda raw:hashlib.sha256(raw).hexdigest()
ORIGINAL={
 "src/mcp/runtime/namespace_version.rs":"7dd63c53bc1a85995a353bedc9643e7e4eb864cc7a5603dc331f0b4dd12576db",
 "src/mcp/runtime/namespace_version_tests.rs":"73b2e8ab0c38a4dd130842f627ae9921daa4c2c8632a04ed9589f6846fcddc6d",
 "src/mcp/runtime/namespace_content_watch_tests.rs":"789adb74304f27855571013bfef7085eeadb396b27a6b580e66d85492d9854f5",
 "src/mcp/runtime/namespace_drain_budget_tests.rs":"fcf5331d6032674003036eab5e39cbc6ef1e0a0946a819913018928cef3b32e3"}
def main():
 p=argparse.ArgumentParser();p.add_argument("--hepta",type=Path,required=True);p.add_argument("--runtime",type=Path,default=SELF.parents[1]);a=p.parse_args();root=a.runtime.resolve(strict=True)
 names=["scripts/author_durable_audit_content_watch.py","scripts/durable_audit_content_watch_source.py.txt","scripts/author_durable_common.py","native/durable_audit_record_io.hepta",*ORIGINAL]
 before={n:(root/n).read_bytes()for n in names};assert before[names[0]]==EXECUTED
 for n,expected in ORIGINAL.items():assert SHA(before[n])==expected,n
 cp=root/names[2];common={"__file__":str(cp),"__name__":"_captured_durable_content_watch_author"};exec(compile(before[names[2]],str(cp),"exec"),common)
 constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,FATAL=0xfffffffd,YIELD=0xffffffe0,MAXWORD=(1<<64)-1,MAX32=(1<<32)-1,HIGH=1<<63)
 for key,value in[("REQUEST",b"HRAAWQ01"),("RESPONSE",b"HRAAWR01"),("STATE",b"HRAAWW01"),("EFFECT",b"HRAAWFX1"),("NEXT_REQUEST",b"HRAAWN01"),("NEXT_RESPONSE",b"HRAAWN02"),("NEXT_STATE",b"HRAAWC01"),("SCOPE_REQUEST",b"HRAAWSQ1")]:constants[key]=int.from_bytes(value,"little")
 result=common["compile_source"](root,a.hepta,"durable_audit_content_watch",before[names[1]].decode(),constants,[
  ("native/durable_audit_record_io.hepta","0e7e9dcb4f77b2f31ce64c85e3bd765995c79d0e6b8bb7c6da17ed0fc05bfbdf",dict(get="f23",put="f24",read64="f25"))])
 for n,value in before.items():assert(root/n).read_bytes()==value,n
 result.update(schema="hepta.runtime.durable-audit-content-watch-source.v1",
  actual_sources={n:dict(bytes=len(v),sha256=SHA(v))for n,v in before.items()},workspace_bytes=65536,output_bytes=112,
  original_limits=dict(ordinary_watches=128,complete_directories=258,drain_reads=64,drain_events=16384,event_buffer=16384),
  domain="Actual original Watcher generation/LRU/event-drain policy and immutable composite content scope; finite read budgets, original lost-watch behavior and separate low/high identity domains",
  requires_mechanical_binding=["actual retained inotify stream","actual metadata and descriptor pin leases","real add/rm/read syscalls","shared serial source under native mutex","caller lifetime for composite borrowed descriptor scope"],
  fingerprint_fallback_qualified=False,public_archive_qualified=False)
 (root/"native/durable_audit_content_watch_composition.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
