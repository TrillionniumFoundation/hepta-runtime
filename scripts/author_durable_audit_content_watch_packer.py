# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Emit the closed watch descriptor mechanism in actual HIA."""
from pathlib import Path
import argparse,hashlib,json,struct
SELF=Path(__file__).resolve(strict=True);EXECUTED=SELF.read_bytes()
SHA=lambda v:hashlib.sha256(v).hexdigest()
ENGINE="2a968d95f14d5d33fc81e3eb940a86feda7479881d33309bd01eec9209e2087a"
CODE="0519c8f76d51473864537a808f0b5c2df7d1abf03741554e1dd9414560c51fec"
FLAT="dc59f1eba64112eca31a4dec5c3ab0d409906cfa76958d8ae965a9c4a8167186"
ENTRIES=dict(create=0,invoke=158,read_start=162,read_ack=407,destroy=1914,counter_create=2199,counter_allocate=2400,counter_destroy=2703)
def main():
 p=argparse.ArgumentParser();p.add_argument("--hepta",type=Path,required=True);p.add_argument("--runtime",type=Path,default=SELF.parents[1]);a=p.parse_args();root=a.runtime.resolve(strict=True)
 names=["scripts/author_durable_audit_content_watch_packer.py","scripts/durable_audit_content_watch_code.json","scripts/durable_audit_content_watch_engine.S","scripts/author_durable_common.py","native/durable_audit_record_io.hepta"]
 before={n:(root/n).read_bytes()for n in names};assert before[names[0]]==EXECUTED and SHA(before[names[1]])==CODE and SHA(before[names[2]])==ENGINE
 record=json.loads(before[names[1]]);code=bytes.fromhex(record["flat_hex"])
 assert len(code)==record["flat_bytes"]==3066 and SHA(code)==record["flat_sha256"]==FLAT
 assert record["exports"]==ENTRIES and record["source_sha256"]==ENGINE and record["source_path"]==names[2]
 output=b"HRAAWPK1"+struct.pack("<13Q",112+len(code),len(code),*ENTRIES.values(),0,0,0)+code
 assert len(output)==3178
 parts=[]
 for start in range(0,len(output),512):
  lines=["def part_"+str(len(parts))+"(o:mutbuf) -> u64:"];end=min(start+512,len(output));at=start
  while at+8<=end:
   lines.append("    put(o, "+str(at)+", "+str(int.from_bytes(output[at:at+8],"little"))+")");at+=8
  while at<end:
   lines.append("    store(o, "+str(at)+", "+str(output[at])+")");at+=1
  lines.append("    return 0");parts.append("\n".join(lines))
 source="""def entry(s:readbuf, o:mutbuf, w:mutbuf) -> u32:
    if length(s) != 24:
        return 4294967295
    if read64(s, 0) != """+str(int.from_bytes(b"HRAAWPQ1","little"))+""" or read64(s, 8) != 1 or read64(s, 16) != 0:
        return 4294967295
    if length(o) < 3178:
        return 4294967294
"""
 for i in range(len(parts)):source+="    part_"+str(i)+"(o)\n"
 source+="    return 3178\n\n"+"\n\n".join(parts)+"\n"
 cp=root/names[3];common={"__file__":str(cp),"__name__":"_captured_watch_packer_author"};exec(compile(before[names[3]],str(cp),"exec"),common)
 result=common["compile_source"](root,a.hepta,"durable_audit_content_watch_packer",source,{},[
  ("native/durable_audit_record_io.hepta","0e7e9dcb4f77b2f31ce64c85e3bd765995c79d0e6b8bb7c6da17ed0fc05bfbdf",dict(put="f24",read64="f25"))])
 for n,v in before.items():assert(root/n).read_bytes()==v,n
 result.update(schema="hepta.runtime.durable-content-watch-packer.v1",engine_source_sha256=ENGINE,fixed_code_record_sha256=CODE,expected_flat_sha256=FLAT,exports=ENTRIES,expected_output_bytes=len(output),expected_output_sha256=SHA(output),request_hex=(b"HRAAWPQ1"+struct.pack("<2Q",1,0)).hex(),authoring_inputs={n:dict(bytes=len(v),sha256=SHA(v))for n,v in before.items()},installed_assembler_required=False,public_durable_qualified=False)
 (root/"native/durable_audit_content_watch_packer_composition.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
 (root/"scripts/durable_audit_content_watch_packer_source.py.txt").write_text(source)
 print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
