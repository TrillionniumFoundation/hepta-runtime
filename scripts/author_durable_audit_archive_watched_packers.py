# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Emit four fixed Archive content-watch capabilities with actual HIA."""
from pathlib import Path
import argparse,hashlib,json,struct
SELF=Path(__file__).resolve(strict=True);EXECUTED=SELF.read_bytes()
SHA=lambda v:hashlib.sha256(v).hexdigest()
SPECS=json.loads(r'''[{"role":1,"name":"durable_audit_archive_watch","engine":"scripts/durable_audit_archive_watch_engine.S","code":"scripts/durable_audit_archive_watch_code.json","engine_sha256":"ca49f4bc30d21a50152f6f6a32ab2574f53156a5bcd764eb1db006d800d97f12","code_sha256":"fc964e6093676b05127491549d1d29b6565de5352cc2b646ac59e89379e720ef","flat_sha256":"b197ad9e41d9f586d6613342f6cb964b997075c5309eb921165b1a5991deeda3","flat_bytes":2059,"entries":[["create",0],["invoke",353],["destroy",1618]]},{"role":2,"name":"durable_audit_archive_watched_layout","engine":"scripts/durable_audit_archive_watched_layout_engine.S","code":"scripts/durable_audit_archive_watched_layout_code_v2.json","engine_sha256":"78e056cbd7bb19c0fd4d63bfdc328287d8224fd4a74eb041edd9ebb45d0ae032","code_sha256":"2f700af35799d84bede6fc5cfc4c8a4c8efc2d09cf13849d9ad93485ffa6c2bc","flat_sha256":"daa3e94940d4be8e11767ec8920e9b3e0da8a993a041efee8906356ee2847731","flat_bytes":4572,"entries":[["create",0],["step",211],["child_ack",3635],["take",3869],["destroy",4317],["scope_take",3877]],"projection":"scripts/durable_audit_archive_watched_layout_engine_projection.json"},{"role":3,"name":"durable_audit_archive_watched_owner","engine":"scripts/durable_audit_archive_watched_owner_engine.S","code":"scripts/durable_audit_archive_watched_owner_code.json","engine_sha256":"67c4ec217fbdf38a28172e5038c7105dec4199e0a5b3baf3547ad98a6987fc37","code_sha256":"1b3cd197a2c12c3d853d9703af3aca4c50418c7c942a11a8e02b0153cecdcd7d","flat_sha256":"f3cef5911bff9ad09b5ff2cfc9f099b35ecb52f042beb6c5a71f2693950c06e9","flat_bytes":2563,"entries":[["create",0],["invoke",562],["destroy",2218]],"projection":"scripts/durable_audit_archive_watched_owner_engine_projection.json"},{"role":4,"name":"durable_audit_archive_watched_binding","engine":"scripts/durable_audit_archive_watched_binding_engine.S","code":"scripts/durable_audit_archive_watched_binding_code_v2.json","engine_sha256":"07cb26c6ea4df77f63d748238ba6d79aea4b895072137ed3ebbce2348fb48c16","code_sha256":"104fc5c4dc97f076a56a4a27200a14d5c3fe324e8db6e8f9e8b5dbe461d4e039","flat_sha256":"975f3ec1585581b914b03af8fc5e846f3571a01c7232a9b80950f84e3888de9f","flat_bytes":4076,"entries":[["create",0],["open",580],["clone",2433],["drop",2440],["invoke",2754],["inspect",2447],["destroy",3324],["content_version",3166]],"projection":"scripts/durable_audit_archive_watched_binding_engine_projection.json"}]''')
RECORD_PIN="0e7e9dcb4f77b2f31ce64c85e3bd765995c79d0e6b8bb7c6da17ed0fc05bfbdf"

def source_for(raw,role):
 parts=[]
 for start in range(0,len(raw),512):
  lines=["def part_"+str(len(parts))+"(o:mutbuf) -> u64:"];at=start;end=min(start+512,len(raw))
  while at+8<=end:
   lines.append("    put(o, "+str(at)+", "+str(int.from_bytes(raw[at:at+8],"little"))+")");at+=8
  while at<end:
   lines.append("    store(o, "+str(at)+", "+str(raw[at])+")");at+=1
  lines.append("    return 0");parts.append("\n".join(lines))
 value="def entry(s:readbuf, o:mutbuf, w:mutbuf) -> u32:\n"
 value+="    if length(s) != 32:\n        return 4294967295\n"
 value+="    if read64(s, 0) != "+str(int.from_bytes(b"HRAAWPQ2","little"))+" or read64(s, 8) != 1 or read64(s, 16) != "+str(role)+" or read64(s, 24) != 0:\n        return 4294967295\n"
 value+="    if length(o) < "+str(len(raw))+":\n        return 4294967294\n"
 for i in range(len(parts)):value+="    part_"+str(i)+"(o)\n"
 value+="    return "+str(len(raw))+"\n\n"+"\n\n".join(parts)+"\n"
 return value

def main():
 p=argparse.ArgumentParser();p.add_argument("--hepta",type=Path,required=True);p.add_argument("--runtime",type=Path,default=SELF.parents[1]);a=p.parse_args();root=a.runtime.resolve(strict=True)
 names={"scripts/author_durable_audit_archive_watched_packers.py","scripts/author_durable_common.py","native/durable_audit_record_io.hepta"}
 for row in SPECS:
  names.update([row["engine"],row["code"]])
  if "projection" in row:
   names.add(row["projection"]);relation=json.loads((root/row["projection"]).read_bytes());names.add(relation["original_path"])
 before={n:(root/n).read_bytes()for n in sorted(names)}
 assert before["scripts/author_durable_audit_archive_watched_packers.py"]==EXECUTED and SHA(before["native/durable_audit_record_io.hepta"])==RECORD_PIN
 cp=root/"scripts/author_durable_common.py";common={"__file__":str(cp),"__name__":"_captured_watched_capability_author"};exec(compile(before["scripts/author_durable_common.py"],str(cp),"exec"),common)
 results=[]
 for row in SPECS:
  assert SHA(before[row["engine"]])==row["engine_sha256"] and SHA(before[row["code"]])==row["code_sha256"]
  record=json.loads(before[row["code"]]);flat=bytes.fromhex(record["flat_hex"]);entries=dict(row["entries"])
  assert SHA(flat)==row["flat_sha256"]==record["flat_sha256"] and len(flat)==row["flat_bytes"]==record["flat_bytes"]
  assert record["source_path"]==row["engine"] and record["source_sha256"]==row["engine_sha256"] and record["exports"]==entries and record["reference_execution"]is False
  if "projection"in row:
   relation=json.loads(before[row["projection"]]);prior=before[relation["original_path"]]
   assert SHA(prior)==relation["original_sha256"]
   projected=prior.decode().replace(*relation["global_rename"])
   for patch in relation.get("patches",relation.get("changes",[])):
    assert projected.count(patch["original"])==1
    projected=projected.replace(patch["original"],patch["current"])
   assert projected.encode()==before[row["engine"]]
  offsets=list(entries.values());assert len(offsets)<=8 and all(0<=x<len(flat)for x in offsets)
  output=b"HRAAWPK2"+struct.pack("<15Q",128+len(flat),len(flat),row["role"],len(offsets),*(offsets+[0]*(8-len(offsets))),0,0,0)+flat
  assert len(output)==128+len(flat)
  source=source_for(output,row["role"]);name=row["name"]+"_packer"
  result=common["compile_source"](root,a.hepta,name,source,{},[("native/durable_audit_record_io.hepta",RECORD_PIN,dict(put="f24",read64="f25"))])
  result.update(schema="hepta.runtime.durable-archive-watched-packer.v1",role=row["role"],engine_source_sha256=row["engine_sha256"],fixed_code_record_sha256=row["code_sha256"],expected_flat_sha256=SHA(flat),exports=entries,expected_output_bytes=len(output),expected_output_sha256=SHA(output),request_hex=(b"HRAAWPQ2"+struct.pack("<3Q",1,row["role"],0)).hex(),authoring_inputs={n:dict(bytes=len(v),sha256=SHA(v))for n,v in before.items()},installed_assembler_required=False,public_durable_qualified=False)
  (root/("native/"+name+"_composition.json")).write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
  (root/("scripts/"+name+"_source.py.txt")).write_text(source)
  results.append(result)
 for n,v in before.items():assert(root/n).read_bytes()==v,n
 print(json.dumps(dict(state="PASS",packers=results,source_unchanged=True),sort_keys=True),flush=True)
if __name__=="__main__":main()
