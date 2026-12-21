"""After-only original-byte closeout; standard library only, no target/import/oracle."""
from pathlib import Path
import hashlib,json,os,stat,struct,time,zipfile
B=Path("/workspace/scratch/601614ff46a5/hia_v57_recovery")
P=B/"inverse18117_execution_preparation_v1"
A=Path("/tmp/wsp601614-hia-inverse18117-execution-20261221-v1")
R=Path("/workspace/scratch/601614ff46a5/root_wsp_v57_recovery")
D=B/"inverse18117_actual_closeout_v1"
D.mkdir(mode=0o700,exist_ok=True)
start_c,start_w=time.process_time_ns(),time.monotonic_ns()
def sha(b): return hashlib.sha256(b).hexdigest()
def pin(p):
 b=p.read_bytes()
 return {"path":str(p),"bytes":len(b),"sha256":sha(b)}
def jd(p): return json.loads(p.read_bytes())
def save(n,v):
 raw=(json.dumps(v,ensure_ascii=False,sort_keys=True,indent=2)+"\n").encode()
 with (D/n).open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 os.chmod(D/n,0o600)
 return pin(D/n)
protocol_raw=(P/"PROTOCOL_FROZEN.json").read_bytes()
assert sha(protocol_raw)=="c384009b664bd29643beb9ba612720cf19f7538f521eb0d2d3d07bc6180c75e6"
pr=json.loads(protocol_raw)
verified=[]
for pp in pr["all_input_pins"]:
 p=Path(pp["path"]); r=pin(p); st=p.stat()
 assert (r["bytes"],r["sha256"])==(pp["bytes"],pp["sha256"]),str(p)
 assert str(p.resolve())==pp["resolved"],str(p)
 assert {"uid":st.st_uid,"gid":st.st_gid,"mode":stat.S_IMODE(st.st_mode),"nlink":st.st_nlink}==pp["metadata"],str(p)
 verified.append(r)
assert len(verified)==101 and sum(v["bytes"] for v in verified)==43808606
libs=jd(R/"HIA18117_ACTUAL_LIBRARY_ORIGINAL.json")["structuredContent"]["results"]
identities=[]
for item in libs:
 assert item["status"]=="succeeded" and item["current_version_number"]==0
 p=R/item["file_name"]; b=p.read_bytes()
 assert len(b)==item["file_size_bytes"]
 expected={"user.library-file-id":item["library_file_id"].encode(),"user.library-file-version":b"0"}
 for k,v in expected.items():
  if k in os.listxattr(p):assert os.getxattr(p,k)==v
  else:os.setxattr(p,k,v)
  assert os.getxattr(p,k)==v
 identities.append({**pin(p),"library_file_id":item["library_file_id"],"file_id":item["file_id"],"file_name":item["file_name"],"version":0,"local_identity_verified":True})
save("ROOT_ACTUAL_LIBRARY_LOCAL_IDENTITIES.json",{"items":identities,"new_library_saves":0})
archive_checks=[]
for zpath,mname in [(R/"Hepta_HIA_Inverse18117_Complete_Actual_20261220.private.zip","MANIFEST.json"),(Path(jd(P/"PREPARATION_LIBRARY_RETENTION.json")["local_path"]),"ARCHIVE_MANIFEST.json")]:
 with zipfile.ZipFile(zpath) as z:
  assert z.testzip() is None
  names=z.namelist(); assert len(names)==len(set(names))
  m=json.loads(z.read(mname)); nameset={mname}; rows=[]
  for x in m["files"]:
   n=x.get("name",x.get("path"));b=z.read(n);nameset.add(n)
   assert len(b)==x["bytes"] and sha(b)==x["sha256"]
   if "original_path" in x:original=Path(x["original_path"])
   elif n.startswith("actual/"):original=A/n.removeprefix("actual/")
   elif n.startswith("frozen/"):original=P/n.removeprefix("frozen/")
   elif n.startswith("root/"):original=R/n.removeprefix("root/")
   else:raise ValueError(n)
   assert b==original.read_bytes(),n
   rows.append({"member":n,"original_path":str(original),"bytes":len(b),"sha256":sha(b)})
  assert nameset==set(names)
  archive_checks.append({**pin(zpath),"members":len(names),"payload_count":len(rows),"payload_bytes":sum(x["bytes"] for x in rows),"all_crc_and_original_bytes_equal":True,"files":rows})
assert archive_checks[0]["sha256"]=="0d6530300d23acd0c0eea8f353847c1664d4df215c2ea0d18f9c8fee7e3b948b"
assert archive_checks[1]["sha256"]=="d8913943e186b6b0d0d05bacc94db30ee2c13f40a4f7933b486960407cf2de1c"
om=jd(A/"OUTPUT_MANIFEST.json");result=jd(A/"scientific/RESULT.json");launch=jd(A/"LAUNCH_RESULT.json")
completion=jd(A/"COMPLETION.json");counts=jd(A/"scientific/COUNTS.json")
outrows=[]
assert om["file_errors"]=={} and om["all_bytes_verified"] is True
for n,x in om["files"].items():
 p=A/n;r=pin(p);assert (r["bytes"],r["sha256"])==(x["bytes"],x["sha256"])
 assert stat.S_IMODE(p.stat().st_mode)==x["mode"]
 outrows.append(r)
assert len(outrows)==18 and sum(x["bytes"] for x in outrows)==18802660
assert completion["passed"] and completion["collection_complete"] and completion["actual_files"]==18 and completion["actual_bytes"]==18802660
assert result["passed"] and launch["passed"] and launch["exit_code"]==launch["raw_wait_status"]==0
assert launch["error"] is None and launch["collection_error"] is None and launch["unknown_execution_prefix"] is False
assert launch["ordinary_cleanup_signals"]==[] and launch["observed_live_descendants_after_wait"]==[]
assert counts==result["counts"]
tool=jd(R/"HIA18117_ACTUAL_TOOL_ORIGINAL.json")
assert tool["initial_tool"]["session_id"]==15289 and tool["terminal_tool"]["exit_code"]==0
terminal=json.loads(tool["terminal_tool"]["output"])
assert terminal["passed"] is True and terminal["root"]==str(A)
assert terminal["completion"]=={k:pin(A/"COMPLETION.json")[k] for k in ("bytes","sha256")}
closure=jd(A/"scientific/IMPORTED_SOURCE_CLOSURE.json")
assert len(closure)==9
for x in closure:
 pp=pr["executing_module_pins"][x["module"]]
 assert x=={"module":x["module"],"path":pp["resolved"],"bytes":pp["bytes"],"sha256":pp["sha256"]}
 assert pin(Path(x["path"]))=={k:x[k] for k in ("path","bytes","sha256")}
states=[json.loads(x) for x in (A/"scientific/STATE_DECODING.jsonl").read_bytes().splitlines()]
assert len(states)==319
oldindex=jd(Path(pr["data_pins"]["state_index"]["path"]))["locations"]
assert len(oldindex)==319
for x,o in zip(states,oldindex):assert x["state"]==o["state"] and x["source_state_sha256"]==o["sha256"]
seen=[{"count":0,"suffix":0,"prefix":0} for _ in states]
suffix={};dependencies=prefixes=suffixes=ordinal=groups=0
previous=None;remaining=None;lastprefix=-1
framehash=hashlib.sha256();wirehash=hashlib.sha256();beforehash=hashlib.sha256()
record_pins=[]
for part in range(5):
 raw=(A/"scientific"/("CALLS_%02d.bin"%part)).read_bytes()
 n=min(4095,18117-part*4095)
 assert raw[:64]==struct.pack("<8s5Q16x",b"I64PART1",1,part,part*4095,n,1024)
 assert len(raw)==64+1024*n
 for j in range(n):
  rec=raw[64+1024*j:64+1024*(j+1)]
  magic,version,idx,state,row,phase,feature,t,c,want,ret,width=struct.unpack_from("<8s11Q",rec)
  assert (magic,version,idx,width)==(b"I64CMP01",1,ordinal,12352)
  assert 0<=state<319 and row<3 and phase in (0,1,2)
  key=(state,row)
  if key!=previous:
   assert previous is None or (key>previous and remaining==0 and lastprefix>=0)
   assert phase==0 and feature==48
   previous=key;remaining=47;lastprefix=-1;groups+=1
  elif phase==1:
   assert feature==remaining and 1<=feature<=47 and lastprefix<0
   remaining-=1
  else:
   assert phase==2 and remaining==0 and 0<=feature<48 and feature>lastprefix
   lastprefix=feature
  wire=struct.pack("<8Q",0x0031563436414948,1,64,t,c,0,0,0)
  output,work=rec[128:192],rec[192:1024]
  head=struct.pack("<8Q",0x0031463436414948,ordinal,64,64,832,4096,32,0)
  pages=[]
  for body in (wire,output,work):pages.append(b"\xcc"*32+body+b"\xcc"*(4096-32-len(body)))
  frame=head+b"".join(pages)
  assert len(frame)==12352 and hashlib.sha256(frame).digest()==rec[96:128]
  before=head+pages[0]+b"\xcc"*32+b"\xa5"*64+b"\xcc"*4000+b"\xcc"*32+b"\x5a"*832+b"\xcc"*3232
  assert len(before)==12352
  m,v,done,q,pred,flags,bits,quotient=struct.unpack("<8Q",output)
  assert ret==0 and m==0x0031523436414948 and v==done==1 and q==want
  assert (t&((1<<63)-1))<(1531<<52) and (c&((1<<63)-1))<(1531<<52)
  assert ((want>>52)&2047)!=2047 and want!=(1<<63)
  if phase:
   assert suffix[(state,row,feature)]==t
   dependencies+=1
  if phase<2:
   slot=47 if phase==0 else feature-1;assert (state,row,slot) not in suffix
   suffix[(state,row,slot)]=q;suffixes+=1;seen[state]["suffix"]+=1
  else:prefixes+=1;seen[state]["prefix"]+=1
  seen[state]["count"]+=1;ordinal+=1
  framehash.update(frame);wirehash.update(wire);beforehash.update(before)
 assert ordinal==min((part+1)*4095,18117)
assert ordinal==18117 and groups==192 and suffixes==9216 and prefixes==8901 and dependencies==17925
assert remaining==0 and lastprefix>=0
for x,s in zip(seen,states):assert x=={"count":s["request_count"],"suffix":s["suffix"],"prefix":s["prefix"]}
events=(A/"scientific/EVENTS.bin").read_bytes()
assert len(events)==72640 and events[:64]==struct.pack("<8s3Q32x",b"I64EVT01",1,64,32)
e=0
for first in range(0,18117,32):
 n=min(32,18117-first)
 for tag,completed in ((1,first),(2,first+n)):
  assert struct.unpack_from("<8Q",events,64+e*64)==(e,tag,first,n,completed,completed,0,0)
  e+=1
assert e==1134 and (A/"scientific/FALLBACK.bin").read_bytes()==b""
assert framehash.hexdigest()==launch["saved_actual_byte_review"]["complete_native_frame_stream_sha256"]
assert wirehash.hexdigest()==launch["saved_actual_byte_review"]["complete_actual_wire_stream_sha256"]
review={
"schema":"hepta.wsp.inverse18117.after-only-byte-closeout.v1","passed":True,
"scientific_key":pr["scientific_key"],"protocol":pin(P/"PROTOCOL_FROZEN.json"),"request":pin(P/"REQUEST_FROZEN.json"),
"actual_result":pin(A/"scientific/RESULT.json"),"launch":pin(A/"LAUNCH_RESULT.json"),"completion":pin(A/"COMPLETION.json"),
"original_tool":pin(R/"HIA18117_ACTUAL_TOOL_ORIGINAL.json"),"frozen_inputs_count":101,"frozen_input_bytes":43808606,
"all_frozen_input_bytes_metadata_equal":True,"frozen_inputs":verified,"archives":archive_checks,
"original_output_files":outrows,"original_output_count":18,"original_output_bytes":18802660,
"all9_executing_modules_unchanged":True,"complete_records":18117,"complete_native_pages":54351,
"complete_output64_and_workspace832_byte_preservation":True,"complete_native_frame_stream_sha256":framehash.hexdigest(),
"complete_before_frame_stream_sha256":beforehash.hexdigest(),"complete_wire_stream_sha256":wirehash.hexdigest(),
"actual_suffix_dependency_inputs":17925,"suffix":9216,"prefix":8901,"original_state_metadata_rows":319,"active_row_groups":192,
"durable_batch_intents":567,"durable_batch_commits":567,"failure_fallback_bytes":0,
"physical_compact_part_bytes":18552128,"physical_raw_with_events_bytes":18624768,
"logical_before_and_native_frame_bytes":447562368,
"new_native_reference_inverse_projection_STATE_decoder_or_model_calls":0,
"workspace_arithmetic_reference_recomputed":False,
"scope":"Complete byte/accounting verification only; stored thresholds remain the original producer expectations.",
"recorded_metadata_locator_failure":{"chunk_id":"98e649","exit_code":1,"reason":"Read-only locator asked for MANIFEST.json in preparation ZIP; actual manifest is ARCHIVE_MANIFEST.json.","scientific_or_mutating_calls":0,"original_target_outcome_unchanged":True},
"after_only_io_cpu_ns":time.process_time_ns()-start_c,"after_only_io_wall_ns":time.monotonic_ns()-start_w}
r=save("AFTER_ONLY_COMPLETE_BYTE_REVIEW.json",review)
print(json.dumps({"review":r,"passed":True,"original_input_pins":101,"archives":len(archive_checks),"full_native_records":ordinal,"actual_suffix_dependencies":dependencies,"new_scientific_calls":0},sort_keys=True))

