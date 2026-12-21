"""Read only retained original bytes; no target/reference/compiler imports or calls."""
from pathlib import Path
from collections import Counter
from decimal import Decimal
import hashlib,json,os,stat,struct,zipfile

B=Path("/workspace/scratch/601614ff46a5/hia_v57_recovery")
P=B/"inverse_add_execution_preparation_v2"
E=B/"inverse_add_execution_v2"
R=Path("/workspace/scratch/601614ff46a5/root_wsp_v57_recovery")
D=B/"inverse48_actual_closeout_v2"
D.mkdir(exist_ok=True)
def sha(z):return hashlib.sha256(z).hexdigest()
def obj(p):return json.loads(Path(p).read_bytes())
def pin(p):
 z=Path(p).read_bytes();return {"path":str(p),"bytes":len(z),"sha256":sha(z)}
def save(n,v):
 z=(json.dumps(v,sort_keys=True,indent=2)+"\n").encode();p=D/n
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 with os.fdopen(fd,"wb") as f:f.write(z);f.flush();os.fsync(f.fileno())
 assert p.read_bytes()==z
 return pin(p)

v=obj(P/"PROTOCOL_FROZEN.json")
current=[]
for x in v["all_input_pins"]:
 p=Path(x["path"]);z=p.read_bytes()
 assert len(z)==x["bytes"] and sha(z)==x["sha256"] and str(p.resolve())==x["resolved"]
 current.append({k:x[k] for k in ("path","bytes","sha256")})
manifest=obj(E/"OUTPUT_MANIFEST.json")
assert manifest["all_bytes_verified"] is True and manifest["file_errors"]=={}
for n,x in manifest["files"].items():
 z=(E/n).read_bytes();assert len(z)==x["bytes"] and sha(z)==x["sha256"]
assert len(manifest["files"])==15
result=obj(E/"scientific/RESULT.json")
launch=obj(E/"LAUNCH_RESULT.json")
completion=obj(E/"COMPLETION.json")
tool=obj(R/"HIA_INVERSE48_V2_ACTUAL_TOOL_ORIGINAL.json")
assert result["passed"] is True and launch["passed"] is True and completion["passed"] is True
assert tool["initial_tool"]["session_id"]==24076 and tool["terminal_tool"]["exit_code"]==0
assert tool["request"]==obj(P/"REQUEST_FROZEN.json")["tool_request"]
assert json.loads(tool["terminal_tool"]["output"])["completion"]=={
 "bytes":430,"sha256":"146a922ee4a37fe2946e3bce3ffe4d6d0212f30563e00b74c415295d672adbfe"}
assert launch["unknown_execution_prefix"] is False and not launch["ordinary_cleanup_signals"]

cases=obj(E/"scientific/CASE_INPUTS.json")
calls=[json.loads(x) for x in (E/"scientific/CALL_RESULTS.jsonl").read_bytes().splitlines()]
refs=[json.loads(x) for x in (E/"scientific/REFERENCE_RESULTS.jsonl").read_bytes().splitlines()]
events=[json.loads(x) for x in (E/"scientific/EVENTS.jsonl").read_bytes().splitlines()]
raw={k:(E/"scientific"/n).read_bytes() for k,n in {
 "input":"INPUT_FRAMES.bin","reference":"REFERENCE_FRAMES.bin","native":"NATIVE_FRAMES.bin"}.items()}
assert len(cases)==len(calls)==len(refs)==48 and all(len(x)==592896 for x in raw.values())
assert raw["native"]==raw["reference"]
assert [x["event_ordinal"] for x in events]==list(range(147))
assert Counter(x["kind"] for x in events)=={
 "before_retained_build_readback":1,"before_fixture_factory":1,"before_target_library_load":1,
 "before_reference":48,"before_target":48,"target_verified":48}
frame_records=[]
for i,(c,a,r) in enumerate(zip(cases,calls,refs)):
 assert a["ordinal"]==r["ordinal"]==i and c["id"]==a["name"]==r["name"]
 wire=bytes.fromhex(c["wire_hex"]);ls=(len(wire),c["output_bytes"],c["work_bytes"])
 header=struct.pack("<8Q",0x0031463436414948,i,*ls,4096,32,0)
 pages=[bytearray(b"\xcc"*4096) for _ in range(3)]
 for j,body in enumerate((wire,b"\xa5"*ls[1],b"\x5a"*ls[2])):
  pages[j][32:32+len(body)]=body
 inp=header+b"".join(pages)
 lo=i*12352;hi=lo+12352
 assert raw["input"][lo:hi]==inp
 if c["kind"]=="semantic":
  output=bytes.fromhex(r["raw_output_hex"]);work=bytes.fromhex(r["raw_workspace_hex"])
  assert output==bytes.fromhex(r["output_hex"]) and work==bytes.fromhex(r["workspace_hex"])
  assert len(output)==64 and len(work)==832
  if c["literal_result_word"] is not None:
   assert int.from_bytes(output[24:32],"little")==c["literal_result_word"]
  pages[1][32:96]=output;pages[2][32:864]=work
 else:
  assert bytes.fromhex(r["raw_output_hex"])==b"\xa5"*ls[1]
  assert bytes.fromhex(r["raw_workspace_hex"])==b"\x5a"*ls[2]
  assert r["bisection_comparisons"]==r["workspace_bookkeeping_divmod"]==0
 expected=header+b"".join(pages)
 assert raw["reference"][lo:hi]==raw["native"][lo:hi]==expected
 assert a["actual_u64"]==a["core_status"]==r["core_status"]==c["expected_core_status"]
 assert a["wrapper_status"]==0 and a["all_pages_equal"] is True and a["input_unchanged"] is True
 for k in raw:assert sha(raw[k][lo:hi])==a[k+"_frame_sha256"]
 frame_records.append({"ordinal":i,"id":c["id"],"kind":c["kind"],
                       "core_status":a["core_status"],"whole_three_pages_match":True,
                       "native_frame_sha256":sha(raw["native"][lo:hi])})
assert sum(x["bisection_comparisons"] for x in refs)==2042
assert sum(x["workspace_bookkeeping_divmod"] for x in refs)==32
assert result["counts"]["reference_returns"]==result["counts"]["target_returns"]==48
assert result["counts"]["retained_build_returns"]==1
assert all(result["counts"][n]==0 for n in ["assembly_intents","verify_intents","emit_intents","compile_intents","linker_process_intents"])
assert result["host_buffer_counts"]=={
 "allocations":144,"readonly_intents":48,"readonly_returns":48,"closed_mappings":144,"close_errors":[]}
assert (E/"scientific/INVERSE_ADD64.so").read_bytes()==(B/"inverse_add_execution_v1/scientific/INVERSE_ADD64.so").read_bytes()
imported=obj(E/"scientific/IMPORTED_SOURCE_CLOSURE.json")
assert {x["module"] for x in imported}==set(v["executing_module_pins"])
for x in imported:
 y=v["executing_module_pins"][x["module"]]
 assert x["path"]==y["resolved"] and x["sha256"]==y["sha256"]

archives=[]
archive_defs=[
 (R/"Hepta_HIA_Inverse_Add64_Actual48_Originals_20261220.private.zip",
  "e89954836b0230a56a6036e7a27cfa4aefe783e4d51cedea3cfd16bb2c56b808","RETENTION_MANIFEST.json"),
 (R/"Hepta_HIA_Inverse_Add64_Attempt1_Originals_20261220.private.zip",
  "c09647c058df7b94118dca721684eb3a9b208c75ca2ca17bf1ae75956515f633","RETENTION_MANIFEST.json"),
 (B/"Hepta_HIA_Inverse_Add64_48_NoBuild_V2_Preparation_20261221.private.zip",
  "d7b816c6f718769d61ab02ddc07f964a94e2d5815aa9e0cc9395ef0879d71e90","MANIFEST.json"),
]
for path,expected,manifest_name in archive_defs:
 assert sha(path.read_bytes())==expected
 with zipfile.ZipFile(path) as z:
  assert z.testzip() is None
  m=json.loads(z.read(manifest_name))
  memberfield="member" if manifest_name=="MANIFEST.json" else "name"
  files=m["files"]
  assert set(z.namelist())=={x[memberfield] for x in files}|{manifest_name}
  for x in files:
   b=z.read(x[memberfield]);assert len(b)==x["bytes"] and sha(b)==x["sha256"]
  if path==archive_defs[0][0]:
   for x in files:
    n=x["name"]
    q=(P/n.removeprefix("preparation/") if n.startswith("preparation/") else
       R/n.removeprefix("root/") if n.startswith("root/") else E/n)
    assert z.read(n)==q.read_bytes()
  archives.append(pin(path)|{"members":len(z.namelist()),"manifest_payload_members":len(files),
                   "payload_bytes":sum(x["bytes"] for x in files),"all_crc_and_sha_passed":True})

old=obj(B/"inverse_add_execution_v1/LAUNCH_RESULT.json")
r={"schema":"inverse48-v2-after-only-complete-byte-review",
   "passed":True,"new_reference_native_assembly_or_model_calls":0,
   "protocol":pin(P/"PROTOCOL_FROZEN.json"),"root_tool":pin(R/"HIA_INVERSE48_V2_ACTUAL_TOOL_ORIGINAL.json"),
   "current_input_files_verified":len(current),"current_input_bytes_verified":sum(x["bytes"] for x in current),
   "current_input_pins":current,"all_manifest_files":len(manifest["files"]),
   "manifest_file_bytes":sum(x["bytes"] for x in manifest["files"].values()),
   "complete_execution_files":len([x for x in E.rglob("*") if x.is_file()]),
   "whole_native_reference_stream_byte_equal":True,"frames":frame_records,
   "case_kind_counts":dict(Counter(x["kind"] for x in cases)),
   "native_core_status_counts":dict(Counter(x["actual_u64"] for x in calls)),
   "reference_bisection_comparisons":2042,"reference_bookkeeping_divmod":32,"events":147,
   "actual_executing_source_modules":imported,"archives":archives,
   "old_attempt_unknown_collection_flag_preserved":old["unknown_execution_prefix"],
   "old_attempt_cpu_seconds":old["resource"]["aggregate_cpu_seconds"],
   "new_attempt_cpu_seconds":launch["resource"]["aggregate_cpu_seconds"],
   "two_attempt_cpu_seconds_decimal_sum":str(Decimal(str(old["resource"]["aggregate_cpu_seconds"]))+
                                            Decimal(str(launch["resource"]["aggregate_cpu_seconds"]))),
   "two_attempt_observed_wall_seconds_decimal_sum":str(Decimal(str(old["resource"]["total_wall_before_terminal_seconds"]))+
                                            Decimal(str(launch["resource"]["total_wall_before_terminal_seconds"]))),
   "local_target_cpu_zero_is_timer_resolution_not_zero_cost":True,
   "scope":"fixed48 only; old18117 real inverse calls not executed; no all-domain machine proof"}
q=save("AFTER_ONLY_COMPLETE_BYTE_REVIEW.json",r)
print(json.dumps(q))
