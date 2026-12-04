from pathlib import Path, PurePosixPath
import ast,base64,gzip,hashlib,io,json,zipfile
ROOT=Path("/tmp/aggregate-epoch-custody-v1")
SOURCE=Path("/workspace/scratch/a0c846c577cc/runtime-aggregate-mutation-profile-v1")
ACTUAL=Path("/tmp/hia-aggregate-source-local-v4-stdout-count")
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def enc(value):return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def save(name,value):
 raw=enc(value);p=ROOT/name;p.parent.mkdir(parents=True,exist_ok=True)
 p.write_bytes(raw);assert p.read_bytes()==raw;return pin(raw)
raw=(ACTUAL/"original-controls.zip").read_bytes()
expected={"bytes":9848,"sha256":"6271baea5c6793f36dd5ad1988184404dd1889baaa9ecf9a4fe7468fafc0a60e","git_blob":"732f5af414f2e18f33bbdbf0ad9f3bd6135f2836"}
assert pin(raw)==expected
members={}
with zipfile.ZipFile(io.BytesIO(raw)) as z:
 for info in z.infolist():
  name=info.filename;p=PurePosixPath(name)
  assert not info.is_dir() and not p.is_absolute() and ".." not in p.parts and name not in members and str(p)==name
  value=z.read(info);assert len(value)==info.file_size
  assert value==(ACTUAL/"actual"/name).read_bytes()
  members[name]={"pin":pin(value),"text":value.decode(),"crc32":info.CRC}
assert len(members)==7
for a,b in (("source-before.json","source-after.json"),("copy-before.json","copy-after.json")):
 assert members[a]["text"]==members[b]["text"]
report=json.loads(members["report.json"]["text"])
assert report["passed"] and report["returncode"]==0 and not report["timed_out"]
assert report["ECHILD"] and report["process_group_absent"] and report["elapsed_seconds"]<=60
assert report["budget_seconds"]==60 and report["cleanup_seconds"]==3
assert "Ran 1 test in " in members["controls.stderr"]["text"] and members["controls.stderr"]["text"].endswith("\nOK\n")
assert len(json.loads(members["source-before.json"]["text"]))==24
assert len(json.loads(members["copy-before.json"]["text"]))==11
packet=save("v4-count/complete-original-packet.json",{
 "schema":"hia.aggregate-original-one-source-control-complete-packet.v1",
 "whole_zip":{"original":expected,"base64":base64.b64encode(raw).decode()},
 "all_members":members,"independent_complete_readback":True,"no_native_or_rust":True})
delta=json.loads((SOURCE/"stdout-count-successor.json").read_bytes())
for row in delta["changes"]:
 b=(Path("/tmp/hia-aggregate-source-local-v3/source")/row["path"]).read_bytes()
 a=(SOURCE/"candidate"/row["path"]).read_bytes()
 assert pin(b)==row["before"] and pin(a)==row["after"]
 old,new=row["edit"]["before"].encode(),row["edit"]["after"].encode()
 assert b.count(old)==a.count(new)==1 and b.replace(old,new)==a and a.replace(new,old)==b
 def functions(raw):
  t=raw.decode()
  return {n.name:ast.get_source_segment(t,n) for n in ast.walk(ast.parse(t)) if isinstance(n,ast.FunctionDef) and n.name.startswith("test_")}
 if row["path"].split("/")[-1].startswith("test_"):
  bf,af=functions(b),functions(a)
  assert set(bf)==set(af) and len(bf)==48
  changed=[k for k in bf if bf[k]!=af[k]]
  assert changed==["test_foreign_or_short_publication_destination_refused"]
  delta["other_47_test_methods_complete_text_equal"]=True
delta["actual_one_control_packet"]=packet
delta_pin=save("source-analysis/stdout-count-successor.json",delta)
request={"schema":"hia.aggregate-local-one-control-request.v1",
 "actual_controller":{"content":Path("/tmp/hia-aggregate-local-source-v4-controller.py").read_text()},
 "actual_stdin":{"content":Path("/tmp/hia-aggregate-local-source-v4-input.json").read_text()},
 "actual_command":report["command"],"raw_report":members["report.json"],"source_before":members["source-before.json"],"source_after":members["source-after.json"],
 "shell":"/bin/bash","workdir":"/tmp","login":False,"terminal_exit":0,"H_remote_job_used":False}
for name in ("actual_controller","actual_stdin"):request[name]["pin"]=pin(request[name]["content"].encode())
rawreq=enc(request);gz=gzip.compress(rawreq,mtime=0);assert gzip.decompress(gz)==rawreq
request_pin=save("v4-count/complete-request.json.gz.base64.json",{"schema":"hia.lossless-one-control-request.v1","original":pin(rawreq),"gzip":pin(gz),"encoding":"gzip+base64","base64":base64.b64encode(gz).decode()})
handoff=json.loads((ROOT/"complete-source-handoff.json").read_bytes())
handoff["prior_handoff"]={"git_blob":"573215b4d8909321ff68e436824d166181ca3281","bytes":51415,"sha256":"f124e554dd577322c88e3ed4e8d24243ee7ae165ae73e347686f8e6b59d11754"}
handoff["actual_48_source_control_runtime"]["exact_helper_before_count_successor"]={"git_blob":"b76413a2a1e0360757b114363742660ff7fe5791","bytes":48219}
handoff["actual_48_source_control_runtime"]["exact_tests_before_count_successor"]={"git_blob":"12fd302bb72216f314e20256d35b84e760849ccc","bytes":42239}
handoff["stdout_exact_count_successor"]={"delta":delta_pin,"actual_packet":packet,"actual_request":request_pin,
 "actual_one_control_elapsed_seconds":report["elapsed_seconds"],"raw_report":members["report.json"]["pin"],
 "other_47_test_methods_unchanged":True,"final_combined_source_controls_status":"NOT_RUN"}
for row in delta["changes"]:handoff["products"][row["path"]]=row["after"]
new=save("final-source-handoff.json",handoff)
print(json.dumps({"one_control_packet":packet,"one_request":request_pin,"delta":delta_pin,"handoff":new},sort_keys=True))
