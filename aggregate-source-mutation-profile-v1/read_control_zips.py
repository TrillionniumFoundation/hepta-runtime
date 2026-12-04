"""Read complete retained source-control ZIPs as data; execute no members."""
from pathlib import Path, PurePosixPath
import base64
import hashlib
import io
import json
import re
import stat
import zipfile
ROOT=Path("/tmp/aggregate-epoch-custody-v1")
ROOT.mkdir(mode=0o700)
def pin(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
 "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def save(path,raw):
 path.parent.mkdir(parents=True,exist_ok=True)
 with path.open("xb") as f:f.write(raw)
 assert path.read_bytes()==raw
def encoded(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
inputs=json.loads(Path("/tmp/aggregate-prior-controls-carriers.json").read_bytes())
versions=[]
for label,row in inputs.items():
 raw=base64.b64decode(row["transport"]["data_base64"],validate=True)
 assert pin(raw)==row["original"]
 assert row["transport"]["eof"] and row["transport"]["offset"]==0
 assert row["transport"]["next_offset"]==row["transport"]["size"]==len(raw)
 assert row["transport"]["chunk_sha256"]==pin(raw)["sha256"]
 versions.append((label,raw,row["original"]))
raw=Path("/tmp/hia-aggregate-source-local-v3/original-controls.zip").read_bytes()
p={"bytes":16592,"sha256":"dd4a71231643439229dbe27a8e516443deecbd65b4f7148a3ab633a2aa255eca","git_blob":"f8c5aa4cd57d8ed3594d2e33abb736d884c92678"}
assert pin(raw)==p
versions.append(("v3",raw,p))
reports={}
for label,raw,expected in versions:
 save(ROOT/label/"original-controls.zip",raw)
 carrier={"schema":"hia.original-source-controls-complete-zip-carrier.v1",
          "original":expected,"base64":base64.b64encode(raw).decode()}
 save(ROOT/label/"whole-zip-carrier.json",encoded(carrier))
 members={}
 with zipfile.ZipFile(io.BytesIO(raw)) as z:
  for info in z.infolist():
   name=info.filename;part=PurePosixPath(name)
   assert not info.is_dir() and not part.is_absolute() and ".." not in part.parts and str(part)==name and name not in members
   value=z.read(info)
   assert len(value)==info.file_size
   save(ROOT/label/"raw"/name,value)
   members[name]={"pin":pin(value),"crc32":info.CRC,"zip_mode":info.external_attr>>16}
 assert {"controls.stdout","controls.stderr","report.json","source-before.json","source-after.json","copy-before.json","copy-after.json"}.issubset(members)
 before=(ROOT/label/"raw/source-before.json").read_bytes()
 after=(ROOT/label/"raw/source-after.json").read_bytes()
 cb=(ROOT/label/"raw/copy-before.json").read_bytes()
 ca=(ROOT/label/"raw/copy-after.json").read_bytes()
 assert before==after and cb==ca
 source=json.loads(before); copied=json.loads(cb)
 assert len(source)==24 and len(copied)==11
 assert all(len(r["stat"])==9 and all(type(v) is str and v.lstrip("-").isdigit() for v in r["stat"].values()) for r in source.values())
 report=json.loads((ROOT/label/"raw/report.json").read_bytes())
 err=(ROOT/label/"raw/controls.stderr").read_bytes()
 out=(ROOT/label/"raw/controls.stdout").read_bytes()
 assert report["budget_seconds"]==60 and report["cleanup_seconds"]==3
 assert report["ECHILD"] and report["process_group_absent"] and not report["timed_out"]
 assert report["source_before_after_equal"] and report["copied_before_after_equal"]
 assert report["stderr"]==pin(err) and report["stdout"]==pin(out) and not out
 expected_count=48 if label=="v3" else 35
 assert re.search(rb"Ran "+str(expected_count).encode()+rb" tests in [0-9.]+s",err)
 if label=="v1":
  assert report["passed"] is False and report["returncode"]==1 and err.endswith(b"FAILED (errors=3)\n")
  assert len(re.findall(rb"^ERROR: ",err,re.M))==3
 else:
  assert report["passed"] is True and report["returncode"]==0 and err.endswith(b"\nOK\n")
  assert len(re.findall(rb"^test_.* \.\.\. ok$",err,re.M))==expected_count
 for name,row in members.items():
  assert pin((ROOT/label/"raw"/name).read_bytes())==row["pin"]
 reports[label]={"whole_zip":expected,"all_members":members,"member_count":len(members),
 "decoded_bytes":sum(r["pin"]["bytes"] for r in members.values()),
 "controls":expected_count,"original_result":report,
 "source_before_after_raw_equal":True,"copy_before_after_raw_equal":True}
 save(ROOT/label/"readback.json",encoded(reports[label]))
summary={"schema":"hia.aggregate-mutation-complete-source-controls-readback.v1",
 "data_only":True,"native_or_rust_executed":False,"original_aggregate_qualification":False,
 "historical_failure_preserved":True,"versions":reports}
save(ROOT/"readback.json",encoded(summary))
print(json.dumps({k:{"count":v["member_count"],"decoded":v["decoded_bytes"],"pass":v["original_result"]["passed"],"elapsed":v["original_result"]["elapsed_seconds"]} for k,v in reports.items()},sort_keys=True))
