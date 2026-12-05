from pathlib import Path
import ast,hashlib,json,re,zipfile,time
ROOT=Path("/home/alex/HeptaRuntimeTasks/hia-r11-composition-outcomes-custody-a0c846c577cc-v1")
started=time.monotonic()
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
raw=(ROOT/"complete-source-controls.zip").read_bytes()
assert pin(raw)=={"bytes":1203642,"sha256":"a3b1d66b61ac3ac00b29b65ad66b0f2fef606778b8420b28c7a0481b7a1f903a","git_blob":"7c395134bf8f6ccac364eec2175172574488c092"}
inventory=json.loads((ROOT/"readback.json").read_bytes())
records={}
with zipfile.ZipFile(ROOT/"complete-source-controls.zip") as zipped:
 assert len(zipped.infolist())==len({x.filename for x in zipped.infolist()})==65
 for info in zipped.infolist():
  data=zipped.read(info);assert pin(data)==inventory["members"][info.filename]["pin"]
  records[info.filename]=data
assert sum(map(len,records.values()))==5624218
result={"scope":"full data-only original source-control readback; no native or 900 qualification",
 "archive":pin(raw),"members":{k:pin(v) for k,v in records.items()},"versions":{}}
for v in range(1,6):
 prefix="v"+str(v)+"/actual-composition-v1/"
 report=json.loads(records[prefix+"report.json"])
 before=records[prefix+"source-before.json"];after=records[prefix+"source-after.json"]
 rb=records[prefix+"retained-before.json"];ra=records[prefix+"retained-after.json"]
 assert before==after and rb==ra
 assert report["source_before"]==report["source_after"] and report["retained_before"]==report["retained_after"]
 assert report["source_before"]==json.loads(before) and report["retained_before"]==json.loads(rb)
 row={"whole_report":pin(records[prefix+"report.json"]),"status":report["status"],"groups":[],
 "source_count":len(report["source_before"]),"retained_source_count":len(report["retained_before"]),
 "source_nine_fields_same":True,"retained_nine_fields_same":True,"parent_python":report["python"],
 "child_python":report.get("child_python"),"elapsed_seconds":report["elapsed_seconds"]}
 for group in report["groups"]:
  entry={"name":group["group"],"status":group["status"],"command":group["command"],
    "actual":group.get("actual_test_ids"),"expected":group["expected_test_ids"],"error":group.get("error")}
  if group["status"]=="SOURCE_CONTROLS_PASS":
   stderr=records[prefix+group["group"]+"/controls.stderr"]
   stdout=records[prefix+group["group"]+"/controls.stdout"]
   assert pin(stderr)==group["stderr"] and pin(stdout)==group["stdout"]
   actual=[]
   for line in stderr.decode().splitlines():
    m=re.fullmatch(r"(test_\w+) \(__main__\.(\w+)\.\1\) \.\.\. ok",line)
    if m:actual.append([m[2],m[1]])
   assert sorted(actual)==group["expected_test_ids"]
   assert len(actual)==len(group["actual_test_ids"]) and all(x[2]=="ok" for x in group["actual_test_ids"])
   assert re.search(("Ran "+str(len(actual))+r" tests in [0-9.]+s\s+OK\s*\Z").encode(),stderr)
   cleanup=group["cleanup"]
   assert cleanup["complete"] and cleanup["observed_echild"] and cleanup["remaining_children"]==[] and cleanup["errors"]==[]
   assert group["process_group_absent"] and group["returncode"]==0 and group["module_seconds"]==60 and group["cleanup_seconds"]==3
   assert group["elapsed_seconds"]<63 and group["pid"]>0 and group["start_ticks"]>0
   assert group["command"][0]=="/home/alex/.local/bin/python3.12"
   entry.update(full_raw_ids=len(actual),stdout=pin(stdout),stderr=pin(stderr),cleanup=cleanup,pid=group["pid"],start_ticks=group["start_ticks"])
  row["groups"].append(entry)
 result["versions"][str(v)]=row
assert [x["status"] for x in result["versions"]["4"]["groups"]]==["SOURCE_CONTROLS_PASS","SOURCE_CONTROLS_PASS","HOLD"]
assert [x["full_raw_ids"] for x in result["versions"]["4"]["groups"][:2]]==[7,33]
assert result["versions"]["5"]["status"]=="SOURCE_CONTROLS_PASS" and result["versions"]["5"]["groups"][0]["full_raw_ids"]==7
for v in ("4","5"):
 assert result["versions"][v]["parent_python"].startswith("3.14.4 ")
 assert result["versions"][v]["child_python"]["actual"]["version"].startswith("3.12.11 ")
 assert result["versions"][v]["elapsed_seconds"]<300
for name,blob in (("test_composed_bindings.py","f3ce177235a72df15651aa74d801f179e7e2570b"),("test_batch_fixture_profile.py","57cf0bdc8c2243b81ba792d6fb6560c618e11a24")):
 assert pin(records["original-controls/"+name])["git_blob"]==blob
old=records["v4/test_reader_composition.py"];new=records["v5/test_reader_composition.py"]
a=b" def test_shard_or_collect_cannot_adopt_prepare_only_reader(self):\n  with timer() as deadline:\n"
b=b" def test_shard_or_collect_cannot_adopt_prepare_only_reader(self):\n  self.export_both()\n  with timer() as deadline:\n"
assert old.count(a)==new.count(b)==1 and old.replace(a,b)==new and new.replace(b,a)==old
result.update(original_forty_source_methods_pass=True,new_seven_after_fixture_successor_pass=True,
 whole_144_statements_executed=False,native_executed=False,original900_pass=False,elapsed_seconds=time.monotonic()-started)
body=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
with (ROOT/"semantic-readback.json").open("xb") as stream:stream.write(body);stream.flush()
print(json.dumps({"report":pin(body),"members":65,"source_controls":40+7,"elapsed_seconds":result["elapsed_seconds"],"native_executed":False}),flush=True)
