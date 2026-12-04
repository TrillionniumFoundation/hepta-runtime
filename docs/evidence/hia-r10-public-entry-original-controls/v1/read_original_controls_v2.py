"""Re-read both complete original R10 source-control archives without running tests."""
import hashlib,json,re,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
EXPECTED=[("current-ci",21),("collector-transport",29),("collector-workflow",12),("shell-profile",24),("shell-pipeline",33),("regular-materializer",8),("real-os-profile",33),("real-os-pipeline",27),("filesystem-hex",64),("combined-observer",29),("view-fixture",35),("fusion-pages",35),("single-working",26),("public-entry",6)]
PINS={1:{"bytes":87206,"sha256":"059c75be0b93d9cb6cb5e89b8a7a9bbe7e0494e011047cc637a41521d313b4b7","git_blob":"9ef77c37c07ea08b91410f27f6a9fc71422f1924"},2:{"bytes":97222,"sha256":"fb4f517e927e8f626af6d9e2be8e2a4ff9d1386862e5c20107104b027ad260a5","git_blob":"b694720eccc8b195771ff30cca4e7f586748c9ad"}}
FIELDS={"st_dev","st_ino","st_mode","st_nlink","st_uid","st_gid","st_size","st_mtime_ns","st_ctime_ns"}
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def complete_methods(text,name):
 starts=list(re.finditer(r"^(test_\w+ \([^\r\n]+\)) \.\.\. ",text,re.M))
 ids=[];interstitial=[]
 for i,m in enumerate(starts):
  end=starts[i+1].start() if i+1<len(starts) else text.index("\n----------------------------------------------------------------------\n",m.end())
  body=text[m.end():end]
  if body in ("ok\n","ok\n\n"):pass
  else:
   assert name=="filesystem-hex" and m.group(1).startswith("test_original_scheduler_private_receipt_and_collect_execute_unchanged ")
   lines=body.rstrip("\n").splitlines();assert len(lines)==3 and lines[-1]=="ok"
   assert all(s.startswith("HIA_NATIVE_SCHEDULE ") for s in lines[:2])
   first,last=[json.loads(s.removeprefix("HIA_NATIVE_SCHEDULE ")) for s in lines[:2]]
   assert first=={"event":"started","name":"test_filesystem_public.py","timeout_seconds":180}
   assert set(last)=={"elapsed_seconds","event","exit_code","name","timed_out"}
   assert last["event"]=="finished" and last["exit_code"]==0 and last["name"]==first["name"] and last["timed_out"] is False
   assert 0<=last["elapsed_seconds"]<=180
   interstitial.append({"method":m.group(1),"complete_text":body})
  ids.append(m.group(1))
 return ids,interstitial
result={"schema":"hepta.runtime.r10.public-entry-complete-original-readback.v1","test_execution_repeated":False,"native_or_installed_qualification":False,"archives":[]}
for n in (1,2):
 raw=(ROOT/f"original-controls-v{n}.zip").read_bytes();assert pin(raw)==PINS[n]
 with zipfile.ZipFile(ROOT/f"original-controls-v{n}.zip") as z:
  names=z.namelist();assert len(names)==len(set(names))==34
  body={p:z.read(p) for p in names}
  report=json.loads(body["report.json"])
  source=json.loads(body["source-before.json"]);source_after=json.loads(body["source-after.json"])
  retained=json.loads(body["retained-copy-before.json"]);retained_after=json.loads(body["retained-copy-after.json"])
  assert source==source_after and retained==retained_after
  assert len(source)==(162 if n==1 else 199) and len(retained)==(150 if n==1 else 162)
  for row in [*source.values(),*retained.values()]:
   assert set(row)=={"pin","stamp"} and set(row["stamp"])==FIELDS
   assert int(row["stamp"]["st_mode"])==0o100644 and int(row["stamp"]["st_nlink"])==1
   assert int(row["stamp"]["st_size"])==row["pin"]["bytes"]
  assert [g["group"] for g in report["groups"]]==[p for p,_ in EXPECTED]
  assert report["original_test_modules"]==13 and report["added_entry_control_modules"]==1
  assert report["development_module_limit_seconds"]==60 and report["development_cleanup_seconds"]==3
  assert report["development_absolute_limit_seconds"]==300 and report["original_CI_step_budget_seconds"]==900
  assert report["original_assertions_unchanged"] is True
  assert report["native_or_rust_executed"] is False and report["installed_qualification"] is False
  groups=[]
  for g,(name,count) in zip(report["groups"],EXPECTED):
   for stream in ("stdout","stderr"):assert pin(body[name+"."+stream])==g[stream]
   assert g["timed_out"] is False and g["process_group_absent"] is True
   assert g["subreaper_or_ECHILD_receipt_claimed"] is False and g["elapsed_seconds"]<=60
   text=body[name+".stderr"].decode("utf-8")
   ids,interstitial=complete_methods(text,name) if g["status"]=="PASS" else ([],[])
   summaries=re.findall(r"^Ran (\d+) tests? in ([0-9.]+)s$",text,re.M)
   passed=g["status"]=="PASS"
   if passed:
    assert g["returncode"]==0 and summaries and len(summaries)==1
    assert int(summaries[0][0])==count==g["tests"]==len(ids)==len(set(ids))
    assert text.endswith("\nOK\n")
   else:
    assert n==1 and g["returncode"]==1 and "FileNotFoundError" in text
   groups.append({"name":name,"status":g["status"],"expected":count,"observed_complete_ok_methods":ids,"full_interstitial_scheduler_output":interstitial,"stdout":g["stdout"],"stderr":g["stderr"],"returncode":g["returncode"],"seconds":g["elapsed_seconds"],"process_group_absent":True})
  passed_count=sum(count for g,(_,count) in zip(report["groups"],EXPECTED) if g["status"]=="PASS")
  assert report["passed"] is (n==2) and report["tests_passed"]==passed_count==(102 if n==1 else 382)
  result["archives"].append({"attempt":n,"pin":pin(raw),"original_passed":report["passed"],"tests_in_successful_modules":passed_count,"source_files":len(source),"retained_input_files":len(retained),"all_whole_bytes_and_nine_stamps_unchanged":True,"groups":groups,"all_members":[{"path":p,**pin(body[p])} for p in sorted(names)]})
result["prior_reader_attempt"]={"source":"read_original_controls.py","error":"AssertionError: single-line ok reader counted 63 of 64 filesystem controls; complete actual scheduler output separated one method start from its terminal ok","tests_repeated":False,"original_streams_modified":False}
result.update(status="PASS_COMPLETE_READBACK_OF_FAILURE_AND_382_PASS",original_failure_preserved=True,all_68_members_read_with_crc=True,source_requalification_or_native_success_inferred=False)
raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
with (ROOT/"original-readback.json").open("xb") as f:f.write(raw)
print(json.dumps({"status":result["status"],"report":pin(raw),"attempts":[{k:r[k] for k in ("attempt","tests_in_successful_modules","source_files","retained_input_files")} for r in result["archives"]]},sort_keys=True))
