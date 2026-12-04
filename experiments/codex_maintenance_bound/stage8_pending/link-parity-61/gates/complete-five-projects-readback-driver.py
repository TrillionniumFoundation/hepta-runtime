import hashlib,json,os,pathlib,stat,sys,time,traceback,xml.etree.ElementTree as ET
os.umask(0o077)
root=pathlib.Path("/home/qian-qi/hia-maintenance-ndu-20261203-2c4ada/codex-bound-public-44918-v1/stage8-frozen-maintenance-tools-v1")
parent=root/"original-five-projects-source61-gate-v1";out=root/"original-five-projects-source61-readback-v1";out.mkdir(mode=0o700,exist_ok=False)
r={"schema":"hia.stage8.source61-original-five-project-readback.v1","status":"HOLD","source_modified":False,"tests_started":0,"model_requests":0,"input_count_requests":0}
def sha(b):return hashlib.sha256(b).hexdigest()
def identity(s):return[s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def need(v,m):
 if not v:raise ValueError(m)
def read(p,expected=None):
 s=p.lstat();need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid(),"file custody");b=p.read_bytes();need(identity(p.lstat())==identity(s) and (expected is None or sha(b)==expected),"file content/race");return b
try:
 pr=read(parent/"REPORT.json","2723d3fef503260b0c30dabc3970dd4c1579818b742f992cf12a036ac735980c");p=json.loads(pr)
 need(p["status"]=="PASS_COMPLETE_ORIGINAL_FIVE_PROJECTS_SOURCE61_CLI_AND_WORKSPACE_PENDING" and p["source_before_after_equal"] and p["source_after_sha256"]=="ad45591b8ec7b7171bb24b71c5e9e7ad11b0cd8ded113fa6b0c195d29ca2dd70","parent source/result differs")
 jr=read(parent/"complete-original-junit.xml",p["junit"]["sha256"]);need(b"<!DOCTYPE" not in jr and b"<!ENTITY" not in jr,"XML declarations");x=ET.fromstring(jr)
 stderr=read(pathlib.Path(p["test_receipt"]["files"]["stderr"]["path"]),p["test_receipt"]["files"]["stderr"]["sha256"])
 stdout=read(pathlib.Path(p["test_receipt"]["files"]["stdout"]["path"]),p["test_receipt"]["files"]["stdout"]["sha256"])
 (out/"complete-original-junit.xml").write_bytes(jr);(out/"complete-original-stderr").write_bytes(stderr);(out/"complete-original-stdout").write_bytes(stdout)
 inv=json.loads(read(root/"original-five-project-nextest-inventory-source61-v1/complete-original-nextest-list.json","85558f77ef33e309b6eacc95f8197071248ff7fbc2e9a59755a0574b8bd8e537"))
 required={(bid,name) for bid,s in inv["rust-suites"].items() for name,c in s["testcases"].items() if not c["ignored"]};observed=set();failures=[];flaky=[]
 for c in x.findall("./testsuite/testcase"):
  item=(c.get("classname"),c.get("name"));need(item not in observed,"duplicate JUnit case");observed.add(item)
  if c.find("failure") is not None or c.find("error") is not None or c.find("skipped") is not None:
   row={"id":len(failures)+1,"classname":item[0],"name":item[1],"time":c.get("time"),"attributes":c.attrib,"children":[{"tag":e.tag,"attributes":e.attrib,"text":e.text} for e in c]}
   data=(json.dumps(row,sort_keys=True,indent=2)+"\n").encode();path=out/("failure-%03d.json"%row["id"]);path.write_bytes(data)
   failures.append({"id":row["id"],"classname":item[0],"name":item[1],"time":c.get("time"),"path":str(path),"bytes":len(data),"sha256":sha(data),"failure_summaries":[{"tag":e.tag,"message":e.get("message"),"type":e.get("type"),"text_prefix":(e.text or "")[:2500]} for e in c if e.tag in ("failure","error","skipped")]})
  retry=[{"tag":e.tag,"attributes":e.attrib,"text":e.text} for e in c if "flaky" in e.tag.lower() or "rerun" in e.tag.lower()]
  if retry:flaky.append({"classname":item[0],"name":item[1],"records":retry})
 need(observed==required and len(observed)==3426,"not all original runnable identities executed")
 fr=(json.dumps(flaky,sort_keys=True,indent=2)+"\n").encode();(out/"retained-retry-records.json").write_bytes(fr)
 rec=p["test_receipt"]
 need(not failures and len(flaky)==1 and x.get("failures")=="0" and x.get("errors")=="0","original final result/retry shape differs")
 need(rec["status"]=="RETURNED" and rec["returncode"]==0 and rec["termination_confirmed"] and rec["owned_descendants"]["complete"] and not rec["owned_descendants"]["remaining_pids"] and not rec["owned_descendants"]["errors"],"original owner or cleanup incomplete")
 r.update(status="PASS_READBACK_OF_ORIGINAL_FULL_GATE_WITH_ONE_RETRY_RETAINED",parent_report={"bytes":len(pr),"sha256":sha(pr),"path":str(parent/"REPORT.json")},source_manifest_sha256=p["source_after_sha256"],source_before_after_equal=True,all_expected_runnable_cases_observed=len(observed),junit={"bytes":len(jr),"sha256":sha(jr),"attributes":x.attrib},stderr={"bytes":len(stderr),"sha256":sha(stderr)},stdout={"bytes":len(stdout),"sha256":sha(stdout)},failed_cases=failures,retried_cases=len(flaky),retry_records={"bytes":len(fr),"sha256":sha(fr)},original_test_owner={k:rec.get(k) for k in ("status","returncode","wall_ns","cleanup_wall_ns","termination_confirmed")},remaining_pids=rec["owned_descendants"]["remaining_pids"],resource_after=rec.get("resource_after"),summary_lines=[line for line in stderr.decode(errors="replace").splitlines() if " Summary " in line or " Nextest run ID " in line])
except BaseException as e:r["error"]={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
rb=(json.dumps(r,sort_keys=True,indent=2)+"\n").encode();(out/"REPORT.json").write_bytes(rb);print(json.dumps({"report":str(out/"REPORT.json"),"bytes":len(rb),"sha256":sha(rb),**r},sort_keys=True),flush=True)
sys.exit(0 if r["status"].startswith("PASS_") else 1)
