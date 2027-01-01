import json
S=json.loads("{\"out\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-0a18-originals-38b4-v1\",\"entries\":[{\"name\":\"normalization/RESULT.json\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-normalization-38b4-v1/RESULT.json\"},{\"name\":\"normalization/source-before.json\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-normalization-38b4-v1/source-before.json\"},{\"name\":\"normalization/source-after.json\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-normalization-38b4-v1/source-after.json\"},{\"name\":\"normalization/rea-tests.stderr\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-normalization-38b4-v1/rea-tests.stderr\"},{\"name\":\"normalization/mapping-check.stdout\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-normalization-38b4-v1/mapping-check.stdout\"},{\"name\":\"build/RESULT.json\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-four-modes-0a18-38b4-v1/RESULT.json\"},{\"name\":\"build/source-before.json\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-four-modes-0a18-38b4-v1/source-before.json\"},{\"name\":\"build/source-after.json\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-four-modes-0a18-38b4-v1/source-after.json\"},{\"name\":\"build/c703-all.stdout\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-four-modes-0a18-38b4-v1/c703-all.stdout\"},{\"name\":\"build/c703-all.stderr\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-four-modes-0a18-38b4-v1/c703-all.stderr\"},{\"name\":\"build/STEP-c703-all.json\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-four-modes-0a18-38b4-v1/STEP-c703-all.json\"},{\"name\":\"build/nextest-version.stdout\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-four-modes-0a18-38b4-v1/nextest-version.stdout\"},{\"name\":\"normalization/DRIVER.py\",\"path\":\"/home/qian-qi/.local/state/hepta-runtime-mac-worker/jobs/1a272bcc26d-10ced-161fe/stdin.bin\"},{\"name\":\"build/DRIVER.py\",\"path\":\"/home/qian-qi/.local/state/hepta-runtime-mac-worker/jobs/1a272bf5e41-10ced-1623a/stdin.bin\"},{\"name\":\"build/default-all.stdout\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-four-modes-0a18-38b4-v1/default-all.stdout\"},{\"name\":\"build/default-all.stderr\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-four-modes-0a18-38b4-v1/default-all.stderr\"},{\"name\":\"build/STEP-default-all.json\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-four-modes-0a18-38b4-v1/STEP-default-all.json\"},{\"name\":\"build/MODE-c703-all.json\",\"path\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-four-modes-0a18-38b4-v1/MODE-c703-all.json\"},{\"name\":\"build/exit.json\",\"path\":\"/home/qian-qi/.local/state/hepta-runtime-mac-worker/jobs/1a272bf5e41-10ced-1623a/exit.json\"},{\"name\":\"build/exit.witness.json\",\"path\":\"/home/qian-qi/.local/state/hepta-runtime-mac-worker/jobs/1a272bf5e41-10ced-1623a/exit.witness.json\"}]}")


import os,sys,json,io,hashlib,tarfile,base64,time
from pathlib import Path
E=Path(S["out"]);E.mkdir(parents=True,exist_ok=False,mode=0o700)
start=time.monotonic();rows=[];data={}
for item in S["entries"]:
 p=Path(item["path"]);before=p.stat();raw=p.read_bytes();after=p.stat()
 if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):raise RuntimeError("original changed")
 if len(raw)>32*1024*1024:raise RuntimeError("unexpected original size")
 row={**item,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()};rows.append(row);data[item["name"]]=raw
b=json.loads(data["build/RESULT.json"]);n=json.loads(data["normalization/RESULT.json"])
if b["spec"]["commit"]!="0a18ffd0b057c145601a8f5b039cf58c6c723a5d" or b["status"]!="HOLD" or not b["source_unchanged"]:raise RuntimeError("build original differs")
if n["status"]!="NORMALIZED_SOURCE_CONTROLS_PASS" or n["normalized_tree"]!=b["spec"]["tree"]:raise RuntimeError("normalization differs")
for prefix,result in (("build",b),("normalization",n)):
 for suffix in ("before","after"):
  digest=hashlib.sha256(data[prefix+"/source-"+suffix+".json"]).hexdigest()
  if digest!=result["source_"+suffix]["sha256"]:raise RuntimeError("source map differs")

exit_record=json.loads(data["build/exit.json"]);witness=json.loads(data["build/exit.witness.json"])
if exit_record["job_id"]!="1a272bf5e41-10ced-1623a" or exit_record["exit_code"]!=1 or exit_record["timed_out"] or not exit_record["output_complete"] or not exit_record["output_durable"]:raise RuntimeError("original terminal record differs")
if witness["exit_sha256"]!=hashlib.sha256(data["build/exit.json"]).hexdigest() or witness["job_id"]!=exit_record["job_id"] or witness["launch_nonce"]!=exit_record["launch_nonce"]:raise RuntimeError("original terminal witness differs")
if [m["name"] for m in b["completed_modes"]]!=["c703-all"] or b["completed_modes"][0]["passed_tests"]!=142:raise RuntimeError("completed mode differs")
if b["error"]!="default-all failed rc=100 timeout=False":raise RuntimeError("original failure differs")

archive=E/"originals.tar.xz"
with tarfile.open(archive,"w:xz",format=tarfile.USTAR_FORMAT,preset=6) as t:
 for name in sorted(data):
  info=tarfile.TarInfo(name);info.size=len(data[name]);info.mode=0o644;info.mtime=0
  t.addfile(info,io.BytesIO(data[name]))
with tarfile.open(archive,"r:xz") as t:
 members=t.getmembers()
 if [x.name for x in members]!=sorted(data):raise RuntimeError("archive names differ")
 for item in members:
  if not item.isfile() or t.extractfile(item).read()!=data[item.name]:raise RuntimeError("archive content differs")
raw=archive.read_bytes();parts=[]
for i,offset in enumerate(range(0,len(raw),48000)):
 p=E/("part-%03d.b64"%i);part=base64.b64encode(raw[offset:offset+48000])+b"\n";p.write_bytes(part)
 parts.append({"path":str(p),"bytes":len(part),"sha256":hashlib.sha256(part).hexdigest()})
r={"schema":"hepta.audit.runtime-originals-capsule.v1","source":b["spec"]["commit"],"tree":b["spec"]["tree"],"original_build_status":b["status"],"normalization_status":n["status"],"qualification_rerun":False,"no_artifact_executed":True,"members":rows,"member_count":len(rows),"expanded_bytes":sum(x["bytes"] for x in rows),"archive":{"path":str(archive),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()},"all_members_decompressed_and_compared":True,"parts":parts,"elapsed_seconds":time.monotonic()-start}
result=(json.dumps(r,sort_keys=True,indent=2)+"\n").encode();(E/"ARCHIVE.json").write_bytes(result)
print(json.dumps({"result":str(E/"ARCHIVE.json"),"sha256":hashlib.sha256(result).hexdigest(),"members":len(rows),"archive":r["archive"]}),flush=True)
