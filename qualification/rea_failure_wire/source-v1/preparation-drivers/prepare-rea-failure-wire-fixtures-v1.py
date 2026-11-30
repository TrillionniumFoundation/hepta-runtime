# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build fixed requests from retained original Rust values; no native execution."""
from pathlib import Path
import hashlib,json,os,stat,subprocess,tarfile,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5");S=B/"source"
R=B/"qualification/rea-elf-input-complete-originals-v2"
Q=B/"qualification/rea-failure-wire-fixture-preparation-v1"
os.umask(0o077);Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_bytes(Path(__file__).read_bytes())
SHA=lambda b:hashlib.sha256(b).hexdigest()
def identity(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def capture(p):
 s=p.lstat();assert stat.S_ISREG(s.st_mode)and s.st_nlink==1
 b=p.read_bytes();assert len(b)==s.st_size and identity(p.lstat())==identity(s)
 return b,{"bytes":len(b),"sha256":SHA(b),"identity":identity(s)}
started=time.monotonic();result={}
try:
 manifest,mpin=capture(R/"complete-manifest.json");assert SHA(manifest)=="3708a6cec3b6a7e1b3a79d8d2b4b321d00177ae31e31629440b0d09a9aa2c086"
 archive,apin=capture(R/"complete-originals.tar.gz");assert SHA(archive)=="da5f44db9347fdd43ee60ecb955f4bfdf0dc11339c88945a7247eb614743f2b4"
 rows={r["path"]:r for r in json.loads(manifest)["files"]}
 original_pin=rows["actual/original.stdout"]
 raw=None
 with tarfile.open(R/"complete-originals.tar.gz",mode="r|gz")as tar:
  for item in tar:
   if item.name=="objects/"+original_pin["sha256"]:
    raw=tar.extractfile(item).read();break
 assert raw is not None and len(raw)==original_pin["bytes"]and SHA(raw)==original_pin["sha256"]
 with(Q/"original-input-reference.jsonl").open("xb")as f:f.write(raw)
 cases=S/"qualification/rea_elf_input/native-v1/mac/native-preparation-v2/bundle/cases.jsonl"
 case_raw,cpin=capture(cases);assert len(case_raw)==319843 and SHA(case_raw)=="2f3b97fb69f0fdd82cc627715969fe8fe59a2dfd511ada0cbc64a4860f650ceb"
 with(Q/"original-input-cases.jsonl").open("xb")as f:f.write(case_raw)
 source=S/"scripts/rea_failure_wire_cases.py";code,spin=capture(source)
 assert SHA(code)=="695a9ec0ab3d34afc467e5ef83c9558777c1da08559564e4aa3598a3b2166288"
 args=["/opt/homebrew/bin/python3.14","-I","-B",str(source),
  "--input-reference",str(Q/"original-input-reference.jsonl"),"--input-cases",str(Q/"original-input-cases.jsonl"),
  "--reference-sha256",original_pin["sha256"],"--output",str(Q/"fixtures")]
 with(Q/"fixtures.stdout").open("xb")as out,(Q/"fixtures.stderr").open("xb")as err:
  p=subprocess.run(args,stdout=out,stderr=err,timeout=60)
 assert p.returncode==0,"fixture source failed"
 report=json.loads((Q/"fixtures/manifest.json").read_bytes())
 assert report["original_input_cases"]==902 and report["semantic_python_oracle"]is False
 assert capture(R/"complete-manifest.json")[1]==mpin and capture(R/"complete-originals.tar.gz")[1]==apin
 assert capture(source)[1]==spin and capture(cases)[1]==cpin
 result={"state":"PASS_FIXED_REQUESTS_ONLY","fixtures":report,"original_stdout":original_pin,
  "source":spin,"argv":args,"elapsed":time.monotonic()-started,
  "native_execution":False,"native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False}
except BaseException:
 result={"state":"FAIL","traceback":traceback.format_exc(),"elapsed":time.monotonic()-started,"native_execution":False};raise
finally:
 (Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
