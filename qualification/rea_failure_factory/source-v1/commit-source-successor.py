# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete the source-only commit after recording the ordinary sparse-checkout preflight."""
from pathlib import Path
import ast,hashlib,json,os,stat,subprocess,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5")
S=B/"source";P=S/"qualification/rea_failure_factory/source-v1"
Q=B/"qualification/rea-failure-factory-source-commit-v2"
V=B/"qualification/rea-failure-factory-source-commit-v1"
os.umask(0o077);Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_bytes(Path(__file__).read_bytes())
sha=lambda b:hashlib.sha256(b).hexdigest()
def identity(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def capture(p):
 st=p.lstat();assert stat.S_ISREG(st.st_mode)and st.st_nlink==1,str(p)
 raw=p.read_bytes();assert len(raw)==st.st_size and identity(p.lstat())==identity(st)
 return raw,{"bytes":len(raw),"sha256":sha(raw),"mode":stat.S_IMODE(st.st_mode),"identity":identity(st)}
def write(p,raw,mode=0o600):
 p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 with p.open("xb")as f:f.write(raw)
 os.chmod(p,mode);assert p.read_bytes()==raw
def save(p,v):write(p,(json.dumps(v,sort_keys=True,indent=2)+"\n").encode())
def git(*a):return subprocess.check_output(["git",*a],cwd=S)
started=time.monotonic();result={}
try:
 head=git("rev-parse","HEAD").decode().strip()
 assert head=="79ba11713c9080d6a1000c26b00a0efa20ac7ccd"and not git("diff","--name-only")
 exact_files=["native/rea_failure_factory.hepta","native/rea_failure_factory_abi.md","native/rea_failure_factory_composition.json",
 "scripts/author_rea_failure_factory.py","scripts/rea_failure_factory_cases.py","scripts/rea_failure_factory_literals.json","scripts/rea_failure_factory_source.py.txt"]
 staged_before=sorted(os.fsdecode(x)for x in git("diff","--cached","--name-only","-z").split(b"\0")if x)
 assert staged_before==sorted(exact_files),staged_before
 for name in exact_files:assert git("show",":"+name)==(S/name).read_bytes()
 for root in(S/"authoring/rea_failure_factory_v1",P):
  for p in sorted(root.rglob("*")):
   if p.is_file()and not p.name.startswith(".hepta-lock-"):exact_files.append(p.relative_to(S).as_posix())
 before={name:capture(S/name)[1]for name in exact_files}
 assert before["native/rea_failure_factory.hepta"]["sha256"]=="b2d69aa940587b189e8b4acef742aa30fe89c8714ac4143c40edfe0ea936b778"
 assert before["scripts/rea_failure_factory_source.py.txt"]["sha256"]=="03b1505cb77e78a2745a133ed9923b14bdee21cce91d394b99eee02d24a6d238"
 manifest=json.loads((P/"fixtures-v2/manifest.json").read_bytes())
 assert manifest["cases"]==443 and manifest["expected_results_generated"]is False
 for name,row in manifest["files"].items():
  p=capture(P/"fixtures-v2"/name)[1];assert p["sha256"]==row["sha256"]and p["bytes"]==row["bytes"]
 assert manifest["files"]["original.stdin"]["sha256"]=="9552857d4ac40e2f166e54aa15e3b3af0b0fc7babf0bf4fc3bd622e9c9a9143c"
 qold=json.loads((V/"terminal.json").read_bytes());assert qold["state"]=="FAIL"and "'git', 'add'"in qold["traceback"]
 paused_paths=[B/"run-redb-get-native-desktop-v3.py",S/"scripts/durable_audit_redb_get_source.py.txt",S/"native/durable_audit_redb_get.hepta"]
 paused={str(p):capture(p)[1]for p in paused_paths}
 path=Path(git("rev-parse","--git-path","info/sparse-checkout").decode().strip());path=path if path.is_absolute()else S/path
 sparse_before=path.read_bytes();assert git("config","--get","core.sparseCheckoutCone").strip()==b"false"
 assert b"/authoring/rea_failure_factory_v1/"not in sparse_before and b"/qualification/rea_failure_factory/"not in sparse_before
 with(Q/"sparse-add.stdout").open("xb")as out,(Q/"sparse-add.stderr").open("xb")as err:
  proc=subprocess.run(["git","sparse-checkout","add","--stdin"],cwd=S,input=b"/authoring/rea_failure_factory_v1/\n/qualification/rea_failure_factory/\n",stdout=out,stderr=err)
 assert proc.returncode==0
 sparse_after=path.read_bytes()
 assert sparse_after==sparse_before+b"/authoring/rea_failure_factory_v1/\n/qualification/rea_failure_factory/\n"
 for name,pin in before.items():assert capture(S/name)[1]==pin,name
 failed=P/"commit-preflight-failure-v1"
 for name in("driver.py","terminal.json"):
  raw,pin=capture(V/name);write(failed/name,raw,pin["mode"])
 oldpty=Path("/Users/qianqi/.local/state/hepta-runtime-mac-worker/terminals/dpty-72e3883f94479bb49931f78b19a63d3c65b0edbb409bafb2a32b899902898382/output.log")
 raw,pin=capture(oldpty);assert len(raw)==9679;write(failed/"pty-output.log",raw)
 save(failed/"receipt.json",{"state":"ORIGINAL_SPARSE_CHECKOUT_PREFLIGHT_FAILURE_RETAINED","returncode":1,
 "session_id":"dpty-72e3883f94479bb49931f78b19a63d3c65b0edbb409bafb2a32b899902898382",
 "source_or_native_execution":False,"staged_before":staged_before,
 "sparse_before":sparse_before.decode(),"sparse_after":sparse_after.decode(),
 "normal_successor":"Explicitly add the two owned factory source/evidence directories to this checkout's ordinary sparse definition; retain existing staged exact seven factory files."})
 write(P/"commit-source-successor.py",Path(__file__).read_bytes())
 save(P/"source-precommit-manifest.json",{"source_parent":head,"files":before,"all_complete_bytes":True,"source_execution":False})
 exact_files=["native/rea_failure_factory.hepta","native/rea_failure_factory_abi.md","native/rea_failure_factory_composition.json",
 "scripts/author_rea_failure_factory.py","scripts/rea_failure_factory_cases.py","scripts/rea_failure_factory_literals.json","scripts/rea_failure_factory_source.py.txt"]
 for root in(S/"authoring/rea_failure_factory_v1",P):
  for p in sorted(root.rglob("*")):
   if p.is_file()and not p.name.startswith(".hepta-lock-"):exact_files.append(p.relative_to(S).as_posix())
 exact_files=sorted(set(exact_files));pins={n:capture(S/n)[1]for n in exact_files}
 subprocess.run(["git","add","--",*exact_files],cwd=S,check=True)
 assert sorted(os.fsdecode(x)for x in git("diff","--cached","--name-only","-z").split(b"\0")if x)==exact_files
 for name in exact_files:assert git("show",":"+name)==(S/name).read_bytes()
 subprocess.run(["git","diff","--cached","--check"],cwd=S,check=True)
 subprocess.run(["git","commit","-m","Add pure Failure factory source candidate and fixed original requests"],cwd=S,check=True)
 commit=git("rev-parse","HEAD").decode().strip();tree=git("rev-parse","HEAD^{tree}").decode().strip()
 assert git("rev-parse","HEAD^").decode().strip()==head
 assert not git("diff","--name-only")and not git("diff","--cached","--name-only")
 for name in exact_files:
  assert git("show",commit+":"+name)==(S/name).read_bytes()
  assert capture(S/name)[1]==pins[name]
 for p in paused_paths:assert capture(p)[1]==paused[str(p)]
 result={"state":"PASS_SOURCE_ONLY_COMMITTED","head":commit,"tree":tree,"parent":head,"paths":len(exact_files),
 "source_sha256":pins["native/rea_failure_factory.hepta"]["sha256"],"cases":443,
 "stdin_sha256":"9552857d4ac40e2f166e54aa15e3b3af0b0fc7babf0bf4fc3bd622e9c9a9143c",
 "native_execution":False,"native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False,
 "paused_files_unchanged":True,"seconds":time.monotonic()-started}
except BaseException:
 result={"state":"FAIL","traceback":traceback.format_exc(),"seconds":time.monotonic()-started};raise
finally:
 (Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
