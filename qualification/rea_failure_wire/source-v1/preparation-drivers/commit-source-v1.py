# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Commit the independent pure Failure::wire source candidate and original fixtures."""
from pathlib import Path
import hashlib,json,os,stat,subprocess,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5");S=B/"source"
Q=B/"qualification/rea-failure-wire-source-commit-v1";P=S/"qualification/rea_failure_wire/source-v1"
os.umask(0o077);Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_bytes(Path(__file__).read_bytes())
SHA=lambda b:hashlib.sha256(b).hexdigest()
def git(*a):return subprocess.check_output(["git",*a],cwd=S)
def ident(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def capture(p):
 s=p.lstat();assert stat.S_ISREG(s.st_mode)and s.st_nlink==1
 b=p.read_bytes();assert len(b)==s.st_size and ident(p.lstat())==ident(s)
 return b,{"bytes":len(b),"sha256":SHA(b),"mode":stat.S_IMODE(s.st_mode),"identity":ident(s)}
def write(p,b,mode=0o600):
 p.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
 with p.open("xb")as f:f.write(b)
 os.chmod(p,mode);assert p.read_bytes()==b
def save(p,v):write(p,(json.dumps(v,sort_keys=True,indent=2)+"\n").encode())
started=time.monotonic();result={}
try:
 parent=git("rev-parse","HEAD").decode().strip();assert parent=="1893ec538142994bcef28077e9bcaa71bf7c8d35"
 assert not git("diff","--name-only")and not git("diff","--cached","--name-only")
 paused=[B/"run-redb-get-native-desktop-v3.py",S/"scripts/durable_audit_redb_get_source.py.txt",S/"native/durable_audit_redb_get.hepta"]
 before_paused={str(p):capture(p)[1]for p in paused}
 source_paths=["scripts/author_rea_failure_wire.py","scripts/rea_failure_wire_source.py.txt",
  "scripts/rea_failure_wire_literals.json","scripts/rea_failure_wire_cases.py",
  "native/rea_failure_wire.hepta","native/rea_failure_wire_composition.json","native/rea_failure_wire_abi.md"]
 source_paths.extend(p.relative_to(S).as_posix()for p in(S/"authoring/rea_failure_wire_v1").rglob("*")if p.is_file())
 sources={p:capture(S/p)[1]for p in source_paths}
 assert sources["native/rea_failure_wire.hepta"]["sha256"]=="2ff44cb62a21e32aa4026063a0494b3d8b7994fe4e37815d28b889899431a704"
 assert sources["scripts/rea_failure_wire_source.py.txt"]["sha256"]=="51b251222ad556ed14131fa7179fd4661dc38cd11b15964ecea8aa81b8f9065f"
 author=json.loads((B/"qualification/rea-failure-wire-source-preparation-v1/author/terminal.json").read_bytes())
 fixtures=json.loads((B/"qualification/rea-failure-wire-fixture-preparation-v1/fixtures/manifest.json").read_bytes())
 assert author["status"]=="PASS_SOURCE_AUTHOR_ONLY"and author["native_execution"]is False
 assert fixtures["cases"]==1440 and fixtures["original_failure_rows"]==814 and fixtures["additional"]==626
 assert fixtures["semantic_python_oracle"]is False
 assert not P.exists();P.mkdir(parents=True,mode=0o700)
 copied=[]
 for label,root in(("author",B/"qualification/rea-failure-wire-source-preparation-v1"),("fixtures",B/"qualification/rea-failure-wire-fixture-preparation-v1")):
  for p in sorted(root.rglob("*")):
   if p.is_dir():continue
   b,pin=capture(p);target=P/label/p.relative_to(root);write(target,b,pin["mode"])
   copied.append({"path":target.relative_to(P).as_posix(),"source":str(p),**pin})
 for name in("rea-failure-wire-semantic-core-v1.py.txt","prepare-rea-failure-wire-source-v1.py","prepare-rea-failure-wire-fixtures-v1.py"):
  p=B/name;b,pin=capture(p);target=P/"preparation-drivers"/name;write(target,b,pin["mode"]);copied.append({"path":target.relative_to(P).as_posix(),"source":str(p),**pin})
 write(P/"preparation-drivers/commit-source-v1.py",Path(__file__).read_bytes())
 flags={"native_execution":False,"native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False}
 save(P/"handoff.json",{"schema":"hepta.runtime.rea-failure-wire-source-handoff.v1","parent":parent,
  "source":sources,"static_author":author,"fixed_requests":fixtures,
  "fixture_path":"qualification/rea_failure_wire/source-v1/fixtures/fixtures/original.stdin",
  "scope":"Original Failure::wire only: four exact order profiles; complete unknown-shape serde fallback; string text; target metadata",
  "original_observer":"runtime owner shared fullcrate failure_wire extension; no separate product launch",
  "paused_btree_v3_included":False,**flags})
 save(P/"copied-inputs.json",{"complete_files":copied,"complete_source_before":sources,**flags})
 readme="""# Failure::wire - independent source candidate

This candidate implements the complete original Failure::wire branch using the actual immutable owned Value arena. It includes the four original ELF/Evidence order profiles, complete fallback when any nested object order is unknown, the original direct string exception text, actual HIA JS-number continuation and fixed target metadata.

The order pass is complete before the first response byte. The result is streamed as one complete CallToolResult JSON; the private caller must hold the real arena and code across growth and numeric continuations. The ABI documents all request/response extents, reserved words and sequence consumption. There are no filesystem, network, process, descriptor or registry effects.

The original d3e2 development author produced 139,345 bytes of HIA assembly, 2,466 operations and 675 blocks, with at most 8 block parameters and 90 blocks in one function. The complete textual assembly round trip passed. Twelve existing mechanical helpers remain whole-function AST identical to the original qualified Input source.

The fixture plan preserves all 902 original Input outcomes: every one of the 814 actual failures has its original retained wire result, and all 88 successes have explicit non-failure mappings. A further 626 requests exercise all four profiles, unknown-key and nested-object fallback, missing optional fields, numbers, strings across chunk boundaries, duplicate keys and deep values. Total fixed requests are 1,440. Python only constructs requests and copies actual prior results; it does not generate semantic expected results.

All native-execution, native-qualification, public and whole-runtime flags remain false. The next actual original observation uses the runtime owner's shared fullcrate extension and the same exact failure_wire op/raw request. No native program or Desktop gate has run for this candidate. The separately paused Btree v3 execution is not changed or retried.
"""
 write(P/"README.md",readme.encode())
 for row in copied:assert capture(Path(row["source"]))[1]=={k:row[k]for k in("bytes","sha256","mode","identity")}
 for rel,pin in sources.items():assert capture(S/rel)[1]==pin
 for p in paused:assert capture(p)[1]==before_paused[str(p)]
 sparse=subprocess.run(["git","config","--bool","core.sparseCheckout"],cwd=S,text=True,capture_output=True)
 if sparse.returncode==0 and sparse.stdout.strip()=="true":
  subprocess.run(["git","sparse-checkout","add","/authoring/rea_failure_wire_v1/","/qualification/rea_failure_wire/"],cwd=S,check=True)
 declared=sorted(source_paths+[p.relative_to(S).as_posix()for p in P.rglob("*")if p.is_file()])
 subprocess.run(["git","add","--",*source_paths,str(P.relative_to(S))],cwd=S,check=True)
 staged=sorted(os.fsdecode(p)for p in git("diff","--cached","--name-only","-z").split(b"\0")if p)
 assert staged==declared
 for rel in declared:assert git("show",":"+rel)==(S/rel).read_bytes()
 subprocess.run(["git","commit","-m","Add pure HIA Failure wire source and original request fixtures"],cwd=S,check=True)
 head=git("rev-parse","HEAD").decode().strip();tree=git("rev-parse","HEAD^{tree}").decode().strip()
 assert git("rev-parse","HEAD^").decode().strip()==parent
 assert not git("diff","--name-only")and not git("diff","--cached","--name-only")
 for rel in declared:assert git("show",head+":"+rel)==(S/rel).read_bytes()
 for p in paused:assert capture(p)[1]==before_paused[str(p)]
 result={"state":"PASS_SOURCE_COMMITTED","head":head,"tree":tree,"parent":parent,"paths":len(declared),
  "source":str(S),"evidence":str(P),"elapsed":time.monotonic()-started,"paused_files_unchanged":True,**flags}
except BaseException:
 result={"state":"FAIL","traceback":traceback.format_exc(),"elapsed":time.monotonic()-started,"native_execution":False};raise
finally:
 (Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
