# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Ordinary source-only checkpoint for pure Failure factories; no product execution."""
from pathlib import Path
import ast,hashlib,json,os,stat,subprocess,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5")
S=B/"source";Q=B/"qualification/rea-failure-factory-source-commit-v1"
P=S/"qualification/rea_failure_factory/source-v1";A=B/"qualification/rea-failure-factory-source-preparation-v1"
os.umask(0o077);Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_bytes(Path(__file__).read_bytes())
sha=lambda b:hashlib.sha256(b).hexdigest()
def identity(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def capture(p):
 st=p.lstat();assert stat.S_ISREG(st.st_mode)and st.st_nlink==1,str(p)
 raw=p.read_bytes();assert len(raw)==st.st_size and identity(p.lstat())==identity(st),str(p)
 return raw,{"bytes":len(raw),"sha256":sha(raw),"mode":stat.S_IMODE(st.st_mode),"identity":identity(st)}
def write(p,raw,mode=0o600):
 p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 with p.open("xb")as f:f.write(raw)
 os.chmod(p,mode);assert p.read_bytes()==raw
def save(p,value):write(p,(json.dumps(value,sort_keys=True,indent=2)+"\n").encode())
def git(*a):return subprocess.check_output(["git",*a],cwd=S)
started=time.monotonic();result={}
try:
 head=git("rev-parse","HEAD").decode().strip()
 assert head=="79ba11713c9080d6a1000c26b00a0efa20ac7ccd"
 assert not git("diff","--name-only")and not git("diff","--cached","--name-only")
 paused_paths={
 B/"run-redb-get-native-desktop-v3.py":"fdacd2715e2d2ac6f2f852542af60a91b1764326c9339ef75a27343993cb52f1",
 S/"scripts/durable_audit_redb_get_source.py.txt":"54be6ec8c0cd12d5939bcbcfe2dfcad170e748af58ec1559d2de200d812b305e",
 S/"native/durable_audit_redb_get.hepta":"7326f41a50ee16bdeeaf31addd5d2abdf68636fc5a98c243387eacbb33c73dc6"}
 paused={str(p):capture(p)[1]for p in paused_paths}
 for p,d in paused_paths.items():assert paused[str(p)]["sha256"]==d
 terminal_raw,terminal_pin=capture(A/"terminal.json");terminal=json.loads(terminal_raw)
 assert terminal["state"]=="PASS_SOURCE_AUTHOR_ONLY"and terminal["native_execution"]is False
 product_raw,product_pin=capture(S/"native/rea_failure_factory.hepta")
 assert product_pin["sha256"]=="b2d69aa940587b189e8b4acef742aa30fe89c8714ac4143c40edfe0ea936b778"and len(product_raw)==194056
 assert capture(A/"author/rea_failure_factory.hepta")[0]==product_raw
 composition=json.loads((S/"native/rea_failure_factory_composition.json").read_bytes())
 assert composition["source_sha256"]==sha(product_raw)
 assert all(value is False for value in composition["qualification"].values())
 originals=json.loads((S/"authoring/rea_failure_factory_v1/originals/source-manifest.json").read_bytes())
 for row in originals["files"]:
  raw,pin=capture(S/row["path"]);assert pin["bytes"]==row["bytes"]and pin["sha256"]==row["sha256"]
 oldgen,oldgenpin=capture(S/"authoring/rea_failure_factory_v1/originals/fixture_generator_v1.py.txt")
 newgen,newgenpin=capture(S/"scripts/rea_failure_factory_cases.py")
 assert oldgen.count(b"range(120)")==1 and oldgen.replace(b"range(120)",b"range(60)")==newgen
 ast.parse(newgen)
 fixture_manifests={}
 for name,expected in [("fixtures","0ef7e207672ce7ef8764541037441991efe9bcc0d3713610c60e29827b9b5f04"),("fixtures-v2","9552857d4ac40e2f166e54aa15e3b3af0b0fc7babf0bf4fc3bd622e9c9a9143c")]:
  raw,pin=capture(P/name/"manifest.json");m=json.loads(raw)
  assert m["cases"]==443 and m["expected_results_generated"]is False
  assert m["native_execution"]is False and m["files"]["original.stdin"]["sha256"]==expected
  for n,row in m["files"].items():
   data,fp=capture(P/name/n);assert fp["bytes"]==row["bytes"]and fp["sha256"]==row["sha256"]
  assert len((P/name/"original.stdin").read_bytes().splitlines())==443
  fixture_manifests[name]={"manifest":pin,"inputs":m}
 observer,observer_pin=capture(S/"authoring/rea_failure_factory_v1/original_observer_append.rs.txt")
 assert observer_pin["sha256"]=="4b1fa4883e16981baccb821054ed22e1901fe82ff0137250dff3792a32c579a0"
 copied=[]
 assert not(P/"author").exists()
 for p in sorted(A.rglob("*")):
  if not p.is_file():continue
  raw,pin=capture(p);target=P/"author"/p.relative_to(A);write(target,raw,pin["mode"])
  copied.append({"path":target.relative_to(S).as_posix(),"source_path":str(p),**pin})
 save(P/"author/copied-source-proof.json",{"files":copied,"all_complete_bytes":True,"native_execution":False})
 save(P/"fixture-preparation-relation.json",{
  "state":"SOURCE_INPUT_PREPARATION_ONLY","cases_before":443,"cases_after":443,
  "old_generator":oldgenpin,"current_generator":newgenpin,
  "exact_inverse":"Replace the single range(60) with range(120) in the current fixture generator.",
  "reason":"The newly generated partial-deep vector used 120 object-plus-array pairs, beyond the ordinary original JSON line parser's recursion domain. The source-only successor uses 60 pairs; neither old vector set nor current vector set has been executed by the original observer or native component.",
  "old_inputs_preserved":"fixtures","current_inputs":"fixtures-v2","actual_original_expected_pending":True,
  "fixtures":fixture_manifests,"native_execution":False,"native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False})
 save(P/"handoff.json",{
  "schema":"hepta.runtime.rea-failure-factory-source-handoff.v1",
  "source_parent":head,"source":{k:product_pin[k]for k in("bytes","sha256")},
  "authored_functions":56,"operations":3428,"blocks":1015,"max_block_parameters":8,
  "modes":["output","parser_failure","cancelled"],"partial":"Actual optional serde Value; absent differs from Some(null).",
  "request_magic":"HREFCQ01","reply_magic":"HREFCR01","abi":"native/rea_failure_factory_abi.md",
  "observer_append":{"path":"authoring/rea_failure_factory_v1/original_observer_append.rs.txt",**{k:observer_pin[k]for k in("bytes","sha256")}},
  "current_fixture_manifest":"qualification/rea_failure_factory/source-v1/fixtures-v2/manifest.json",
  "cases":443,"original_observer_operation":"failure_factory","original_expected_pending":True,
  "flow_kind2":"Copy the complete HIA Flow semantic reason as UTF-8 without adding a prefix; operation inspect_elf_notes.",
  "flow_kind3":"Private protocol/resource failures retain their existing failure and cleanup domain; do not convert to public output semantics.",
  "native_execution":False,"native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False,
  "paused_btree_v3_included":False})
 write(P/"README.md",b"""# Pure Failure factory source candidate

This independent HIA component constructs the original Failure.0 values for output, parser_failure, cancelled and partial. It does not replace the separately qualified Failure::wire formatter. The actual source author generated 56 functions, 3,428 operations and 1,015 blocks under the unchanged compiler profile. No native construction or behavior was executed for these factories.

The full original rea_contract and rea_elf_notes source files, 17 byte-identical reused helper functions, complete source-author inputs, outputs and custody records are retained. The append-only Rust observer adapter calls the real private original functions and then the original Failure::wire. Expected results must come from that actual observer; the fixture generator produces no expected values.

The current 443 fixed requests are in fixtures-v2. The first generated preparation is retained in fixtures. Its single deep partial vector exceeded the ordinary reference JSON parser recursion domain; the exact one-literal generator inverse and both complete input sets are recorded in fixture-preparation-relation.json. Neither preparation has been counted as an executed Rust or native result.

The HREFCQ01/HREFCR01 ABI keeps operation, reason and path as immutable UTF-8 parameters, with all construction decisions, quoting and limit formatting in HIA. A partial observation is an actual retained Value. Output bytes need the real owned Value decoder and then the bound Failure::wire callee.

For the root Evidence Flow terminal kind 2, use the complete already-prefixed semantic reason without any mechanical prefix. Kind 3 remains a private protocol/resource failure.

Native behavior, public routing and whole Runtime remain unqualified. Btree v3 remains paused and is not included or executed.
""")
 write(P/"commit-source.py",Path(__file__).read_bytes())
 exact_files=[
 "native/rea_failure_factory.hepta","native/rea_failure_factory_abi.md","native/rea_failure_factory_composition.json",
 "scripts/author_rea_failure_factory.py","scripts/rea_failure_factory_cases.py","scripts/rea_failure_factory_literals.json","scripts/rea_failure_factory_source.py.txt"]
 for root in [S/"authoring/rea_failure_factory_v1",P]:
  for p in sorted(root.rglob("*")):
   if p.is_file()and not p.name.startswith(".hepta-lock-"):exact_files.append(p.relative_to(S).as_posix())
 exact_files=sorted(set(exact_files))
 pins={name:capture(S/name)[1]for name in exact_files}
 for row in copied:
  assert capture(Path(row["source_path"]))[1]=={k:row[k]for k in("bytes","sha256","mode","identity")}
 assert capture(A/"terminal.json")[1]==terminal_pin
 for p in paused_paths:assert capture(p)[1]==paused[str(p)]
 subprocess.run(["git","add","--",*exact_files],cwd=S,check=True)
 staged=sorted(os.fsdecode(x)for x in git("diff","--cached","--name-only","-z").split(b"\0")if x)
 assert staged==exact_files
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
 "source_sha256":product_pin["sha256"],"cases":443,"stdin_sha256":"9552857d4ac40e2f166e54aa15e3b3af0b0fc7babf0bf4fc3bd622e9c9a9143c",
 "native_execution":False,"native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False,
 "paused_files_unchanged":True,"seconds":time.monotonic()-started}
except BaseException:
 result={"state":"FAIL","traceback":traceback.format_exc(),"seconds":time.monotonic()-started};raise
finally:
 (Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
