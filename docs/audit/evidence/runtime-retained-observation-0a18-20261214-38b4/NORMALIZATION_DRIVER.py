import json
SPEC=json.loads("{\"repo\":\"https://github.com/TrillionniumFoundation/hepta-runtime.git\",\"branch\":\"audit/hia-retained-ef881-observation-fmt-20261214-38b4\",\"commit\":\"49737446353fe780d2e998263144f31778a53a7b\",\"tree\":\"524228b89341a5c908b1f859ec71b6a51f3bf876\",\"work\":\"/home/qian-qi/hia-audit-38b4-20261211/runtime-retained-observation-normalized-38b4-v1\",\"evidence\":\"/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-retained-observation-normalization-38b4-v1\",\"tool_path\":\"/home/qian-qi/hia-audit-38b4-20261211/audit-rust-tools/bin:/home/qian-qi/.cargo/bin:/usr/bin:/bin\",\"generator_sha256\":\"3e6ccb06e7a41f39e7a5ce1d27adff62e37fc3302ee585f514de350d7113478a\",\"allowed_paths\":[\"src/mcp/hia_contract.rs\",\"src/mcp/hia_contract_retained_tests.rs\",\"src/mcp/hia_provider.rs\",\"src/mcp/hia_provider_retained_tests.rs\",\"src/mcp/hia_worker_release.rs\",\"src/mcp/runtime/effect_owner_fence_tests.rs\",\"src/mcp/runtime/hia_release_owner.rs\",\"src/mcp/runtime/hia_release_owner_tests.rs\",\"docs/rea-native/compatibility/REA_6_8_0_LEDGER.json\"]}")

import os,sys,json,hashlib,pathlib,subprocess,time,signal,traceback,base64,importlib.util
from pathlib import Path
S=SPEC; E=Path(S["evidence"]); W=Path(S["work"]); T=Path(S.get("target",S["work"]+"/target"))
E.mkdir(mode=0o700,parents=True,exist_ok=False)
started=time.monotonic(); R={"schema":"hepta.audit.runtime-source-normalization.v1","spec":S,"commands":[],"scope":"ordinary rustfmt and pinned-snapshot REA projection with normal source controls; no Worker launch or permission probes"}
def sha(b): return hashlib.sha256(b).hexdigest()
def write(name,obj):
 b=(json.dumps(obj,sort_keys=True,indent=2)+"\n").encode(); p=E/name
 with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 return {"path":str(p),"bytes":len(b),"sha256":sha(b)}
def meta(p):
 b=p.read_bytes();return {"path":str(p),"bytes":len(b),"sha256":sha(b)}
def run(name,args,seconds,cwd=None,env=None):
 a=E/(name+".stdout");b=E/(name+".stderr"); before=time.monotonic_ns()
 with a.open("xb") as out,b.open("xb") as err:
  p=subprocess.Popen(args,cwd=cwd,env=env,stdout=out,stderr=err,start_new_session=True)
  timeout=False
  try:rc=p.wait(timeout=seconds)
  except subprocess.TimeoutExpired:
   timeout=True;os.killpg(p.pid,signal.SIGTERM)
   try:p.wait(timeout=3)
   except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
   rc=p.returncode
 row={"name":name,"argv":args,"rc":rc,"timeout":timeout,"budget_seconds":seconds,"elapsed_ns":time.monotonic_ns()-before,"stdout":meta(a),"stderr":meta(b)}
 R["commands"].append(row);write("STEP-"+name+".json",row)
 if rc!=0 or timeout:raise RuntimeError(name+" failed rc="+str(rc)+" timeout="+str(timeout))
 return a.read_bytes()
def inventory(name):
 raw=run(name+"-index",["git","ls-files","-s","-z"],30,str(W)); rows=[]
 for entry in raw.split(b"\0"):
  if not entry:continue
  head,path=entry.split(b"\t",1);mode,expected,stage=head.decode().split()
  if stage!="0":raise RuntimeError("unmerged source")
  relative=os.fsdecode(path); p=W/relative
  data=os.fsencode(os.readlink(p)) if mode=="120000" else p.read_bytes()
  git=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
  if git!=expected:raise RuntimeError("source bytes differ: "+relative)
  actual="120000" if p.is_symlink() else ("100755" if p.stat().st_mode&0o111 else "100644")
  if actual!=mode:raise RuntimeError("source mode differs: "+relative)
  rows.append({"path":relative,"mode":mode,"git_blob":git,"bytes":len(data),"sha256":sha(data)})
 result=write(name+".json",rows);result["count"]=len(rows);return result
try:
 write("BEGIN.json",R)
 W.mkdir(mode=0o700,parents=True,exist_ok=False)
 tmp=E/"tmp";tmp.mkdir(mode=0o700)
 run("init",["git","init","--quiet",str(W)],30)
 run("fetch",["git","fetch","--no-tags","--depth=1",S["repo"],S["branch"]],120,str(W))
 obj=run("commit-object",["git","cat-file","commit",S["commit"]],30,str(W))
 if hashlib.sha1(b"commit "+str(len(obj)).encode()+b"\0"+obj).hexdigest()!=S["commit"]:raise RuntimeError("commit mismatch")
 tree=run("tree",["git","rev-parse",S["commit"]+"^{tree}"],30,str(W)).decode().strip()
 if tree!=S["tree"]:raise RuntimeError("tree mismatch")
 run("checkout",["git","checkout","--detach",S["commit"]],30,str(W))
 if run("clean-before",["git","status","--porcelain"],30,str(W)):raise RuntimeError("dirty initial source")
 R["source_before"]=inventory("source-before")
 env=dict(os.environ);env.update({"PATH":S["tool_path"],"TMPDIR":str(tmp),"PYTHONDONTWRITEBYTECODE":"1","CARGO_NET_OFFLINE":"true"})
 run("rustfmt",["/home/qian-qi/.cargo/bin/cargo","+1.95.0","fmt","--all"],120,str(W),env)
 sys.dont_write_bytecode=True
 generator=W/"scripts/rea_compatibility_ledger.py"
 if sha(generator.read_bytes())!=S["generator_sha256"]:raise RuntimeError("normal REA generator drift")
 module_spec=importlib.util.spec_from_file_location("union_rea_projection",generator)
 module=importlib.util.module_from_spec(module_spec);module_spec.loader.exec_module(module)
 inputs=module.read_json(W/module.INPUTS_PATH);old=module.read_json(W/module.LEDGER_PATH)
 snapshots=module.snapshot_rows(old["tools"])
 if module.digest_json(snapshots)!=inputs["catalog_snapshot_sha256"]:raise RuntimeError("pinned snapshots drift")
 projected=module.assemble_ledger(W,module.published_pin(W,inputs),inputs,module.read_json(W/module.MAP_PATH),module.read_json(W/module.ENVIRONMENT_PATH),snapshots)
 if {k:v for k,v in old.items() if k!="runtime"}!={k:v for k,v in projected.items() if k!="runtime"}:raise RuntimeError("REA changed outside runtime inventory")
 if projected["summary"]["qualified_tools"]!=0 or projected["summary"]["open_tools"]!=229:raise RuntimeError("REA qualification changed")
 module.write_json(W/module.LEDGER_PATH,projected)
 R["rea_projection"]={"method":"normal assemble_ledger with repository-pinned immutable snapshots","raw_reference_authentication":"NOT_REVERIFIED","qualified_tools":0,"open_tools":229,"ledger":meta(W/module.LEDGER_PATH)}

 changed_raw=run("changed-paths",["git","diff","--name-only","-z"],30,str(W))
 changed=[os.fsdecode(p) for p in changed_raw.split(b"\0") if p]
 if not changed or not set(changed)<=set(S["allowed_paths"]):raise RuntimeError("unexpected normalization paths: "+repr(changed))
 run("mapping-check",["/usr/bin/python3","-B","scripts/rea_compatibility_ledger.py","check-mapping","--root",str(W)],90,str(W),env)
 run("rea-tests",["/usr/bin/python3","-B","tests/rea_compatibility_ledger_tests.py","-v"],300,str(W),env)
 run("fmt-check",["/home/qian-qi/.cargo/bin/cargo","+1.95.0","fmt","--all","--","--check"],120,str(W),env)
 run("diff-check",["git","diff","--check"],30,str(W))
 run("stage-normalized",["git","add","--"]+changed,30,str(W))
 R["normalized_tree"]=run("normalized-tree",["git","write-tree"],30,str(W)).decode().strip()
 R["source_after"]=inventory("source-after")
 before={r["path"]:r for r in json.loads(Path(R["source_before"]["path"]).read_bytes())}
 after={r["path"]:r for r in json.loads(Path(R["source_after"]["path"]).read_bytes())}
 if before.keys()!=after.keys():raise RuntimeError("normalization changed tracked path set")
 actual_changed=sorted(p for p in before if before[p]!=after[p])
 if actual_changed!=sorted(changed):raise RuntimeError("physical normalized path changes differ")
 R["changed_paths"]=actual_changed
 R["exports"]=[]
 for index,path in enumerate(actual_changed):
  data=(W/path).read_bytes();parts=[]
  for n,offset in enumerate(range(0,len(data),48000)):
   part=E/("EXPORT-%02d-%03d.b64"%(index,n));part.write_bytes(base64.b64encode(data[offset:offset+48000])+b"\n");parts.append(meta(part))
  R["exports"].append({**after[path],"parts":parts})
 R["export_manifest"]=write("EXPORT.json",R["exports"])
 if run("unstaged-check",["git","diff","--name-only"],30,str(W)):raise RuntimeError("unstaged edits remain")
 R["status"]="NORMALIZED_SOURCE_CONTROLS_PASS"
except Exception as ex:
 R["status"]="HOLD";R["error"]=str(ex);R["traceback"]=traceback.format_exc()
finally:
 R["elapsed_seconds"]=time.monotonic()-started
 record=write("RESULT.json",R);print(json.dumps({"status":R["status"],"result":record,"error":R.get("error"),"normalized_tree":R.get("normalized_tree")}),flush=True)
sys.exit(0 if R["status"]=="NORMALIZED_SOURCE_CONTROLS_PASS" else 1)
