from pathlib import Path
import hashlib,json,os,stat,subprocess,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5");S=B/"source"
A=B/"qualification/rea-failure-wire-result-type-fix-v1";Q=B/"qualification/rea-failure-wire-result-type-commit-v2"
P=S/"qualification/rea_failure_wire/source-v2/result-type-author-v2"
BASE="eea49a56289d5526ad357a637e677a61750badb6"
SHA=lambda b:hashlib.sha256(b).hexdigest()
Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_bytes(Path(__file__).read_bytes())
commands=[];started=time.monotonic();head=None;result={}
def git(label,args):
 p=subprocess.run(["git","-C",str(S),*args],capture_output=True,timeout=120)
 (Q/(label+".stdout")).write_bytes(p.stdout);(Q/(label+".stderr")).write_bytes(p.stderr)
 commands.append({"label":label,"args":args,"exit":p.returncode,"stdout_sha256":SHA(p.stdout),"stderr_sha256":SHA(p.stderr)})
 assert p.returncode==0,(label,p.returncode,p.stderr)
 return p.stdout
try:
 assert git("head-before",["rev-parse","HEAD"]).decode().strip()==BASE
 assert git("index-before",["diff","--cached","--name-only"])==b""
 t=json.loads((A/"terminal.json").read_bytes());assert t["state"]=="PASS_SOURCE_AUTHOR_ONLY"and t["native_execution"]is False
 required=["authoring/rea_failure_wire_v1/originals/source-manifest.json",
 "authoring/rea_failure_wire_v1/originals/rmcp-3.9.0-model.rs.txt",
 "native/rea_failure_wire.hepta","native/rea_failure_wire_abi.md","native/rea_failure_wire_composition.json",
 "scripts/rea_failure_wire_literals.json"]
 assert set(git("tracked-before",["diff","--name-only"]).decode().splitlines())==set(required)-{"authoring/rea_failure_wire_v1/originals/rmcp-3.9.0-model.rs.txt"}
 P.mkdir(mode=0o755,parents=True,exist_ok=False)
 proof=[]
 for source in sorted(A.rglob("*")):
  if source.is_dir():continue
  info=source.lstat();assert stat.S_ISREG(info.st_mode)and info.st_nlink==1
  raw=source.read_bytes();after=source.lstat()
  identity=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_uid,x.st_gid,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
  assert identity(after)==identity(info)and len(raw)==info.st_size
  dest=P/source.relative_to(A);dest.parent.mkdir(mode=0o755,parents=True,exist_ok=True)
  with dest.open("xb")as f:f.write(raw)
  dest.chmod(0o644);assert dest.read_bytes()==raw
  proof.append(str(dest.relative_to(S)))
 (P/"commit-driver.py").write_bytes(Path(__file__).read_bytes());proof.append(str((P/"commit-driver.py").relative_to(S)))
 for name in("driver.py","terminal.json"):
  old=B/"qualification/rea-failure-wire-result-type-commit-v1"/name
  dest=P/("prior-commit-preflight-failure-"+name);dest.write_bytes(old.read_bytes());proof.append(str(dest.relative_to(S)))
 selected=sorted(required+proof)
 pins={name:{"bytes":len((S/name).read_bytes()),"sha256":SHA((S/name).read_bytes())}for name in selected}
 git("whitespace",["diff","--check","--",*required])
 git("add-explicit",["add","--sparse","--",*selected])
 assert git("staged-paths",["diff","--cached","--name-only"]).decode().splitlines()==selected
 message="Preserve the original complete result discriminator in Failure wire\n\nThe pinned rmcp 3.9.0 serializer emits resultType=complete for error results. Add that exact fixed prefix field, retain the full locked crate source and source-author evidence, and preserve the entire formatter body. Native, public and whole-runtime qualification remain false until the complete differential successor passes."
 git("commit",["-c","user.name=Codex","-c","user.email=codex@openai.com","commit","-m",message])
 head=git("head-after",["rev-parse","HEAD"]).decode().strip()
 tree=git("tree-after",["rev-parse","HEAD^{tree}"]).decode().strip()
 assert git("parent",["show","-s","--format=%P",head]).decode().strip()==BASE
 assert git("changed-paths",["diff-tree","--no-commit-id","--name-only","-r",BASE,head]).decode().splitlines()==selected
 for name,pin in pins.items():
  raw=(S/name).read_bytes();assert len(raw)==pin["bytes"]and SHA(raw)==pin["sha256"]
  assert git("blob-"+str(selected.index(name)),["show",head+":"+name])==raw
 assert git("tracked-after",["status","--porcelain=v1","--untracked-files=no"])==b""
 result={"state":"NORMAL_SOURCE_ONLY_COMMIT_COMPLETE","head":head,"tree":tree,"parent":BASE,"paths":len(selected),
  "files":pins,"source_author":t["author"],"native_execution":False,"native_hia_qualified":False,
  "public_worker_qualified":False,"whole_runtime_qualified":False,"paused_btree_v3_included":False,
  "remote_push":False,"elapsed":time.monotonic()-started,"commands":commands}
except BaseException:
 result={"state":"FAIL","head":head,"traceback":traceback.format_exc(),"elapsed":time.monotonic()-started,"commands":commands};raise
finally:
 (Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
 print(json.dumps({k:v for k,v in result.items()if k not in("commands","files")}),flush=True)
