# Source-only evidence closure and ordinary local Git commit.
from pathlib import Path
import hashlib,json,os,stat,subprocess,datetime
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5")
S=B/"source"
Q=B/"qualification/rea-elf-input-source-commit-v1"
P=S/"qualification/rea_elf_input/source-v1"
EXPECTED_HEAD="0ffa978794c6ad6aa34526259d6f9b1fb7f64bf0"
SHA=lambda b:hashlib.sha256(b).hexdigest()
def cap(p):
 a=p.lstat()
 if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1:raise ValueError("regular single-link file required: "+str(p))
 raw=p.read_bytes();z=p.lstat()
 ident=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
 if ident(a)!=ident(z) or len(raw)!=a.st_size:raise ValueError("changed: "+str(p))
 return raw,stat.S_IMODE(z.st_mode),ident(z)
def git(*a):
 return subprocess.check_output(["git",*a],cwd=S)
Q.mkdir(parents=True,exist_ok=False)
terminal={"scope":"pure ELF input source candidate only","native_execution":False,
 "native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False,
 "btree_v3_paused":True}
try:
 if git("rev-parse","HEAD").decode().strip()!=EXPECTED_HEAD:raise ValueError("unexpected own parent")
 if git("diff","--cached","--name-only","-z"):raise ValueError("unrelated staged changes exist")
 hooks=Path(git("rev-parse","--git-path","hooks").decode().strip())
 if not hooks.is_absolute():hooks=S/hooks
 active=[str(p)for p in hooks.iterdir()if p.is_file()and not p.name.endswith(".sample")and os.access(p,os.X_OK)]if hooks.exists()else[]
 if active:raise ValueError("unreviewed active Git hooks: "+repr(active))
 paused={str(p):cap(p)for p in [
  S/"scripts/durable_audit_redb_get_source.py.txt",S/"native/durable_audit_redb_get.hepta",
  B/"run-redb-get-native-desktop-v3.py"]}
 if P.exists():raise FileExistsError(P)
 sources=[
  "scripts/rea_elf_input_source.py.txt","scripts/rea_elf_input_literals.json",
  "scripts/author_rea_elf_input.py","scripts/rea_elf_input_cases.py",
  "native/rea_elf_input.hepta","native/rea_elf_input_composition.json","native/rea_elf_input_abi.md"]
 sources += [p.relative_to(S).as_posix()for p in sorted((S/"authoring/rea_elf_input_v1").rglob("*"))if p.is_file()]
 original_sources={rel:cap(S/rel)for rel in sources}
 if SHA(original_sources["native/rea_elf_input.hepta"][0])!="df433afaa06ef88d1e4a6a4cc329bd3c6b55f1e334f176dbd0508afc707924e6":
  raise ValueError("generated source changed")
 author_terminal=json.loads((B/"qualification/rea-elf-input-author-v1/terminal.json").read_bytes())
 if author_terminal["status"]!="PASS_SOURCE_AUTHOR_ONLY" or author_terminal["native_execution"]:raise ValueError("wrong author scope")
 fixture_manifest=json.loads((B/"qualification/rea-elf-input-fixtures-v1/manifest.json").read_bytes())
 if fixture_manifest["cases"]!=902 or fixture_manifest["native_execution"]:raise ValueError("wrong fixture scope")
 (Q/"status-before.txt").write_bytes(git("status","--porcelain","--untracked-files=normal"))
 P.mkdir(parents=True)
 evidence_before={}
 copied=[]
 def copy(source,dest):
  value=cap(source);raw,mode,identity=value
  dest.parent.mkdir(parents=True,exist_ok=True)
  with dest.open("xb")as f:f.write(raw)
  dest.chmod(mode)
  after=cap(dest)
  if after[:2]!=value[:2]:raise ValueError("proof copy differs")
  evidence_before[str(source)]=value
  copied.append({"path":dest.relative_to(S).as_posix(),"bytes":len(raw),"sha256":SHA(raw),"mode":mode})
 for name in ("rea-elf-input-source-preparation-v1","rea-elf-input-author-v1","rea-elf-input-fixtures-v1"):
  root=B/"qualification"/name
  for file in sorted(root.rglob("*")):
   if file.is_symlink():raise ValueError("symlink in own evidence")
   if file.is_file():copy(file,P/name/file.relative_to(root))
 for filename in ("prepare-rea-elf-input-source-v1.py","rea-elf-input-source-payload-v1.json","rea-elf-input-evidence-payload-v1.json"):
  copy(B/filename,P/"drivers"/filename)
 payload=(P/"drivers/rea-elf-input-evidence-payload-v1.json").read_bytes()
 if SHA(payload)!="41dfe37abb6e3755ffffec88a4a7c924e9be85fe9e6519d53ed2bc519bf0f7ac":raise ValueError("tool evidence differs")
 rows=[{"path":rel,"bytes":len(raw),"sha256":SHA(raw),"mode":mode}for rel,(raw,mode,identity)in original_sources.items()]
 record={"schema":"hepta.runtime.rea-elf-input-source-handoff.v1","parent":EXPECTED_HEAD,
  "source_paths":rows,"evidence_paths":copied,"source_count":len(rows),"fixture_count":902,
  "fixture_expected_results_generated":False,"original_runtime_commit_scope":"Only captured original Rust sources; current pure helpers are independently whole-SHA bound.",
  "entry":"native/rea_elf_input.hepta f0","abi":"native/rea_elf_input_abi.md",
  "numbers":"Actual HRJSCQ01 / HRJSCR01 continuation to a5aacbce exact source, no Python runtime policy",
  "paused_btree_unchanged":True,**terminal}
 handoff=P/"handoff.json";handoff.write_text(json.dumps(record,sort_keys=True,indent=2)+"\n");handoff.chmod(0o644)
 paths=sources+[x["path"]for x in copied]+[handoff.relative_to(S).as_posix()]
 if len(paths)!=len(set(paths)):raise ValueError("duplicate publication paths")
 for rel,value in original_sources.items():
  if cap(S/rel)!=value:raise ValueError("source changed before commit: "+rel)
 for name,value in evidence_before.items():
  if cap(Path(name))!=value:raise ValueError("evidence changed: "+name)
 for name,value in paused.items():
  if cap(Path(name))!=value:raise ValueError("paused Btree touched")
 git("add","--",*paths)
 staged=set(x.decode()for x in git("diff","--cached","--name-only","-z").split(b"\0")if x)
 if staged!=set(paths):raise ValueError("index path set differs")
 result=subprocess.run(["git","commit","-m","Implement pure HIA ELF input semantics source candidate"],cwd=S,capture_output=True)
 (Q/"git-commit.stdout").write_bytes(result.stdout);(Q/"git-commit.stderr").write_bytes(result.stderr)
 if result.returncode:raise RuntimeError("ordinary commit returned "+str(result.returncode))
 head=git("rev-parse","HEAD").decode().strip();tree=git("rev-parse","HEAD^{tree}").decode().strip()
 parents=git("show","-s","--format=%P","HEAD").decode().strip().split()
 if parents!=[EXPECTED_HEAD]:raise ValueError("unexpected parent chain")
 changed=set(x.decode()for x in git("diff-tree","--no-commit-id","--name-only","-r","-z","HEAD").split(b"\0")if x)
 if changed!=set(paths):raise ValueError("committed path set differs")
 for rel in paths:
  data,mode,_=cap(S/rel)
  if git("show",head+":"+rel)!=data:raise ValueError("committed bytes differ: "+rel)
 for name,value in paused.items():
  if cap(Path(name))!=value:raise ValueError("paused Btree touched during commit")
 (Q/"status-after.txt").write_bytes(git("status","--porcelain","--untracked-files=normal"))
 terminal.update(status="COMMITTED_SOURCE_ONLY",head=head,tree=tree,parents=parents,paths=len(paths),source_paths=len(sources),
  source_sha256=SHA(original_sources["native/rea_elf_input.hepta"][0]),
  native_source_bytes=len(original_sources["native/rea_elf_input.hepta"][0]),fixture_count=902,
  paused_btree_bytes_identity_unchanged=True,ordinary_public_push_performed=False)
 print(json.dumps(terminal,sort_keys=True),flush=True)
except BaseException as error:
 terminal.update(status="FAIL",error=type(error).__name__+": "+str(error));raise
finally:
 (Q/"terminal.json").write_text(json.dumps(terminal,sort_keys=True,indent=2)+"\n")
