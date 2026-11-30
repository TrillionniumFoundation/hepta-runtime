# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Publish complete pure Input evidence in the owned Git worktree; no native execution."""
from pathlib import Path
import hashlib,json,os,stat,subprocess,tarfile,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5")
S=B/"source";Q=B/"qualification/rea-elf-input-git-evidence-v1"
P=S/"qualification/rea_elf_input/native-v1"
R=B/"qualification/rea-elf-input-complete-originals-v2"
os.umask(0o077);Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_bytes(Path(__file__).read_bytes())
SHA=lambda b:hashlib.sha256(b).hexdigest()
def identity(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def capture(p):
 st=p.lstat();assert stat.S_ISREG(st.st_mode)and st.st_nlink==1,str(p)
 raw=p.read_bytes();assert len(raw)==st.st_size and identity(p.lstat())==identity(st),str(p)
 return raw,{"bytes":len(raw),"sha256":SHA(raw),"mode":stat.S_IMODE(st.st_mode),"identity":identity(st)}
def write(p,raw,mode=0o600):
 p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 with p.open("xb")as f:f.write(raw)
 os.chmod(p,mode);assert p.read_bytes()==raw
def git(*args):return subprocess.check_output(["git",*args],cwd=S)
def save(p,v):write(p,(json.dumps(v,sort_keys=True,indent=2)+"\n").encode())
started=time.monotonic();result={}
try:
 head=git("rev-parse","HEAD").decode().strip()
 assert head=="b3ab2128d00684522f99f756e58e0490ffb21f5f"
 assert not git("diff","--name-only") and not git("diff","--cached","--name-only")
 paused_paths={
 B/"run-redb-get-native-desktop-v3.py":"fdacd2715e2d2ac6f2f852542af60a91b1764326c9339ef75a27343993cb52f1",
 S/"scripts/durable_audit_redb_get_source.py.txt":"54be6ec8c0cd12d5939bcbcfe2dfcad170e748af58ec1559d2de200d812b305e",
 S/"native/durable_audit_redb_get.hepta":"7326f41a50ee16bdeeaf31addd5d2abdf68636fc5a98c243387eacbb33c73dc6"}
 paused={str(p):capture(p)[1]for p in paused_paths}
 for p,digest in paused_paths.items():assert paused[str(p)]["sha256"]==digest
 outer_raw,outer_pin=capture(R/"terminal.json");outer=json.loads(outer_raw)
 assert outer["state"]=="PASS_COMPLETE_INDEPENDENT_READBACK"and outer["frames"]==10462
 assert outer["full_original_frame_log_bytes"]==3251972035
 assert outer["full_original_frame_log_sha256"]=="e53d90c3b9a5a27f669000f56ec29358dabfbf01ec619f1b34123b4a45290f9c"
 archive_raw,archive_pin=capture(R/"complete-originals.tar.gz")
 assert len(archive_raw)==87907256 and SHA(archive_raw)=="da5f44db9347fdd43ee60ecb955f4bfdf0dc11339c88945a7247eb614743f2b4"
 assert not P.exists();P.mkdir(mode=0o700,parents=True)
 chunks=[]
 for index,at in enumerate(range(0,len(archive_raw),4194304)):
  block=archive_raw[at:at+4194304];name="originals/cas/part-%04d.bin"%index
  write(P/name,block);chunks.append({"path":name,"offset":at,"bytes":len(block),"sha256":SHA(block)})
 joined_hash=hashlib.sha256();joined_size=0
 for row in chunks:
  raw=(P/row["path"]).read_bytes();assert len(raw)==row["bytes"]and SHA(raw)==row["sha256"]
  joined_hash.update(raw);joined_size+=len(raw)
 assert joined_size==len(archive_raw)and joined_hash.hexdigest()==SHA(archive_raw)
 save(P/"originals/cas/chunks.json",{"schema":"hepta.complete-original-archive-chunks.v1","archive_bytes":len(archive_raw),
  "archive_sha256":SHA(archive_raw),"compression":"gzip","chunks":chunks})
 manifest_raw,manifest_pin=capture(R/"complete-manifest.json");manifest=json.loads(manifest_raw)
 assert SHA(manifest_raw)=="3708a6cec3b6a7e1b3a79d8d2b4b321d00177ae31e31629440b0d09a9aa2c086"
 write(P/"originals/complete-manifest.json",manifest_raw)
 rowmap={row["path"]:row for row in manifest["files"]}
 image_pin=rowmap["actual/build-1/image.bin"];assert all(image_pin[k]==rowmap["actual/build-2/image.bin"][k]for k in("bytes","sha256"))
 selected_names=["actual/terminal.json","actual/native/terminal.json","actual/readback/terminal.json",
  "actual/build-1/module-manifest.json","actual/build-1/compiler-observation.json",
  "actual/build-2/module-manifest.json","actual/build-2/compiler-observation.json","actual/original-receipt.json"]
 selected={rowmap[name]["sha256"]:name for name in selected_names}
 with tarfile.open(R/"complete-originals.tar.gz",mode="r|gz")as tar:
  for item in tar:
   if item.name.startswith("objects/")and item.name[8:]in selected:
    raw=tar.extractfile(item).read();assert SHA(raw)==item.name[8:]
    write(P/selected[item.name[8:]],raw)
 # Equal content objects can have multiple requested logical names.
 for name in selected_names:
  if not(P/name).exists():
   other=selected[rowmap[name]["sha256"]];write(P/name,(P/other).read_bytes())
 copied=[]
 roots=[
  ("mac/native-preparation-v1",B/"qualification/rea-elf-input-native-preparation-v1"),
  ("mac/native-preparation-v2",B/"qualification/rea-elf-input-native-preparation-v2"),
  ("mac/native-run-v1",B/"qualification/rea-elf-input-native-run-v1"),
  ("mac/archive-v1-failure",B/"qualification/rea-elf-input-complete-originals-v1"),
  ("mac/archive-v2-readback",R)]
 for tag,root in roots:
  for p in sorted(root.rglob("*")):
   if p.is_dir():continue
   if root==R and p.name in("complete-originals.tar.gz","complete-manifest.json"):continue
   raw,pin=capture(p);target=P/tag/p.relative_to(root);write(target,raw,pin["mode"])
   copied.append({"path":target.relative_to(P).as_posix(),"source_path":str(p),**pin})
 for name in("prepare-rea-elf-input-native-v1.py","rea-elf-input-native-preparation-payload-v1.json",
  "prepare-rea-elf-input-compiler-pins-v2.py","pure-input-fixed-compiler-inputs.json",
  "run-rea-elf-input-desktop-v1.py","archive-rea-elf-input-complete-v1.py","archive-rea-elf-input-complete-readback-v2.py"):
  p=B/name;raw,pin=capture(p);target=P/"mac/top-level-drivers"/name;write(target,raw,pin["mode"])
  copied.append({"path":target.relative_to(P).as_posix(),"source_path":str(p),**pin})
 write(P/"mac/evidence-driver.py",Path(__file__).read_bytes())
 save(P/"mac/copied-inputs.json",{"files":copied,"all_complete_bytes":True})
 actual=json.loads((P/"actual/terminal.json").read_bytes())
 assert actual["state"]=="PASS"and actual["native_hia_qualified"]is True
 assert actual["paused_btree_v3_included"]is False and actual["adopted"]==[]
 summary={"schema":"hepta.runtime.rea-elf-input-qualified-handoff.v1","source_commit":head,
  "native_source":{"path":"native/rea_elf_input.hepta","bytes":237967,"sha256":"df433afaa06ef88d1e4a6a4cc329bd3c6b55f1e334f176dbd0508afc707924e6"},
  "actual_native_image":{k:image_pin[k]for k in("bytes","sha256")},
  "cases":902,"observations":922,"controls":87,"native_calls":10462,"original_source_files":5502,
  "original_unchanged":True,"all_full_frames_read_back":True,"full_original_frame_bytes":3251972035,
  "full_original_frame_sha256":outer["full_original_frame_log_sha256"],
  "complete_archive":{"files":5605,"objects":4786,"logical_bytes":429449799,"archive_bytes":len(archive_raw),
    "archive_sha256":SHA(archive_raw),"manifest_sha256":SHA(manifest_raw),"chunks":"originals/cas/chunks.json"},
  "native_hia_qualified":True,"qualification_scope":"pure Input::parse and MCP elf/elf_ordered only",
  "original_wire_projection_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False,
  "complete_nativebuild_qualified":False,"paused_btree_v3_included":False,
  "original_limits":{"each_b3_build_seconds":20,"original_rust_seconds":120,"native_semantics_seconds":120,"mandatory_readback_seconds":120},
  "failure_retained":"mac/archive-v1-failure/desktop-archive.stderr",
  "archive_reader_fix":"Single TarFile iterator; original archive and all product inputs retained unchanged; no native rerun",
  "scope_is_separate_from_paused_btree":True}
 save(P/"handoff.json",summary)
 readme="""# Pure ELF Input native qualification

The original 902 fixed requests ran through the complete original Rust observer and through the actual HIA owned Value decoder, finish, Input callee, JS-number callee and numeric child. The 902 requests plus 20 alternate chunk/output lanes produced 922 exact observations. All 87 independent frame, capacity, sequence, ACK, read-only and canary controls passed. The product source is unchanged from source-only commit b3ab2128.

The two independent pinned B3 constructions were byte-identical, with the original 20-second limit each. The original Rust run, native semantics run and mandatory full-frame readback each retained its original 120-second limit. The native semantics command took 6.587530 seconds and made 10,462 native calls. The original 5,502 Rust source files and all actual captured prerequisites were unchanged. There were no adopted or remaining children.

## Qualification boundary

This is qualification of pure Input::parse and MCP elf/elf_ordered only. Failure.0 values, success values, original error order and length/number/path semantics were compared to actual Rust output. The complete original Rust wire values are preserved as evidence, but the Failure.wire HIA projection has not been qualified. Public routing, whole Runtime and a complete NativeBuild are not claimed. The paused Btree v3 task was neither changed nor executed.

Constructor manifests and intermediate observation records intentionally retain their original false qualification flags. The outer original actual/terminal.json promotes only the independent Input component after the mandatory full frame readback passed.

## Complete originals

The chunks listed in originals/cas/chunks.json concatenate in offset order into the complete original gzip archive. It contains a complete manifest and all 4,786 whole content objects for 5,605 logical files / 429,449,799 bytes. This includes both native builds, all input and output bytes, original observer executable, full original Rust source, compiler inputs, all fixture requests and original Rust results, and all native frame preimages. The preceding full Rust Cargo cache belongs to its separately archived construction domain and is not silently claimed as part of this archive.

The lossless HIFRCP01 capture reconstructs all 10,462 original five-part frames: 3,251,972,035 bytes with SHA256 e53d90c3b9a5a27f669000f56ec29358dabfbf01ec619f1b34123b4a45290f9c. Every before preimage and after state was retained and checked in the mandatory Desktop readback. An independent Mac readback reconstructed the same full log and verified every complete archive object.

## Archive observer failure

The first data-only archive attempt closed a complete gzip, then failed because next(TarFile) is invalid Python. Its original driver, terminal, stdout and stderr are retained. The successor used one explicit iterator to read the same existing archive and repeated every source/object/physical identity check. It did not recreate the archive or rerun products. The first data-only attempt briefly overlapped the separately owned canonical/SHA stage; both original wall-clock receipts are retained and no results were retried.

The source-author-only evidence in ../source-v1 remains the historical source qualification. The new two QA scripts and this directory contain the native component qualification and full retained originals.
"""
 write(P/"README.md",readme.encode())
 abi=S/"native/rea_elf_input_abi.md";abi_raw,abi_pin=capture(abi)
 assert abi_pin["sha256"]=="a5982ab85b8cb7e1ccdbffc163f74aa1b3b9250868d14700c19ed52bd98255be"
 old=b"Status: source candidate only. Native behavior, public routing, and whole-runtime qualification are **false**."
 new=b"Status: the independent pure Input component is native-qualified by 902 fixed original Rust requests, 922 native observations, 87 controls and complete 10,462-frame readback. Public routing, Failure.wire and whole-runtime qualification remain **false**. Complete evidence is in qualification/rea_elf_input/native-v1; source-v1 retains the earlier source-only record."
 assert abi_raw.count(old)==1;abi.write_bytes(abi_raw.replace(old,new))
 qa={"scripts/qualify_rea_elf_input.py":"bab7421cd1542b62352b7ff8cf27b22192476d13d60b3a25e19e0a466f34ac42",
  "scripts/readback_rea_elf_input_frames.py":"a27ec306237fcc01784386257d4e7abc9a79a9e3a92411dbf9c7cd14333e5472"}
 for path,digest in qa.items():assert capture(S/path)[1]["sha256"]==digest
 for row in copied:
  assert capture(Path(row["source_path"]))[1]=={k:row[k]for k in("bytes","sha256","mode","identity")}
 assert capture(R/"terminal.json")[1]==outer_pin and capture(R/"complete-originals.tar.gz")[1]==archive_pin
 for p in paused_paths:assert capture(p)[1]==paused[str(p)]
 declared=sorted([*qa,"native/rea_elf_input_abi.md",*[p.relative_to(S).as_posix()for p in P.rglob("*")if p.is_file()]])
 subprocess.run(["git","add","--",*qa,"native/rea_elf_input_abi.md",str(P.relative_to(S))],cwd=S,check=True)
 staged=git("diff","--cached","--name-only","-z").split(b"\0");staged=sorted(os.fsdecode(x)for x in staged if x)
 assert staged==declared
 for relative in declared:
  assert git("show",":"+relative)==(S/relative).read_bytes(),relative
 subprocess.run(["git","commit","-m","Qualify pure ELF input semantics with complete native originals"],cwd=S,check=True)
 commit=git("rev-parse","HEAD").decode().strip();tree=git("rev-parse","HEAD^{tree}").decode().strip()
 assert git("rev-parse","HEAD^").decode().strip()==head
 assert not git("diff","--name-only")and not git("diff","--cached","--name-only")
 for relative in declared:assert git("show",commit+":"+relative)==(S/relative).read_bytes()
 for p in paused_paths:assert capture(p)[1]==paused[str(p)]
 result={"state":"PASS_COMMITTED","head":commit,"tree":tree,"parent":head,"paths":len(declared),
  "archive_bytes":len(archive_raw),"archive_sha256":SHA(archive_raw),"image":summary["actual_native_image"],
  "evidence":str(P),"source":str(S),"branch":git("branch","--show-current").decode().strip(),
  "native_execution_this_command":False,"paused_files_unchanged":True,"elapsed":time.monotonic()-started}
except BaseException:
 result={"state":"FAIL","traceback":traceback.format_exc(),"elapsed":time.monotonic()-started};raise
finally:
 (Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
