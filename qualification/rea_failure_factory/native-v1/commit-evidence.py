# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Ordinary evidence checkpoint for the independently qualified pure Failure factories."""
from pathlib import Path
import hashlib,json,os,stat,subprocess,tarfile,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5");S=B/"source"
Q=B/"qualification/rea-failure-factory-native-evidence-commit-v1"
A=B/"qualification/rea-failure-factory-complete-originals-v1"
N=B/"qualification/rea-failure-factory-native-run-v1"
P=S/"qualification/rea_failure_factory/native-v1"
os.umask(0o077);Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_bytes(Path(__file__).read_bytes())
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def pin_file(p):
 st=p.lstat();assert stat.S_ISREG(st.st_mode)
 h=hashlib.sha256();size=0
 with p.open("rb")as f:
  assert identity(os.fstat(f.fileno()))==identity(st)
  for b in iter(lambda:f.read(1<<20),b""):h.update(b);size+=len(b)
  assert identity(os.fstat(f.fileno()))==identity(st)
 assert size==st.st_size and identity(p.lstat())==identity(st)
 return {"bytes":size,"sha256":h.hexdigest(),"mode":stat.S_IMODE(st.st_mode),"identity":identity(st)}
def capture(p):
 pin=pin_file(p);raw=p.read_bytes();assert len(raw)==pin["bytes"]and sha(raw)==pin["sha256"]
 assert identity(p.lstat())==pin["identity"]
 return raw,pin
def write(p,raw,mode=0o600):
 p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 with p.open("xb")as f:f.write(raw)
 os.chmod(p,mode);assert pin_file(p)["sha256"]==sha(raw)
def save(p,value):write(p,(json.dumps(value,sort_keys=True,indent=2)+"\n").encode())
def git(*args):return subprocess.check_output(["git","--no-pager",*args],cwd=S)
class ChunkStream:
 def __init__(self,chunks):
  self.chunks=chunks;self.index=0;self.stream=None;self.local_hash=None;self.local_size=0
  self.whole=hashlib.sha256();self.size=0
 def read(self,n=-1):
  if n<0:n=sum(row["bytes"]for row in self.chunks)-self.size
  out=[]
  while n:
   if self.stream is None:
    if self.index==len(self.chunks):break
    row=self.chunks[self.index];p=P/row["path"]
    assert identity(p.lstat())==row["identity"]
    self.stream=p.open("rb");assert identity(os.fstat(self.stream.fileno()))==row["identity"]
    self.local_hash=hashlib.sha256();self.local_size=0
   raw=self.stream.read(n)
   if raw:
    self.local_hash.update(raw);self.local_size+=len(raw);self.whole.update(raw);self.size+=len(raw)
    out.append(raw);n-=len(raw)
   else:
    row=self.chunks[self.index]
    assert self.local_size==row["bytes"]and self.local_hash.hexdigest()==row["sha256"]
    assert identity(os.fstat(self.stream.fileno()))==row["identity"]
    self.stream.close();self.stream=None;self.index+=1
  return b"".join(out)
 def verify(self,size,digest):
  while self.read(1<<20):pass
  assert self.stream is None and self.index==len(self.chunks)
  assert self.size==size and self.whole.hexdigest()==digest
started=time.monotonic();result={}
try:
 head=git("rev-parse","HEAD").decode().strip()
 assert head=="aab982cb9bc26941248974d679d49647236232d2"
 assert not git("diff","--name-only")and not git("diff","--cached","--name-only")
 assert not P.exists();P.mkdir(mode=0o700,parents=True)
 paused_paths=[B/"run-redb-get-native-desktop-v3.py",S/"scripts/durable_audit_redb_get_source.py.txt",S/"native/durable_audit_redb_get.hepta"]
 paused={str(p):pin_file(p)for p in paused_paths}
 archive=A/"complete-originals.tar.gz";archive_pin=pin_file(archive)
 assert archive_pin["bytes"]==1022410656 and archive_pin["sha256"]=="83ddc0691baf833439caf7d98cfa2d84f4b99323fa44174748dcab3c1395405b"
 archive_terminal_raw,archive_terminal_pin=capture(A/"terminal.json");archive_terminal=json.loads(archive_terminal_raw)
 assert archive_terminal_pin["sha256"]=="0533fbcd856b02f963653a409426281e556807de7f7c02cd06bd5d5bfc804d33"
 assert archive_terminal["state"]=="PASS_COMPLETE_PORTABLE_ORIGINALS"and archive_terminal["all_objects_full_readback"]is True
 assert archive_terminal["files"]==6026 and archive_terminal["objects"]==4918 and archive_terminal["archive"]==archive_pin
 native_raw,native_pin=capture(N/"terminal.json");native=json.loads(native_raw)
 assert native_pin["sha256"]=="f417838187aa2c47777ffb0bf50d61948347d7f20bdb8bf0977704977fee13b0"
 assert native["state"]=="PASS"and native["native_hia_qualified"]is True
 assert(native["cases"],native["observations"],native["controls"],native["native"]["calls"])==(443,457,96,19707)
 assert native["source_commit"]=="b616ac816bc35c74017badff0a20bed48dbc369b"and native["source_files"]==5504
 assert native["complete_readback"]["full_capture_sha256"]=="7085e1e0175ec98063e6dc52c3962b6aaa1b8257719d5c964b723b0d52e357cd"
 assert native["complete_readback"]["complete_original_log_sha256"]=="2c1a2d8498032e1053e3be1dc3e326fb697be9ed0417ebeb51d46db400b16516"
 assert native["complete_nativebuild_qualified"]is False and native["public_worker_qualified"]is False and native["whole_runtime_qualified"]is False
 O=B/"qualification/rea-failure-factory-original-run-v1/reference"
 original_raw,original_pin=capture(O/"qualification/terminal.json");original=json.loads(original_raw)
 assert original_pin["sha256"]=="929e2c80a4b3a9cfb6a033de50560939c68b3a7ab2d837c44c8574319d74de45"
 assert original["state"]=="PASS"and original["factory_inputs"]==443 and original["compatibility_inputs"]==1440
 assert original["registry_packages"]==360 and original["compatibility_stdout_exact"]and original["adopted"]==[]
 F=B/"qualification/rea-failure-factory-fullgraph-originals-v1"
 full_raw,full_pin=capture(F/"terminal.json");full=json.loads(full_raw)
 assert full_pin["sha256"]=="c08c98f35c5342794c7f70dcaca4258309807e8673251b09f854554957c394e4"
 assert full["state"]=="PASS_COMPLETE_INDEPENDENT_FULLGRAPH_READBACK"and full["all_objects"]==22023
 assert full["remote"]["files"]==25510 and full["remote"]["entries"]==30724 and full["remote"]["all_objects_readback"]
 assert full["local_archive"]["sha256"]==archive_terminal["complete_original_fullgraph"]["archive"]["sha256"]
 manifest_raw,manifest_pin=capture(A/"complete-manifest.json");manifest=json.loads(manifest_raw)
 assert manifest_pin["sha256"]=="6511712b8525a660c45f323745ab88f9a7ecef0fa20e1ad58301a4aff0a344be"and manifest_pin["bytes"]==3777272
 rows=manifest["files"];assert len(rows)==6026
 objects={}
 for row in rows:
  rel=Path(row["path"]);assert not rel.is_absolute()and ".."not in rel.parts
  prior=objects.setdefault(row["sha256"],row["bytes"]);assert prior==row["bytes"]
 assert len(objects)==4918
 for digest in archive_terminal["required_complete_objects"].values():assert digest in objects
 chunks=[];offset=0
 with archive.open("rb")as stream:
  assert identity(os.fstat(stream.fileno()))==archive_pin["identity"]
  for index,block in enumerate(iter(lambda:stream.read(4194304),b"")):
   name="originals/cas/part-%04d.bin"%index;write(P/name,block)
   pin=pin_file(P/name);chunks.append({"path":name,"offset":offset,**pin});offset+=len(block)
  assert identity(os.fstat(stream.fileno()))==archive_pin["identity"]
 assert offset==archive_pin["bytes"]and len(chunks)==244
 save(P/"originals/cas/chunks.json",{"schema":"hepta.complete-original-archive-chunks.v1","compression":"gzip",
  "archive_bytes":archive_pin["bytes"],"archive_sha256":archive_pin["sha256"],"chunks":chunks})
 write(P/"originals/complete-manifest.json",manifest_raw)
 stream=ChunkStream(chunks);seen=set()
 with tarfile.open(fileobj=stream,mode="r|gz")as tar:
  iterator=iter(tar);item=next(iterator)
  assert item.name=="complete-manifest.json"and item.isfile()and item.mode==0o400
  assert tar.extractfile(item).read()==manifest_raw
  for item in iterator:
   assert item.isfile()and item.mode==0o400 and item.name.startswith("objects/")
   digest=item.name[8:];assert digest in objects and digest not in seen and item.size==objects[digest]
   h=hashlib.sha256();amount=0
   with tar.extractfile(item)as f:
    for block in iter(lambda:f.read(1<<20),b""):h.update(block);amount+=len(block)
   assert amount==item.size and h.hexdigest()==digest
   seen.add(digest)
 assert seen==set(objects);stream.verify(archive_pin["bytes"],archive_pin["sha256"])
 print(json.dumps({"state":"ALL_244_SHARDS_AND_4918_OBJECTS_READBACK","archive_sha256":stream.whole.hexdigest()}),flush=True)
 copied=[]
 selected={
 "receipts/native-gate-final.json":N/"terminal.json",
 "receipts/native-observations.json":N/"complete-desktop/native/terminal.json",
 "receipts/mandatory-readback.json":N/"mandatory-readback/terminal.json",
 "receipts/late-desktop-custody.json":N/"late-desktop-custody.stdout",
 "receipts/build-1.json":N/"complete-desktop/build-1/module-manifest.json",
 "receipts/build-2.json":N/"complete-desktop/build-2/module-manifest.json",
 "receipts/build-1-observation.json":N/"complete-desktop/build-1/compiler-observation.json",
 "receipts/build-2-observation.json":N/"complete-desktop/build-2/compiler-observation.json",
 "receipts/original-rust.json":O/"qualification/terminal.json",
 "receipts/native-remote-terminal.json":N/"remote-terminal.json",
 "receipts/fullgraph-final.json":F/"terminal.json",
 "receipts/fullgraph-archive-driver.py":F/"driver.py",
 "receipts/archive-final.json":A/"terminal.json",
 "receipts/archive-driver.py":A/"driver.py"}
 for relative,path in selected.items():
  raw,pin=capture(path);write(P/relative,raw,pin["mode"]);copied.append({"path":relative,"source_path":str(path),**pin})
 save(P/"receipts/copied-inputs.json",{"files":copied,"all_complete_bytes":True})
 save(P/"originals/shard-readback.json",{"state":"PASS_INDEPENDENT_SHARD_AND_COMPLETE_OBJECT_READBACK",
  "chunks":244,"objects":len(seen),"files":len(rows),"archive_bytes":stream.size,"archive_sha256":stream.whole.hexdigest(),
  "manifest_sha256":sha(manifest_raw),"every_object_whole_sha256":True,
  "nested_fullgraph_archive_whole_bytes_verified":True,"nested_fullgraph_independent_readback_receipt":"receipts/fullgraph-final.json",
  "native_execution":False})
 summary={"schema":"hepta.runtime.rea-failure-factory-qualified-handoff.v1","source_commit":native["source_commit"],
  "source_parent_at_proof_commit":head,"source":{"bytes":194056,"sha256":"b2d69aa940587b189e8b4acef742aa30fe89c8714ac4143c40edfe0ea936b778"},
  "image":{"bytes":227909,"sha256":"d7531b4f93394830eea96dd6bfa127578a7edbff67360408bf782e9d51596e7a"},
  "original_reference":{"binary":original["binary_identity"],"source_files":5504,"registry_packages":360,"total_lock_packages":362,
   "rustc_version":"1.95.0","jobs":2,"features":"original default remote-fs","profile":"original release",
   "factory_cases":443,"compatibility_cases":1440,"factory_stdin_sha256":"9552857d4ac40e2f166e54aa15e3b3af0b0fc7babf0bf4fc3bd622e9c9a9143c",
   "factory_stdout_bytes":5694779,"factory_stdout_sha256":"941857be68d198ebc5f89ae99c839f9aef6c0368b4ed217099f3b69bfcd91599",
   "compatibility_stdout_bytes":11875117,"compatibility_stdout_sha256":"44e609e090883cac64ee1e7bd6d4a669d832d5137fa360cab98096630d07cd8c",
   "compile_seconds":525.620187146822,"original_factory_seconds":0.03266302193515003,
   "original_compatibility_seconds":0.11504047317430377,"reused_without_reexecution_by_native_gate":True},
  "cases":443,"observations":457,"controls":96,"native_calls":19707,"native_seconds":native["native"]["elapsed"],
  "actual_callee_counts_and_seconds":native["native"]["native_timing"],
  "mac_readback_seconds":native["complete_readback"]["elapsed"],
  "full_frame_capture_bytes":575844348,"full_frame_capture_sha256":"7085e1e0175ec98063e6dc52c3962b6aaa1b8257719d5c964b723b0d52e357cd",
  "complete_original_log_bytes":30935207348,"complete_original_log_sha256":"2c1a2d8498032e1053e3be1dc3e326fb697be9ed0417ebeb51d46db400b16516",
  "full_preimage_logical_bytes":35705651627,"all_five_role_hashes":native["complete_readback"]["roles"],
  "complete_archive":{"files":6026,"directories":540,"objects":4918,"logical_bytes":2755878498,
   "archive_bytes":1022410656,"archive_sha256":archive_pin["sha256"],"manifest_sha256":sha(manifest_raw),"chunks":"originals/cas/chunks.json"},
  "complete_original_fullgraph":archive_terminal["complete_original_fullgraph"],
  "actual_dependency_image_extents":archive_terminal["actual_dependency_image_extents"],
  "native_hia_qualified":True,"qualification_scope":"independent pure original Failure factories only",
  "qualified_wire_composition_observed":True,"public_worker_qualified":False,"whole_runtime_qualified":False,"complete_nativebuild_qualified":False,
  "all_preparation_failures_retained":True,"historical_false_and_pending_flags_unmodified":True,
  "original_limits":{"fullgraph_build_seconds":1800,"each_b3_seconds":20,"rust_seconds":120,"native_seconds":120,"mandatory_frame_readback_seconds":120},
  "source_and_prerequisites_first_last_equal":True,"adopted":[],"paused_btree_v3_included":False}
 save(P/"handoff.json",summary)
 write(P/"README.md",b"""# Pure Failure factories: complete native qualification

The original Failure::output, Failure::cancelled, their partial method and rea_elf_notes::parser_failure are implemented by the independently bound pure HIA factory. The actual native gate passed all 443 fixed requests, 14 alternate output/chunk/growth lanes and 96 protocol controls. The full 19,707 calls completed in 21.489036 seconds under the unchanged 120-second limit.

The factory produces the original Failure.0 JSON value. The test then uses the actual owned Value decoder/finish and the separately qualified Failure::wire formatter, with the real JavaScript-number and numeric children. The complete original expected results come from Rust; Python never supplies runtime constructor semantics or simulated expected results.

## Source, construction and original reference

The fixed product source is the exact source-only b616ac816bc35c74017badff0a20bed48dbc369b version, 194,056 bytes with SHA256 b2d69aa940587b189e8b4acef742aa30fe89c8714ac4143c40edfe0ea936b778. Two independent pinned B3 constructions completed in 0.566202 and 0.616373 seconds under the original 20-second limit each. Both complete images are 227,909 bytes with SHA256 d7531b4f93394830eea96dd6bfa127578a7edbff67360408bf782e9d51596e7a. Their complete 1 MiB output and workspace are identical and retained.

The actual original Runtime observer was built in an independent copy with Rust 1.95.0, the original Cargo.lock, all 362 packages including 360 registry packages, original default remote-fs features, original release profile and two build jobs. The 525.620187-second build preserved its original 1,800-second budget. All 5,504 source files were stable, with only the three explicit append-only observer additions relative to the borrowed source.

The real binary is 1,128,040 bytes with SHA256 966ea52ab6b17c5f0fbc1f73f355f813ff95da7c9c74858f8e30f0d6a0607c25. Its complete 443 factory requests passed in 0.032663 seconds. The same executable's 1,440 earlier wire requests reproduced the exact existing 11,875,117-byte stdout in 0.115040 seconds. Original compile artifacts, actual dependency features and full registry source relation are preserved.

## Observed semantics and private protocol

The fixed corpus covers output and cancellation, all original parser failure kinds, their original error messages and precedence, path and integer-limit fields, the original u128 minimum-byte predicate, and optional partial values. Absent partial and a real JSON null remain distinct. The resulting Failure values and their complete wire projections match the actual original outputs.

The alternate lanes and 96 controls cover original frame size and header fields, sequence, output extent, workspace growth, consumed payload offsets, UTF-8, arena ownership preconditions and partial lifecycle. Actual counts are 3,563 factory calls, 5,273 wire calls, 4,911 decoder calls, 4,160 finish calls, 375 JavaScript-number calls and 1,425 numeric calls. The private arena remains the completed, sorted, immutable Value actually held by the owner; this qualification does not assert arbitrary forged-tree admission.

HREFCQ01/HREFCR01 is the component ABI. For the Evidence flow's kind 2 terminal, the input reason already contains the complete original prefix; the factory consumes it unchanged with operation inspect_elf_notes. Kind 3 is a separate private protocol/resource failure and must not be presented as a semantic Failure::output reason.

## Mandatory complete frame readback

The full native capture is 575,844,348 bytes, SHA256 7085e1e0175ec98063e6dc52c3962b6aaa1b8257719d5c964b723b0d52e357cd, including its complete footer. It retains 35,705,651,627 logical preimage bytes. Mandatory reconstruction of all 19,707 frames on Mac completed in 15.308521 seconds under the unchanged 120-second budget.

Every before and after byte, complete original frame, per-frame hash and each of the five role-stream hashes is retained. The original five-part stream totals 30,935,207,348 bytes, SHA256 2c1a2d8498032e1053e3be1dc3e326fb697be9ed0417ebeb51d46db400b16516. The reader preserves the original helper through an explicit inverse relation and reuses only exact immutable bytes. The original helper, successor reader and exact invocation are all captured.

After that mandatory readback, the complete Desktop source and prerequisite tree was read again: 5,684 files, 484 directories, all 5,504 original source files and 225 prerequisites remained exact in bytes, modes and physical identity. There were no adopted processes.

## Complete portable originals

Concatenate the 244 originals/cas/part-*.bin files in the precise offset order in chunks.json. They form the complete 1,022,410,656-byte gzip archive, SHA256 83ddc0691baf833439caf7d98cfa2d84f4b99323fa44174748dcab3c1395405b. The outer manifest retains 6,026 files, 540 directories and 4,918 complete content objects. Every object and the full archive were independently read from the committed shards.

This includes all source preparation, failed preparation and source-commit attempts, both constructions, actual reference requests and outputs, the entire native Desktop export, all frame captures/readbacks, original tool receipts and complete driver sources.

The outer CAS also contains the complete original fullgraph archive: 819,909,847 bytes, SHA256 9f4b47887b0f6bb216e44de7c40624e5af154a4e840428c86a8ce1dee9990995. Its complete manifest, SHA256 8de6a7a7eedee147604f02b8018d5115468070f27fdddbe2d18419fa1cca2177, maps 30,724 entries: 25,510 files and 5,214 directories, comprising 22,023 content objects. This is the entire original source, Cargo registry/cache, full target and all qualification outputs, not a selected executable-only projection. All inner objects were independently verified on Desktop and Mac before the complete inner archive was included as an exact outer object.

The prior Failure::wire native-v2 proof and its original semantic/readback failures remain unchanged in repository history. All factory source-only flags, intermediate constructor flags and pending readback flags also remain unchanged in their original receipts. The final native-gate receipt promotes only this pure component after its complete mandatory checks passed.

## Qualification boundary

This proof qualifies the independent pure Failure factories and observes their composition with the previously qualified wire component. Public routing, whole Runtime and a complete NativeBuild remain false. It executes no filesystem, network or process business effects. Btree v3 remains paused and was not executed or included.
""")
 write(P/"commit-evidence.py",Path(__file__).read_bytes())
 abi=S/"native/rea_failure_factory_abi.md";abi_raw,abi_pin=capture(abi)
 assert abi_pin["sha256"]=="e60016959980d5f631cebb28afc827dfdb741e1e23465ae52dc31cafaaa83d27"
 old=b"Status: source author candidate only. Native, public, and whole-runtime qualification are false.\nThe independent completed Failure::wire formatter is a separate component; its proof does not qualify these constructors."
 new=b"Status: the independent pure factories are native-qualified by 443 original requests, 457 observations, 96 controls and the complete mandatory 19,707-frame readback. Public routing, whole Runtime and a complete NativeBuild remain false. Full evidence is in qualification/rea_failure_factory/native-v1.\nThe separately qualified Failure::wire formatter was actually exercised with the generated values; its historical proof and failures remain unchanged."
 assert abi_raw.count(old)==1;updated=abi_raw.replace(old,new)
 old=b"Original Rust expected outputs, full frame/sequence/growth/output/UTF-8/partial lifecycle controls, and native execution remain pending."
 new=b"The complete actual original Rust outputs, 457 native observations, 96 frame/sequence/growth/output/UTF-8/partial controls, two independent pinned B3 constructions, and mandatory complete readback have passed. Full original source, registry/cache, target and all failed preparations are retained in qualification/rea_failure_factory/native-v1. Historical source-only composition and intermediate receipts retain their original false or pending flags."
 assert updated.count(old)==1;abi.write_bytes(updated.replace(old,new))
 qa={"scripts/qualify_rea_failure_factory.py":"a0e1fb5db3e091dfb7d8dd23aaca520b1bdec3377264927541ff236d624622c5",
 "scripts/readback_rea_failure_factory_frames.py":"635270147f0187ca74077be2b4702b13012865187642febddbf472009dde0781"}
 for name,digest in qa.items():assert pin_file(S/name)["sha256"]==digest
 for row in copied:assert pin_file(Path(row["source_path"]))=={k:row[k]for k in("bytes","sha256","mode","identity")}
 assert pin_file(A/"terminal.json")==archive_terminal_pin and pin_file(N/"terminal.json")==native_pin
 assert pin_file(O/"qualification/terminal.json")==original_pin and pin_file(F/"terminal.json")==full_pin
 assert pin_file(A/"complete-manifest.json")==manifest_pin and pin_file(archive)==archive_pin
 for p in paused_paths:assert pin_file(p)==paused[str(p)]
 declared=sorted([*qa,"native/rea_failure_factory_abi.md",*[p.relative_to(S).as_posix()for p in P.rglob("*")if p.is_file()]])
 pins={name:pin_file(S/name)for name in declared}
 subprocess.run(["git","add","--",*qa,"native/rea_failure_factory_abi.md",str(P.relative_to(S))],cwd=S,check=True)
 assert sorted(os.fsdecode(x)for x in git("diff","--cached","--name-only","-z").split(b"\0")if x)==declared
 for name in declared:assert sha(git("show",":"+name))==pins[name]["sha256"]
 subprocess.run(["git","--no-pager","diff","--cached","--check","--",*qa,"native/rea_failure_factory_abi.md"],cwd=S,check=True)
 subprocess.run(["git","-c","core.pager=cat","commit","-m","Qualify pure Failure factories with complete original fullgraph evidence"],cwd=S,check=True)
 commit=git("rev-parse","HEAD").decode().strip();tree=git("rev-parse","HEAD^{tree}").decode().strip()
 assert git("rev-parse","HEAD^").decode().strip()==head
 assert not git("diff","--name-only")and not git("diff","--cached","--name-only")
 for name in declared:
  assert sha(git("show",commit+":"+name))==pins[name]["sha256"]
  assert pin_file(S/name)==pins[name]
  item=git("ls-tree",commit,"--",name).decode().split()[0]
  assert item==("100755"if pins[name]["mode"]&0o111 else"100644")
 for p in paused_paths:assert pin_file(p)==paused[str(p)]
 result={"state":"PASS_NATIVE_EVIDENCE_COMMITTED","head":commit,"tree":tree,"parent":head,"paths":len(declared),
 "source_commit":summary["source_commit"],"image":summary["image"],"cases":443,"observations":457,"controls":96,"native_calls":19707,
 "archive_bytes":archive_pin["bytes"],"archive_sha256":archive_pin["sha256"],"chunks":244,"objects":4918,
 "original_fullgraph_files":25510,"original_fullgraph_objects":22023,
 "native_hia_qualified":True,"qualification_scope":"independent pure Failure factories only",
 "public_worker_qualified":False,"whole_runtime_qualified":False,"complete_nativebuild_qualified":False,
 "native_execution_this_command":False,"paused_files_unchanged":True,"seconds":time.monotonic()-started}
except BaseException:
 result={"state":"FAIL","traceback":traceback.format_exc(),"seconds":time.monotonic()-started};raise
finally:
 (Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
