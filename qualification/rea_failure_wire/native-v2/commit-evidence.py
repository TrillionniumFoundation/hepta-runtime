# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Ordinary qualification checkpoint of completed pure Failure::wire and complete portable originals."""
from pathlib import Path
import hashlib,json,os,stat,subprocess,tarfile,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5");S=B/"source"
Q=B/"qualification/rea-failure-wire-native-evidence-commit-v1"
A=B/"qualification/rea-failure-wire-complete-originals-v2"
N=B/"qualification/rea-failure-wire-native-run-v2"
P=S/"qualification/rea_failure_wire/native-v2"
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
 assert head=="b616ac816bc35c74017badff0a20bed48dbc369b"
 assert not git("diff","--name-only")and not git("diff","--cached","--name-only")
 assert not P.exists();P.mkdir(mode=0o700,parents=True)
 paused_paths=[B/"run-redb-get-native-desktop-v3.py",S/"scripts/durable_audit_redb_get_source.py.txt",S/"native/durable_audit_redb_get.hepta"]
 paused={str(p):pin_file(p)for p in paused_paths}
 archive=A/"complete-originals.tar.gz";archive_pin=pin_file(archive)
 assert archive_pin["bytes"]==374503689 and archive_pin["sha256"]=="04161c03e6fb8840f48933ea38e3ad96d25897325c1c405dd7b702c46cc8061e"
 archive_terminal_raw,archive_terminal_pin=capture(A/"terminal.json");archive_terminal=json.loads(archive_terminal_raw)
 assert archive_terminal["state"]=="PASS_COMPLETE_PORTABLE_ORIGINALS"and archive_terminal["all_objects_full_readback"]is True
 assert archive_terminal["files"]==12275 and archive_terminal["objects"]==5023
 assert archive_terminal["archive"]==archive_pin
 native_raw,native_pin=capture(N/"terminal.json");native=json.loads(native_raw)
 assert native["state"]=="PASS"and native["native_hia_qualified"]is True
 assert native["cases"]==1440 and native["observations"]==1456 and native["controls"]==67 and native["native"]["calls"]==27330
 assert native["source_commit"]=="79ba11713c9080d6a1000c26b00a0efa20ac7ccd"and native["source_files"]==5503
 assert native["complete_readback"]["full_capture_sha256"]=="9b501055a078d18b7e82b8f281f2e2622998531af2c9442310d98dc458cc1cc8"
 assert native["complete_readback"]["complete_original_log_sha256"]=="85dcce499d56bedb2073d1101ab624c3cf2c250251e976b14ee55fc867a26b39"
 manifest_raw,manifest_pin=capture(A/"complete-manifest.json");manifest=json.loads(manifest_raw)
 assert manifest_pin["sha256"]=="159437f47b1040ede0ebf772479ca4f95b552dee8cd260311d76dfe7569ad63b"
 assert manifest_pin["bytes"]==7609649
 rows=manifest["files"];assert len(rows)==12275
 objects={}
 for row in rows:
  rel=Path(row["path"]);assert not rel.is_absolute()and ".."not in rel.parts
  prior=objects.setdefault(row["sha256"],row["bytes"]);assert prior==row["bytes"]
 assert len(objects)==5023
 chunks=[];offset=0
 with archive.open("rb")as stream:
  for index,block in enumerate(iter(lambda:stream.read(4194304),b"")):
   name="originals/cas/part-%04d.bin"%index;write(P/name,block)
   pin=pin_file(P/name);chunks.append({"path":name,"offset":offset,**pin});offset+=len(block)
 assert offset==archive_pin["bytes"]and len(chunks)==90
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
 print(json.dumps({"state":"ALL_90_SHARDS_AND_5023_OBJECTS_READBACK","archive_sha256":stream.whole.hexdigest()}),flush=True)
 copied=[]
 selected={
 "receipts/native-gate-final.json":N/"terminal.json",
 "receipts/native-observations.json":N/"complete-desktop/native/terminal.json",
 "receipts/mandatory-readback.json":N/"mandatory-readback/terminal.json",
 "receipts/late-desktop-custody.json":N/"late-desktop-custody.stdout",
 "receipts/build-1.json":N/"complete-desktop/build-1/module-manifest.json",
 "receipts/build-2.json":N/"complete-desktop/build-2/module-manifest.json",
 "receipts/original-rust.json":N/"complete-desktop/original-receipt.json",
 "receipts/old-native-failure.json":B/"qualification/rea-failure-wire-v1-complete-originals-v1/actual/native/terminal.json",
 "receipts/old-complete-readback.json":B/"qualification/rea-failure-wire-old-capture-mac-readback-v1/terminal.json",
 "receipts/old-complete-source-transfer.json":B/"qualification/rea-failure-wire-v1-complete-originals-v1/terminal.json",
 "receipts/archive-final.json":A/"terminal.json",
 "receipts/archive-driver.py":A/"driver.py"}
 for relative,path in selected.items():
  raw,pin=capture(path);write(P/relative,raw,pin["mode"]);copied.append({"path":relative,"source_path":str(path),**pin})
 save(P/"receipts/copied-inputs.json",{"files":copied,"all_complete_bytes":True})
 save(P/"originals/shard-readback.json",{"state":"PASS_INDEPENDENT_SHARD_AND_COMPLETE_OBJECT_READBACK",
 "chunks":90,"objects":len(seen),"files":len(rows),"archive_bytes":stream.size,"archive_sha256":stream.whole.hexdigest(),
 "manifest_sha256":sha(manifest_raw),"every_object_whole_sha256":True,"native_execution":False})
 summary={"schema":"hepta.runtime.rea-failure-wire-qualified-handoff.v2","source_commit":"79ba11713c9080d6a1000c26b00a0efa20ac7ccd",
 "source_parent_at_proof_commit":head,"source":{"bytes":139931,"sha256":"da7e5461dc1888b7f0273c19c8c6bfd0eca6a2c9ee1d52fee641de43c2003c7d"},
 "image":{"bytes":183871,"sha256":"d7a20679456935b3a19724fb1f5c0f89169b6766513b3fcfd6f40b00cdef61e2"},
 "original_reference":{"binary_bytes":1117568,"binary_sha256":"6c5de9e4050d3622668180a3ed3bd4da2225544b737ec64790ab37e171b5d71e",
 "source_files":5503,"cases":1440,"stdin_sha256":"0c067f37f4df8a42ebc3e8dbf3038d0667abf88dea0d1348abb953d3fa1b3061",
 "stdout_bytes":11875117,"stdout_sha256":"44e609e090883cac64ee1e7bd6d4a669d832d5137fa360cab98096630d07cd8c","reused_without_reexecution":True},
 "observations":1456,"controls":67,"native_calls":27330,"native_seconds":43.884805378038436,
 "mac_readback_seconds":18.655923458980396,
 "full_frame_capture_bytes":715656711,"full_frame_capture_sha256":"9b501055a078d18b7e82b8f281f2e2622998531af2c9442310d98dc458cc1cc8",
 "complete_original_log_bytes":26571542205,"complete_original_log_sha256":"85dcce499d56bedb2073d1101ab624c3cf2c250251e976b14ee55fc867a26b39",
 "full_preimage_logical_bytes":42358915560,"all_five_role_hashes_retained":True,
 "complete_archive":{"files":12275,"directories":1104,"objects":5023,"logical_bytes":6138730840,
 "archive_bytes":374503689,"archive_sha256":archive_pin["sha256"],"manifest_sha256":sha(manifest_raw),"chunks":"originals/cas/chunks.json"},
 "actual_dependency_image_extents":archive_terminal["actual_dependency_image_extents"],
 "native_hia_qualified":True,"qualification_scope":"independent pure original Failure::wire formatter only",
 "factory_native_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False,"complete_nativebuild_qualified":False,
 "old_native_failure_preserved":True,"linux_readback_failures_preserved":3,"old_readback_same_120_seconds_on_mac":True,
 "original_limits":{"each_b3_seconds":20,"rust_seconds":120,"native_seconds":120,"mandatory_frame_readback_seconds":120},
 "original_hia_number_dependency_bound":True,"source_and_prerequisites_first_last_equal":True,"adopted":[],
 "paused_btree_v3_included":False}
 save(P/"handoff.json",summary)
 write(P/"README.md",b"""# Original Failure::wire native qualification

The actual pure HIA formatter now matches the complete original Runtime observer for all 1,440 fixed requests and 16 alternate chunk, output-capacity and sort lanes. All 67 protocol controls passed. The native gate made 27,330 calls, including 2,826 real numeric-child calls, and completed in 43.884805 seconds under the unchanged 120-second limit. No Python semantic expected-result generator was used.

Two independent pinned B3 constructions completed in 0.567442 and 0.617203 seconds under the original 20-second limit each. Both complete images are 183,871 bytes with SHA256 d7a20679456935b3a19724fb1f5c0f89169b6766513b3fcfd6f40b00cdef61e2. The fixed product source is the exact source-only 79ba11713c9080d6a1000c26b00a0efa20ac7ccd version.

## Actual original reference and scope

The 1,440 exact expected outputs came from the real original full Runtime executable 6c5de9e4050d3622668180a3ed3bd4da2225544b737ec64790ab37e171b5d71e, built with the original full dependency graph. The existing actual Rust run was bound by its complete command, stdin, stdout, binary and source receipts without replay. All 5,503 original source files and every captured callee/compiler prerequisite remained byte-for-byte, mode and identity stable.

This qualifies only the independent pure Failure::wire formatter: all original ordered profiles, complete serde fallback, string failures, number continuations and the actual CallToolResult discriminator. Public routing, whole Runtime, a complete NativeBuild, and the new independent Failure factories are not qualified by this proof. Btree v3 remains paused and was not executed.

## Complete mandatory frame readback

The actual native capture retains 715,656,711 bytes, including the complete footer. Its SHA256 is 9b501055a078d18b7e82b8f281f2e2622998531af2c9442310d98dc458cc1cc8. The closed capture reconstructs all before and after bytes: 42,358,915,560 logical preimage bytes, and the original five-part frame stream is 26,571,542,205 bytes with SHA256 85dcce499d56bedb2073d1101ab624c3cf2c250251e976b14ee55fc867a26b39.

The mandatory Mac readback completed in 18.655923 seconds under the unchanged 120-second budget. Every frame's hashes, all five role-stream hashes, the complete original stream hash, source immutability and canaries were preserved. The bounded immutable-byte reuse reader was checked against the original reader on 51 full valid/corrupt streams and 150 frames, including footer, extent and patch failures. It does not change capture bytes or omit reconstruction/hash outputs.

After that readback, every restored source and prerequisite was checked again, and the complete Desktop source tree was independently rechecked. The 5,740 current Desktop files and 493 directories were transferred in full with historical source identities recorded separately from the new Mac inodes. There were no remaining or adopted child processes.

## Original failures remain failures

The first native run genuinely failed all 1,456 semantic observations because its CallToolResult lacked the original rmcp resultType=complete field. Its 67 protocol controls still passed; both outcomes are preserved exactly. The minimal later source change adds the actual discriminator from the locked rmcp model, without altering the original number or ordering algorithms.

All three original Linux mandatory readback attempts exceeded their unchanged 120-second limits. Their exact partial streams, drivers and actual exit receipts remain failures. A separately approved Mac data-only successor completed the original failed capture's full 27,330-frame readback under the same 120 seconds, and proved every retained partial stream is an exact prefix. This host successor does not relabel a Linux deadline failure or convert the old native semantic failure to success.

The first portable archive observer incorrectly required the numeric image prefix SHA to identify an independent file. The real construction retains its complete 1 MiB compiler output and actual returned extent. The successor explicitly binds that whole output object, original observation object, offset zero, exact returned length and image SHA. Both that data-only failure and the unchanged actual product records are included.

## Portable originals

Concatenate originals/cas/part-*.bin in the exact offset order in chunks.json. The 90 pieces form the complete 374,503,689-byte gzip archive, SHA256 04161c03e6fb8840f48933ea38e3ad96d25897325c1c405dd7b702c46cc8061e. Its whole manifest and all 5,023 complete content objects retain 12,275 logical files, 1,104 directories and 6,138,730,840 logical bytes.

This includes both full restored Desktop trees, original source and executable, both native constructions, all frames and outputs, all old failures, every preparation/author/driver, source and dependency manifests and the complete Mac readbacks. Every object was fully read after archive creation and again through the exact Git shards. The upstream full Cargo target/cache remains a separately preserved construction domain and is not silently claimed as included here.

Constructor manifests and intermediate receipts keep their original false or pending flags. The final native-gate-final receipt promotes only this pure formatter after all mandatory readback and custody checks passed.
""")
 write(P/"commit-evidence.py",Path(__file__).read_bytes())
 abi=S/"native/rea_failure_wire_abi.md";abi_raw,abi_pin=capture(abi)
 assert abi_pin["sha256"]=="6fbd75b7d40ad98c002b3bebfd068ec9551de494aa82854fbae3206767220b0d"
 old=b"Status: independent source candidate. Native behavior, public routing and whole Runtime qualification are false."
 new=b"Status: the independent pure formatter is native-qualified by the exact original 1,440 requests, 1,456 observations, 67 controls and mandatory complete 27,330-frame readback. Public routing, whole Runtime, a complete NativeBuild and the independent Failure factories remain false. Full evidence is in qualification/rea_failure_wire/native-v2."
 assert abi_raw.count(old)==1;updated=abi_raw.replace(old,new)
 old=b"The downstream original observer extension is shared with the runtime owner's next fullcrate build. No extra build or product window is created by this source candidate."
 new=b"The shared original fullcrate observer 6c5de9e4050d3622668180a3ed3bd4da2225544b737ec64790ab37e171b5d71e supplied the complete fixed original results. The later native-v2 proof preserves both original failed and successful construction/behavior/readback receipts; historical source-only flags are retained."
 assert updated.count(old)==1;abi.write_bytes(updated.replace(old,new))
 qa={"scripts/qualify_rea_failure_wire.py":"6d74c7fbec59bdc53a9ab6c174875deeb32886ea86152fd6efd9c111e1ed9233",
 "scripts/readback_rea_failure_wire_frames.py":"5f67378f7e526caaca150adc67836d42ca361b5643408d43309ce4e86dbb54aa"}
 for name,digest in qa.items():assert pin_file(S/name)["sha256"]==digest
 for row in copied:assert pin_file(Path(row["source_path"]))=={k:row[k]for k in("bytes","sha256","mode","identity")}
 assert pin_file(A/"terminal.json")==archive_terminal_pin and pin_file(N/"terminal.json")==native_pin
 assert pin_file(A/"complete-manifest.json")==manifest_pin and pin_file(archive)==archive_pin
 for p in paused_paths:assert pin_file(p)==paused[str(p)]
 declared=sorted([*qa,"native/rea_failure_wire_abi.md",*[p.relative_to(S).as_posix()for p in P.rglob("*")if p.is_file()]])
 pins={name:pin_file(S/name)for name in declared}
 subprocess.run(["git","add","--",*qa,"native/rea_failure_wire_abi.md",str(P.relative_to(S))],cwd=S,check=True)
 assert sorted(os.fsdecode(x)for x in git("diff","--cached","--name-only","-z").split(b"\0")if x)==declared
 for name in declared:assert sha(git("show",":"+name))==pins[name]["sha256"]
 subprocess.run(["git","--no-pager","diff","--cached","--check","--",*qa,"native/rea_failure_wire_abi.md"],cwd=S,check=True)
 subprocess.run(["git","-c","core.pager=cat","commit","-m","Qualify original Failure wire with complete native originals"],cwd=S,check=True)
 commit=git("rev-parse","HEAD").decode().strip();tree=git("rev-parse","HEAD^{tree}").decode().strip()
 assert git("rev-parse","HEAD^").decode().strip()==head
 assert not git("diff","--name-only")and not git("diff","--cached","--name-only")
 for name in declared:
  assert sha(git("show",commit+":"+name))==pins[name]["sha256"]
  assert pin_file(S/name)==pins[name]
 for p in paused_paths:assert pin_file(p)==paused[str(p)]
 result={"state":"PASS_NATIVE_EVIDENCE_COMMITTED","head":commit,"tree":tree,"parent":head,"paths":len(declared),
 "source_commit":summary["source_commit"],"image":summary["image"],"cases":1440,"observations":1456,"controls":67,"native_calls":27330,
 "archive_bytes":archive_pin["bytes"],"archive_sha256":archive_pin["sha256"],"chunks":90,"objects":5023,
 "native_hia_qualified":True,"qualification_scope":"pure Failure::wire only","factory_native_qualified":False,
 "public_worker_qualified":False,"whole_runtime_qualified":False,"complete_nativebuild_qualified":False,
 "native_execution_this_command":False,"paused_files_unchanged":True,"seconds":time.monotonic()-started}
except BaseException:
 result={"state":"FAIL","traceback":traceback.format_exc(),"seconds":time.monotonic()-started};raise
finally:
 (Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
