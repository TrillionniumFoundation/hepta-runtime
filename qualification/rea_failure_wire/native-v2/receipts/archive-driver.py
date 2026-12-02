# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Full data-only portable CAS of the closed Failure::wire source, failures and native qualification."""
from pathlib import Path
import gzip,hashlib,io,json,os,signal,stat,subprocess,tarfile,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5");S=B/"source"
Q=B/"qualification/rea-failure-wire-complete-originals-v2"
PREFIX="rea-failure-wire-"
EXPECTED_ROOTS={
"rea-failure-wire-fixture-preparation-v1","rea-failure-wire-frame-reader-equivalence-v1","rea-failure-wire-frame-reader-equivalence-v2",
"rea-failure-wire-native-preparation-v1","rea-failure-wire-native-preparation-v2","rea-failure-wire-native-preparation-v3","rea-failure-wire-native-preparation-v4",
"rea-failure-wire-native-run-v1","rea-failure-wire-native-run-v2",
"rea-failure-wire-old-capture-mac-readback-v1","rea-failure-wire-old-capture-readback-v2","rea-failure-wire-old-capture-readback-v3",
"rea-failure-wire-result-type-commit-v1","rea-failure-wire-result-type-commit-v2","rea-failure-wire-result-type-fix-v1",
"rea-failure-wire-source-commit-v1","rea-failure-wire-source-preparation-v1","rea-failure-wire-v1-complete-originals-v1",
"rea-failure-wire-complete-originals-v1"}
os.umask(0o077)
assert not Q.exists()
actual_names={p.name for p in (B/"qualification").iterdir()if p.is_dir()and p.name.startswith(PREFIX)}
assert actual_names==EXPECTED_ROOTS,{"actual":sorted(actual_names),"expected":sorted(EXPECTED_ROOTS)}
roots=[("mac/"+name,B/"qualification"/name)for name in sorted(EXPECTED_ROOTS)]
roots.extend([("source/authoring",S/"authoring/rea_failure_wire_v1"),
 ("source/source-v1",S/"qualification/rea_failure_wire/source-v1"),
 ("source/source-v2",S/"qualification/rea_failure_wire/source-v2")])
top_files=sorted(p for p in B.iterdir()if p.is_file()and "failure-wire"in p.name and not p.name.startswith("."))
source_files=[S/name for name in[
"native/rea_failure_wire.hepta","native/rea_failure_wire_abi.md","native/rea_failure_wire_composition.json",
"scripts/author_rea_failure_wire.py","scripts/rea_failure_wire_cases.py","scripts/rea_failure_wire_literals.json",
"scripts/rea_failure_wire_source.py.txt","scripts/qualify_rea_failure_wire.py","scripts/readback_rea_failure_wire_frames.py"]]
Q.mkdir(mode=0o700);(Q/"driver.py").write_bytes(Path(__file__).read_bytes())
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def pin_file(path):
 initial=path.lstat();assert stat.S_ISREG(initial.st_mode),str(path)
 digest=hashlib.sha256();size=0
 with path.open("rb")as stream:
  assert identity(os.fstat(stream.fileno()))==identity(initial)
  for raw in iter(lambda:stream.read(1<<20),b""):digest.update(raw);size+=len(raw)
  assert identity(os.fstat(stream.fileno()))==identity(initial)
 assert identity(path.lstat())==identity(initial)and size==initial.st_size
 return {"bytes":size,"sha256":digest.hexdigest(),"mode":stat.S_IMODE(initial.st_mode),"identity":identity(initial)}
def save(path,value):
 with path.open("x")as stream:json.dump(value,stream,sort_keys=True,indent=2);stream.write("\n")
def timeout(sig,frame):raise TimeoutError("Data-only full archive 1200 second bound")
def enumerate_roots():
 files=[];directories={}
 for tag,root in roots:
  st=root.lstat();assert stat.S_ISDIR(st.st_mode)
  directories[tag]={"source_path":str(root),"mode":stat.S_IMODE(st.st_mode),"identity":identity(st)}
  for path in sorted(root.rglob("*")):
   st=path.lstat();name=tag+"/"+path.relative_to(root).as_posix()
   if stat.S_ISDIR(st.st_mode):directories[name]={"source_path":str(path),"mode":stat.S_IMODE(st.st_mode),"identity":identity(st)}
   else:
    assert stat.S_ISREG(st.st_mode),str(path)
    files.append((name,path))
 for path in top_files:files.append(("mac/top-level-drivers/"+path.name,path))
 for path in source_files:files.append(("source/current/"+path.relative_to(S).as_posix(),path))
 assert len({name for name,path in files})==len(files)
 return files,directories
class HashReader:
 def __init__(self,stream):self.stream=stream;self.digest=hashlib.sha256();self.count=0
 def read(self,size=-1):
  data=self.stream.read(size);self.digest.update(data);self.count+=len(data);return data
started=time.monotonic();result={}
signal.signal(signal.SIGALRM,timeout);signal.alarm(1200)
try:
 new_root=B/"qualification/rea-failure-wire-native-run-v2"
 new=json.loads((new_root/"terminal.json").read_bytes())
 assert new["state"]=="PASS"and new["native_hia_qualified"]is True
 assert new["cases"]==1440 and new["observations"]==1456 and new["controls"]==67 and new["native"]["calls"]==27330
 assert new["source_files"]==5503 and new["source_unchanged"]is True and new["original_execution_reused_without_replay"]is True
 assert new["complete_nativebuild_qualified"]is False and new["public_worker_qualified"]is False and new["whole_runtime_qualified"]is False
 assert new["source_commit"]=="79ba11713c9080d6a1000c26b00a0efa20ac7ccd"
 old=json.loads((B/"qualification/rea-failure-wire-old-capture-mac-readback-v1/terminal.json").read_bytes())
 assert old["state"]=="PASS_DATA_ONLY_MAC_COMPLETE_READBACK"and old["old_native_failure_preserved"]is True
 assert old["old_linux_failures_retained"]==3 and len(old["all_three_old_partial_streams_exact_prefix"])==3
 fullold=json.loads((B/"qualification/rea-failure-wire-v1-complete-originals-v1/terminal.json").read_bytes())
 assert fullold["state"]=="PASS_ALL_V1_ORIGINALS_READBACK"and fullold["files"]==5652 and fullold["directories"]==482
 for record in[new["complete_readback"],old["readback"]]:
  assert record["state"]=="PASS_COMPLETE_READBACK"and record["frames"]==27330
  assert record["all_original_and_role_stream_hashes_retained"]is True and len(record["roles"])==5
  assert record["all_after_bytes_reconstructed"]and record["all_before_preimages_hashed_after_execution"]
 paused_paths=[B/"run-redb-get-native-desktop-v3.py",S/"scripts/durable_audit_redb_get_source.py.txt",S/"native/durable_audit_redb_get.hepta"]
 paused={str(p):pin_file(p)for p in paused_paths}
 files,dirs=enumerate_roots();rows=[];objects={}
 for index,(name,path)in enumerate(files):
  pin=pin_file(path);row={"path":name,"source_path":str(path),**pin};rows.append(row)
  prior=objects.setdefault(pin["sha256"],(path,pin));assert prior[1]["bytes"]==pin["bytes"]
  if(index+1)%2000==0:print(json.dumps({"state":"CAPTURING","files":index+1,"objects":len(objects)}),flush=True)
 required={
 "new_native_source":"da7e5461dc1888b7f0273c19c8c6bfd0eca6a2c9ee1d52fee641de43c2003c7d",
 "new_native_image":"d7a20679456935b3a19724fb1f5c0f89169b6766513b3fcfd6f40b00cdef61e2",
 "old_native_source":"2ff44cb62a21e32aa4026063a0494b3d8b7994fe4e37815d28b889899431a704",
 "old_native_failure_terminal":"f2239108101915bb968228e898e0349e6909ce0349d09d821954ba0ac3422944",
 "original_rust_executable":"6c5de9e4050d3622668180a3ed3bd4da2225544b737ec64790ab37e171b5d71e",
 "original_1440_output":"44e609e090883cac64ee1e7bd6d4a669d832d5137fa360cab98096630d07cd8c",
 "original_1440_input":"0c067f37f4df8a42ebc3e8dbf3038d0667abf88dea0d1348abb953d3fa1b3061",
 "old_full_capture":"92c515b99a8bfb1f764332fda83ca4052a337d146382b67e20527201af7432ac",
 "new_full_capture":"9b501055a078d18b7e82b8f281f2e2622998531af2c9442310d98dc458cc1cc8",
 "original_reader":"df7690907406dd68c79416adbe4da708c9fadb968963ef1a935b1295e683040b",
 "actual_reader":"5f67378f7e526caaca150adc67836d42ca361b5643408d43309ce4e86dbb54aa"}
 for role,digest in required.items():assert digest in objects,role
 derived_images={}
 for name,image_sha in [("number","6d86d4d2184b415ae7284dcebab9261ded1886a1e7fe71b9f11aeb426184edbd"),
 ("js-number","1fc6d2108f1a25007ef5ad2eef0d05ab83ed93b8e864cb2f401d2f04012c7142")]:
  folder=new_root/"complete-desktop/dependencies"/name
  receipt_bytes=(folder/"compiler-observation.json").read_bytes();receipt=json.loads(receipt_bytes)
  full=(folder/"compiler-output.full.bin").read_bytes()
  assert len(full)==1048576 and sha(full)==receipt["output_sha256"]
  assert 0<receipt["return"]<len(full)and sha(full[:receipt["return"]])==image_sha
  assert sha(full)in objects and sha(receipt_bytes)in objects
  derived_images[name]={"whole_output_bytes":len(full),"whole_output_sha256":sha(full),
   "original_observation_sha256":sha(receipt_bytes),"offset":0,"bytes":receipt["return"],"image_sha256":image_sha,
   "actual_loader_verifies_the_same_extent":True,"new_product_executed":False}
 prior_archive=json.loads((B/"qualification/rea-failure-wire-complete-originals-v1/terminal.json").read_bytes())
 assert prior_archive["state"]=="FAIL"and "native_numeric_child"in prior_archive["traceback"]
 manifest={"schema":"hepta.complete-original-cas.v1","files":rows,"directories":dirs,
 "roots":[{"logical":tag,"physical":str(root)}for tag,root in roots],
 "required_complete_objects":required,"actual_dependency_image_extents":derived_images,"scope":"Complete closed pure Failure::wire source preparation, original bad resultType run, all three Linux readback timeouts, complete Mac readback, fixed native run, both entire restored Desktop directories and all drivers. Original full Cargo build cache is a separate previously preserved construction domain.",
 "source_commit":"79ba11713c9080d6a1000c26b00a0efa20ac7ccd","cases":1440,"observations":1456,"controls":67,
 "native_calls_each_run":27330,"reference_source_files":5503,
 "old_native_failure_preserved":True,"linux_data_readback_failures_preserved":3,
 "native_hia_qualified":True,"qualification_scope":"independent pure Failure::wire only",
 "complete_nativebuild_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False,
 "factory_native_qualified":False,"paused_btree_v3_included":False}
 payload=(json.dumps(manifest,sort_keys=True,separators=(",",":"))+"\n").encode()
 (Q/"complete-manifest.json").write_bytes(payload)
 print(json.dumps({"state":"INPUTS_COMPLETE","files":len(rows),"directories":len(dirs),"objects":len(objects),
  "logical_bytes":sum(r["bytes"]for r in rows),"unique_bytes":sum(p["bytes"]for _,p in objects.values())}),flush=True)
 archive=Q/"complete-originals.tar.gz"
 with archive.open("xb")as outgoing:
  with gzip.GzipFile(filename="",mode="wb",fileobj=outgoing,compresslevel=1,mtime=0)as compressed:
   with tarfile.open(fileobj=compressed,mode="w|",format=tarfile.PAX_FORMAT)as tar:
    item=tarfile.TarInfo("complete-manifest.json");item.mode=0o400;item.size=len(payload);tar.addfile(item,io.BytesIO(payload))
    for digest,(path,pin)in sorted(objects.items()):
     assert identity(path.lstat())==pin["identity"]
     item=tarfile.TarInfo("objects/"+digest);item.mode=0o400;item.size=pin["bytes"]
     with path.open("rb")as incoming:
      assert identity(os.fstat(incoming.fileno()))==pin["identity"]
      reader=HashReader(incoming);tar.addfile(item,reader)
      assert reader.count==pin["bytes"]and reader.digest.hexdigest()==digest
      assert identity(os.fstat(incoming.fileno()))==pin["identity"]
     assert identity(path.lstat())==pin["identity"]
 archive_pin=pin_file(archive)
 print(json.dumps({"state":"ARCHIVE_COMPLETE","archive_bytes":archive_pin["bytes"],"archive_sha256":archive_pin["sha256"]}),flush=True)
 seen=set()
 with tarfile.open(archive,mode="r|gz")as tar:
  iterator=iter(tar);first=next(iterator)
  assert first.isfile()and first.name=="complete-manifest.json"and first.mode==0o400
  assert tar.extractfile(first).read()==payload
  for item in iterator:
   assert item.isfile()and item.mode==0o400 and item.name.startswith("objects/")
   digest=item.name[8:];assert digest in objects and digest not in seen
   assert item.size==objects[digest][1]["bytes"]
   with tar.extractfile(item)as stream:
    reader=HashReader(stream)
    while reader.read(1<<20):pass
   assert reader.count==item.size and reader.digest.hexdigest()==digest
   seen.add(digest)
 assert seen==set(objects)
 print(json.dumps({"state":"ALL_OBJECTS_COMPLETE_READBACK","objects":len(seen)}),flush=True)
 for row in rows:
  assert pin_file(Path(row["source_path"]))=={k:row[k]for k in("bytes","sha256","mode","identity")},row["path"]
 files_after,dirs_after=enumerate_roots()
 assert [(n,str(p))for n,p in files_after]==[(n,str(p))for n,p in files]
 assert dirs_after==dirs
 assert {p.name for p in (B/"qualification").iterdir()if p.is_dir()and p.name.startswith(PREFIX)}==EXPECTED_ROOTS|{Q.name}
 assert sorted(p for p in B.iterdir()if p.is_file()and "failure-wire"in p.name and not p.name.startswith("."))==top_files
 for p in paused_paths:assert pin_file(p)==paused[str(p)]
 assert pin_file(archive)==archive_pin
 result={"state":"PASS_COMPLETE_PORTABLE_ORIGINALS","files":len(rows),"directories":len(dirs),"objects":len(objects),
 "logical_bytes":sum(r["bytes"]for r in rows),"unique_bytes":sum(p["bytes"]for _,p in objects.values()),
 "archive":archive_pin,"manifest_bytes":len(payload),"manifest_sha256":sha(payload),
 "required_complete_objects":required,"actual_dependency_image_extents":derived_images,"all_objects_full_readback":True,
 "prior_archive_observer_failure_retained":True,"all_source_bytes_modes_identity_first_last_equal":True,
 "all_source_path_sets_closed":True,"old_native_failure_and_linux_failures_retained":True,
 "new_native_qualified_from_existing_complete_gate":True,"native_execution_this_command":False,
 "same_original_120_second_readbacks_already_passed":True,"original_native_limits_unchanged":True,
 "public_worker_qualified":False,"whole_runtime_qualified":False,"factory_native_qualified":False,"paused_btree_v3_included":False,
 "data_only_budget_seconds":1200,"seconds":time.monotonic()-started}
except BaseException:
 result={"state":"FAIL","traceback":traceback.format_exc(),"seconds":time.monotonic()-started,
 "native_execution_this_command":False,"paused_btree_v3_included":False};raise
finally:
 signal.alarm(0);save(Q/"terminal.json",result);print(json.dumps(result),flush=True)
