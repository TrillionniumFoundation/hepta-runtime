# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete portable originals for the closed pure Failure factory component."""
from pathlib import Path
import gzip,hashlib,io,json,os,signal,stat,subprocess,tarfile,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5");S=B/"source"
Q=B/"qualification/rea-failure-factory-complete-originals-v1"
PREFIX="rea-failure-factory-"
EXPECTED_ROOTS={
"rea-failure-factory-original-preparation-v1","rea-failure-factory-native-preparation-v2",
"rea-failure-factory-native-run-v1","rea-failure-factory-source-commit-v1",
"rea-failure-factory-native-qa-preparation-v2","rea-failure-factory-original-run-v1",
"rea-failure-factory-source-preparation-v1","rea-failure-factory-original-preparation-v2",
"rea-failure-factory-native-launcher-preparation-v1","rea-failure-factory-source-commit-v3",
"rea-failure-factory-source-commit-v2","rea-failure-factory-native-qa-preparation-v1",
"rea-failure-factory-fullgraph-originals-v1"}
os.umask(0o077);assert not os.path.lexists(Q)
actual_names={p.name for p in(B/"qualification").iterdir()if p.is_dir()and p.name.startswith(PREFIX)}
assert actual_names==EXPECTED_ROOTS,{"actual":sorted(actual_names),"expected":sorted(EXPECTED_ROOTS)}
roots=[("mac/"+name,B/"qualification"/name)for name in sorted(EXPECTED_ROOTS)]
roots.extend([("source/authoring",S/"authoring/rea_failure_factory_v1"),("source/source-v1",S/"qualification/rea_failure_factory/source-v1")])
top_files=sorted(p for p in B.iterdir()if p.is_file()and "failure-factory"in p.name and not p.name.startswith("."))
source_files=[S/n for n in[
"native/rea_failure_factory.hepta","native/rea_failure_factory_abi.md","native/rea_failure_factory_composition.json",
"scripts/author_rea_failure_factory.py","scripts/rea_failure_factory_cases.py","scripts/rea_failure_factory_literals.json",
"scripts/rea_failure_factory_source.py.txt","scripts/qualify_rea_failure_factory.py","scripts/readback_rea_failure_factory_frames.py"]]
extra_files=[("mac/pty/"+name,Path("/Users/qianqi/.local/state/hepta-runtime-mac-worker/terminals")/session/"output.log")for name,session in(
("original-fullgraph.log","dpty-087c400de5cfd422ed649e7eef9e1cd195fe99354fde5c40bb5f8615f3cfe24a"),
("native-component.log","dpty-fd345b70537cc5052474cb4800f4c904013a43d0f50198ae24577d84cf27bf7f"),
("fullgraph-cas.log","dpty-edb3e4bb1d7cd031294439a57ed4f422c9e02daed55b782ce6829affd89c1544"))]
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
 for tag,path in extra_files:files.append((tag,path))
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
 N=B/"qualification/rea-failure-factory-native-run-v1"
 native_raw=(N/"terminal.json").read_bytes()
 assert len(native_raw)==7042 and sha(native_raw)=="f417838187aa2c47777ffb0bf50d61948347d7f20bdb8bf0977704977fee13b0"
 new=json.loads(native_raw)
 assert new["state"]=="PASS"and new["native_hia_qualified"]is True
 assert(new["cases"],new["observations"],new["controls"],new["native"]["calls"])==(443,457,96,19707)
 assert new["source_files"]==5504 and new["source_unchanged"]and new["original_execution_reused_without_replay"]
 assert new["complete_nativebuild_qualified"]is False and new["public_worker_qualified"]is False and new["whole_runtime_qualified"]is False
 assert new["source_commit"]=="b616ac816bc35c74017badff0a20bed48dbc369b"
 fullroot=B/"qualification/rea-failure-factory-fullgraph-originals-v1"
 fullraw=(fullroot/"terminal.json").read_bytes();full=json.loads(fullraw)
 assert full["state"]=="PASS_COMPLETE_INDEPENDENT_FULLGRAPH_READBACK"and full["native_execution"]is False
 assert full["remote"]["all_objects_readback"]and full["all_objects"]==full["remote"]["objects"]
 assert pin_file(fullroot/"complete-originals.tar.gz")==full["local_archive"]
 original_raw=(B/"qualification/rea-failure-factory-original-run-v1/reference/qualification/terminal.json").read_bytes()
 assert sha(original_raw)=="929e2c80a4b3a9cfb6a033de50560939c68b3a7ab2d837c44c8574319d74de45"
 original=json.loads(original_raw)
 assert original["state"]=="PASS"and original["factory_inputs"]==443 and original["compatibility_inputs"]==1440
 assert original["compatibility_stdout_exact"]and original["registry_packages"]==360 and original["adopted"]==[]
 readback=new["complete_readback"]
 assert readback["state"]=="PASS_COMPLETE_READBACK"and readback["frames"]==19707
 assert readback["all_original_and_role_stream_hashes_retained"]and len(readback["roles"])==5
 assert readback["complete_original_log_sha256"]=="2c1a2d8498032e1053e3be1dc3e326fb697be9ed0417ebeb51d46db400b16516"
 paused_paths=[B/"run-redb-get-native-desktop-v3.py",S/"scripts/durable_audit_redb_get_source.py.txt",S/"native/durable_audit_redb_get.hepta"]
 paused={str(p):pin_file(p)for p in paused_paths}
 files,dirs=enumerate_roots();rows=[];objects={}
 for index,(name,path)in enumerate(files):
  pin=pin_file(path);rows.append({"path":name,"source_path":str(path),**pin})
  prior=objects.setdefault(pin["sha256"],(path,pin));assert prior[1]["bytes"]==pin["bytes"]
  if(index+1)%2000==0:print(json.dumps({"state":"CAPTURING","files":index+1,"objects":len(objects)}),flush=True)
 required={
 "factory_source":"b2d69aa940587b189e8b4acef742aa30fe89c8714ac4143c40edfe0ea936b778",
 "factory_image":"d7531b4f93394830eea96dd6bfa127578a7edbff67360408bf782e9d51596e7a",
 "actual_original_binary":"966ea52ab6b17c5f0fbc1f73f355f813ff95da7c9c74858f8e30f0d6a0607c25",
 "actual_original_443_stdout":"941857be68d198ebc5f89ae99c839f9aef6c0368b4ed217099f3b69bfcd91599",
 "actual_original_443_stdin":"9552857d4ac40e2f166e54aa15e3b3af0b0fc7babf0bf4fc3bd622e9c9a9143c",
 "actual_original_1440_stdout":"44e609e090883cac64ee1e7bd6d4a669d832d5137fa360cab98096630d07cd8c",
 "full_frame_capture":"7085e1e0175ec98063e6dc52c3962b6aaa1b8257719d5c964b723b0d52e357cd",
 "original_reader":"df7690907406dd68c79416adbe4da708c9fadb968963ef1a935b1295e683040b",
 "actual_reader":"635270147f0187ca74077be2b4702b13012865187642febddbf472009dde0781",
 "final_native_gate":"f417838187aa2c47777ffb0bf50d61948347d7f20bdb8bf0977704977fee13b0",
 "complete_fullgraph_archive":full["local_archive"]["sha256"],
 "complete_fullgraph_manifest":full["remote"]["manifest_sha256"]}
 for role,digest in required.items():assert digest in objects,role
 # Bind the complete compiler outputs and the actual returned image extents.
 derived={}
 for name,image_sha in[("number","6d86d4d2184b415ae7284dcebab9261ded1886a1e7fe71b9f11aeb426184edbd"),
 ("js-number","1fc6d2108f1a25007ef5ad2eef0d05ab83ed93b8e864cb2f401d2f04012c7142")]:
  folder=N/"complete-desktop/dependencies"/name
  receipt_raw=(folder/"compiler-observation.json").read_bytes();receipt=json.loads(receipt_raw)
  output=(folder/"compiler-output.full.bin").read_bytes()
  assert len(output)==1048576 and sha(output)==receipt["output_sha256"]
  assert 0<receipt["return"]<len(output)and sha(output[:receipt["return"]])==image_sha
  assert sha(output)in objects and sha(receipt_raw)in objects
  derived[name]={"whole_output_bytes":len(output),"whole_output_sha256":sha(output),"original_observation_sha256":sha(receipt_raw),
   "offset":0,"bytes":receipt["return"],"image_sha256":image_sha,"actual_loader_verifies_same_extent":True}
 manifest={"schema":"hepta.complete-original-cas.v1","files":rows,"directories":dirs,
 "roots":[{"logical":tag,"physical":str(root)}for tag,root in roots],
 "required_complete_objects":required,"actual_dependency_image_extents":derived,
 "complete_original_fullgraph":{"archive":full["local_archive"],"manifest_sha256":full["remote"]["manifest_sha256"],
  "files":full["remote"]["files"],"objects":full["all_objects"],"entries":full["remote"]["entries"],
  "all_source_cache_target_bytes_retained":True,"inner_archive_all_objects_independently_verified":True},
 "scope":"Entire factory source preparation, original full Runtime source/registry/target, actual original requests/results, two native constructions, all observations/preimages/streams, mandatory readback, all failed preparations and complete drivers.",
 "source_commit":"b616ac816bc35c74017badff0a20bed48dbc369b","cases":443,"observations":457,"controls":96,
 "native_calls":19707,"reference_source_files":5504,"native_hia_qualified":True,
 "qualification_scope":"independent pure Failure factories only","complete_nativebuild_qualified":False,
 "public_worker_qualified":False,"whole_runtime_qualified":False,"paused_btree_v3_included":False}
 payload=(json.dumps(manifest,sort_keys=True,separators=(",",":"))+"\n").encode();(Q/"complete-manifest.json").write_bytes(payload)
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
      assert identity(os.fstat(incoming.fileno()))==pin["identity"];reader=HashReader(incoming);tar.addfile(item,reader)
      assert reader.count==pin["bytes"]and reader.digest.hexdigest()==digest
      assert identity(os.fstat(incoming.fileno()))==pin["identity"]
     assert identity(path.lstat())==pin["identity"]
 archive_pin=pin_file(archive)
 print(json.dumps({"state":"ARCHIVE_COMPLETE","archive_bytes":archive_pin["bytes"],"archive_sha256":archive_pin["sha256"]}),flush=True)
 seen=set()
 with tarfile.open(archive,mode="r|gz")as tar:
  it=iter(tar);first=next(it);assert first.isfile()and first.name=="complete-manifest.json"and first.mode==0o400
  assert tar.extractfile(first).read()==payload
  for item in it:
   assert item.isfile()and item.mode==0o400 and item.name.startswith("objects/")
   digest=item.name[8:];assert digest in objects and digest not in seen and item.size==objects[digest][1]["bytes"]
   with tar.extractfile(item)as stream:
    reader=HashReader(stream)
    while reader.read(1<<20):pass
   assert reader.count==item.size and reader.digest.hexdigest()==digest;seen.add(digest)
 assert seen==set(objects)
 for row in rows:assert pin_file(Path(row["source_path"]))=={k:row[k]for k in("bytes","sha256","mode","identity")},row["path"]
 files_after,dirs_after=enumerate_roots()
 assert [(n,str(p))for n,p in files_after]==[(n,str(p))for n,p in files]and dirs_after==dirs
 assert {p.name for p in(B/"qualification").iterdir()if p.is_dir()and p.name.startswith(PREFIX)}==EXPECTED_ROOTS|{Q.name}
 assert sorted(p for p in B.iterdir()if p.is_file()and"failure-factory"in p.name and not p.name.startswith("."))==top_files
 for p in paused_paths:assert pin_file(p)==paused[str(p)]
 assert pin_file(archive)==archive_pin
 result={"state":"PASS_COMPLETE_PORTABLE_ORIGINALS","files":len(rows),"directories":len(dirs),"objects":len(objects),
 "logical_bytes":sum(r["bytes"]for r in rows),"unique_bytes":sum(p["bytes"]for _,p in objects.values()),
 "archive":archive_pin,"manifest_bytes":len(payload),"manifest_sha256":sha(payload),
 "required_complete_objects":required,"actual_dependency_image_extents":derived,
 "complete_original_fullgraph":manifest["complete_original_fullgraph"],
 "all_objects_full_readback":True,"all_source_bytes_modes_identity_first_last_equal":True,"all_source_path_sets_closed":True,
 "all_preparation_failures_retained":True,"new_native_qualified_from_existing_complete_gate":True,
 "native_execution_this_command":False,"same_original_120_second_readback_already_passed":True,
 "original_native_limits_unchanged":True,"public_worker_qualified":False,"whole_runtime_qualified":False,
 "paused_btree_v3_included":False,"data_only_budget_seconds":1200,"seconds":time.monotonic()-started}
except BaseException:
 result={"state":"FAIL","traceback":traceback.format_exc(),"seconds":time.monotonic()-started,
 "native_execution_this_command":False,"paused_btree_v3_included":False};raise
finally:
 signal.alarm(0);save(Q/"terminal.json",result);print(json.dumps(result),flush=True)
