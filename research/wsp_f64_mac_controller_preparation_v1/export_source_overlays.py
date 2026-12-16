# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Byte-only export of 29 frozen source overlays and their original authority."""
import hashlib,json,os,resource,signal,stat,sys,time,zipfile
from pathlib import Path
ROOT=Path("/home/qq/wsp_f64_native_chain_source_transport_20261215_5177_v1")
OLD=Path("/home/qq/wsp_f64_native_chain_bridge_20261215_5177_v2")
WORKSPACE=OLD/"workspace"
PY={"bytes":7477160,"sha256":"52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"}
ROWS=[{"path":"examples/wsp_f64_chain.rs","bytes":2536,"sha256":"aa48fb31c4ce94cd31248e268bec437c8393bbfab83f51fa85dd840fdf788bb2"},{"path":"src/mcp/mod.rs","bytes":3634,"sha256":"b105e6d70b08749015ee3e2ca2dd163fab25368b975dae96ea78495773589fcc"},{"path":"src/mcp/server.rs","bytes":199856,"sha256":"a85ebbdde46537a8548b93c7948329f0b76ba89ae73bf6b41fffaf3713afb81c"},{"path":"src/mcp/weight_artifact.rs","bytes":20616,"sha256":"625c21fdfa70ebd8c316b217277fa6bb84ecfe5dc63210997cedd8448168b8e9"},{"path":"src/mcp/wsp_domain_owner/f64_native_chain/f64_artifact_tests.rs","bytes":2519,"sha256":"a5a691f531ec0cbc25568730d817dc66428effb6043beb790ce49e4558cf4c25"},{"path":"src/mcp/wsp_domain_owner/f64_native_chain/f64_artifact.rs","bytes":7400,"sha256":"a74451160ee17adb3eece85f74538113e8585d66410f361847b09d244876449a"},{"path":"src/mcp/wsp_domain_owner/f64_native_chain/journal_tests.rs","bytes":1503,"sha256":"ea7b1d00ec09e0a8833c39f1c29769b654b212e5fba66742f34253293f2266b4"},{"path":"src/mcp/wsp_domain_owner/f64_native_chain/journal.rs","bytes":5217,"sha256":"84a3bf6de573b9403d9720ffec48da2dd0d6fde8677c495fa128307b1ffb09f8"},{"path":"src/mcp/wsp_domain_owner/f64_native_chain/mod.rs","bytes":637,"sha256":"06f0d892874b6e42408501d7ff480b3872c95b2ed6e2a2960b7d81203d5eb26c"},{"path":"src/mcp/wsp_domain_owner/f64_native_chain/owner_tests.rs","bytes":3391,"sha256":"13b9ad9fd154c9723643bb1f90b66db251358bb8ad47eae330f27b6d4bcc481b"},{"path":"src/mcp/wsp_domain_owner/f64_native_chain/owner.rs","bytes":16845,"sha256":"b5049f22b65f304b7bff24c5ce733fbcfb868ca43dddb57282d281cc727bdd9b"},{"path":"src/mcp/wsp_domain_owner/f64_native_chain/packet_tests.rs","bytes":2381,"sha256":"ae5adf812b5290fe7959ac9ddbaa904ebe4a0a83e6a64a949c8384e0edf537d9"},{"path":"src/mcp/wsp_domain_owner/f64_native_chain/packet.rs","bytes":10622,"sha256":"8e4f2b467a43d5fd137c562a1f59daf5776a71a8a2515d92cb13089b478a2e25"},{"path":"src/mcp/wsp_domain_owner/f64_native_chain/rollback_tests.rs","bytes":2523,"sha256":"db7b7917d1d7dca37c1b135d976e0fe6978a69f006e3f1335f22724510514be7"},{"path":"src/mcp/wsp_domain_owner/f64_native_chain/rollback.rs","bytes":5073,"sha256":"c9cbaaf6c035fff0bd7da6857a49be6786b08d53420ff9e35e0e2875510ecf3c"},{"path":"src/mcp/wsp_domain_owner/mod.rs","bytes":1629,"sha256":"c922192d8db600aafffc95fe07c977c2f04e1bc6e74ff5206e28386cf7d3e344"},{"path":"src/mcp/wsp_domain_owner/native_domain_verify_tests.rs","bytes":15083,"sha256":"d91c89ae5d5142bb282ed21d252a9a4bde7d880c0702c40885b32dc7db133a45"},{"path":"src/mcp/wsp_domain_owner/native_domain_verify.rs","bytes":18674,"sha256":"31c86901110e772dab2c98cf1e9a2209554677e2f559d9e16a7419a97ddb62ad"},{"path":"src/mcp/wsp_domain_owner/native_receipt_adapter_tests.rs","bytes":3191,"sha256":"098ed198c394ddb1c52c5263c562cb7b17df9137de66b07deedcec62dac9e4d3"},{"path":"src/mcp/wsp_domain_owner/native_receipt_adapter.rs","bytes":6089,"sha256":"8071046ff1af3304378c228eb9507cbe6a96069246ea99578a462a56492723d0"},{"path":"src/mcp/wsp_domain_owner/owner_contract_tests.rs","bytes":7217,"sha256":"77ede19284112efc8c382d810ac8efdcc2422ba3564d5326a8ecc39af36ce08a"},{"path":"src/mcp/wsp_domain_owner/owner_contract.rs","bytes":9009,"sha256":"d36a1505f5bb3bd46e32c6ba8661fac71640a322046e2bdf14e57d2986c87492"},{"path":"src/mcp/wsp_domain_owner/runtime_entry.rs","bytes":3331,"sha256":"57793cd244cf58f10411f213165f0a9a707ab333d1446ba3bb3cfa2e2336d3de"},{"path":"src/mcp/wsp_domain_owner/staging_io.rs","bytes":7630,"sha256":"c73874d2c416a3a2be6b95e467e7cdabedb5026645963bcf885ae98f23b43105"},{"path":"src/mcp/wsp_domain_owner/staging_semantics_tests.rs","bytes":3172,"sha256":"a9adde844135ac810458c894bf5c1bfa2f75f1df46ce643ec313d6d259ae6020"},{"path":"src/mcp/wsp_domain_owner/staging_store.rs","bytes":21069,"sha256":"b7a46c51a294eca446d1683f9e933266cc4e1c786f391a7b47c04174fdde29cf"},{"path":"src/mcp/wsp_domain_owner/staging_tests.rs","bytes":18017,"sha256":"d9f369c3e4714782247d328cac68009c5e1301d724bd191609e6d30f54f59474"},{"path":"src/mcp/wsp_domain_owner/staging_types.rs","bytes":11829,"sha256":"4df75f37b8a7996f67eecf07877e08311a4553fad3579a53d3c151d00d121586"},{"path":"src/mcp/wsp_domain_owner/staging.rs","bytes":9336,"sha256":"4db55a29321395f08f086c70c85d391a3fc0cdc0df9980275b440d217fb664d3"}]
AUTH=[
 {"path":str(OLD/"SOURCE_SNAPSHOT.json"),"member":"originals/SOURCE_SNAPSHOT.json","bytes":2092897,"sha256":"fbbc52066238a6589f14d977a26256a33048a229d7bf628284201c93a462d560"},
 {"path":str(OLD/"STAGE_RESULT.json"),"member":"originals/STAGE_RESULT.json","bytes":7620,"sha256":"5550f11950d23f63a7291ee7e88a63050b2872da4f1768e63e703284127dff50"},
 {"path":str(OLD/"FORMAT_DERIVATION.json"),"member":"originals/FORMAT_DERIVATION.json","bytes":363887,"sha256":"8f957f07dba5f934b3431c061631188db685892668309a174d2779a04a50fbe3"}]
def need(v,label):
 if not v:raise RuntimeError(label)
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def canonical(v):return(json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def pairs(items):
 d={}
 for k,v in items:
  need(k not in d,"DUPLICATE_JSON");d[k]=v
 return d
def parse(b):return json.loads(b,object_pairs_hook=pairs)
def sig(s):return(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)
def read(path,wanted):
 p=Path(path);need(p.is_absolute() and p.resolve(strict=True)==p,"REAL_INPUT")
 need(wanted["bytes"]<=33554432,"INPUT_CAP")
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW);parts=[];count=0
 try:
  s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_size==wanted["bytes"],"REGULAR_SIZE")
  while True:
   b=os.read(fd,65536)
   if not b:break
   count+=len(b);need(count<=wanted["bytes"],"INPUT_BOUND");parts.append(b)
  need(sig(s)==sig(os.fstat(fd)),"INPUT_CHANGED")
 finally:os.close(fd)
 b=b"".join(parts);need(pin(b)=={k:wanted[k] for k in ("bytes","sha256")},"FULL_INPUT_PIN")
 return b
def syncdir(p):
 fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
def save(name,b):
 need("/" not in name and ".." not in name and len(b)<=1048576,"CONTROL_CAP")
 p=ROOT/name;fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  v=memoryview(b)
  while v:
   n=os.write(fd,v);need(n>0,"WRITE");v=v[n:]
  os.fsync(fd)
 finally:os.close(fd)
 syncdir(ROOT);need(p.read_bytes()==b,"CONTROL_READBACK")
 return {"path":str(p),**pin(b)}
def interrupt(sig,frame):raise TimeoutError("BYTE_EXPORT_SIGNAL:"+str(sig))
def main():
 need(0 in os.sched_getaffinity(0),"CPU0");os.sched_setaffinity(0,{0})
 resource.setrlimit(resource.RLIMIT_CPU,(15,20))
 resource.setrlimit(resource.RLIMIT_AS,(268435456,536870912))
 resource.setrlimit(resource.RLIMIT_FSIZE,(8388608,8388608))
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 read(Path(sys.executable).resolve(),PY)
 need(ROOT.parent.resolve()==ROOT.parent and not ROOT.exists() and not ROOT.is_symlink(),"NEW_TASK")
 os.umask(0o077);ROOT.mkdir(mode=0o700);syncdir(ROOT.parent)
 for s in (signal.SIGALRM,signal.SIGTERM,signal.SIGINT):signal.signal(s,interrupt)
 signal.alarm(30);t=time.monotonic()
 result={"schema":"wsp-f64-mac-source-overlay-export.v1","status":"FAILED_OR_PARTIAL",
  "Rust":0,"native":0,"models":0,"source_writes":0,"network":0,"refs":0}
 code=1
 try:
  authority={x["member"]:read(x["path"],x) for x in AUTH}
  stage=parse(authority["originals/STAGE_RESULT.json"])
  need(stage["workspace"]==str(WORKSPACE) and stage["source_count"]==11040 and stage["source_bytes"]==250180870,"EXACT_STAGE")
  snapshot=parse(authority["originals/SOURCE_SNAPSHOT.json"])
  expected={x["path"]:x for x in snapshot["files"]}
  need(len(expected)==11040 and len(snapshot["files"])==11040,"FULL_SNAPSHOT_COUNT")
  changes=parse(authority["originals/FORMAT_DERIVATION.json"])["changes"]
  need(sorted(x["path"] for x in changes)==sorted(x["path"] for x in ROWS),"EXACT_29_FORMAT_PATHS")
  changed={x["path"]:x["after"] for x in changes}
  for row in ROWS:
   need({k:expected[row["path"]][k] for k in ("bytes","sha256")}=={k:row[k] for k in ("bytes","sha256")}==changed[row["path"]],"THREE_AUTHORITY_PINS")
  members=[]
  path=ROOT/"SOURCE_OVERLAYS.original.zip"
  with path.open("xb") as file:
   with zipfile.ZipFile(file,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=False) as z:
    for name,b in sorted(authority.items()):
     info=zipfile.ZipInfo(name,date_time=(2000,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
     info.create_system=3;info.external_attr=0o100600<<16
     z.writestr(info,b,compress_type=zipfile.ZIP_DEFLATED,compresslevel=6);members.append({"path":name,**pin(b)})
    for row in ROWS:
     b=read(WORKSPACE/row["path"],row);name="overlay/"+row["path"]
     info=zipfile.ZipInfo(name,date_time=(2000,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
     info.create_system=3;info.external_attr=0o100600<<16
     z.writestr(info,b,compress_type=zipfile.ZIP_DEFLATED,compresslevel=6);members.append({"path":name,**pin(b)})
   file.flush();os.fsync(file.fileno())
  syncdir(ROOT)
  need(path.stat().st_size<=8388608 and len(members)==32,"ARCHIVE_CAP_COUNT")
  archive=pin(path.read_bytes())
  with zipfile.ZipFile(path) as z:
   need(z.namelist()==[x["path"] for x in members],"EXACT_ARCHIVE_NAMES")
   for row in members:
    need(pin(z.read(row["path"]))=={k:row[k] for k in ("bytes","sha256")},"CRC_AND_FULL_MEMBER_SHA")
  for x in AUTH:read(x["path"],x)
  for row in ROWS:read(WORKSPACE/row["path"],row)
  result.update(status="EXACT_OVERLAY_BYTES_RETAINED",archive={"path":str(path),**archive},members=members,
    original_source_snapshot=AUTH[0],source_rows=29,archive_members=32,source_bytes=sum(x["bytes"] for x in ROWS),
    original_Git_commit="6ca0a2a6dd7404901e49e725b57209ddfa1a4964",
    original_Git_tree="8f71f75076a2a2919fe5764446522bbbf4444017",
    downstream_rule="Combine this fixed public Git base with exactly these overlays in a new owned workspace; all 11040 snapshot files and total250180870 bytes MUST match before any build.",
    exported_binary=False,worktree_reformatted=False)
  code=0
 except BaseException as e:result["failure"]={"type":type(e).__name__,"message":str(e)[:2000]}
 finally:
  signal.alarm(0);signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(5)
  result["wall_seconds"]=time.monotonic()-t
  rp=save("RESULTS.json",canonical(result));save("COMPLETE.json",canonical({"result":rp,"exit_code":code,"science":0}))
  print(json.dumps({"status":result["status"],"RESULTS":rp,"Rust":0,"native":0}));signal.alarm(0)
 return code
if __name__=="__main__":raise SystemExit(main())

