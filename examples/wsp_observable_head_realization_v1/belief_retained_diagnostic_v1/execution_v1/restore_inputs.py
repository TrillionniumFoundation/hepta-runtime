"""Restore immutable retained bytes and qualify file identities; zero science."""
from pathlib import Path
import base64,hashlib,json,os,resource,signal,stat,sys,time,zipfile
ROOT=Path("/dev/shm/wsp_belief_diagnostic_inputs_5177_v1")
SOURCE=Path("/dev/shm/wsp_belief_diagnostic_prepare_5177_v1/source_v1")
EXEC=Path("/dev/shm/wsp_belief_diagnostic_execution_5177_v1")
ORIG=Path("/workspace/scratch/51771058d29e/pending_sources/wsp_new32_rog_execution_v2/evidence_archive_v1")
def need(v,m):
    if not v:raise ValueError(m)
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def read(p,rr):
    need(p.is_file() and not p.is_symlink(),"regular source")
    b=p.read_bytes();need(ident(b)==rr,"input identity "+str(p));return b
def put(p,b):
    p.parent.mkdir(parents=True,exist_ok=True)
    if p.exists():need(read(p,ident(b))==b,"existing exact restoration");return
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def alarm(_a,_b):raise TimeoutError("byte restoration40s")
started=time.monotonic();os.umask(0o077)
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,256*1024**2))
resource.setrlimit(resource.RLIMIT_CPU,(30,30))
signal.signal(signal.SIGALRM,alarm);signal.alarm(40)
control_path=Path(sys.argv[1]);control_bytes=control_path.read_bytes()
need(hashlib.sha256(control_bytes).hexdigest()==sys.argv[2],"control SHA")
ctl=json.loads(control_bytes)
sv=os.statvfs(ROOT);need(sv.f_bavail*sv.f_frsize>=256*1024**2,"free restoration space")
for name,rr in ctl["science"].items():read(SOURCE/name,rr)
need({x.name for x in SOURCE.iterdir()}==set(ctl["science"]),"exact13 source files")
manifest_bytes=read(ORIG/"MANIFEST.json",ctl["manifest"])
m=json.loads(manifest_bytes);put(ROOT/"MANIFEST.json",manifest_bytes)
public=[]
for name in ctl["public_names"]:
    rr=m["files"][name];raw=read(ORIG/"public_originals"/name,rr)
    put(ROOT/"public_originals"/name,raw);public.append({"path":name,**rr})
need(len(public)==38,"public38")
out=ROOT/"PRIVATE_ORIGINALS.zip";need(not out.exists(),"one restoration output")
chunk_index={x["offset"]:x for x in ctl["chunks"]}
cursor=0;hh=hashlib.sha256();git=hashlib.sha1(b"blob "+str(ctl["archive"]["bytes"]).encode()+b"\0")
seen=[];batches=[]
with out.open("xb") as stream:
    for i,record in enumerate(ctl["batches"]):
        b=read(ROOT/"batches"/(str(i).zfill(2)+".json"),
               {"bytes":record["bytes"],"sha256":record["sha256"]})
        batch=json.loads(b);batches.append({"i":i,"git_blob":record["git_blob"],
                     "bytes":len(b),"sha256":record["sha256"]})
        for c in batch["chunks"]:
            need(c["offset"]==cursor and cursor in chunk_index,"contiguous offset")
            pinned=chunk_index[cursor]
            data=base64.b64decode(c["data_base64"],validate=True)
            sha=hashlib.sha256(data).hexdigest()
            need(len(data)==pinned["bytes"] and sha==pinned["sha256"]==c["chunk_sha256"]
                 and cursor+len(data)==c["next_offset"]==pinned["next_offset"],"chunk bytes SHA")
            stream.write(data);hh.update(data);git.update(data);cursor+=len(data);seen.append(c["offset"])
    stream.flush();os.fsync(stream.fileno())
need(len(seen)==400 and len(set(seen))==400 and cursor==ctl["archive"]["bytes"] and
     hh.hexdigest()==ctl["archive"]["sha256"] and
     git.hexdigest()==ctl["archive"]["git_blob"],"whole original ZIP")
central={};selected={}
with zipfile.ZipFile(out) as z:
    for info in z.infolist():
        need(info.filename not in central and info.filename in m["files"] and
             info.filename.startswith("private/") and not info.is_dir() and
             info.file_size==m["files"][info.filename]["bytes"],"central metadata")
        central[info.filename]=info.file_size
    need(len(central)==192 and set(central)=={n for n in m["files"] if n.startswith("private/")},
         "whole original192 central roles")
    for name in ctl["private_names"]:
        raw=z.read(name);need(ident(raw)==m["files"][name],"private member byte identity")
        selected[name]=ident(raw)
need(len(selected)==64,"selected private64")
exe=Path(sys.executable).resolve();elf=exe.read_bytes()
need(ident(elf)==ctl["python"] and list(sys.version_info[:3])==[3,12,16],"same existing Python")
read(EXEC/"owner60.py",ctl["owner"])
need(not (EXEC/"owner_v1").exists() and not (EXEC/"belief_diagnostic_attempt_v1").exists(),
     "no owner or science claim")
receipt={"schema":"retained-belief-original-byte-restoration-v1","status":"PASS",
 "science_files":ctl["science"],"public_files":public,"private_selected":selected,
 "manifest":ident(manifest_bytes),"archive":{"path":str(out),"bytes":cursor,
 "sha256":hh.hexdigest(),"git_blob":git.hexdigest()},"batch_identities":batches,
 "original_contiguous_chunks":400,"central_members_checked":192,"private_members_SHA_checked":64,
 "public_members_SHA_checked":38,"JSON_world_payloads_decoded":0,
 "new_remote_reads":0,"new_models_DP_solver":0,"source_imports":0,"toy_runs":0,
 "old_T5_not_replayed":True,"current_remote_file_version_claim":False,
 "python":{"path":str(exe),**ident(elf),"version":list(sys.version_info[:3])},
 "available_bound_CPU":sorted(os.sched_getaffinity(0)),"elapsed_seconds":time.monotonic()-started,
 "owner":ctl["owner"],"owner_source_byte_changes":0,"science_source_changes":0}
put(ROOT/"RESTORATION_RECEIPT.json",(json.dumps(receipt,sort_keys=True,indent=2)+"\n").encode())
signal.alarm(0)
print(json.dumps({"status":"PASS","output":str(out),"bytes":cursor,"sha256":hh.hexdigest(),
                 "roles_verified":102,"scientific_calls":0,"elapsed_seconds":time.monotonic()-started}))
