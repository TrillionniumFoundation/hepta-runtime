"""One root-owned execution of the frozen safe-antichain Q147 LP."""
from pathlib import Path
import argparse,hashlib,json,os,signal,subprocess,time
ROOT=Path(__file__).resolve().parent;CONTROL=ROOT/"control"
REQUEST_ID="wsp-observable-safe-antichain-q147-one-lp-20261215-5177-v1"
REQUEST_SHA="8c0e2a27f13a26d4e387398f313675add59f0ebf907cac68cc83f05ab319f0ac"
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def save(name,obj):
 raw=(json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
 fd=os.open(CONTROL/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  with os.fdopen(os.dup(fd),"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 finally:os.close(fd)
 d=os.open(CONTROL,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(d)
 finally:os.close(d)
 return pin(raw)
ap=argparse.ArgumentParser();ap.add_argument("--go-sha256",required=True);args=ap.parse_args()
raw=(CONTROL/"ROOT_GO.json").read_bytes();assert pin(raw)["sha256"]==args.go_sha256
go=json.loads(raw);assert go["request_id"]==REQUEST_ID and go["scientific_dispatch_authorized"] is True
assert go["owner_source"]==pin(Path(__file__).read_bytes())
reqraw=(CONTROL/"ACTUAL_REQUEST.json").read_bytes();assert pin(reqraw)["sha256"]==REQUEST_SHA
req=json.loads(reqraw);assert go["request"]==pin(reqraw) and req["request_id"]==REQUEST_ID
source=Path(req["source_directory"]);assert pin((source/"SOURCE_SEAL.json").read_bytes())==req["source_seal"]
outer=req["outer_program"];assert pin(Path(outer["path"]).read_bytes())=={k:outer[k] for k in ("bytes","sha256")}
profile=json.loads((source/"EXECUTION_PROFILE.json").read_bytes())
assert pin(Path(profile["python_executable"]).read_bytes())==profile["python_elf"]
for row in profile["native_files"]:assert pin(Path(row["path"]).read_bytes())=={k:row[k] for k in ("bytes","sha256")}
assert not Path(req["output_directory"]).exists()
fs=os.statvfs(ROOT);assert fs.f_bavail*fs.f_frsize>=268435456
save("OWNER_CLAIM.json",{"request_id":REQUEST_ID,"root_GO_sha256":args.go_sha256,"request":pin(reqraw),
 "utc_epoch_ns":str(time.time_ns()),"single_dispatch":True})
env=dict(os.environ)
for k in ("PYTHONPATH","PYTHONHOME","PYTHONSTARTUP","PYTHONINSPECT"):env.pop(k,None)
env["PYTHONDONTWRITEBYTECODE"]="1"
start=time.monotonic();proc=None;outcome={}
try:
 with (CONTROL/"stdout.bin").open("xb") as out,(CONTROL/"stderr.bin").open("xb") as err:
  proc=subprocess.Popen(req["outer_argv"],cwd=req["cwd"],env=env,stdin=subprocess.DEVNULL,
     stdout=out,stderr=err,start_new_session=True)
  save("OWNER_CHILD.json",{"pid":proc.pid,"process_group":proc.pid,"argv":req["outer_argv"]})
  try:rc=proc.wait(timeout=185)
  except subprocess.TimeoutExpired:
   os.killpg(proc.pid,signal.SIGKILL);rc=proc.wait();outcome["emergency_group_kill"]=True
  outcome["returncode"]=rc
except BaseException as exc:
 outcome["owner_error"]={"type":type(exc).__name__,"message":str(exc)}
 if proc is not None and proc.poll() is None:
  os.killpg(proc.pid,signal.SIGKILL);outcome["returncode"]=proc.wait()
finally:
 outcome.update(request_id=REQUEST_ID,wall_seconds=time.monotonic()-start,child_reaped=proc is not None and proc.poll() is not None,
 unique_attempt=True,hard_outer_deadline_seconds=180,end_utc_epoch_ns=str(time.time_ns()))
 outcome["raw_output_files"]={n:pin((CONTROL/n).read_bytes()) for n in ("stdout.bin","stderr.bin") if (CONTROL/n).is_file()}
 outcome["completed_within_outer_deadline"]=outcome.get("returncode")==0 and outcome["wall_seconds"]<=180
 save("OWNER_RESULT.json",outcome);print(json.dumps(outcome,sort_keys=True),flush=True)
