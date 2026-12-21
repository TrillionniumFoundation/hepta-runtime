"""One explicit CoreWSP entry under the ordinary provider process."""
import hashlib,json,os,stat,sys,time,traceback,types
from pathlib import Path
sys.dont_write_bytecode=True
KEY="wsp601614-corewsp-official-three-fixtures-20261221-v1"
PROTOCOL_SHA256="7de81b201bee3b13dc06af13d019f5c64429c7fa18d14a49d5dc5e90971ef4d0"
ORDER=("byte_binding","evidence_parts","compare_results","runtime_profile","capture_official","run_reproduction")
def need(v,m):
 if not v:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def read_pin(path,pin):
 p=Path(path);need(p.is_absolute() and p.resolve()==p,"fixed real source path")
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,"rb") as f:
  a=os.fstat(f.fileno());need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size==pin["bytes"],"regular exact source")
  b=f.read(a.st_size+1);z=os.fstat(f.fileno())
 need(all(getattr(a,k)==getattr(z,k) for k in ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")),"stable source read")
 need(len(b)==pin["bytes"] and sha(b)==pin["sha256"],"whole source identity")
 return b
def new_json(path,obj):
 b=(json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
 need(len(b)<=131072,"entry metadata cap")
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  view=memoryview(b)
  while view:
   n=os.write(fd,view);need(n>0,"positive entry write");view=view[n:]
  os.fsync(fd)
 finally:os.close(fd)
 need(Path(path).read_bytes()==b,"complete entry readback")
 return {"bytes":len(b),"sha256":sha(b)}
def load(name,path,pin):
 need(name not in sys.modules,"fresh internal module "+name)
 raw=read_pin(path,pin);m=types.ModuleType(name)
 m.__file__=str(path);m.__package__="";m.__loader__=None;sys.modules[name]=m
 try:exec(compile(raw,str(path),"exec",dont_inherit=True),m.__dict__)
 except BaseException:sys.modules.pop(name,None);raise
 return m
def error(stage,e):
 return {"stage":stage,"type":type(e).__name__,"message":str(e)[:3000],"traceback":traceback.format_exc()[-12000:]}
def main():
 start_cpu=time.process_time_ns();start_wall=time.monotonic_ns();here=Path(__file__).resolve().parent
 need(len(PROTOCOL_SHA256)==64,"unbound source cannot run")
 pb=(here/"PROTOCOL_FROZEN.json").read_bytes();need(sha(pb)==PROTOCOL_SHA256,"complete protocol bytes")
 p=json.loads(pb);need(p["scientific_key"]==KEY and set(p["source_pins"])==set(ORDER),"fixed source namespace")
 work=Path.cwd().resolve();need(work.name==KEY,"same explicit provider work")
 archive=here.parent/"inputs"/"OFFICIAL_INPUTS.zip"
 modules={};errors=[];worker_code=None;worker_result=None;unchanged=False;stage="source_pins"
 try:
  for name in ORDER:read_pin(here/"source"/(name+".py"),p["source_pins"][name])
  read_pin(archive,p["original_archive"])
  new_json(work/"ENTRY_BEFORE.json",{"key":KEY,"protocol_sha256":PROTOCOL_SHA256,
           "source_order":list(ORDER),"actual_pid":os.getpid(),"builds_so_far":0,
           "same_process_entry":True,"new_subprocesses":0,"normal_provider_is_independent_supervisor":True})
  stage="internal_source_import"
  for name in ORDER:modules[name]=load(name,here/"source"/(name+".py"),p["source_pins"][name])
  stage="one_fixed_reproduction"
  worker_code,worker_result=modules["run_reproduction"].run(p,archive,work)
 except BaseException as e:errors.append(error(stage,e))
 finally:
  try:
   need((here/"PROTOCOL_FROZEN.json").read_bytes()==pb,"protocol unchanged")
   for name in ORDER:read_pin(here/"source"/(name+".py"),p["source_pins"][name])
   read_pin(archive,p["original_archive"]);unchanged=True
  except BaseException as e:errors.append(error("complete_source_and_input_identity_after",e))
 success=bool(worker_code==0 and worker_result and worker_result["fixed_evaluation_completed"]
              and worker_result["all_declared_scientific_files_exist"] and unchanged and not errors)
 outcome={"schema":"hepta.corewsp.entry.v1","scientific_key":KEY,"entry_completed":success,
          "fixed_evaluation_completed":success,"worker_exit_code":worker_code,"worker":worker_result,
          "same_all_source_and_input_bytes_after":unchanged,"errors":errors,"modules_loaded":list(modules),
          "entry_CPU_ns":time.process_time_ns()-start_cpu,"entry_wall_ns":time.monotonic_ns()-start_wall,
          "provider_attestation":False,"normal_provider_terminal_required":True,
          "entry_is_independent_watchdog":False,"no_automatic_retry":True}
 new_json(work/"ENTRY_RESULT.json",outcome)
 return 0 if success else 2
if __name__=="__main__":raise SystemExit(main())

