"""Bound CI orchestration without altering any original producer deadline."""
import hashlib,os,stat,sys,types
from pathlib import Path
_COMMON=Path(__file__).absolute().with_name("ci_common.py")
_fd=os.open(_COMMON,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
_primary=None
try:
    _before=os.fstat(_fd)
    if not stat.S_ISREG(_before.st_mode)or _before.st_nlink!=1 or _before.st_size!=14129:raise ValueError("fixed common source shape")
    _raw=b""
    while len(_raw)<14129:
        _part=os.read(_fd,14129-len(_raw))
        if not _part:raise ValueError("short common source")
        _raw+=_part
    if os.read(_fd,1)or hashlib.sha256(_raw).hexdigest()!="0753fb036d401cf64bbb9fa0509751350df50fc1b1b4de6fce3fe3178cd6b34d":raise ValueError("fixed common source pin")
    _stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    if _stamp(_before)!=_stamp(os.fstat(_fd))or _stamp(_before)!=_stamp(_COMMON.lstat()):raise ValueError("common source custody")
except BaseException as _error:_primary=_error;raise
finally:
    try:os.close(_fd)
    except BaseException as _error:
        if _primary is None:raise
        _primary.add_note("common source close: "+repr(_error))
C=types.ModuleType("_native_ci_common_"+Path(__file__).stem);C.__file__=str(_COMMON);C.__package__=""
sys.modules[C.__name__]=C
exec(compile(_raw,str(_COMMON),"exec",dont_inherit=True,optimize=0),C.__dict__)

import ast,time
WATCHDOG_SECONDS=(30,60,90,120,180,300,480,780,900,5400)
class Commands:
    def __init__(self,captures,core,root,environment):
        self.captures=captures;self.root=C.absolute(str(root));self.root.mkdir(mode=0o700)
        self.environment=dict(environment);self.rows=[];self.all_closed=True
        original=captures.read(Path(core)/C.OWNER_REL,C.OWNER_PIN,cap=65536)
        projected,relation=C.metadata_rebind(original,{"QUALIFICATION_SECONDS":"5400"})
        original_tree=ast.parse(original);current_tree=ast.parse(projected)
        oldfunctions=[ast.dump(n,include_attributes=False)for n in original_tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))]
        newfunctions=[ast.dump(n,include_attributes=False)for n in current_tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))]
        C.require(oldfunctions==newfunctions,"orchestration owner functions changed")
        path=self.root/"orchestration_process_owner.py";C.publish(path,projected,0o400)
        self.owner=captures.module(path,"_ci_owned_orchestration_"+C.sha(str(root).encode())[:16],C.data_pin(projected))
        self.owner_relation=C.publish(self.root/"OWNER_RELATION.json",C.pretty({
          "schema":"hepta.audit.native-read-ci-orchestration-owner.v1","source":C.OWNER_PIN,
          "projection":C.data_pin(projected),"relation":relation,
          "scope":"independent aggregate and transport watchdog only; each original native/source owner remains unchanged",
          "allowed_watchdog_seconds":list(WATCHDOG_SECONDS),"cleanup_seconds":3,
          "original_producer_qualification_inherited":False}),0o600)
    def run(self,label,argv,cwd,seconds,env=None):
        C.require(type(label)is str and label and all(x in"abcdefghijklmnopqrstuvwxyz0123456789-_."for x in label),"command label")
        C.require(seconds in WATCHDOG_SECONDS and type(seconds)is int,"explicit orchestration watchdog")
        C.require(type(argv)is list and argv and all(type(x)is str and "\0"not in x for x in argv),"complete argv")
        folder=self.root/label;folder.mkdir(mode=0o700)
        sp=folder/"stdout.log";ep=folder/"stderr.log";rp=folder/"owner.json"
        environment=self.environment if env is None else dict(env)
        request={"label":label,"argv":argv,"cwd":str(cwd),"env":environment,
          "watchdog_seconds":seconds,"cleanup_seconds":3,"native_budget_changed":False,
          "owner_projection":self.owner_relation}
        C.publish(folder/"ORCHESTRATION_REQUEST.json",C.pretty(request),0o600)
        row={**request,"status":"STARTED","observed":None,"original_files":{}}
        self.rows.append(row);self.all_closed=False;primary=None;observed=None
        try:
            observed=self.owner.run_owned(argv,cwd=Path(cwd),env=environment,stdout_path=sp,
              stderr_path=ep,receipt_path=rp,qualification_seconds=seconds,cleanup_seconds=3)
            row["observed"]=observed
        except BaseException as error:primary=error;row["error"]=repr(error)
        finally:
            for key,path in(("receipt",rp),("request",Path(str(rp)+".request.json")),
              ("supervisor_stdout",Path(str(rp)+".stdout.log")),("supervisor_stderr",Path(str(rp)+".stderr.log")),
              ("stdout",sp),("stderr",ep)):
                try:
                    if path.exists():row["original_files"][key]=self.captures.pin(path,cap=8<<20)
                except BaseException as error:
                    if primary is None:primary=error
                    else:primary.add_note("orchestration original "+key+": "+repr(error))
            closed=bool(observed and observed.get("cleanup",{}).get("complete")is True
              and observed["cleanup"].get("observed_echild")is True and not observed["cleanup"].get("errors")
              and observed["cleanup"].get("remaining_direct_children")==[]
              and observed["cleanup"].get("leader_reaped")is True and observed["cleanup"].get("deadline_exceeded")is False)
            row["owned_processes_closed"]=closed
            self.all_closed=all(x.get("owned_processes_closed")is True for x in self.rows)
            row["status"]="PASS"if primary is None and closed and observed.get("returncode")==0 and observed.get("supervisor_returncode")==0 else"FAIL"
            try:row["report"]=C.publish(folder/"COMMAND.json",C.pretty(row),0o600)
            except BaseException as error:
                if primary is None:primary=error
                else:primary.add_note("orchestration receipt: "+repr(error))
        if primary is not None:raise primary
        C.require(row["status"]=="PASS","orchestration failed; original child/owner evidence retained: "+label)
        stdout=self.captures.read(sp,cap=8<<20);stderr=self.captures.read(ep,cap=8<<20)
        return stdout,stderr,row
