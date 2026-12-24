"""Compile the fixed success policy once with its original 20/3 owner."""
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

import argparse,importlib.machinery,importlib._bootstrap_external,json,time,traceback
SCHEMA="hepta.audit.native-read-ci-success-policy-build.v1"
SOURCE_REL="hia/native/worker_terminal_success_policy_v1.hepta"
SOURCE_PIN={"bytes":45983,"sha256":"794c8001fc6c26d8f3c0184d61ecac36ab4ac5bbeefcc986713a727c1bb2e632"}
IMAGE_SHA="1be709704664768c64d5ae4e5b27e24b8020bc05be95cba7399ec6a6a5c2d872"
FILES=("image.bin","input.bin","output.bin","request.json","receipt.json","stdout.log","stderr.log")
def owner_completed(value):
    return (type(value)is dict and value.get("schema")=="hepta.hia.selfhost-process-owner.v1"
      and value.get("status")=="OWNED_PROCESS_COMPLETED"
      and all(type(value.get(k))is int for k in("qualification_seconds","cleanup_seconds","returncode","supervisor_returncode"))
      and value["qualification_seconds"]==20 and value["cleanup_seconds"]==3
      and value["returncode"]==value["supervisor_returncode"]==0
      and value.get("qualification_started")is True and value.get("subreaper_enabled")is True
      and value.get("exit_observed_before_deadline")is True and value.get("timed_out")is False
      and value.get("interrupted_signals")==[] and value.get("event_overflow")is False
      and "owner_error"not in value and value.get("cleanup",{}).get("complete")is True
      and value["cleanup"].get("observed_echild")is True and value["cleanup"].get("leader_reaped")is True
      and value["cleanup"].get("deadline_exceeded")is False and value["cleanup"].get("errors")==[]
      and value["cleanup"].get("remaining_direct_children")==[])
def tools_directory_identity(core):
    path=core/"tools";info=path.lstat()
    C.require(stat.S_ISDIR(info.st_mode)and not stat.S_ISLNK(info.st_mode),"captured Core tools directory")
    return _stamp(info)
def loaded_core_origin(name,module,core,rows,held,tools_before):
    if getattr(module,"__file__",None)is None:
        spec=getattr(module,"__spec__",None);loader=getattr(module,"__loader__",None)
        search=getattr(module,"__path__",None);path=core/"tools"
        C.require(name=="tools"and type(module)is types.ModuleType
          and sys.modules.get(name)is module and module.__name__=="tools"
          and module.__package__=="tools"and "tools/__init__.py"not in rows,
          "only captured tools namespace may have no source file")
        C.require(type(spec)is importlib.machinery.ModuleSpec and spec.name=="tools"
          and spec.origin is None and spec.has_location is False
          and type(loader)is importlib.machinery.NamespaceLoader and spec.loader is loader,
          "original tools namespace spec and loader")
        C.require(type(search)is importlib._bootstrap_external._NamespacePath
          and spec.submodule_search_locations is search and loader._path is search
          and tuple(search)==(str(path),),"single captured tools namespace search location")
        C.require(tools_directory_identity(core)==tools_before,"tools namespace directory changed")
        return {"namespace":True,"path":str(path),"physical":list(tools_before)}
    p=C.absolute(str(Path(module.__file__).absolute()));rel=p.relative_to(core).as_posix()
    C.require(rel in rows,"loaded module outside complete Core selection")
    held.read(p,rows[rel],cap=4<<20)
    return {"path":str(p),**C.data_pin(held.files[str(p)][0])}
def compile_child(path,expected_sha):
    held=C.Capture();raw=held.read(path,cap=8<<20);C.require(C.sha(raw)==expected_sha,"child selection pin")
    cfg=C.decode(raw);C.closed(cfg,("schema","core","core_rows","compiler","source","output","qualifier"),"policy child")
    C.require(cfg["schema"]==SCHEMA+".child"and sys.flags.isolated and sys.dont_write_bytecode,"isolated child")
    core=C.absolute(cfg["core"]);rows=C.decode(held.reference(cfg["core_rows"],cap=4<<20))
    source=held.reference(cfg["source"],cap=1<<20);held.reference(cfg["compiler"],cap=1<<20)
    C.require(C.data_pin(source)==SOURCE_PIN and {k:cfg["compiler"][k]for k in("bytes","sha256")}==C.B3_PIN,"policy/compiler selection")
    held.reference(cfg["qualifier"],cap=1<<20)
    C.require(not any(n in sys.modules for n in("hepta","tools")),"unloaded Core namespace required")
    tools_before=tools_directory_identity(core)
    sys.path.insert(0,str(core))
    from tools import qualify_hia_selfhost as q
    C.require(Path(q.__file__).absolute()==core/"tools/qualify_hia_selfhost.py"
      and q.ROOT==core and q.NATIVE_OBSERVER is None,"original compile entry/origin")
    q._require_native_loader_host()
    image,result=q.compile_stage(Path(cfg["output"]),"success-policy",Path(cfg["compiler"]["path"]),source)
    C.require(C.sha(held.read(image,cap=1<<20))==IMAGE_SHA,"success policy image differs")
    loaded={}
    for name,module in tuple(sys.modules.items()):
        if name in("tools","hepta")or name.startswith(("tools.","hepta.")):
            loaded[name]=loaded_core_origin(name,module,core,rows,held,tools_before)
    held.recheck()
    C.require(tools_directory_identity(core)==tools_before,"tools namespace directory changed after source recheck")
    record={"status":"PASS","compile_receipt":result,"loaded_core_modules":loaded,
      "compiler":cfg["compiler"],"source":cfg["source"],"image":{"path":str(image),**C.data_pin(held.files[str(image)][0])}}
    C.publish(Path(cfg["output"]).parent/"COMPILE_CHILD.json",C.pretty(record),0o600)
    print(json.dumps({"status":"PASS","image":record["image"]},sort_keys=True))
def run(config_path,expected_sha,output):
    captures=C.Capture();captures.read(_COMMON,{"bytes":14129,"sha256":"0753fb036d401cf64bbb9fa0509751350df50fc1b1b4de6fce3fe3178cd6b34d"})
    C.require(captures.files[str(_COMMON)][1]==_stamp(_before),"initial common source identity")
    captures.modules.append((C.__name__,C,str(_COMMON)))
    raw=captures.read(config_path,cap=1<<20);C.require(C.sha(raw)==expected_sha,"policy input pin")
    cfg=C.decode(raw);C.closed(cfg,("schema","runtime_source","core_source","compiler","python"),"policy input")
    C.require(cfg["schema"]==SCHEMA+".input","policy input schema")
    for name in("core","runtime"):
        row=cfg[name+"_source"];C.closed(row,("path","commit","tree","file_count"),name+" source")
        C.require(row==C.selected_source(row["path"],name),"fixed complete "+name+" source")
    out=C.absolute(str(output));out.mkdir(mode=0o700);(out/"original").mkdir(mode=0o700)
    primary=None;before=None
    report={"schema":SCHEMA,"status":"STARTED","source_pair":{n:cfg[n+"_source"]for n in("core","runtime")},
      "compiler":cfg["compiler"],"source":None,"image":None,"owner":None,"original_files":{},
      "source_before":{},"source_after":{},"source_unchanged":False,"inputs_unchanged":False,
      "actual_policy_compile":False,"full_product_qualified":False,"errors":[]}
    driver=C.source_driver(captures,cfg["runtime_source"]["path"])
    try:
        captures.read(Path(__file__).absolute(),cap=65536)
        compiler=captures.reference(cfg["compiler"],cap=1<<20)
        C.require(C.data_pin(compiler)==C.B3_PIN,"retained compiler differs")
        captures.reference(cfg["python"],cap=128<<20,links=None)
        before={name:driver.source_snapshot(cfg[name+"_source"])for name in("core","runtime")}
        report["source_before"]={n:C.publish(out/(n+"-source-before.json"),C.pretty(v),0o600)for n,v in before.items()}
        core=Path(cfg["core_source"]["path"]);runtime=Path(cfg["runtime_source"]["path"])
        rows=C.source_rows(before["core"])
        source=captures.read(runtime/SOURCE_REL,SOURCE_PIN,cap=1<<20)
        report["source"]={"path":str(runtime/SOURCE_REL),**C.data_pin(source)}
        qualifier=captures.pin(core/"tools/qualify_hia_selfhost.py",cap=1<<20)
        C.require({k:qualifier[k]for k in("bytes","sha256")}=={k:rows["tools/qualify_hia_selfhost.py"][k]for k in("bytes","sha256")},"original qualifier pin")
        rowfile=C.publish(out/"CORE_ROWS.json",C.pretty(rows),0o600)
        child={"schema":SCHEMA+".child","core":str(core),"core_rows":rowfile,"compiler":cfg["compiler"],
          "source":report["source"],"output":str(out/"original"),"qualifier":qualifier}
        childpin=C.publish(out/"CHILD_INPUT.json",C.pretty(child),0o600)
        owner=captures.module(core/C.OWNER_REL,"_ci_original_policy_owner",C.OWNER_PIN)
        argv=[cfg["python"]["path"],"-I","-B",str(Path(__file__).absolute()),"--compile-child",
          childpin["path"],"--expected-input-sha256",childpin["sha256"]]
        temporary=out/"temporary";temporary.mkdir(mode=0o700)
        env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TZ":"UTC","PYTHONDONTWRITEBYTECODE":"1","TMPDIR":str(temporary)}
        rp=out/"compile-owner.json";sp=out/"compile.stdout";ep=out/"compile.stderr"
        observed=None;owned_primary=None
        try:
            observed=owner.run_owned(argv,cwd=core,env=env,stdout_path=sp,stderr_path=ep,
              receipt_path=rp,qualification_seconds=20,cleanup_seconds=3)
        except BaseException as error:owned_primary=error
        finally:
            ownerfiles={}
            for name,path in(("receipt",rp),("request",Path(str(rp)+".request.json")),
              ("supervisor_stdout",Path(str(rp)+".stdout.log")),("supervisor_stderr",Path(str(rp)+".stderr.log")),
              ("stdout",sp),("stderr",ep)):
                try:
                    if path.exists():ownerfiles[name]=captures.pin(path,cap=8<<20)
                except BaseException as error:
                    if owned_primary is None:owned_primary=error
                    else:owned_primary.add_note("preserve owner "+name+": "+repr(error))
            report["owner"]={"observed":observed,"argv":argv,"cwd":str(core),"env":env,
              "qualification_seconds":20,"cleanup_seconds":3,"original_files":ownerfiles}
        if owned_primary is not None:raise owned_primary
        C.require(owner_completed(observed),"original policy owner did not complete")
        retained=C.decode(captures.read(rp,cap=8<<20));request=C.decode(captures.read(str(rp)+".request.json",cap=1<<20))
        C.require(retained=={k:v for k,v in observed.items()if k not in("receipt_sha256","supervisor_returncode")}
          and C.sha(captures.read(rp))==observed["receipt_sha256"]
          and C.sha(captures.read(str(rp)+".request.json"))==observed["request_sha256"],"original owner return/retained bytes")
        C.require(request["command"]==argv and request["cwd"]==str(core)and request["env"]==env
          and request["stdout_path"]==str(sp)and request["stderr_path"]==str(ep)and request["receipt_path"]==str(rp)
          and request["parent_pid"]==os.getpid()and request["qualification_seconds"]==20
          and request["cleanup_seconds"]==3 and request["deadline_ns"]==request["started_ns"]+20_000_000_000
          and request["implementation_sha256"]==retained["implementation_sha256"]==C.OWNER_PIN["sha256"],"complete original owner invocation")
        C.require(captures.read(ep)==b"" and captures.read(str(rp)+".stdout.log")==b""
          and captures.read(str(rp)+".stderr.log")==b"","unexpected original owner/child diagnostic")
        C.require({p.name for p in(out/"original").iterdir()}=={"success-policy."+n for n in FILES},"complete original policy outputs")
        report["original_files"]={n:captures.pin(out/"original"/("success-policy."+n),cap=2<<20)for n in FILES}
        data={n:captures.reference(r,cap=2<<20)for n,r in report["original_files"].items()}
        image=data["image.bin"];receipt=C.decode(data["receipt.json"]);native_request=C.decode(data["request.json"])
        C.require(C.sha(image)==IMAGE_SHA and data["input.bin"]==source
          and data["output.bin"][:len(image)]==image,"complete native policy byte relationship")
        C.require(receipt["status"]=="returned"and type(receipt["abi_status"])is int and receipt["abi_status"]==0
          and receipt["source_unchanged"]is True and receipt["forbidden_compiler_modules_loaded"]==[]
          and receipt["produced_sha256"]==IMAGE_SHA and receipt["produced_bytes"]==len(image)
          and receipt["input_sha256"]==SOURCE_PIN["sha256"]and receipt["artifact_sha256"]==C.B3_PIN["sha256"],"native compile receipt")
        C.require(native_request["image"]==cfg["compiler"]["path"]and native_request["image_sha256"]==C.B3_PIN["sha256"]
          and native_request["source"]==report["original_files"]["input.bin"]["path"]
          and native_request["source_sha256"]==SOURCE_PIN["sha256"]
          and native_request["output"]==report["original_files"]["output.bin"]["path"],"native compile request")
        report["image"]=report["original_files"]["image.bin"]
        report["actual_policy_compile"]=True
        report["compile_child"]=captures.pin(out/"COMPILE_CHILD.json",cap=1<<20)
    except BaseException as error:
        primary=error;report["errors"].append(repr(error))
    finally:
        if before is not None:
            try:
                after={name:driver.source_snapshot(cfg[name+"_source"])for name in("core","runtime")}
                report["source_after"]={n:C.publish(out/(n+"-source-after.json"),C.pretty(v),0o600)for n,v in after.items()}
                C.require(after==before,"policy compile changed complete source")
                report["source_unchanged"]=True
            except BaseException as error:
                report["errors"].append("source closure: "+repr(error))
                if primary is None:primary=error
                else:primary.add_note("source closure: "+repr(error))
        try:captures.recheck();report["inputs_unchanged"]=True
        except BaseException as error:
            report["errors"].append("input closure: "+repr(error))
            if primary is None:primary=error
            else:primary.add_note("input closure: "+repr(error))
        report["status"]="PASS"if primary is None and report["actual_policy_compile"]and report["source_unchanged"]and report["inputs_unchanged"]else"FAIL"
        try:published=C.publish(out/"POLICY_BUILD.json",C.pretty(report),0o600)
        except BaseException as error:
            if primary is None:primary=error
            else:primary.add_note("policy report: "+repr(error))
    if primary is not None:raise primary
    return published
def main():
    p=argparse.ArgumentParser();p.add_argument("--input");p.add_argument("--expected-input-sha256",required=True)
    p.add_argument("--output");p.add_argument("--compile-child")
    a=p.parse_args()
    if a.compile_child:
        C.require(a.input is None and a.output is None,"internal child CLI")
        compile_child(a.compile_child,a.expected_input_sha256)
    else:
        C.require(a.input is not None and a.output is not None,"policy CLI")
        result=run(a.input,a.expected_input_sha256,a.output)
        print(json.dumps({"status":"PASS","report":result},sort_keys=True))
if __name__=="__main__":main()
