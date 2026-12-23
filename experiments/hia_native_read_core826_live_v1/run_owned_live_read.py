"""One original 150/3 owner around a frozen live plan; no retries or policy changes."""
import argparse,importlib.util,os,sys,time
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).absolute().parent;sys.path.insert(0,str(HERE))
import live_read_capture as capture
import live_read_protocol as p
import live_read_transport as transport
from qualify_live_read import DRIVER_FILES,read_pinned,driver_paths
OWNER_SHA="1c507ab9a1b67f80aecba5690c4057d6b19100cfd0e83e1681cf4add63b673eb"
def completed_owner(result):
    cleanup=result.get("cleanup",{})
    p.require(result.get("status")=="OWNED_PROCESS_COMPLETED"
      and result.get("returncode")==result.get("supervisor_returncode")==0
      and result.get("qualification_seconds")==150 and result.get("cleanup_seconds")==3
      and result.get("subreaper_enabled") is True and result.get("qualification_started") is True
      and result.get("exit_observed_before_deadline") is True and result.get("timed_out") is False
      and result.get("interrupted_signals")==[] and result.get("event_overflow") is False
      and all(cleanup.get(k) is True for k in ("complete","observed_echild","leader_reaped"))
      and cleanup.get("deadline_exceeded") is False and cleanup.get("errors")==[]
      and cleanup.get("remaining_direct_children")==[],"original 150/3 owner/reap incomplete")
def run(args):
    return run_selected(args,driver_paths(),HERE/"qualify_live_read.py",p.SCOPE,
        "hepta.native-read-live-owner.v1","hepta.native-read-current-live-qualification.v1")

def run_selected(args,paths,qualifier,scope,report_schema,inner_schema,plan_validator=None):
    source_deadline=time.monotonic()+30
    plan_raw=read_pinned({"path":args.plan,"bytes":args.plan_bytes,"sha256":args.plan_sha256},source_deadline)
    plan=p.decode(plan_raw,canonical=True)
    if plan_validator is not None:plan_validator(plan)
    p.require(plan["scope"]==scope and set(plan["driver_sources"])==set(paths),"fixed live driver scope/source set")
    p.require(str(qualifier) in {str(path) for path in paths.values()},"selected qualifier outside fixed source set")
    originals={}
    for name,row in plan["driver_sources"].items():
        p.require(row["path"]==str(paths[name]),"driver origin differs")
        originals[name]=read_pinned(row,source_deadline,1<<20)
    p.require(p.sha(originals["retained_hia_selfhost_process_owner.py"])==OWNER_SHA,"original owner implementation changed")
    output=Path(p.absolute(args.output));output.mkdir(mode=0o700,exist_ok=False)
    owner_out=output/"outer-owner";owner_out.mkdir(mode=0o700)
    transport.save(output/"PLAN.json",plan_raw)
    report={"schema":report_schema,"scope":scope,"passed":False,"failure":None,
            "qualification_seconds":150,"cleanup_seconds":3,"source_after":False,"live_qualified":False,**p.FALSE_SCOPE}
    environment={k:os.environ[k] for k in ("PATH","HOME","USER","LOGNAME","SSH_AUTH_SOCK",
                 "XDG_RUNTIME_DIR","DBUS_SESSION_BUS_ADDRESS") if k in os.environ}
    environment.update(PYTHONDONTWRITEBYTECODE="1",LANG="C",LC_ALL="C")
    command=[sys.executable,"-I","-B",str(qualifier),"--plan",args.plan,
             "--plan-bytes",str(args.plan_bytes),"--plan-sha256",args.plan_sha256,"--output",str(output/"live")]
    primary=None
    try:
        spec=importlib.util.spec_from_file_location("_original_live_owner",HERE/"retained_hia_selfhost_process_owner.py")
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        value=module.run_owned(command,cwd=str(HERE),env=environment,
          stdout_path=owner_out/"stdout.bin",stderr_path=owner_out/"stderr.bin",receipt_path=owner_out/"owner.json",
          qualification_seconds=150,cleanup_seconds=3)
        report["owner_result"]=value
        completed_owner(value)
        def read(name,maximum):
            return capture.read(owner_out/name,maximum,time.monotonic()+3)[0]
        receipt_raw=read("owner.json",4<<20);request_raw=read("owner.json.request.json",1<<20)
        receipt,request=p.decode(receipt_raw),p.decode(request_raw)
        p.require(p.sha(receipt_raw)==value["receipt_sha256"]
          and receipt=={k:v for k,v in value.items() if k not in ("receipt_sha256","supervisor_returncode")}
          and request["command"]==command and request["cwd"]==str(HERE) and request["env"]==environment
          and request["qualification_seconds"]==150 and request["cleanup_seconds"]==3
          and request["deadline_ns"]-request["started_ns"]==150000000000
          and request["implementation_sha256"]==receipt["implementation_sha256"]==OWNER_SHA
          and receipt["request_sha256"]==p.sha(request_raw),"complete original owner request/receipt differs")
        for name in ("owner.json.stdout.log","owner.json.stderr.log"):
            p.require(read(name,1<<20)==b"","owner supervisor diagnostics")
        report["original_streams"]={k:p.pin(read(k+".bin",8<<20)) for k in ("stdout","stderr")}
        inner_raw=capture.read(output/"live/REPORT.json",4<<20,time.monotonic()+3)[0]
        inner=p.decode(inner_raw,canonical=True)
        p.require(inner["schema"]==inner_schema and inner["scope"]==scope
          and inner["passed"] is True and inner["live_qualified"] is True
          and all(inner[k]==v for k,v in p.FALSE_SCOPE.items()),"inner live qualification incomplete")
        report.update(inner_report=p.pin(inner_raw),live_qualified=True)
    except BaseException as error:
        primary=error;report["failure"]={"type":type(error).__name__,"message":str(error)}
    finally:
        errors=[]
        for name,raw in originals.items():
            try:p.require(capture.read(paths[name],1<<20,time.monotonic()+3)[0]==raw,"original driver source changed")
            except BaseException as error:errors.append(name+": "+repr(error))
        report["source_after"]=not errors;report["source_errors"]=errors
        report["passed"]=primary is None and not errors and report["live_qualified"]
        try:transport.save(output/"REPORT.json",p.wire(report,True))
        except BaseException as error:
            if primary is None:primary=error
            else:primary.add_note("outer original report: "+repr(error))
        if primary is not None:raise primary
    p.require(report["passed"],"live owner did not qualify")
    return report
def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    for name in ("plan","plan-sha256","output"):parser.add_argument("--"+name,required=True)
    parser.add_argument("--plan-bytes",type=int,required=True)
    args=parser.parse_args();print(p.wire(run(args),True).decode(),end="")
if __name__=="__main__":main()
