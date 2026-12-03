"""Same-source sequential interpreter experiment for original R3 materialization."""
import argparse,hashlib,json,os,pathlib,stat,subprocess,sys,time,types,traceback
HEAD="3c3ec9c2b7e84bbf8fcc331704395ef9fb691186"
PREPARE_SHA="8c5296352b5f31fe40c4a41c5161468e44b12a630db8277504ac466d6fc7e2bd"
STAMP=("st_dev","st_ino","st_mode","st_uid","st_nlink","st_size","st_mtime_ns","st_ctime_ns")
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def write(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
def load(path):
    module=types.ModuleType("exact_R3_preparation");module.__file__=str(path);sys.modules[module.__name__]=module
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=PREPARE_SHA:raise ValueError("complete original source changed")
    exec(compile(raw,str(path),"exec"),module.__dict__);return module
def physical(module,source):
    values=module.snapshot(source)
    for name in values:
        row=os.lstat(source/name)
        if not stat.S_ISREG(row.st_mode):raise ValueError("nonregular physical input")
        values[name]={**values[name],"physical_identity":[getattr(row,key) for key in STAMP]}
    return values
def main():
    p=argparse.ArgumentParser();p.add_argument("--source",type=pathlib.Path,required=True);p.add_argument("--candidate-python",type=pathlib.Path,required=True);p.add_argument("--output",type=pathlib.Path,required=True);a=p.parse_args()
    if not(sys.flags.isolated and sys.dont_write_bytecode and sys.flags.optimize==0):raise ValueError("requires -I -B")
    source=a.source.absolute();out=a.output.absolute();out.mkdir(mode=0o700)
    started=time.monotonic();deadline=started+900.0;script=source/".github/scripts/hia_native_prepare.py";module=load(script)
    head=subprocess.run(["git","-C",str(source),"rev-parse","HEAD"],check=True,stdout=subprocess.PIPE,text=True).stdout.strip()
    if head!=HEAD:raise ValueError("original checkout differs")
    before=physical(module,source);write(out/"physical-before.json",before)
    report={"schema":"hepta.R3.original-materialization-interpreter-comparison.v1","source_head":HEAD,"status":"HOLD","diagnostic_total_seconds":900,"per_child_seconds":450,"cleanup_seconds":3,"native_or_rust_executed":False,"product_gate_executed":False,"original_budgets_modified":False,"source_body_modified":False,"arms":[],"original_profile":"same full original source projection and assertions"}
    inventories={};failed=False
    try:
        for label,python in (("A-original-py312",pathlib.Path("/usr/bin/python3")),("B-pinned-py314",a.candidate_python.absolute())):
            if time.monotonic()>=deadline:raise TimeoutError("whole diagnostic deadline exhausted")
            version=subprocess.run([str(python),"-I","-B","-c","import sys; print(sys.version); print(sys.executable)"],check=True,stdout=subprocess.PIPE,timeout=10).stdout
            interpreter=python.resolve(strict=True);executable=pin(interpreter.read_bytes())
            if label.startswith("A") and not version.startswith(b"3.12."):raise ValueError("original Python family differs")
            if label.startswith("B") and not version.startswith(b"3.14.10 "):raise ValueError("candidate Python pin differs")
            output=out/(label+".source");command=[str(python),"-I","-B",str(script),"materialize","--source",str(source),"--output",str(output)]
            owner=module.Owner();child=None;error=None;cleanup=None;arm_start=time.monotonic();arm_deadline=min(deadline,arm_start+450.0)
            try:
                child=owner.launch(label,command,out)
                while child.returncode is None:
                    owner.tick()
                    if owner.interrupted:raise InterruptedError("original owner was interrupted")
                    if time.monotonic()>=arm_deadline:raise TimeoutError("diagnostic child budget exhausted")
                    time.sleep(0.02)
                if child.returncode!=0:raise ValueError("original materializer returned failure")
                if not owner.observed_echild:raise ValueError("original materializer left an owned descendant")
            except BaseException as caught:
                error=type(caught).__name__+": "+str(caught);failed=True
            finally:
                try:cleanup=owner.cleanup()
                finally:owner.close()
            arm={"label":label,"command":command,"interpreter_path":str(interpreter),"interpreter":executable,"version":version.decode(),"elapsed_seconds":time.monotonic()-arm_start,"actual_child_budget_seconds":arm_deadline-arm_start,"returncode":child.returncode if child else None,"error":error,"cleanup":cleanup,"events":owner.events}
            for stream in ("stdout","stderr"):arm[stream]=pin((out/(label+"."+stream)).read_bytes())
            if error is None and cleanup["complete"]:
                inventories[label]=module.snapshot(output);write(out/(label+".complete-source.json"),inventories[label])
                arm["complete_materialized_files"]=len(inventories[label]);arm["complete_source_inventory"]=pin((out/(label+".complete-source.json")).read_bytes())
                receipt=json.loads((out/(label+".stdout")).read_bytes())
                arm["original_materializer_status"]=receipt["status"]
                arm["historical_source_checks"]=receipt["all_other_qualification_bytes_preserved"]
            report["arms"].append(arm)
            if physical(module,source)!=before:raise ValueError("complete physical source changed between arms")
        if len(inventories)!=2 or len(report["arms"])!=2 or failed:raise ValueError("both complete original materializations did not finish")
        a_map,b_map=(inventories[x["label"]] for x in report["arms"])
        if a_map!=b_map:raise ValueError("complete original source bytes/modes differ across interpreters")
        report["complete_materialized_source_byte_mode_git_equal"]=True
        a_time,b_time=(x["elapsed_seconds"] for x in report["arms"]);report["paired_wall_improvement_fraction"]=1-b_time/a_time
        report["status"]="BOTH_ORIGINAL_MATERIALIZATIONS_AND_COMPLETE_SOURCE_MAPS_EQUAL"
    finally:
        after=physical(module,source);write(out/"physical-after.json",after)
        report["physical_source_unchanged"]=before==after;report["physical_files"]=len(before);report["elapsed_seconds"]=time.monotonic()-started
        if before!=after or time.monotonic()>=deadline:
            report["status"]="HOLD";report["terminal_error"]="complete source changed or diagnostic deadline exceeded"
        report["whole_original_prepare_job_qualified"]=False;report["whole_native_qualified"]=False
        write(out/"report.json",report);print("R3_INTERPRETER_COMPARISON "+json.dumps(report,sort_keys=True),flush=True)
        if time.monotonic()>=deadline:
            report["status"]="HOLD";report["terminal_error"]="diagnostic output exceeded whole deadline";write(out/"report-after-late-output.json",report)
    return 0 if report["status"]=="BOTH_ORIGINAL_MATERIALIZATIONS_AND_COMPLETE_SOURCE_MAPS_EQUAL" else 1
if __name__=="__main__":raise SystemExit(main())
