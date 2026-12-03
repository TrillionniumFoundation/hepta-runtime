"""Diagnostic profiling of exact R3 source materialization. No qualification result."""
import argparse,cProfile,hashlib,json,os,pathlib,pstats,signal,subprocess,sys,time,types
HEAD="3c3ec9c2b7e84bbf8fcc331704395ef9fb691186"
PREPARE_SHA="8c5296352b5f31fe40c4a41c5161468e44b12a630db8277504ac466d6fc7e2bd"
SELF=pathlib.Path(__file__).absolute()
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def write(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
def load_module(path,name):
    raw=path.read_bytes();module=types.ModuleType(name);module.__file__=str(path)
    sys.modules[name]=module;exec(compile(raw,str(path),"exec"),module.__dict__);return module
def profile_script(path,argv,output):
    path=path.absolute();raw=path.read_bytes()
    if path.name not in {"hia_native_prepare.py","materialize.py","current_projection.py","writer_projection.py","public_routes_projection.py","upload_projection.py","workflow_source_projection.py","inode_source_projection.py"}:
        raise ValueError("diagnostic target is not an original source projection entry")
    prefix=output/("process-"+str(os.getpid()))
    before=pin(raw);started=time.monotonic();original_popen=subprocess.Popen
    def observed_popen(command,*args,**kwargs):
        if isinstance(command,(list,tuple)) and len(command)>=4 and command[0]==sys.executable and list(command[1:3])==["-I","-B"]:
            target=pathlib.Path(command[3])
            if target.name in {"materialize.py","current_projection.py","writer_projection.py","public_routes_projection.py","upload_projection.py","workflow_source_projection.py","inode_source_projection.py"}:
                command=[command[0],"-I","-B",str(SELF),"--profile-child",str(output),str(target),*command[4:]]
        return original_popen(command,*args,**kwargs)
    profiler=cProfile.Profile();subprocess.Popen=observed_popen
    old_main=sys.modules.get("__main__");old_argv=sys.argv
    module=types.ModuleType("__main__");module.__file__=str(path);module.__package__=None
    sys.modules["__main__"]=module;sys.argv=[str(path),*argv]
    error=None;code=0
    try:
        profiler.enable();exec(compile(raw,str(path),"exec"),module.__dict__)
    except SystemExit as caught:
        code=caught.code if isinstance(caught.code,int) else 0 if caught.code is None else 1
        if code:raise
    except BaseException as caught:
        error=type(caught).__name__+": "+str(caught);code=1;raise
    finally:
        profiler.disable();subprocess.Popen=original_popen;sys.argv=old_argv
        if old_main is not None:sys.modules["__main__"]=old_main
        profiler.dump_stats(str(prefix)+".pstats")
        stats=pstats.Stats(profiler);rows=[]
        for key,value in stats.stats.items():
            cc,nc,tt,ct,callers=value
            rows.append({"file":key[0],"line":key[1],"function":key[2],"primitive_calls":cc,"total_calls":nc,"self_seconds":tt,"cumulative_seconds":ct})
        result={"schema":"hepta.R3.original-materialize-function-profile.v1","script":str(path),"original_argv":[str(path),*argv],"original_script":before,"terminal_script":pin(path.read_bytes()),"pid":os.getpid(),"ppid":os.getppid(),"elapsed_seconds":time.monotonic()-started,"exit_code":code,"error":error,"source_body_modified":False,"diagnostic_instrumentation":True,"qualification_result":False,"functions":rows}
        if result["terminal_script"]!=before:result["script_drift"]=True
        write(pathlib.Path(str(prefix)+".json"),result)
def main():
    if len(sys.argv)>1 and sys.argv[1]=="--profile-child":
        output=pathlib.Path(sys.argv[2]);path=pathlib.Path(sys.argv[3]);profile_script(path,sys.argv[4:],output);return
    p=argparse.ArgumentParser();p.add_argument("--source",type=pathlib.Path,required=True);p.add_argument("--output",type=pathlib.Path,required=True);a=p.parse_args()
    if not(sys.flags.isolated and not sys.flags.optimize and sys.dont_write_bytecode):raise ValueError("requires -I -B with assertions")
    source=a.source.absolute();output=a.output.absolute();output.mkdir(mode=0o700)
    report={"schema":"hepta.R3.source-materialize-profile.v1","head":HEAD,"status":"HOLD","diagnostic_wall_limit_seconds":720,"original_job_and_inner_budgets_modified":False,"native_or_rust_executed":False,"qualification_result":False}
    started=time.monotonic();script=source/".github/scripts/hia_native_prepare.py"
    if hashlib.sha256(script.read_bytes()).hexdigest()!=PREPARE_SHA:raise ValueError("exact original current preparation source differs")
    if subprocess.run(["git","-C",str(source),"rev-parse","HEAD"],check=True,stdout=subprocess.PIPE,text=True).stdout.strip()!=HEAD:raise ValueError("source HEAD differs")
    original=load_module(script,"r3_original_snapshot")
    before=original.snapshot(source);write(output/"physical-before.json",before)
    def timeout(_sig,_frame):raise TimeoutError("new diagnostic profiling budget exhausted; no original gate result")
    prior=signal.signal(signal.SIGALRM,timeout);signal.alarm(720)
    error=None
    try:
        profile_script(script,["materialize","--source",str(source),"--output",str(output/"historical-public58")],output)
        report["status"]="EXACT_SOURCE_MATERIALIZATION_PROFILE_COMPLETED"
    except BaseException as caught:
        error=type(caught).__name__+": "+str(caught);raise
    finally:
        signal.alarm(0);signal.signal(signal.SIGALRM,prior);after=original.snapshot(source);write(output/"physical-after.json",after)
        report["error"]=error;report["elapsed_seconds"]=time.monotonic()-started;report["physical_source_unchanged"]=before==after
        report["physical_source_files"]=len(before);report["profiles"]=[]
        for path in sorted(output.glob("process-*.json")):
            value=json.loads(path.read_bytes());rows=value.pop("functions")
            value["function_count"]=len(rows);value["top_self"]=sorted(rows,key=lambda x:x["self_seconds"],reverse=True)[:15]
            value["top_cumulative"]=sorted(rows,key=lambda x:x["cumulative_seconds"],reverse=True)[:15]
            value["complete_profile_pin"]=pin(path.read_bytes());report["profiles"].append(value)
        report["complete_source_inventories"]={p.name:pin(p.read_bytes()) for p in (output/"physical-before.json",output/"physical-after.json")}
        write(output/"report.json",report)
        print("R3_MATERIALIZE_PROFILE "+json.dumps(report,sort_keys=True),flush=True)
        if before!=after:raise ValueError("physical source changed during diagnostic")
if __name__=="__main__":main()
