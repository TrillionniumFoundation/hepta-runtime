"""Own bounded evidence phases; preserve each raw terminal result before admission."""
from __future__ import annotations
import argparse,hashlib,json,os,signal,subprocess,sys,time,traceback
from pathlib import Path
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def save(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
    with path.open("xb") as f:os.fchmod(f.fileno(),0o600);f.write(raw);f.flush();os.fsync(f.fileno())
    if path.read_bytes()!=raw:raise ValueError("outer durable output differs")
    return pin(raw)
def absent(pid):
    try:os.killpg(pid,0)
    except ProcessLookupError:return True
    return False
def run(argv,root,name,deadline):
    before=time.monotonic_ns();process=None;timed=False;error=None;returncode=None
    with (root/(name+".stdout")).open("xb") as stdout,(root/(name+".stderr")).open("xb") as stderr:
        try:
            process=subprocess.Popen(argv,stdout=stdout,stderr=stderr,start_new_session=True)
            remaining=deadline-time.monotonic()
            if remaining<=0:raise subprocess.TimeoutExpired(argv,0)
            returncode=process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            timed=True
        except BaseException as e:error={"type":type(e).__name__,"error":str(e)}
        cleanup_start=time.monotonic();cleanup_deadline=cleanup_start+3
        cleanup_error=None
        try:
            if process is not None and process.poll() is None:
                os.killpg(process.pid,signal.SIGTERM)
                remaining=cleanup_deadline-time.monotonic()
                if remaining>0:
                    try:process.wait(timeout=remaining)
                    except subprocess.TimeoutExpired:pass
                if process.poll() is None:
                    os.killpg(process.pid,signal.SIGKILL)
                    process.wait(timeout=max(.001,cleanup_deadline-time.monotonic()))
            if process is not None:returncode=process.returncode
        except BaseException as e:cleanup_error={"type":type(e).__name__,"error":str(e)}
        stdout.flush();stderr.flush();os.fsync(stdout.fileno());os.fsync(stderr.fileno())
        ended=time.monotonic_ns()
    group_absent=process is not None and process.returncode is not None and absent(process.pid)
    reaped=False
    if process is not None and process.returncode is not None:
        try:os.waitpid(process.pid,os.WNOHANG)
        except ChildProcessError:reaped=True
    row={"argv":argv,"started_monotonic_ns":str(before),"ended_monotonic_ns":str(ended),
         "deadline_monotonic_ns":str(int(deadline*1e9)),"pid":None if process is None else process.pid,
         "returncode":returncode,"timed_out":timed,"error":error,"cleanup_error":cleanup_error,
         "cleanup_seconds":time.monotonic()-cleanup_start,"group_absent":group_absent,"leader_reaped":reaped,
         "stdout":pin((root/(name+".stdout")).read_bytes()),"stderr":pin((root/(name+".stderr")).read_bytes())}
    save(root/(name+".outer.json"),row)
    if timed or error or cleanup_error or returncode!=0 or not group_absent or not reaped or row["cleanup_seconds"]>3 or time.monotonic()>deadline:
        raise RuntimeError("actual outer phase HOLD: "+name)
    return row
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--mode",choices=("restore","construct","compare"),required=True);ap.add_argument("--root",type=Path,required=True);ap.add_argument("--source",type=Path,required=True);ap.add_argument("--observer",type=Path,required=True);ap.add_argument("--self-sha256",required=True)
    a=ap.parse_args();start=time.monotonic();limit=300 if a.mode=="restore" else 180;deadline=start+limit
    assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
    observer=a.observer.absolute();root=a.root.absolute();source=a.source.absolute()
    if a.mode=="restore":root.mkdir(mode=0o700)
    own=Path(__file__).absolute().read_bytes()
    if pin(own)["sha256"]!=a.self_sha256:raise ValueError("exact outer source pin")
    pins=json.loads((observer/"observer-pins.json").read_bytes())
    for name,wanted in pins.items():
        actual=(observer/name).read_bytes()
        if pin(actual)!=wanted:raise ValueError("complete observer source pin "+name)
    script=observer/".github/scripts";python=[sys.executable,"-I","-B"]
    result={"schema":"hepta.opcode-native.outer-terminal.v1","mode":a.mode,"passed":False,"budget_seconds":limit,"cleanup_seconds":3,
            "whole_cold_qualified":False,"observer_source_pins":pins,"child_rows":[]}
    try:
        if a.mode=="restore":
            transport=script/"read_original_artifact.py"
            result["child_rows"].append(run(python+[str(transport),"d93_core",str(root/"transport"),pins[".github/scripts/read_original_artifact.py"]["sha256"]],root,"transport",deadline))
            restore=script/"restore_opcode_inputs.py"
            result["child_rows"].append(run(python+[str(restore),"--source",str(source),"--transport",str(root/"transport"),"--output",str(root/"inputs"),
                "--proof",str(observer/"inputs/source-custody.json"),"--self-sha256",pins[".github/scripts/restore_opcode_inputs.py"]["sha256"],"--deadline-ns",str(int(deadline*1e9))],root,"input-restoration",deadline))
            work=root/"inputs"
        else:
            work=root/a.mode;native=script/"run_opcode_native.py"
            cmd=python+[str(native),"--source",str(source),"--inputs",str(root/"inputs"),"--output",str(work),"--mode",a.mode,
                "--self-sha256",pins[".github/scripts/run_opcode_native.py"]["sha256"],"--owner-sha256",pins[".github/scripts/opcode_process_owner.py"]["sha256"],"--deadline-ns",str(int(deadline*1e9))]
            if a.mode=="compare":cmd+=["--construction",str(root/"construct")]
            result["child_rows"].append(run(cmd,root,a.mode,deadline))
        report_raw=(work/"report.json").read_bytes();report=json.loads(report_raw)
        if not report["passed"] or (work/"failure.json").exists():raise ValueError("inner work did not complete")
        for name,wanted in pins.items():
            if pin((observer/name).read_bytes())!=wanted:raise ValueError("observer source changed")
        if Path(__file__).absolute().read_bytes()!=own:raise ValueError("outer source changed")
        result.update(passed=True,report=pin(report_raw),elapsed_seconds=time.monotonic()-start)
        save(root/(a.mode+"-terminal.json"),result)
        if time.monotonic()>deadline:raise TimeoutError("terminal durable output late")
        print("OPCODE_PHASE_TERMINAL "+json.dumps({"mode":a.mode,"passed":True,"report":pin(report_raw),"elapsed_seconds":time.monotonic()-start}),flush=True)
        if time.monotonic()>deadline:raise TimeoutError("terminal flush late")
    except BaseException as e:
        result.update(passed=False,error_type=type(e).__name__,error=str(e),traceback=traceback.format_exc(),elapsed_seconds=time.monotonic()-start)
        save(root/(a.mode+"-HOLD.json"),result)
        print("OPCODE_PHASE_HOLD "+json.dumps({"mode":a.mode,"error":str(e)}),flush=True)
        raise
if __name__=="__main__":main()
