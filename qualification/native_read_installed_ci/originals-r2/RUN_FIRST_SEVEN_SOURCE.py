"""Run all first seven source groups once for an independently pinned public Runtime."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time
import traceback
import types

ROOT=Path('/home/qq/hia-native-read-word-inline-final-runtime-a79e-r1')
OBSERVER=Path('/home/qq/hia-native-read-word-inline-readers-a79e-r1/source/run_original_source_gate.py')
OBSERVER_PIN={'bytes': 29786, 'sha256': '248248ff333339db1e53c96367631181523ba89c15d2a06df58b67248d8f8c92'}
PREPARER=Path('/home/qq/hia-native-read-word-inline-readers-a79e-r1/source/prepare_execution_inputs.py')
PREPARER_PIN={'bytes': 14222, 'sha256': '2cb74725480206317e2f54fb73d8c177e09ec3a9d7eb2d07b8f87a752c789db3'}
BASE_INPUT=ROOT/"execution-inputs-r1/RUN_INPUTS.json"
PHASES=(("request",33),("business",11),("store",6),("artifact",10),("carrier",9),("collection",20),("launcher",8))

def initial(path,expected):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size!=expected["bytes"]:
            raise ValueError("fixed observer type or size differs")
        raw=b""
        while len(raw)<st.st_size:
            part=os.read(fd,min(65536,st.st_size-len(raw)))
            if not part:raise ValueError("fixed observer truncated")
            raw+=part
        stamp=lambda v:(v.st_dev,v.st_ino,v.st_mode,v.st_nlink,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
        if os.read(fd,1) or stamp(st)!=stamp(os.fstat(fd)) or stamp(st)!=stamp(path.lstat()) or hashlib.sha256(raw).hexdigest()!=expected["sha256"]:
            raise ValueError("fixed observer origin changed")
        return raw
    finally:os.close(fd)

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--authors-report-sha256",required=True)
    parser.add_argument("--runtime-commit",required=True)
    parser.add_argument("--runtime-tree",required=True)
    parser.add_argument("--base-inputs-sha256",required=True)
    parser.add_argument("--base-inputs-bytes",type=int,required=True)
    args=parser.parse_args()
    BASE_PIN={"bytes":args.base_inputs_bytes,"sha256":args.base_inputs_sha256}
    out=ROOT/"first-seven-source-r1"
    if out.exists():raise ValueError("new source evidence directory required")
    out.mkdir(mode=0o700)
    raw_observer=initial(OBSERVER,OBSERVER_PIN)
    helper=types.ModuleType("namespace_source_probe_observer")
    helper.__file__=str(OBSERVER);sys.modules[helper.__name__]=helper
    exec(compile(raw_observer,str(OBSERVER),"exec",dont_inherit=True),helper.__dict__)
    h=helper;inputs=h.Inputs()
    report={"schema":"hepta.audit.native-read-namespace-original-helpers.v1","status":"STARTED",
        "runtime":{"commit":args.runtime_commit,"tree":args.runtime_tree},"published":False,
        "original_runtime_40428_failure_preserved":True,"native_executed":False,
        "native_qualification_inherited":False,"whole_release_qualified":False,"phases":[],
        "helper_source_owner_seconds":90,"cleanup_seconds":3,"errors":[]}
    primary=None;before=None;started=time.monotonic_ns();original_argv=list(sys.argv)
    try:
        inputs.read(OBSERVER,OBSERVER_PIN)
        prep_raw=inputs.read(PREPARER,PREPARER_PIN)
        base_raw=inputs.read(BASE_INPUT,BASE_PIN)
        context,core,runtime,core_rows,runtime_rows,phase=h.admit(h.decode(base_raw),inputs,out)
        h.require(phase is None and context["expected_runtime_commit"]==args.runtime_commit
            and context["expected_runtime_tree"]==args.runtime_tree,"independently selected public context differs")
        before={"core":h.snapshot(core,core_rows),"runtime":h.snapshot(runtime,runtime_rows)}
        h.save(out/"SOURCE_BEFORE.json",h.pretty(before))
        author_path=ROOT/"authors-r1/REPORT.json"
        author_raw=inputs.read(author_path)
        h.require(h.digest(args.authors_report_sha256,64) and h.pin(author_raw)["sha256"]==args.authors_report_sha256,
                  "independent actual author report pin differs")
        author=h.decode(author_raw)
        h.require(author["schema"]=="hepta.audit.declared-native-read-source-gate.v1"
            and author["status"]=="PASS" and author["action"]=="authors" and author["group"] is None
            and author["binding"]==BASE_PIN and author["runtime"]==report["runtime"]
            and author["core"]==h.CORE and author["programs"]==12 and author["schema_partitions"]==2
            and author["complete_source_unchanged"] is True and len(author["commands"])==2
            and all(h.completed(c["owner"],180) for c in author["commands"]),
            "same public source requires its own full actual write/check")
        generated_path=ROOT/"authors-r1/write/GENERATED_PROGRAMS.json"
        generated=inputs.read(generated_path,author["generated_programs"])
        h.require(author["generated_path"]==str(generated_path),"actual generated path differs")
        report["authors_report"]={"path":str(author_path),**h.pin(author_raw)}
        report["generated_programs"]={"path":str(generated_path),**h.pin(generated)}
        h.save(out/"DRIVER.py",inputs.read(Path(__file__).absolute()))
        preparer=types.ModuleType("namespace_source_probe_preparer")
        preparer.__file__=str(PREPARER);sys.modules[preparer.__name__]=preparer
        exec(compile(prep_raw,str(PREPARER),"exec",dont_inherit=True),preparer.__dict__)
        for phase_name,count in PHASES:
            selection={"schema":"hepta.hia.native-read-phase-data-selection.v1",
                "phase":phase_name,"files":{"GENERATED_PROGRAMS.json":{"path":str(generated_path),**h.pin(generated)}}}
            selection_path=out/(phase_name+"-selection.json")
            selection_raw=h.canonical(selection);selection_pin=h.save(selection_path,selection_raw)
            prepared=out/(phase_name+"-inputs")
            prep_args=[str(PREPARER),"--mode","phase","--output",str(prepared),
                "--base-inputs",str(BASE_INPUT),"--base-inputs-sha256",BASE_PIN["sha256"],
                "--selection",str(selection_path),"--selection-sha256",selection_pin["sha256"]]
            phase_row={"phase":phase_name,"expected_tests":count,"preparer_argv":[sys.executable,"-I","-B",*prep_args]}
            report["phases"].append(phase_row)
            sys.argv=prep_args
            preparer.main()
            prep_report_raw=inputs.read(prepared/"REPORT.json")
            prep_report=h.decode(prep_report_raw)
            h.require(prep_report["passed"] is True and prep_report["phase"]==phase_name
                and prep_report["runtime"]==report["runtime"],"actual same-source phase preparation differs")
            phase_row["preparation_report"]={"path":str(prepared/"REPORT.json"),**h.pin(prep_report_raw)}
            run_input_path=prepared/"RUN_INPUTS.json";run_input_raw=inputs.read(run_input_path)
            phase_row["run_inputs"]={"path":str(run_input_path),**h.pin(run_input_raw)}
            phase_out=out/(phase_name+"-controls")
            gate_args=[str(OBSERVER),"--inputs",str(run_input_path),"--inputs-sha256",h.pin(run_input_raw)["sha256"],
                "--output",str(phase_out),"--action","helper-controls","--group",phase_name]
            phase_row["observer_argv"]=[sys.executable,"-I","-B",*gate_args]
            sys.argv=gate_args
            helper.main()
            gate_raw=inputs.read(phase_out/"REPORT.json");gate=h.decode(gate_raw)
            h.require(gate["status"]=="PASS" and gate["action"]=="helper-controls" and gate["group"]==phase_name
                and gate["tests"]==count and gate["skipped"]==0 and gate["runtime"]==report["runtime"]
                and gate["complete_source_unchanged"] is True
                and all(h.completed(command["owner"],90) for command in gate["commands"]),
                "complete original helper group differs")
            phase_row.update(status="PASS",tests=count,skipped=0,
                report={"path":str(phase_out/"REPORT.json"),**h.pin(gate_raw)},
                suites=gate["suites"],complete_source_unchanged=True)
            print(json.dumps({"phase":phase_name,"tests":count,"status":"PASS"}),flush=True)
        report.update(status="PASS_LOCAL_SOURCE_HELPERS",tests=sum(n for _,n in PHASES),skipped=0,
            modules=sum(len(h.GROUPS[n]) for n,_ in PHASES),phases_count=len(PHASES))
    except BaseException as error:
        primary=error;report["status"]="FAIL"
        report["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
    finally:
        sys.argv=original_argv
        for label,action in (
            ("captured-inputs",inputs.recheck),
            ("complete-source",lambda:h.require(before is not None and h.snapshot(core,core_rows)==before["core"]
                and h.snapshot(runtime,runtime_rows)==before["runtime"],"complete source after differs"))):
            try:action();report[label+"_unchanged"]=True
            except BaseException as error:
                report["status"]="FAIL";report["errors"].append(label+": "+repr(error))
                if primary is None:primary=error
                else:primary.add_note(label+": "+repr(error))
        try:
            if report.get("complete-source_unchanged"):h.save(out/"SOURCE_AFTER.json",h.pretty(before))
            h.save(out/"CAPTURED_INPUTS.json",h.pretty({path:h.pin(raw) for path,(raw,custody) in inputs.captured.items()}))
        except BaseException as error:
            report["status"]="FAIL";report["errors"].append("preservation: "+repr(error))
            if primary is None:primary=error
            else:primary.add_note("preservation: "+repr(error))
        report["elapsed_ns"]=time.monotonic_ns()-started
        try:
            p=h.save(out/"REPORT.json",h.pretty(report))
            print(json.dumps({"status":report["status"],"report":str(out/"REPORT.json"),**p},sort_keys=True),flush=True)
        except BaseException as error:
            if primary is None:primary=error
            else:primary.add_note("report: "+repr(error))
    if primary is not None:raise primary

if __name__=="__main__":main()
