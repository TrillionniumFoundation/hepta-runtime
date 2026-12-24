"""Prepare independently pinned source/phase inputs; never execute project code."""
from __future__ import annotations
import argparse
import ast
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys
import traceback
import types

OBSERVER = Path('/home/qq/hia-native-read-word-inline-readers-a79e-r1/source/run_original_source_gate.py')
OBSERVER_PIN = (29786, '248248ff333339db1e53c96367631181523ba89c15d2a06df58b67248d8f8c92')
CONTEXT = Path('/home/qq/hia-native-read-word-inline-readers-a79e-r1/reference/package_context.py')
CONTEXT_PIN = (52339, 'b129fa9e77b83811d2e128424d90505e4c9c6c920870483ef44aeb23ed0e367e')

def bootstrap(path, expected):
    fd = os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_size!=expected[0]:
            raise ValueError("fixed preparer source file differs")
        raw=b""
        while len(raw)<before.st_size:
            part=os.read(fd,before.st_size-len(raw))
            if not part:raise ValueError("fixed preparer source truncated")
            raw+=part
        same=lambda v:(v.st_dev,v.st_ino,v.st_mode,v.st_nlink,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
        if os.read(fd,1) or same(before)!=same(os.fstat(fd)) or same(before)!=same(path.lstat()) or sha256(raw).hexdigest()!=expected[1]:
            raise ValueError("fixed preparer source custody differs")
        return raw
    finally:os.close(fd)

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--mode",choices=("base","phase"),required=True)
    parser.add_argument("--output",type=Path,required=True)
    for name in ("core-root","core-rows","runtime-root","runtime-rows","overlay-rows","base-inputs","selection"):
        parser.add_argument("--"+name,type=Path)
    for name in ("runtime-commit","runtime-tree","runtime-rows-sha256","base-inputs-sha256","selection-sha256"):
        parser.add_argument("--"+name)
    args=parser.parse_args()
    raw=bootstrap(OBSERVER,OBSERVER_PIN)
    helper=types.ModuleType("captured_native_read_source_observer")
    helper.__file__=str(OBSERVER)
    sys.modules[helper.__name__]=helper
    exec(compile(raw,str(OBSERVER),"exec",dont_inherit=True),helper.__dict__)
    context_raw=bootstrap(CONTEXT,CONTEXT_PIN)
    parsed=ast.parse(context_raw)
    phase_node=next(n for n in parsed.body if isinstance(n,ast.Assign) and
        any(isinstance(t,ast.Name) and t.id=="PHASE_INPUTS" for t in n.targets))
    phases=ast.literal_eval(phase_node.value)
    helper.require(set(phases)==set(helper.GROUPS),"fixed source phase vocabulary differs")
    inputs=helper.Inputs()
    inputs.read(OBSERVER,{"bytes":OBSERVER_PIN[0],"sha256":OBSERVER_PIN[1]})
    inputs.read(CONTEXT,{"bytes":CONTEXT_PIN[0],"sha256":CONTEXT_PIN[1]})
    out=args.output.absolute()
    helper.require(not out.exists() and out.parent.resolve(strict=True)==out.parent,"new private evidence output required")
    initial_names=("core_root","core_rows","runtime_root","runtime_rows","overlay_rows","runtime_commit","runtime_tree","runtime_rows_sha256")
    phase_names=("base_inputs","base_inputs_sha256","selection","selection_sha256")
    needed,absent=(initial_names,phase_names) if args.mode=="base" else (phase_names,initial_names)
    helper.require(all(getattr(args,n) is not None for n in needed) and all(getattr(args,n) is None for n in absent),
                   "closed base/phase preparation arguments required")
    if args.mode=="base":
        core,runtime=args.core_root,args.runtime_root
    else:
        original=inputs.read(args.base_inputs)
        helper.require(helper.digest(args.base_inputs_sha256,64) and helper.pin(original)["sha256"]==args.base_inputs_sha256,
                       "independent base execution input differs")
        base=helper.decode(original)
        helper.require(type(base) is dict and type(base.get("context")) is dict,"base context required")
        core,runtime=Path(base["context"]["core_root"]),Path(base["context"]["runtime_root"])
    for root in (core,runtime):
        helper.require(root.is_absolute() and root.resolve(strict=True)==root and not out.is_relative_to(root)
                       and not root.is_relative_to(out),"source/output overlap or noncanonical root")
    out.mkdir(mode=0o700)
    report={"schema":"hepta.audit.native-read-execution-input-preparation.v1","passed":False,"mode":args.mode,
            "project_code_executed":False,"native_executed":False,"release_qualified":False,"evidence_errors":[]}
    primary=None
    before=None
    try:
        helper.save(out/"OBSERVER.original.py",raw)
        helper.save(out/"PREPARER.py",bootstrap(Path(__file__).absolute(),(Path(__file__).stat().st_size,sha256(Path(__file__).read_bytes()).hexdigest())))
        if args.mode=="base":
            core_raw=inputs.read(args.core_rows,helper.CORE_ROWS_PIN)
            runtime_raw=inputs.read(args.runtime_rows)
            helper.require(helper.digest(args.runtime_rows_sha256,64) and helper.pin(runtime_raw)["sha256"]==args.runtime_rows_sha256,
                           "independent Runtime row pin required")
            core_rows,runtime_rows=helper.rows(helper.decode(core_raw)),helper.rows(helper.decode(runtime_raw))
            runtime_id={"commit":args.runtime_commit,"tree":args.runtime_tree}
            helper.require(all(helper.digest(v,40) for v in runtime_id.values()) and helper.git_tree(runtime_rows)==runtime_id["tree"]
                and helper.git_tree(core_rows)==helper.CORE["tree"],"independent complete source tree differs")
            overlay_raw=inputs.read(args.overlay_rows,helper.OVERLAY_ROWS_PIN)
            overlay=helper.rows(helper.decode(overlay_raw))
            helper.require(len(overlay)==61 and all(runtime_rows.get(n)==r for n,r in overlay.items()),"frozen Runtime package differs")
            mapped={n.removeprefix(helper.PACKAGE):{"repository_path":n,**r}
                    for n,r in overlay.items() if n.startswith(helper.PACKAGE)}
            helper.require(len(mapped)==58,"exact package member set required")
            mapping={"schema":"hepta.hia.native-read-runtime-package-source.v2","repository_path":helper.PACKAGE,
                "logical_root":".","logical_prefix":helper.LOGICAL,
                "module_prefix":helper.MODULE[:-1],
                "module_projection":{name:(helper.MODULE[:-1] if name == helper.LOGICAL+"__init__.py"
                                          else helper.MODULE+name[len(helper.LOGICAL):-3])
                                     for name in mapped if name.endswith(".py")},
                "runtime":{**runtime_id,"source_files":len(runtime_rows),"source_bytes":sum(r["bytes"] for r in runtime_rows.values()),
                           "source_rows":helper.pin(runtime_raw)},"files":mapped}
            map_raw=helper.canonical(mapping)
            helper.save(out/"PACKAGE_MAP.json",map_raw)
            context={"core_root":str(core),"runtime_root":str(runtime),
                "core_source_rows":str(args.core_rows),"core_source_rows_sha256":helper.CORE_ROWS_PIN["sha256"],
                "expected_core_commit":helper.CORE["commit"],"expected_core_tree":helper.CORE["tree"],
                "runtime_source_rows":str(args.runtime_rows),"runtime_source_rows_sha256":args.runtime_rows_sha256,
                "expected_runtime_commit":runtime_id["commit"],"expected_runtime_tree":runtime_id["tree"],
                "package_map":str(out/"PACKAGE_MAP.json"),"package_map_sha256":helper.pin(map_raw)["sha256"],
                "phase_inputs":None,"phase_inputs_sha256":None}
            config={"schema":"hepta.hia.native-read-package-execution-inputs.v1","context":context,
                    "overlay_rows":{"path":str(args.overlay_rows),**helper.OVERLAY_ROWS_PIN}}

        else:
            helper.require(base["context"]["phase_inputs"] is None and base["context"]["phase_inputs_sha256"] is None,
                           "phase preparation requires the original phase-free binding")
            base_context,core,runtime,core_rows,runtime_rows,_=helper.admit(base,inputs,out)
            selection_raw=inputs.read(args.selection)
            helper.require(helper.digest(args.selection_sha256,64) and helper.pin(selection_raw)["sha256"]==args.selection_sha256,
                           "independent phase selection pin differs")
            selection=helper.decode(selection_raw)
            helper.require(type(selection) is dict and set(selection)=={"schema","phase","files"}
                and selection["schema"]=="hepta.hia.native-read-phase-data-selection.v1"
                and type(selection["phase"]) is str and selection["phase"] in phases
                and type(selection["files"]) is dict and list(selection["files"])==sorted(selection["files"])
                and set(selection["files"])==set(phases[selection["phase"]]),
                "closed complete known phase selection required")
            phase_rows={}
            inodes=set()
            for name,row in selection["files"].items():
                helper.require(type(row) is dict and set(row)=={"path","bytes","sha256"}
                    and type(row["path"]) is str and type(row["bytes"]) is int
                    and 0<row["bytes"]<=helper.MAX_FILE and helper.digest(row["sha256"],64),
                    "closed independently pinned phase data row required")
                path=Path(row["path"])
                helper.require(path.is_absolute() and path.parent.resolve(strict=True)==path.parent
                    and all(not path.is_relative_to(root) for root in (core,runtime,out)),
                    "phase input must be a canonical external path")
                data=inputs.read(path,{k:row[k] for k in ("bytes","sha256")})
                custody=inputs.captured[str(path)][1]
                helper.require(not custody[2]&0o111 and tuple(custody[:2]) not in inodes,
                               "phase data must be separate non-executable files")
                inodes.add(tuple(custody[:2]))
                phase_rows[name]={**row,"blob":helper.blob(data),"mode":"100644"}
            map_raw=inputs.read(base_context["package_map"])
            phase={"schema":"hepta.hia.native-read-package-phase-inputs.v1","phase":selection["phase"],
                "core":dict(helper.CORE),"runtime":{"commit":base_context["expected_runtime_commit"],
                    "tree":base_context["expected_runtime_tree"]},"package_map":helper.pin(map_raw),"files":phase_rows}
            phase_raw=helper.canonical(phase)
            helper.save(out/"PHASE_INPUTS.json",phase_raw)
            config={"schema":base["schema"],"context":{**base_context,
                "phase_inputs":str(out/"PHASE_INPUTS.json"),"phase_inputs_sha256":helper.pin(phase_raw)["sha256"]},
                "overlay_rows":dict(base["overlay_rows"])}
            report["selection"]={"path":str(args.selection),**helper.pin(selection_raw)}
            report["phase"]=selection["phase"]
        context,core,runtime,core_rows,runtime_rows,phase=helper.admit(config,inputs,out)
        if phase is not None:
            helper.require(set(phase["files"])==set(phases[phase["phase"]]),"phase file closure differs")
        before={"core":helper.snapshot(core,core_rows),"runtime":helper.snapshot(runtime,runtime_rows)}
        helper.save(out/"SOURCE_BEFORE.json",helper.pretty(before))
        generated=helper.canonical(config)
        helper.save(out/"RUN_INPUTS.json",generated)
        inputs.read(out/"RUN_INPUTS.json",helper.pin(generated))
        report.update(passed=True,core=dict(helper.CORE),
            runtime={"commit":context["expected_runtime_commit"],"tree":context["expected_runtime_tree"]},
            source_files={"core":len(core_rows),"runtime":len(runtime_rows)},
            package_members=58,package_source_paths=61,
            run_inputs={"path":str(out/"RUN_INPUTS.json"),**helper.pin(generated)},
            source_rows={"core":helper.pin(inputs.read(context["core_source_rows"])),
                         "runtime":helper.pin(inputs.read(context["runtime_source_rows"]))})
    except BaseException as error:
        primary=error
        report["passed"]=False
        report["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
    finally:
        for label,action in (
            ("captured_inputs",inputs.recheck),
            ("complete_sources",lambda:helper.require(before is not None
                and helper.snapshot(core,core_rows)==before["core"]
                and helper.snapshot(runtime,runtime_rows)==before["runtime"],
                "complete source after differs"))):
            try:
                action()
                report[label+"_unchanged"]=True
            except BaseException as error:
                report["passed"]=False
                report["evidence_errors"].append(label+": "+repr(error))
                if primary is None:primary=error
                else:primary.add_note(label+": "+repr(error))
        try:
            if report.get("complete_sources_unchanged"):
                helper.save(out/"SOURCE_AFTER.json",helper.pretty(before))
            helper.save(out/"CAPTURED_INPUTS.json",helper.pretty(
                {name:helper.pin(raw) for name,(raw,_custody) in inputs.captured.items()}))
        except BaseException as error:
            report["passed"]=False
            report["evidence_errors"].append("preservation: "+repr(error))
            if primary is None:primary=error
            else:primary.add_note("preservation: "+repr(error))
        try:
            raw=helper.pretty(report)
            helper.save(out/"REPORT.json",raw)
            print(json.dumps({"passed":report["passed"],"report":str(out/"REPORT.json"),**helper.pin(raw)},sort_keys=True),flush=True)
        except BaseException as error:
            if primary is None:primary=error
            else:primary.add_note("report: "+repr(error))
    if primary is not None:raise primary
    helper.require(report["passed"],"input preparation failed")

if __name__=="__main__":
    main()
