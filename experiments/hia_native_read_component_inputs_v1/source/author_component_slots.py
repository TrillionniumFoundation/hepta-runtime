"""Author original NativeRead inventory/install/capsule data; execute no producer."""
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

SOURCE_PIN = {"bytes": 29786, "sha256": "7af23787a19824d5d897e7d1c415d4651e054366aa328d209fa570a7b5084002"}
NATIVE_PIN = {"bytes": 30382, "sha256": "7ac23f6103f8a5e74eb732c578975b9fbc4365944bac3a9c9fd64ebc6a5a069d"}
MODEL_PIN = {"bytes": 16589, "sha256": "d564992bc033c7723763cb117684dc0670c279d80d00270f6b5eed6d567f689c"}
# The distinct downstream observer retains its original 25 source controls.
LATE_PIN = {"bytes": 38702, "sha256": "4fafac9cdb381657156764d31df7d02a702c1d87107477aa80438c478ac7590b"}
REFERENCE = "experiments/hia_native_worker_read_82624_v1/"
TEMPLATES = {
 "CURRENT_INVENTORY_INPUTS.json": {"bytes": 14282, "sha256": "b5329b8616073d0a21af1e8ca44a64d475796632b321e4a7c4704757d83d6b99"},
 "READ_SET_INPUTS.json": {"bytes": 9471, "sha256": "ad3dd5e32b758ac423f120e22b4ab0c5a68ee079670a141515899cf375705c1e"},
 "CAPSULE_SOURCE_PINS.json": {"bytes": 11624, "sha256": "77ccc7c1ad229f6a4ebd5c9093c2e17e81fe1f1ae33cf12dd7dfcddc7096bea5"},
}
RETAINED = "experiments/hia_native_worker_read_recovery_v1/CAPSULE_SOURCE_PINS.json"
RETAINED_PIN = {"bytes": 11059, "sha256": "cfd110382a216a82be1505c6978dd7dc1c137081b93ee4c96b603b1cbc5db88d"}
KINDS = {
 "inventory": ("CURRENT_INVENTORY_INPUTS.json", {"request", "business", "store", "artifact", "carrier"}, set()),
 "read_set": ("READ_SET_INPUTS.json", {"inventory", "launcher", "collection"}, {"CURRENT_INVENTORY_INPUTS.json"}),
 "capsule": ("CAPSULE_SOURCE_PINS.json", {"install"}, {"CURRENT_INVENTORY_INPUTS.json", "READ_SET_INPUTS.json"}),
}
SCHEMA = "hepta.audit.declared-native-read-three-slot-author.v1"

def require(condition, message):
    if not condition: raise ValueError(message)

def fixed_module(path, expected, name):
    path = Path(path)
    require(path.is_absolute() and path.parent.resolve(strict=True) == path.parent, "canonical fixed source required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_size == expected["bytes"], "fixed source type/size differs")
        raw = b""
        while len(raw) < before.st_size:
            part = os.read(fd, min(65536, before.st_size-len(raw)))
            require(bool(part), "fixed source truncated"); raw += part
        stamp = lambda v: (v.st_dev,v.st_ino,v.st_mode,v.st_uid,v.st_gid,v.st_nlink,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
        require(not os.read(fd,1) and hashlib.sha256(raw).hexdigest() == expected["sha256"]
                and stamp(before) == stamp(os.fstat(fd)) == stamp(path.lstat()), "fixed source changed")
    finally: os.close(fd)
    result = types.ModuleType(name); result.__file__ = str(path); sys.modules[name] = result
    exec(compile(raw,str(path),"exec",dont_inherit=True),result.__dict__)
    return result

def external(inputs, row):
    require(type(row) is dict and set(row)=={"path","bytes","sha256"}
            and type(row["path"]) is str and Path(row["path"]).is_absolute(), "complete external pin required")
    return inputs.read(row["path"],{k:row[k] for k in ("bytes","sha256")})

def terminal(h, inputs, row, read_row, report_row, phase):
    value = h.decode(external(inputs,row))
    require(type(value) is dict and value.get("state")=="succeeded"
            and type(value.get("exit_code")) is int and value["exit_code"]==0
            and value.get("cancelled") is False and value.get("timed_out") is False
            and value.get("output_complete") is True and value.get("output_durable") is True
            and value.get("terminal_publication_confirmed") is True
            and type(value.get("job_id")) is str and value["job_id"], "original H terminal differs")
    observed = h.decode(external(inputs,read_row))
    require(type(observed) is dict and observed.get("job_id")==value["job_id"],
            "original H terminal and complete stream job differ")
    streams = {}
    for name in ("stdout","stderr"):
        stream = observed.get(name,{})
        require(type(stream) is dict and type(stream.get("text")) is str
                and type(stream.get("bytes_hex")) is str and stream.get("offset")==0
                and stream.get("eof") is True and type(stream.get("size")) is int
                and stream["size"]>=0 and stream.get("next_offset")==stream["size"],
                "complete original H stream required")
        raw = bytes.fromhex(stream["bytes_hex"])
        require(len(raw)==stream["size"] and raw.decode("utf-8","strict")==stream["text"],
                "original H stream bytes differ")
        require(value.get("log_bytes",{}).get(name)=={"seen":len(raw),"stored":len(raw)}
                and value.get("log_synced",{}).get(name) is True
                and value.get("log_truncated",{}).get(name) is False
                and value.get("log_errors",{}).get(name) is None,
                "original H terminal and stream retention differ")
        streams[name] = raw
    completion = h.decode(streams["stdout"])
    require(type(completion) is dict and set(completion)=={"status","phase","report","bytes","sha256"}
            and completion=={"status":"PASS","phase":phase,"report":report_row["path"],
                             **{k:report_row[k] for k in ("bytes","sha256")}}
            and streams["stderr"]==b"", "original H completion is not this producer report")
    return value

def data_slot(h, inputs, selected, name, identity, source_rows, author_sources):
    require(type(selected) is dict and set(selected)=={"data","author_report"}, "closed prior slot required")
    raw = external(inputs,selected["data"])
    author = h.decode(external(inputs,selected["author_report"]))
    expected_kind = next(kind for kind,row in KINDS.items() if row[0]==name)
    require(author.get("schema")==SCHEMA and author.get("status")=="PASS"
            and author.get("kind")==expected_kind and author.get("author_sources")==author_sources
            and author.get("runtime")==identity and author.get("core")==h.CORE
            and author.get("source_rows")==source_rows and author.get("complete_source_unchanged") is True
            and author.get("independent-inputs_after") is True and author.get("evidence_errors")==[]
            and all(author.get(k+"_after") is True for k in ("core-source","runtime-source","installed-directories"))
            and author.get("native_executed") is False and author.get("project_producer_executed") is False
            and author.get("original_native_budgets_changed") is False
            and author.get("whole_worker_release_qualified") is False
            and author.get("outputs")=={name:selected["data"]}, "same-source completed data author required")
    return raw,author

def physical(h, inputs, path, expected, mode):
    raw = inputs.read(path,expected)
    require(stat.S_IMODE(inputs.captured[str(Path(path))][1][2])==mode, "original physical mode differs")
    return raw

def uninstalled_cost_flat(inputs, path, expected=None):
    # compile_stage writes a new flat file under the producer's existing umask.
    # This input is read as data and is never installed or executed here.
    # Installed physical_files retain their separate, exact mode contracts.
    raw = inputs.read(path,expected)
    mode = stat.S_IMODE(inputs.captured[str(Path(path))][1][2])
    require(mode in (0o600,0o644), "uninstalled cost flat mode differs")
    return raw

def producer(h,native,late,model,inputs,selected,phase,context,core_rows,runtime_rows,current,generated,source_rows,slot_authors,directory_records):
    require(type(selected) is dict and set(selected)=={"report","terminal","terminal_read"}, "closed original producer required")
    report = h.decode(external(inputs,selected["report"]))
    state = terminal(h,inputs,selected["terminal"],selected["terminal_read"],selected["report"],phase)
    folder = Path(selected["report"]["path"]).parent
    require(Path(selected["report"]["path"]).name=="REPORT.json", "original report locator required")
    require(report.get("schema")=="hepta.audit.declared-native-read-original-component.v1"
            and report.get("status")=="PASS" and report.get("phase")==phase
            and report.get("core")==current["core"] and report.get("runtime")==current["producer"]
            and report.get("source_rows")==source_rows
            and report.get("source_files")=={"core":len(core_rows),"runtime":len(runtime_rows)}
            and report.get("package_map")==h.pin(inputs.read(context["package_map"]))
            and report.get("original_outer_seconds")==150 and report.get("cleanup_seconds")==3
            and report.get("native_execution_observed") is (phase!="inventory")
            and report.get("complete_source_unchanged") is True and report.get("evidence_errors")==[]
            and all(report.get(k+"_after") is True for k in ("independent-inputs","core-source","runtime-source"))
            and report.get("native_qualification_inherited") is False and report.get("live_executed") is False
            and report.get("whole_worker_release_qualified") is False and report.get("release_qualified") is False,
            "original producer scope/source/owner differs")
    driver_pin = NATIVE_PIN if phase in native.PHASES else LATE_PIN
    require(type(driver_pin) is dict, "downstream observer not independently selected")
    inputs.read(folder/"DRIVER.py",driver_pin)
    original = h.decode(inputs.read(folder/"INPUTS.original.json",report["binding"]))
    without_phase = lambda v: {k:x for k,x in v.items() if k not in ("phase_inputs","phase_inputs_sha256")}
    require(without_phase(original["context"])==without_phase(context), "producer entry/source context differs")
    pc,_c,_r,cr,rr,phase_input = h.admit(original,inputs,folder)
    require(cr==core_rows and rr==runtime_rows and phase_input["phase"]==phase, "producer phase differs")
    phase_files=phase_input["files"]
    require("GENERATED_PROGRAMS.json" in phase_files
            and {k:phase_files["GENERATED_PROGRAMS.json"][k] for k in ("bytes","sha256")}==h.pin(generated),
            "same actual generated bytes required")
    products = folder/"products"
    require(report.get("build",{}).get("path")==str(products/"BUILD.json"), "original BUILD locator differs")
    build_raw = external(inputs,report["build"])
    require(inputs.read(folder/"BUILD.original.json")==build_raw, "original BUILD retention differs")
    build = model.decode(build_raw); commands = report.get("commands")
    require(type(commands) is list and len(commands)==1, "single original command required")
    if phase in native.PHASES:
        require(set(phase_files)=={"GENERATED_PROGRAMS.json"}, "closed original native phase required")
        compiler_row = report["retained_compiler"]
        require({k:compiler_row[k] for k in ("bytes","sha256")}==native.B3, "original compiler differs")
        compiler = Path(compiler_row["path"]); inputs.read(compiler,native.B3)
        tail = ["--core-source-root",context["core_root"],"--compiler",str(compiler),"--output",str(products)]
        native.prior_command(h,inputs,folder,commands[0],h.module_argv(pc,native.PHASES[phase][0],tail),150)
        observed = native.validate_build(h,inputs,build,phase,pc,core_rows,runtime_rows,products,compiler,h.pin(generated))
        require(report.get("native_observation")==observed, "original native observation differs")
    else:
        required_slots={"CURRENT_INVENTORY_INPUTS.json"}
        if phase=="install": required_slots.add("READ_SET_INPUTS.json")
        require(set(phase_files)=={"GENERATED_PROGRAMS.json"}|required_slots, "closed downstream phase required")
        for name in required_slots:
            require({k:phase_files[name][k] for k in ("path","bytes","sha256")}
                    ==slot_authors[name]["outputs"][name], "original downstream data selection differs")
        prior = slot_authors["CURRENT_INVENTORY_INPUTS.json" if phase=="inventory" else "READ_SET_INPUTS.json"]
        parents = model.FAMILIES if phase=="inventory" else ("inventory","launcher","collection")
        tail = []
        for family in parents: tail += ["--"+family+"-build",prior["producer_records"][family]["products"]]
        tail += ["--output",str(products)]
        module = "current_inventory" if phase=="inventory" else "install_current_read_set"
        native.prior_command(h,inputs,folder,commands[0],h.module_argv(pc,module,tail),150)
        slot = "CURRENT_INVENTORY_INPUTS.json" if phase=="inventory" else "READ_SET_INPUTS.json"
        manifest_raw = inputs.read(phase_files[slot]["path"],{k:phase_files[slot][k] for k in ("bytes","sha256")})
        manifest = model.decode(manifest_raw)
        roots_raw = external(inputs,report["component_roots"])
        require(inputs.read(folder/"COMPONENT_ROOTS.original.json")==roots_raw,
                "original downstream component roots retention differs")
        captured_directories = late.Directories(h,inputs)
        roots,_reports,_selection = late.admit_roots(h,inputs,captured_directories,roots_raw,
                                                    phase_input,pc,folder,manifest)
        require(roots=={family:Path(prior["producer_records"][family]["products"]) for family in parents},
                "original downstream roots differ from completed prior data author")
        observed = late.validate_build(h,inputs,captured_directories,build,phase_input,pc,
                                       core_rows,runtime_rows,products,roots,manifest,manifest_raw)
        require(report.get("native_observation")==observed, "original downstream observation differs")
        captured_directories.recheck()
        directory_records.extend((Path(path),(identity,sorted(p.name for p in Path(path).iterdir())))
                                 for path,identity in captured_directories.captured.items())
        captured_directories.recheck()
    return {"report":selected["report"],"terminal":selected["terminal"],"terminal_read":selected["terminal_read"],"job_id":state["job_id"],
            "products":str(products),"build":report["build"],"build_value":build,"build_raw":build_raw}

def main():
    p = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--source-observer",type=Path,required=True); p.add_argument("--native-observer",type=Path,required=True)
    p.add_argument("--late-observer",type=Path,required=True)
    p.add_argument("--plan",type=Path,required=True); p.add_argument("--plan-sha256",required=True)
    p.add_argument("--plan-bytes",type=int,required=True); p.add_argument("--runtime-commit",required=True)
    p.add_argument("--runtime-tree",required=True); a=p.parse_args()
    h=fixed_module(a.source_observer,SOURCE_PIN,"three_slot_source")
    native=fixed_module(a.native_observer,NATIVE_PIN,"three_slot_native")
    require(type(LATE_PIN) is dict,"downstream observer not independently selected")
    late=fixed_module(a.late_observer,LATE_PIN,"three_slot_late")
    model=fixed_module(Path(__file__).absolute().with_name("component_slot_model.py"),MODEL_PIN,"three_slot_model")
    require(sys.flags.isolated and sys.dont_write_bytecode and sys.executable==h.PYTHON, "original isolated interpreter required")
    inputs=h.Inputs(); plan_raw=inputs.read(a.plan,{"bytes":a.plan_bytes,"sha256":a.plan_sha256}); plan=h.decode(plan_raw)
    require(type(plan) is dict and set(plan)=={"schema","kind","inputs","generated","predecessors","slots","output"}
            and plan["schema"]=="hepta.audit.native-read-three-slot-plan.v1" and plan["kind"] in KINDS, "closed plan required")
    name,producer_names,slot_names=KINDS[plan["kind"]]
    require(type(plan["predecessors"]) is dict and set(plan["predecessors"])==producer_names
            and type(plan["slots"]) is dict and set(plan["slots"])==slot_names, "closed predecessor set required")
    output=Path(plan["output"])
    require(output.is_absolute() and output.parent.resolve(strict=True)==output.parent and not output.exists(), "new private output required")
    config=h.decode(external(inputs,plan["inputs"]))
    context,core,runtime,core_rows,runtime_rows,phase=h.admit(config,inputs,output)
    identity={"commit":a.runtime_commit,"tree":a.runtime_tree}
    require(phase is None and identity=={"commit":context["expected_runtime_commit"],"tree":context["expected_runtime_tree"]},
            "explicit final base Runtime required")
    output.mkdir(mode=0o700); started=time.monotonic_ns(); before=None; primary=None; directories=[]
    report={"schema":SCHEMA,"status":"STARTED","kind":plan["kind"],"core":h.CORE,"runtime":identity,
            "evidence_errors":[],"native_executed":False,"project_producer_executed":False,
            "whole_worker_release_qualified":False,"outputs":{},"original_native_budgets_changed":False}
    try:
        inputs.read(a.source_observer,SOURCE_PIN); inputs.read(a.native_observer,NATIVE_PIN)
        inputs.read(a.late_observer,LATE_PIN)
        sources={Path(__file__).name:inputs.read(Path(__file__).absolute()),
                 "component_slot_model.py":inputs.read(Path(model.__file__),MODEL_PIN)}
        report["author_sources"]={n:h.pin(raw) for n,raw in sources.items()}
        for n,raw in sources.items(): h.save(output/n,raw)
        before={"core":h.snapshot(core,core_rows),"runtime":h.snapshot(runtime,runtime_rows)}
        h.save(output/"SOURCE_BEFORE.json",h.pretty(before))
        source_rows={"core":h.pin(inputs.read(context["core_source_rows"])),"runtime":h.pin(inputs.read(context["runtime_source_rows"]))}
        report["source_rows"]=source_rows
        current={"core":h.CORE,"core_snapshot":h.pin(h.pretty({n:{k:r[k] for k in ("bytes","sha256")} for n,r in core_rows.items()})),
                 "catalog":h.CATALOG_PIN,"retained_B3":native.B3,"producer":identity,"core_files":len(core_rows)}
        templates={n:model.decode(inputs.read(core/(REFERENCE+n),selected)) for n,selected in TEMPLATES.items()}
        retained=model.decode(inputs.read(core/RETAINED,RETAINED_PIN)); generated=external(inputs,plan["generated"])
        slots={}; authors={}
        for n,selected in plan["slots"].items():
            slots[n],authors[n]=data_slot(h,inputs,selected,n,identity,source_rows,report["author_sources"])
        producers={phase:producer(h,native,late,model,inputs,selected,phase,context,core_rows,runtime_rows,current,generated,source_rows,authors,directories)
                   for phase,selected in plan["predecessors"].items()}
        report["producer_records"]={p:{k:v for k,v in row.items() if k not in ("build_value","build_raw")} for p,row in producers.items()}
        raws={p:row["build_raw"] for p,row in producers.items()}
        if plan["kind"]=="inventory":
            template=templates[name]
            files={n:physical(h,inputs,Path(producers[row["component"]]["products"])/row["relative_path"],None,int(row["mode"],8))
                   for n,row in template["physical_files"].items()}
            cost_path=Path(producers["store"]["products"])/template["cost_flat"]["relative_path"]
            cost=uninstalled_cost_flat(inputs,cost_path)
            report["uninstalled_cost_flat"]={"path":str(cost_path),**h.pin(cost),
                "mode":format(stat.S_IMODE(inputs.captured[str(cost_path)][1][2]),"04o")}
            value=model.inventory_inputs(template,current,raws,files,cost)
        elif plan["kind"]=="read_set":
            template=templates[name]; inv=producers["inventory"]; launch=producers["launcher"]; collection=producers["collection"]
            inv_raw=physical(h,inputs,Path(inv["products"])/"INVENTORY.json",inv["build_value"]["inventory"],0o400)
            launcher=physical(h,inputs,Path(launch["products"])/"hia-agent-read-launcher",None,0o500)
            tools={n:physical(h,inputs,Path(collection["products"])/"transport"/n,None,0o500) for n in template["collection_products"]}
            outer={"after_ECHILD":True,"cleanup_seconds":3,"job_id":collection["job_id"],
                   "report":{k:collection["report"][k] for k in ("bytes","sha256")},"status":"succeeded","wall_seconds":150}
            value=model.read_set_inputs(template,current,slots["CURRENT_INVENTORY_INPUTS.json"],raws,inv_raw,launcher,tools,outer)
        else:
            installed=producers["install"]; build=installed["build_value"]; root=Path(build["installed_root"])
            collection=physical(h,inputs,Path(installed["products"])/"collection.hiaset",build["collection"],0o400)
            require(root==Path(installed["products"])/"depot"/h.pin(collection)["sha256"]
                    and root.resolve(strict=True)==root and stat.S_IMODE(root.stat().st_mode)==0o500, "original installed root differs")
            selected=model.decode(slots["READ_SET_INPUTS.json"])["physical_files"]
            directory_before=(h.stamp(root.stat()),sorted(p.name for p in root.iterdir()))
            require(directory_before[1]==sorted(selected), "complete installed membership differs")
            directories.append((root,directory_before))
            files={n:physical(h,inputs,root/n,{k:row[k] for k in ("bytes","sha256")},int(row["mode"],8)) for n,row in selected.items()}
            launcher=files["hia-agent-read-launcher"]; offset=176+retained["launcher_platform"]["bytes"]
            value=model.capsule_inputs(templates[name],retained,current,slots["CURRENT_INVENTORY_INPUTS.json"],
                slots["READ_SET_INPUTS.json"],raws["install"],collection,files,launcher[offset:],launcher[176:offset])
            require((h.stamp(root.stat()),sorted(p.name for p in root.iterdir()))==directory_before, "installed directory changed")
        raw=model.wire(value); report["outputs"]={name:{"path":str(output/name),**h.save(output/name,raw)}}
        inputs.read(output/name,h.pin(raw)); report["status"]="PASS"
    except BaseException as error:
        primary=error; report.update(status="FAIL",error={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()})
    finally:
        finalize(h,inputs,output,report,before,core,runtime,core_rows,runtime_rows,started,primary,directories)

def finalize(h,inputs,output,report,before,core,runtime,core_rows,runtime_rows,started,primary,directories):
    after={}; actions=[("independent-inputs",inputs.recheck)]
    if before is not None:
        actions += [("core-source",lambda:after.update(core=h.snapshot(core,core_rows))),
                    ("runtime-source",lambda:after.update(runtime=h.snapshot(runtime,runtime_rows)))]
    def check_directories():
        for root,original in directories:
            require(root.resolve(strict=True)==root
                    and (h.stamp(root.stat()),sorted(p.name for p in root.iterdir()))==original,
                    "installed directory changed before finalization")
    actions.append(("installed-directories",check_directories))
    for label,action in actions:
        try: action(); report[label+"_after"]=True
        except BaseException as error:
            report[label+"_after"]=False; report["status"]="FAIL"; report["evidence_errors"].append(label+": "+repr(error))
            if primary is None: primary=error
            else: primary.add_note(label+": "+repr(error))
    report["complete_source_unchanged"]=before is not None and after==before
    if not report["complete_source_unchanged"]:
        report["status"]="FAIL"
        if primary is None: primary=ValueError("complete source changed")
    report["elapsed_ns"]=time.monotonic_ns()-started
    for n,produce in (("SOURCE_AFTER.json",lambda:h.pretty(after)),
                      ("CAPTURED_INPUTS.json",lambda:h.pretty({p:h.pin(raw) for p,(raw,_s) in inputs.captured.items()}))):
        try: h.save(output/n,produce())
        except BaseException as error:
            report["status"]="FAIL"; report["evidence_errors"].append(n+": "+repr(error))
            if primary is None: primary=error
            else: primary.add_note(n+": "+repr(error))
    try:
        raw=h.pretty(report); h.save(output/"REPORT.json",raw)
        print(json.dumps({"status":report["status"],"report":str(output/"REPORT.json"),**h.pin(raw)},sort_keys=True))
    except BaseException as error:
        if primary is None: primary=error
        else: primary.add_note("final report: "+repr(error))
    if primary is not None: raise primary
    require(report["status"]=="PASS", "data author failed")

if __name__=="__main__": main()
