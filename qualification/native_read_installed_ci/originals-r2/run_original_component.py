"""Observe one original native component through the fixed package entry."""
from __future__ import annotations
import argparse, hashlib, json, os, stat, sys, time, traceback, types
from pathlib import Path
OBSERVER_PIN={'bytes': 29786, 'sha256': '248248ff333339db1e53c96367631181523ba89c15d2a06df58b67248d8f8c92'}
B3={"bytes":628108,"sha256":"b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"}
B3_SOURCE="examples/hia_bootstrap/selfhost.hepta"
B3_SOURCE_PIN={"bytes":468872,"sha256":"30381e13a4a993d78d118169f4d5b91e6a6ac1dee4dc3adacc1d59b43a69da35"}
CAPACITY=1<<20
LIMITS={"address_bytes":256<<20,"core_dumpable":False,"cpu_seconds":10,
 "output_capacity":CAPACITY,"stack_bytes":8<<20,"workspace_bytes":CAPACITY}
PHASES={
 "request":("build_request",33,18,"hepta.hia.current-native-read-request-development-build.v1","declared-native-read-request-development-v1"),
 "business":("build_business",11,15,"hepta.hia.declared-native-business-development-build.v1","declared-native-read-business-development-v1"),
 "store":("build_store",6,49,"hepta.hia.declared-native-store-development-build.v1","declared-native-read-store-development-v1"),
 "artifact":("build_artifact",10,4,"hepta.hia.declared-native-artifact-development-build.v1","declared-native-read-artifact-development-v1"),
 "carrier":("build_carrier",9,14,"hepta.hia.declared-native-carrier-development-build.v1","declared-native-read-carrier-development-v1"),
 "collection":("build_current_collection",20,13,"hepta.hia.declared-hiaset01-component.v1","declared-native-hiaset01-development-v1"),
 "launcher":("build_current_launcher",8,3,"hepta.hia.declared-native-launcher-development-build.v1","declared-retained-read-launcher-development-v1")}

def initial(path,expected):
    path=Path(path)
    if not path.is_absolute() or path.parent.resolve(strict=True)!=path.parent:
        raise ValueError("canonical independent observer source required")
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
        stamp=lambda v:(v.st_dev,v.st_ino,v.st_mode,v.st_uid,v.st_gid,v.st_nlink,
                        v.st_size,v.st_mtime_ns,v.st_ctime_ns)
        if os.read(fd,1) or stamp(st)!=stamp(os.fstat(fd)) or stamp(st)!=stamp(path.lstat()) \
                or hashlib.sha256(raw).hexdigest()!=expected["sha256"]:
            raise ValueError("fixed observer origin changed")
        return raw
    finally:os.close(fd)

def source_helper(path):
    raw=initial(path,OBSERVER_PIN)
    h=types.ModuleType("native_original_component_observer")
    h.__file__=str(path);sys.modules[h.__name__]=h
    exec(compile(raw,str(path),"exec",dont_inherit=True),h.__dict__)
    return h,raw

def asserted_pin(h,inputs,path,digest):
    h.require(h.digest(digest,64),"independent full input SHA required")
    raw=inputs.read(path)
    h.require(h.pin(raw)["sha256"]==digest,"independent input identity differs: "+str(path))
    return raw

def checked_report(h,inputs,path,digest):
    raw=asserted_pin(h,inputs,path,digest);value=h.decode(raw)
    h.require(type(value) is dict,"complete report object required")
    return raw,value

def suite_ok(h,value,count,key="tests_run"):
    h.require(type(value) is dict and type(value.get(key)) is int and value[key]==count
        and all(type(value.get(k)) is int and value[k]==0
            for k in ("failures","errors","skipped","expected_failures","unexpected_successes")),
        "complete original test inventory/result differs")

def validate_native_calls(h,inputs,build,products,compiler,runner,count):
    calls=build.get("native_calls")
    h.require(type(calls) is list and len(calls)==count,"complete original native call count differs")
    seen=set();retained={};expected_attempts=[]
    admitted_images={str(compiler):B3}
    for call in calls:
        h.require(type(call) is dict and set(call)=={"case","predecessor","source","image","members",
            "receipt","original_wall_limit_seconds"},"closed original native stage required")
        label=call["case"]
        h.require(type(label) is str and label and all(c.isascii() and (c.isalnum() or c in "-_") for c in label)
            and type(call["original_wall_limit_seconds"]) is int and call["original_wall_limit_seconds"]==20,
            "original stage label/budget differs")
        receipt=call["receipt"];target=Path(receipt["produced_image"])
        h.require(target.is_absolute() and target.resolve(strict=True)==target and target.is_relative_to(products)
            and target.name in (label+".image.bin",label+".elf",label+".bundle.bin")
            and str(target) not in seen,"stage output origin differs")
        seen.add(str(target));folder=target.parent
        suffixes=(".input.bin",".output.bin",".request.json",".stdout.log",".stderr.log",".receipt.json")
        h.require(type(call["members"]) is dict and set(call["members"])=={label+s for s in suffixes},
                  "all original native streams/requests required")
        saved={s:inputs.read(folder/(label+s),call["members"][label+s]) for s in suffixes}
        original=h.decode(saved[".receipt.json"]);child=h.decode(saved[".stdout.log"])
        request=h.decode(saved[".request.json"]);predecessor=Path(request["image"])
        h.require(str(predecessor) in admitted_images and call["predecessor"]==admitted_images[str(predecessor)]
            and (predecessor==compiler or (predecessor.is_absolute()
                and predecessor.resolve(strict=True)==predecessor and predecessor.is_relative_to(products))),
            "predecessor is not the original B3 or a prior captured stage image")
        predecessor_raw=inputs.read(predecessor,call["predecessor"])
        source=saved[".input.bin"];image=inputs.read(target,call["image"])
        expected={"format":"flat-x86-64","image":str(predecessor),"image_sha256":h.pin(predecessor_raw)["sha256"],
            "source":str(folder/(label+".input.bin")),"source_sha256":h.pin(source)["sha256"],
            "capacity":CAPACITY,"workspace_size":CAPACITY,"workspace_fill":0,
            "output":str(folder/(label+".output.bin"))}
        additions={"case","input_sha256","input_bytes","artifact_sha256","format","runner_sha256",
                   "wall_elapsed_ns","produced_image","produced_bytes","produced_sha256"}
        h.require(request==expected and type(child) is dict and original==receipt and receipt.get("case")==label
            and set(receipt)==set(child)|additions and all(receipt[k]==v for k,v in child.items())
            and h.pin(source)==call["source"] and saved[".stderr.log"]==b"",
            "full original request/receipt/stream relation differs")

        h.require(0<len(image)<=CAPACITY and receipt.get("artifact_sha256")==h.pin(predecessor_raw)["sha256"]
            and receipt.get("image_sha256")==h.pin(predecessor_raw)["sha256"] and receipt.get("format")=="flat-x86-64"
            and receipt.get("runner_sha256")==runner and receipt.get("status")=="returned"
            and type(receipt.get("abi_status")) is int and receipt["abi_status"]==0
            and type(receipt.get("core_u32")) is int and receipt["core_u32"]==len(image)
            and type(receipt.get("result_u64")) is int and receipt["result_u64"]==len(image)
            and receipt.get("return_encoding")=="zero-extended-u32" and receipt.get("source_unchanged") is True
            and receipt.get("forbidden_compiler_modules_loaded")==[] and receipt.get("limits")==LIMITS
            and all(type(receipt["limits"][k]) is type(v) for k,v in LIMITS.items())
            and type(receipt.get("input_bytes")) is int and receipt["input_bytes"]==len(source)
            and receipt.get("input_sha256")==receipt.get("source_sha256")==h.pin(source)["sha256"]
            and type(receipt.get("produced_bytes")) is int and receipt["produced_bytes"]==len(image)
            and receipt.get("produced_sha256")==h.pin(image)["sha256"]
            and type(receipt.get("wall_elapsed_ns")) is int and receipt["wall_elapsed_ns"]>0,
            "original native return/source/output/limits differ")
        whole=saved[".output.bin"]
        h.require(len(whole)==CAPACITY and h.pin(whole)["sha256"]==receipt.get("output_sha256")
            and whole[:len(image)]==image and whole[len(image):]==b"\xa5"*(CAPACITY-len(image)),
            "complete original native output/tail differs")
        retained[str(target)]=h.pin(image)
        admitted_images[str(target)]=h.pin(image)
        expected_attempts.append({"case":label,"directory":str(folder),"predecessor":call["predecessor"],
                                 "source":call["source"],"verified":True,"image":call["image"]})
    attempts=build.get("native_stage_attempts")
    h.require(type(attempts) is list and len(attempts)==count and attempts==expected_attempts
        and all(type(r) is dict and r.get("verified") is True and "error" not in r for r in attempts),
        "all original stage attempts must be verified")
    return {"calls":count,"original_wall_limit_seconds":20,"full_original_request_streams_captured":True,
            "compiled_images":retained}

REQUEST_PACKAGE_DRIVERS = (
    "__init__.py", "build_request.py", "request_imports.py", "request_controls.py",
    "current_request_author.py", "CURRENT_REQUEST_SOURCE_PINS.json", "current_profile.py",
    "CURRENT_CORE_PINS.json", "schema_modules.py", "schema_contract.py", "GENERATED_PROGRAMS.json",
    "refresh_sources.py", "current_business_author.py", "RETAINED_SOURCE_PINS.json")
REQUEST_RETAINED_DRIVERS = (
    "__init__.py", "request_controls.py", "REQUEST_CONTROL_PINS.json", "current_profile.py",
    "CURRENT_CORE_PINS.json", "request_author.py", "REQUEST_SOURCE_PINS.json", "current_author.py",
    "build_store.py", "build_stdio.py", "compile_programs.py", "qualify_components.py", "stdio_author.py")

def validate_driver_sources(h,drivers,phase,module,core_rows,runtime_rows,generated_pin):
    h.require(type(drivers) is dict and drivers and all(type(n) is str for n in drivers),
              "complete captured driver pins required")
    h.require(type(generated_pin) is dict and set(generated_pin)=={"bytes","sha256"}
        and type(generated_pin["bytes"]) is int and generated_pin["bytes"]>0
        and h.digest(generated_pin["sha256"],64),"independent actual generated source pin required")
    if phase=="request":
        expected=set(REQUEST_PACKAGE_DRIVERS)|{"retained/"+n for n in REQUEST_RETAINED_DRIVERS}
        h.require(set(drivers)==expected,"original request driver inventory differs")
        selected_driver=module+".py"
    else:
        selected_driver=h.LOGICAL+module+".py"
    h.require(selected_driver in drivers,"actual phase driver missing from captured sources")
    for name,row in drivers.items():
        h.relative(name)
        if phase=="request":
            logical=("experiments/hia_native_worker_read_recovery_v1/"+name[len("retained/"):]
                     if name.startswith("retained/") else h.LOGICAL+name)
        else:
            logical=name
        if logical==h.LOGICAL+"GENERATED_PROGRAMS.json":
            expected_pin=generated_pin
        else:
            is_package=logical.startswith(h.LOGICAL)
            source_name=h.PACKAGE+logical if is_package else logical
            source_rows=runtime_rows if is_package else core_rows
            h.require(source_name in source_rows,"unselected complete driver source: "+name)
            expected_pin={k:source_rows[source_name][k] for k in ("bytes","sha256")}
        h.require(type(row) is dict and row==expected_pin,
                  "native driver is not from the selected complete source: "+name)

def collection_owner(h,value):
    h.require(type(value) is dict and set(value)=={"owner","request","result","source_after","after_ECHILD"}
        and value["source_after"] is True and value["after_ECHILD"] is True,
        "closed original collection owner envelope required")
    for key in ("request","result"):
        row=value[key]
        h.require(type(row) is dict and set(row)=={"bytes","sha256"}
            and type(row["bytes"]) is int and row["bytes"]>0 and h.digest(row["sha256"],64),
            "original collection envelope pin differs")
    owner=value["owner"]
    h.require(type(owner) is dict and h.completed(owner,20)
        and type(owner.get("qualification_seconds")) is int and type(owner.get("cleanup_seconds")) is int
        and owner.get("implementation_sha256")==h.OWNER_PIN["sha256"],
        "original collection inner 20/3 owner differs")
    return True

def validate_build(h,inputs,build,phase,context,core_rows,runtime_rows,products,compiler,generated_pin):
    module,_source_count,count,schema,profile=PHASES[phase]
    core_snapshot=h.pin(h.pretty({n:{k:r[k] for k in ("bytes","sha256")} for n,r in core_rows.items()}))
    count_field="native_compile_calls" if phase=="collection" else "native_compile_or_pack_calls"
    h.require(build.get("schema")==schema and build.get("profile")==profile and build.get("core")==h.CORE
        and build.get("catalog")==h.CATALOG_PIN and build.get("passed") is True and build.get("phase")=="completed"
        and build.get("source_after") is True and build.get("mappings_closed") is True
        and build.get("cleanup_errors")==[] and build.get("retained_B3")==B3
        and build.get("fresh_cold_campaign") is None and type(build.get("complete_core_source_files")) is int
        and build["complete_core_source_files"]==len(core_rows) and build.get("complete_core_snapshot")==core_snapshot
        and type(build.get(count_field)) is int and build[count_field]==count
        and all(build.get(k) is False for k in h.FALSE_FIELDS),
        "complete same-source original native build relation differs")
    observed=validate_native_calls(h,inputs,build,products,compiler,
        core_rows["tools/hia_selfhost_child.py"]["sha256"],count)

    validate_driver_sources(h,build.get("driver_sources"),phase,module,core_rows,runtime_rows,generated_pin)
    if phase=="request":
        schemas=build.get("schema_modules")
        h.require(type(schemas) is dict and len(schemas)==2 and build.get("native_module_owner_calls")==20
            and all(v.get("passed") is True and v.get("native_calls")==10 for v in schemas.values())
            and build.get("mapped_packer_negative_calls")==15 and len(build.get("native_executables",{}))==8,
            "complete request classic/schema/packer inventory differs")
        roles=build.get("role_controls",{});terminal=build.get("original_terminal_controls",{})
        h.require(roles.get("calls")==42 and len(roles.get("records",[]))==42
            and terminal.get("passed") is True and terminal.get("process_calls")==42
            and len(terminal.get("process_records",[]))==42
            and sum(r.get("sealed_route") is True for r in terminal["process_records"])==3
            and all(r.get("completed") is True and r.get("timed_out") is False
                and r.get("retained_descriptors_unchanged") is True and r.get("executable_after") is True
                for r in terminal["process_records"]),"original request role/terminal inventory differs")
    elif phase=="business":
        suite_ok(h,build.get("mapped_business_controls"),23)
        h.require(build["mapped_business_controls"].get("native_calls")==692
            and len(build.get("native_executables",{}))==8
            and build.get("stdio_controls",{}).get("mapped_calls")==43
            and build["stdio_controls"].get("process_calls")==27
            and len(build["stdio_controls"].get("process_records",[]))==27,
            "original business mapped/stdio/process inventory differs")

    elif phase=="store":
        controls=build.get("original_direct_controls")
        suite_ok(h,controls,3,"run")
        h.require(controls.get("process_calls")==35 and len(controls.get("process_records",[]))==35
            and all(r.get("completed") is True and r.get("timed_out") is False
                and r.get("timeout_seconds")==3 and r.get("retention_complete") is True
                and r.get("retention_errors")==[] for r in controls["process_records"])
            and build.get("native_store_engine_qualified") is False,
            "original Store direct process inventory/budgets differ")
    elif phase=="artifact":
        h.require(set(build.get("kernel_controls",{}))=={"publication","store"},"both original artifact families required")
        for family,n in (("publication",10),("store",9)):
            v=build["kernel_controls"][family];suite_ok(h,v,n)
            h.require(v.get("passed") is True and len(v.get("original_tests",[]))==n,
                      "original artifact family failed or incomplete")
    elif phase in ("carrier","launcher"):
        a,b=(10,6) if phase=="carrier" else (5,7)
        h.require(len(build.get("packer_refusals",[]))==a and len(build.get("startup_refusals",[]))==b,
                  "original complete packer/startup refusal inventory differs")
        if phase=="carrier":h.require(build.get("native_carrier_qualified") is False,"carrier authority changed")
    elif phase=="collection":
        tests=build.get("original_tests",{})
        suite_ok(h,tests.get("tests"),17,"run")
        h.require(len(tests.get("mappings_closed",[]))==7 and tests.get("cleanup_errors")==[]
            and collection_owner(h,build.get("tests_owner",{})) and len(build.get("products",{}))==4
            and len(build.get("pack_calls",[]))==4 and build.get("original_tests_changed") is False
            and build.get("native_collection_qualified") is False and build.get("production_activated") is False,
            "original collection controls/products/closure differs")
        for item in build["pack_calls"]:
            h.require(item.get("development_owner_seconds")==20 and item.get("cleanup_seconds")==3
                and collection_owner(h,item.get("owner",{})),"original collection pack owner differs")
    return observed

def prior_command(h,inputs,folder,row,argv,budget):
    h.require(row.get("argv")==argv and h.completed(row.get("owner",{}),budget)
        and row.get("qualification_seconds")==budget and row.get("cleanup_seconds")==3
        and row.get("evidence_errors")==[],"original same-source command/owner differs")
    label=row["label"]
    h.require(type(label) is str and label and "/" not in label and label not in (".",".."),"unsafe prior label")
    for stream in ("stdout","stderr"):
        inputs.read(folder/(label+"."+stream),row[stream])
    raw=inputs.read(folder/(label+"-owner.json"))
    request_raw=inputs.read(folder/(label+"-owner.json.request.json"))
    h.require(h.pin(raw)["sha256"]==row["owner"]["receipt_sha256"]
        and h.pin(request_raw)["sha256"]==row["owner"]["request_sha256"],"original owner evidence pin differs")
    request=h.decode(request_raw)
    h.require(request["command"]==argv and request["cwd"]==row["cwd"] and request["env"]==row["env"]
        and request["qualification_seconds"]==budget and request["cleanup_seconds"]==3
        and request["deadline_ns"]==request["started_ns"]+int(budget*1e9),
        "original owner command/deadline relation differs")

def record_attempts(h,report,build_raw):
    observed=h.decode(build_raw).get("native_calls")
    if type(observed) is list:
        report["recorded_native_call_attempts"]=len(observed)


def main():
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--observer",type=Path,required=True)
    p.add_argument("--inputs",type=Path,required=True)
    p.add_argument("--inputs-sha256",required=True)
    p.add_argument("--runtime-commit",required=True)
    p.add_argument("--runtime-tree",required=True)
    p.add_argument("--authors-report",type=Path,required=True)
    p.add_argument("--authors-report-sha256",required=True)
    p.add_argument("--source-report",type=Path,required=True)
    p.add_argument("--source-report-sha256",required=True)
    p.add_argument("--phase",choices=tuple(PHASES),required=True)
    p.add_argument("--compiler",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();h,observer_raw=source_helper(a.observer)
    h.require(sys.flags.isolated and sys.dont_write_bytecode and sys.executable==h.PYTHON,
              "original isolated interpreter required")
    h.require(not os.environ.get("PYTHONPYCACHEPREFIX"),"ambient bytecode refused")
    output=a.output.absolute()
    h.require(output.parent.resolve(strict=True)==output.parent and not output.exists(),"new private evidence directory required")
    inputs=h.Inputs();config_raw=asserted_pin(h,inputs,a.inputs,a.inputs_sha256)
    config=h.decode(config_raw)
    for name in ("core_root","runtime_root"):
        root=Path(config["context"][name])
        h.require(root.is_absolute() and root.resolve(strict=True)==root
            and not output.is_relative_to(root) and not root.is_relative_to(output),"output overlaps frozen source")
    output.mkdir(mode=0o700);products=output/"products"
    started=time.monotonic_ns();primary=None;before=None;build_raw=None
    report={"schema":"hepta.audit.declared-native-read-original-component.v1","status":"STARTED",
      "phase":a.phase,"commands":[],"evidence_errors":[],"native_command_started":False,
      "native_execution_observed":False,"original_outer_seconds":150,"cleanup_seconds":3,
      "native_qualification_inherited":False,"live_executed":False,
      "whole_worker_release_qualified":False,"release_qualified":False}

    try:
        inputs.read(a.observer,OBSERVER_PIN)
        context,core,runtime,core_rows,runtime_rows,phase=h.admit(config,inputs,output)
        expected_runtime={"commit":a.runtime_commit,"tree":a.runtime_tree}
        h.require(all(h.digest(v,40) for v in expected_runtime.values())
            and context["expected_runtime_commit"]==a.runtime_commit
            and context["expected_runtime_tree"]==a.runtime_tree
            and type(phase) is dict and phase["phase"]==a.phase
            and set(phase["files"])=={"GENERATED_PROGRAMS.json"},"explicit same-source phase selection differs")
        h.require({k:core_rows[B3_SOURCE][k] for k in ("bytes","sha256")}==B3_SOURCE_PIN,
                  "original retained compiler source differs")
        compiler=a.compiler
        h.require(compiler.is_absolute() and compiler.resolve(strict=True)==compiler
            and not compiler.is_relative_to(output),"canonical original retained compiler required")
        inputs.read(compiler,B3);inputs.read(core/B3_SOURCE,B3_SOURCE_PIN)
        report.update(core=h.CORE,runtime=expected_runtime,binding=h.pin(config_raw),
            source_rows={"core":h.pin(inputs.read(context["core_source_rows"])),
                         "runtime":h.pin(inputs.read(context["runtime_source_rows"]))},
            source_files={"core":len(core_rows),"runtime":len(runtime_rows)},
            retained_compiler={"path":str(compiler),**B3},package_map=h.pin(inputs.read(context["package_map"])))
        before={"core":h.snapshot(core,core_rows),"runtime":h.snapshot(runtime,runtime_rows)}
        h.save(output/"SOURCE_BEFORE.json",h.pretty(before))
        h.save(output/"DRIVER.py",inputs.read(Path(__file__).absolute()))
        h.save(output/"INPUTS.original.json",config_raw)
        h.save(output/"CORE_SOURCE_ROWS.original.json",inputs.read(context["core_source_rows"]))
        h.save(output/"RUNTIME_SOURCE_ROWS.original.json",inputs.read(context["runtime_source_rows"]))
        author_raw,author=checked_report(h,inputs,a.authors_report,a.authors_report_sha256)
        h.require(author.get("schema")=="hepta.audit.declared-native-read-source-gate.v1"
            and author.get("status")=="PASS" and author.get("action")=="authors" and author.get("group") is None
            and author.get("core")==h.CORE and author.get("runtime")==expected_runtime
            and author.get("core_source_rows")==report["source_rows"]["core"]
            and author.get("runtime_source_rows")==report["source_rows"]["runtime"]
            and author.get("programs")==12 and author.get("schema_partitions")==2
            and author.get("complete_source_unchanged") is True and len(author.get("commands",[]))==2,
            "same source requires complete actual 180/3 write/check")

        grow=phase["files"]["GENERATED_PROGRAMS.json"]
        generated=inputs.read(grow["path"],author["generated_programs"])
        h.require(author["generated_path"]==grow["path"]
            and h.pin(generated)=={k:grow[k] for k in ("bytes","sha256")},
            "actual generated bytes do not match this phase")
        base_context=dict(context);base_context.update(phase_inputs=None,phase_inputs_sha256=None)
        for mode,row in zip(("write","check"),author["commands"]):
            tail=["--"+mode,"--evidence",str(a.authors_report.parent/mode)]
            if mode=="check":tail+=["--expected-generated",grow["path"],"--expected-generated-sha256",grow["sha256"]]
            prior_command(h,inputs,a.authors_report.parent,row,h.module_argv(base_context,"refresh_sources",tail),180)
        control_raw,control=checked_report(h,inputs,a.source_report,a.source_report_sha256)
        expected_suites=[{"module":h.MODULE+n,"tests":c,"failures":0,"errors":0,"skipped":0}
                         for n,c in h.GROUPS[a.phase]]
        h.require(control.get("schema")==author["schema"] and control.get("status")=="PASS"
            and control.get("action")=="helper-controls" and control.get("group")==a.phase
            and control.get("binding")==h.pin(config_raw) and control.get("core")==h.CORE
            and control.get("runtime")==expected_runtime
            and control.get("core_source_rows")==report["source_rows"]["core"]
            and control.get("runtime_source_rows")==report["source_rows"]["runtime"]
            and control.get("suites")==expected_suites and control.get("tests")==PHASES[a.phase][1]
            and control.get("skipped")==0 and control.get("complete_source_unchanged") is True
            and len(control.get("commands",[]))==len(expected_suites),"complete original same-phase source controls required")
        for (name,count),row in zip(h.GROUPS[a.phase],control["commands"]):
            prior_command(h,inputs,a.source_report.parent,row,h.module_argv(context,name,["-v"]),90)
            h.validate_suite(inputs.read(a.source_report.parent/(row["label"]+".stderr"),row["stderr"]),count)
        report.update(authors_report={"path":str(a.authors_report),**h.pin(author_raw)},
            source_controls_report={"path":str(a.source_report),**h.pin(control_raw)},
            generated_programs={"path":grow["path"],**h.pin(generated)})
        owner_raw=inputs.read(core/h.OWNER,h.OWNER_PIN)
        owner=types.ModuleType("native_original_owned_process")
        owner.__file__=str(core/h.OWNER);sys.modules[owner.__name__]=owner
        exec(compile(owner_raw,owner.__file__,"exec",dont_inherit=True),owner.__dict__)
        tail=["--core-source-root",str(core),"--compiler",str(compiler),"--output",str(products)]
        report.update(native_command_started=True,native_execution_observed=None)
        h.run_command(owner,inputs,output,context,PHASES[a.phase][0],tail,150,"native",report)
        build_raw=inputs.read(products/"BUILD.json")
        build=h.decode(build_raw)
        report["build"]={"path":str(products/"BUILD.json"),**h.pin(build_raw)}
        report["native_observation"]=validate_build(h,inputs,build,a.phase,context,core_rows,runtime_rows,products,compiler,h.pin(generated))
        report.update(status="PASS",native_execution_observed=True,
            observed_native_call_count=PHASES[a.phase][2])

    except BaseException as error:
        primary=error
        report.update(status="FAIL",error={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()})
    finally:
        if report["native_command_started"]:
            try:
                path=products/"BUILD.json"
                if path.exists():
                    build_raw=inputs.read(path)
                    report["build"]={"path":str(path),**h.pin(build_raw)}
                    h.save(output/"BUILD.original.json",build_raw)
                    record_attempts(h,report,build_raw)
                else:report["build_report_missing"]=True
            except BaseException as error:
                report["status"]="FAIL";report["evidence_errors"].append("build preservation: "+repr(error))
                if primary is None:primary=error
                else:primary.add_note("build preservation: "+repr(error))
        after={}
        actions=[("independent-inputs",inputs.recheck)]
        if before is not None:
            actions += [
                ("core-source",lambda:after.update(core=h.snapshot(core,core_rows))),
                ("runtime-source",lambda:after.update(runtime=h.snapshot(runtime,runtime_rows))),
            ]
        for label,action in actions:
            try:
                action()
                if label=="core-source":h.require(after["core"]==before["core"],"full Core custody changed")
                if label=="runtime-source":h.require(after["runtime"]==before["runtime"],"full Runtime custody changed")
                report[label+"_after"]=True
            except BaseException as error:
                report["status"]="FAIL";report[label+"_after"]=False
                report["evidence_errors"].append(label+": "+repr(error))
                if primary is None:primary=error
                else:primary.add_note(label+": "+repr(error))

        report["complete_source_unchanged"]=(before is not None and after==before)
        if not report["complete_source_unchanged"]:
            report["status"]="FAIL"
            if primary is None:primary=ValueError("complete source capture did not close")
        report["elapsed_ns"]=time.monotonic_ns()-started
        for name,produce in (
            ("SOURCE_AFTER.json",lambda:h.pretty(after)),
            ("CAPTURED_INPUTS.json",lambda:h.pretty({n:h.pin(raw) for n,(raw,_st) in inputs.captured.items()})),
        ):
            try:h.save(output/name,produce())
            except BaseException as error:
                report["status"]="FAIL";report["evidence_errors"].append(name+": "+repr(error))
                if primary is None:primary=error
                else:primary.add_note(name+": "+repr(error))
        try:
            raw=h.pretty(report);h.save(output/"REPORT.json",raw)
            print(json.dumps({"status":report["status"],"phase":a.phase,"report":str(output/"REPORT.json"),
                **h.pin(raw)},sort_keys=True),flush=True)
        except BaseException as error:
            if primary is None:primary=error
            else:primary.add_note("final report: "+repr(error))
    if primary is not None:raise primary
    h.require(report["status"]=="PASS","native component qualification failed")

if __name__=="__main__":main()
