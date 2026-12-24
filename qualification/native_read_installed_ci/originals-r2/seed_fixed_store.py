"""Execute only the original seven fixed-Authority Store seed calls.

This external adapter imports the authentic captured package namespace. It
does not publish an ordinary Worker BUILD or grant Runtime/release authority.
"""
from __future__ import annotations
import argparse,ast,hashlib,importlib,importlib.util,json,os,stat,sys,time,traceback,types
from pathlib import Path
SCHEMA="hepta.audit.native-read-fixed-store-seed.v1"
PLAN_SCHEMA="hepta.audit.native-read-fixed-store-seed-plan.v1"
CORE={"commit":"c55348220e0195db2ba6c14cf171e3a92dbe392d","tree":"3ff1ad07a5a9665ce055f954b0fa3cc12295d8e1"}
RUNTIME={'commit': '3fd632b7da24959d0fffeff05c463baacfa9ffb5', 'tree': '4df53d2f528271dad507e17a804e91fb31d87c64'}
HELPER_PIN={'bytes': 29786, 'sha256': '248248ff333339db1e53c96367631181523ba89c15d2a06df58b67248d8f8c92'}
PROJECTION_PIN={'bytes': 8339, 'sha256': 'd2e5ff91df80e21aac4a0fb776cc877e201795b2898183638f4d23d02e04c6dc'}
READER_PIN={'bytes': 61923, 'sha256': '7e0828cc95cea64695ee82dd0830a5f2d35cd566ebbddf04dd2bbabce0e0b171'}
PRODUCER_PIN={"bytes":61043,"sha256":"d45a8143cdece865893f49510eaaf182bff2c61d2503e6da91dbfeb0614fc679"}
ENTRY_PIN={"bytes":11666,"sha256":"a8f7b2f45f0251dad8e8cb50a6a13c25e09afc1be2a430fd68a9a35b3391ceed"}
CONTEXT_PIN={"bytes":52339,"sha256":"b129fa9e77b83811d2e128424d90505e4c9c6c920870483ef44aeb23ed0e367e"}
AUTHORITY_PATH="/home/qq/hia-native-read-rust-mcp-a79e-r1/authority-preparation-r1/authority.json"
AUTHORITY_PIN={"bytes":305,"sha256":"5be89e98ab0c492f8358a60f549aa6faef546152c2fc99d5c33e3390527e1ac7"}
STATE_ROOT="/home/qq/hia-native-read-rust-mcp-a79e-r1/store"
AUTHORITY_KEYS={"controller_state_dir","execution_mode","host","remote_state_dir","ssh_target","worker_state_root"}
CASES=("store-initialize","artifact-put-text","artifact-get-text","artifact-put-binary","artifact-get-binary","store-seed-artifacts","store-reopen-artifacts")
PLAN_KEYS={"schema","core","runtime","run_inputs","source_helper","projection","ordinary_reader","authority","ordinary_report","ordinary_build","word_roots","output"}
REF_NAMES=("run_inputs","source_helper","projection","ordinary_reader","authority","ordinary_report","ordinary_build")
SLOTS=("GENERATED_PROGRAMS.json","CURRENT_INVENTORY_INPUTS.json","READ_SET_INPUTS.json","CAPSULE_SOURCE_PINS.json","WORD_LAUNCHER_INSTALL_FIXTURES.json","WORD_READ_SET_INPUTS.json","WORD_CAPSULE_INPUTS.json","WORD_READ_WORKER_INPUTS.json","WORD_READ_WORKER_ORIGINAL_FIXTURES.json")
BUDGETS={"wall_seconds":20,"cleanup_seconds":3,"native_process_seconds":3,"CPU_seconds":10,"address_bytes":2<<30,"output_bytes":8<<20,"file_bytes":(64<<20)+4096}
MAX_FILE=64<<20
ENTRY="hia/authoring/native_read_declared_v1/run_package.py"
CONTEXT="hia/authoring/native_read_declared_v1/package_context.py"
LOGICAL="experiments/hia_native_worker_read_declared_v1/qualify_word_read_worker.py"
MODULE="hia_native_worker_read_declared_v1.qualify_word_read_worker"
EXTERNAL_NAMES=("fixed_store_source_helper","fixed_store_projection","fixed_store_original_reader")
def require(ok,message):
    if not ok:raise ValueError(message)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def stamp(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def unique(items):
    out={}
    for k,v in items:require(k not in out,"duplicate input field");out[k]=v
    return out
def nonfinite(value):raise ValueError("nonfinite input: "+value)
def decode(raw):return json.loads(raw,object_pairs_hook=unique,parse_constant=nonfinite)
def pretty(value):return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def digest(value):return type(value) is str and len(value)==64 and value!="0"*64 and all(c in "0123456789abcdef" for c in value)

def file_ref(value):
    require(type(value) is dict and set(value)=={"path","bytes","sha256"},"closed independent file reference required")
    absolute(value["path"])
    require(type(value["bytes"]) is int and 0<value["bytes"]<=MAX_FILE and digest(value["sha256"]),"bounded independent file pin required")
    return {k:value[k] for k in ("bytes","sha256")}
def absolute(value):
    require(type(value) is str and value.startswith("/") and "\0" not in value
            and all(p not in ("",".","..") for p in value.split("/")[1:]),"explicit canonical absolute path required")
    return Path(value)
def validate_plan(plan):
    require(type(plan) is dict and set(plan)==PLAN_KEYS and plan["schema"]==PLAN_SCHEMA,"closed fixed Store plan required")
    require(plan["core"]==CORE and plan["runtime"]==RUNTIME,"same published source pair required")
    for key in REF_NAMES:file_ref(plan[key])
    for key,expected in (("source_helper",HELPER_PIN),("projection",PROJECTION_PIN),("ordinary_reader",READER_PIN),("authority",AUTHORITY_PIN)):
        require(file_ref(plan[key])==expected,"independent fixed source/authority pin differs: "+key)
    require(plan["authority"]["path"]==AUTHORITY_PATH,"original fixed Authority path required")
    roots=plan["word_roots"]
    require(type(roots) is dict and set(roots)=={"read_set","capsule"},"two closed original word roots required")
    values=[absolute(roots[k]) for k in ("read_set","capsule")]
    require(len(set(values))==2,"word roots must be distinct")
    output=absolute(plan["output"]);state=Path(STATE_ROOT)
    for target in [*values,*[Path(plan[k]["path"]) for k in REF_NAMES]]:
        require(not output.is_relative_to(target) and not target.is_relative_to(output)
                and not state.is_relative_to(target) and not target.is_relative_to(state),"seed state/output overlaps an independent input")
    require(not output.is_relative_to(state) and not state.is_relative_to(output),"seed output overlaps fixed state")
    return output
def capture(path,expected=None,maximum=MAX_FILE):
    path=Path(path);require(path.is_absolute() and path.parent.resolve(strict=True)==path.parent,"canonical input parent required")
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    primary=None;result=None
    try:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<=before.st_size<=maximum,"bounded single-link input required")
        if expected is not None:require(before.st_size==expected["bytes"],"input extent differs")
        chunks=[];left=before.st_size
        while left:
            data=os.read(fd,min(left,65536));require(data,"captured input truncated");chunks.append(data);left-=len(data)
        require(not os.read(fd,1) and stamp(before)==stamp(os.fstat(fd))==stamp(path.lstat()),"captured input custody changed")
        raw=b"".join(chunks);require(expected is None or pin(raw)==expected,"captured input bytes differ")
        result=(raw,stamp(before))
    except BaseException as error:primary=error
    try:os.close(fd)
    except BaseException as error:
        if primary is None:primary=error
        else:primary.add_note("capture descriptor close: "+repr(error))
    if primary is not None:raise primary
    return result
def save(path,raw,mode=0o400):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    stream=None;primary=None
    try:
        stream=os.fdopen(fd,"wb",closefd=False)
        require(stream.write(raw)==len(raw),"short evidence write");stream.flush();os.fsync(stream.fileno())
    except BaseException as error:primary=error
    if stream is not None:
        try:stream.close()
        except BaseException as error:
            if primary is None:primary=error
            else:primary.add_note("evidence stream close: "+repr(error))
    try:os.close(fd)
    except BaseException as error:
        if primary is None:primary=error
        else:primary.add_note("evidence descriptor close: "+repr(error))
    if primary is not None:raise primary
    return pin(raw)
def load_module(raw,path,name,register=True):
    require(name not in sys.modules,"external bootstrap module already loaded")
    spec=importlib.util.spec_from_file_location(name,path)
    require(spec is not None and spec.origin==str(path),"original module origin required")
    module=importlib.util.module_from_spec(spec)
    if register:sys.modules[name]=module
    try:exec(compile(raw,str(path),"exec",dont_inherit=True),module.__dict__)
    except BaseException:
        if register:sys.modules.pop(name,None)
        raise
    return module
def module_origin(module,path,registered):
    require(module.__file__==str(path) and module.__spec__.origin==str(path)
            and (sys.modules.get(module.__name__) is module if registered else module.__name__ not in sys.modules),
            "complete private bootstrap origin changed")
def add_error(primary,report,label,error):
    report["passed"]=False;report["status"]="FAIL"
    report["evidence_errors"].append({"phase":label,"type":type(error).__name__,"message":str(error)})
    if primary is None:return error
    primary.add_note(label+": "+repr(error));return primary

def validate_authority(raw):
    require(pin(raw)==AUTHORITY_PIN,"independent complete Authority bytes differ")
    value=decode(raw)
    require(type(value) is dict and set(value)==AUTHORITY_KEYS
            and value["host"]=="ai395" and value["execution_mode"]=="operator"
            and value["worker_state_root"]==STATE_ROOT,"fixed six-field Authority differs")
    for k in ("controller_state_dir","remote_state_dir","worker_state_root"):absolute(value[k])
    return value

def check_prior(h,inputs,plan,context,source_rows,manifest,manifest_raw,component_inputs):
    raw=inputs.read(plan["ordinary_report"]["path"],file_ref(plan["ordinary_report"]));prior=h.decode(raw)
    build_raw=inputs.read(plan["ordinary_build"]["path"],file_ref(plan["ordinary_build"]));build=h.decode(build_raw)
    root=Path(plan["ordinary_report"]["path"]).parent;products=root/"products"
    require(h.pretty(prior)==raw and h.pretty(build)==build_raw,"original report encoding differs")
    require(prior.get("schema")=="hepta.audit.declared-native-read-original-component.v1"
            and prior.get("phase")=="ordinary" and prior.get("status")=="PASS"
            and prior.get("core")==CORE and prior.get("runtime")==RUNTIME
            and prior.get("source_rows")==source_rows and prior.get("binding")==file_ref(plan["run_inputs"])
            and prior.get("complete_source_unchanged") is True and prior.get("native_execution_observed") is True
            and prior.get("native_command_started") is True and prior.get("native_qualification_inherited") is False
            and prior.get("whole_worker_release_qualified") is False and prior.get("release_qualified") is False
            and prior.get("evidence_errors")==[] and prior.get("original_component_roots")==plan["word_roots"]
            and prior.get("build")==plan["ordinary_build"]
            and Path(plan["ordinary_build"]["path"])==products/"BUILD.json","actual same-source complete ordinary antecedent required")
    commands=prior.get("commands")
    require(type(commands) is list and len(commands)==1 and type(commands[0]) is dict,"one original ordinary owner required")
    row=commands[0];owner=row.get("owner")
    require(type(owner) is dict and h.completed(owner,150),"original 150/3 ordinary owner incomplete")
    argv=h.module_argv(context,"qualify_word_read_worker",["--read-set-root",plan["word_roots"]["read_set"],
         "--capsule-root",plan["word_roots"]["capsule"],"--output",str(products)])
    env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TZ":"UTC","PYTHONDONTWRITEBYTECODE":"1",
         "PYTHONPATH":context["core_root"],"TMPDIR":str(root/"native-temporary")}
    require(row.get("label")=="native" and row.get("argv")==argv and row.get("env")==env
            and row.get("cwd")==context["core_root"] and row.get("qualification_seconds")==150
            and row.get("cleanup_seconds")==3,"ordinary invocation differs")
    receipt=inputs.read(root/"native-owner.json");request=inputs.read(root/"native-owner.json.request.json")
    require(pin(receipt)["sha256"]==owner.get("receipt_sha256") and pin(request)["sha256"]==owner.get("request_sha256")
            and owner.get("implementation_sha256")==h.OWNER_PIN["sha256"],"ordinary owner originals differ")
    record=h.decode(receipt);requested=h.decode(request)
    require(record=={k:v for k,v in owner.items() if k not in ("receipt_sha256","supervisor_returncode")},
            "ordinary owner record differs")
    require(requested.get("command")==argv and requested.get("cwd")==context["core_root"] and requested.get("env")==env
            and requested.get("qualification_seconds")==150 and requested.get("cleanup_seconds")==3
            and type(requested.get("started_ns")) is int
            and requested.get("deadline_ns")==requested["started_ns"]+150000000000,"ordinary owner request differs")
    for stream in ("stdout","stderr"):
        data=inputs.read(root/("native."+stream))
        require(pin(data)==row.get(stream) and data.decode("utf-8","strict")==row.get(stream+"_text"),"ordinary full stream differs")
    require(build.get("schema")=="hepta.hia.declared-word-read-worker-development.v1"
            and build.get("profile")=="declared-native-word-read-worker-development-v1"
            and build.get("core")==CORE and build.get("catalog")==h.CATALOG_PIN
            and build.get("passed") is True and build.get("phase")=="completed" and build.get("source_after") is True
            and build.get("cleanup_errors")==[] and build.get("complete_core_snapshot")==manifest["core_snapshot"]
            and build.get("source_manifest")==pin(manifest_raw) and build.get("budgets")==BUDGETS
            and build.get("installed_root")==str(component_inputs["installed"])
            and build.get("original_components")==manifest["components"]
            and build.get("release_set")==manifest["release_set"] and build.get("capsule")==manifest["capsule"]
            and build.get("native_identity")==manifest["native_identity"]
            and build.get("identity_bindings")==component_inputs["identity"]["bindings"],
            "original finite ordinary BUILD differs")
    require(all(build.get(k) is True for k in ("native_worker_stdio_invoked","finite_read_component_passed",
            "cursor_reopen_component_passed","artifact_reopen_component_passed","native_store_ready_observed",
            "complete_role_set_selected","original_installed_outputs_after"))
            and all(build.get(k) is False for k in (*h.FALSE_FIELDS,"runtime_provider_integrated",
                "python_worker_used","python_store_used","subject_issued")),"original ordinary scope differs")
    calls=build.get("native_calls");observation=prior.get("native_observation")
    require(type(calls) is list and 15<=len(calls)<=30 and type(observation) is dict
            and build.get("completed_native_processes")==len(calls)
            and prior.get("observed_native_call_count")==len(calls)
            and observation.get("native_call_count")==len(calls) and observation.get("completed_controls")==8
            and build.get("completed_controls")==8 and observation.get("all_full_pipe_outputs_reconciled") is True,
            "complete ordinary case inventory differs")
    return {"report":plan["ordinary_report"],"build":plan["ordinary_build"],
            "native_calls":len(calls),"source_rows":source_rows,"original_owner":pin(receipt),
            "h_terminal_verification":"outside child; required separately from the parent observer"}

def check_seed_result(h,report):
    calls=report["native_calls"];controls=report["controls"]
    require([r.get("case") for r in calls]==list(CASES) and len(calls)==7,"original seven-call prefix differs")
    require(all(r.get("passed") is True and type(r.get("native_returncode")) is int
                and r["native_returncode"]==0 and h.completed(r.get("owner",{}),20)
                and r.get("pipe_boundary_observed") is True and r.get("original_after_ECHILD") is True for r in calls),
            "seed native call/owner did not complete")
    require(type(controls) is list and [c.get("name") for c in controls]==["native-store-initialized","native-artifacts-published-and-committed"]
            and all(c.get("passed") is True for c in controls) and controls[1].get("actual_rows")==2
            and report.get("native_store_ready_observed") is True,"original seed controls differ")
    artifacts=controls[1].get("artifacts")
    require(type(artifacts) is dict and set(artifacts)=={"text","binary"},"two original native artifact references required")
    return artifacts

def directory_identity(info):
    return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid)
def create_state_root(path):
    path=Path(path)
    require(str(path)==STATE_ROOT and path.parent.resolve(strict=True)==path.parent,"fixed original state parent required")
    before=path.parent.lstat()
    require(stat.S_ISDIR(before.st_mode) and not (stat.S_IMODE(before.st_mode)&0o022),"private state parent required")
    pfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    state_fd=None
    try:
        require(directory_identity(os.fstat(pfd))==directory_identity(before)==directory_identity(path.parent.lstat()),
                "state parent identity changed")
        os.mkdir(path.name,0o700,dir_fd=pfd)
        state_fd=os.open(path.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=pfd)
        state_info=os.fstat(state_fd)
        require(stat.S_IMODE(state_info.st_mode)==0o700 and state_info.st_uid==os.getuid()
                and directory_identity(state_info)==directory_identity(path.lstat()),"new private state root identity differs")
        os.mkdir("artifacts",0o700,dir_fd=state_fd)
        artifacts=(path/"artifacts").lstat()
        require(stat.S_ISDIR(artifacts.st_mode) and stat.S_IMODE(artifacts.st_mode)==0o700,
                "new private artifacts directory differs")
        return {"parent_fd":pfd,"state_fd":state_fd,"parent":directory_identity(before),
                "state":directory_identity(state_info),"artifacts":directory_identity(artifacts)}
    except BaseException as primary:
        for fd in (state_fd,pfd):
            if fd is not None:
                try:os.close(fd)
                except BaseException as error:primary.add_note("state descriptor close: "+repr(error))
        raise
def recheck_state_root(custody):
    path=Path(STATE_ROOT)
    require(directory_identity(os.fstat(custody["parent_fd"]))==custody["parent"]==directory_identity(path.parent.lstat())
            and directory_identity(os.fstat(custody["state_fd"]))==custody["state"]==directory_identity(path.lstat())
            and directory_identity((path/"artifacts").lstat())==custody["artifacts"],"fixed state directory custody changed")

def bootstrap_package(h,inputs,context,runtime,runtime_rows):
    for name,expected in ((ENTRY,ENTRY_PIN),(CONTEXT,CONTEXT_PIN)):
        require({k:runtime_rows[name][k] for k in ("bytes","sha256")}==expected,"original bootstrap source row differs")
        inputs.read(runtime/name,expected)
    entry_raw=inputs.read(runtime/ENTRY,ENTRY_PIN)
    # This private caller object is intentionally not inserted as a fake project
    # module. Its real path, full source bytes, and function origins are retained.
    entry=load_module(entry_raw,runtime/ENTRY,"fixed_store_captured_run_package",register=False)
    parsed=argparse.Namespace(**{name:(Path(value) if name in entry._PATH_ARGUMENTS and value is not None else value)
                                  for name,value in context.items()},
                              module=MODULE,module_arguments=["--"])
    package=entry.load_context_source(parsed)
    selected_inputs,selected,tail=entry.arguments(package,parsed)
    require(selected==MODULE and tail==[],"closed original package selection differs")
    pc=package.PackageContext(selected_inputs)
    require(dict(pc.core)==CORE and dict(pc.runtime)==RUNTIME,"captured package source pair differs")
    return entry,package,pc

def roots_are_separate(plan,core,runtime,phase,output):
    state=Path(STATE_ROOT);roots={k:Path(v) for k,v in plan["word_roots"].items()}
    for root in roots.values():
        require(root.resolve(strict=True)==root and root.is_dir(),"canonical original component root required")
    sources=(core,runtime)
    for target in (output,state,*roots.values()):
        require(all(not target.is_relative_to(r) and not r.is_relative_to(target) for r in sources),"execution/input overlaps source")
    for row in phase["files"].values():
        p=Path(row["path"])
        require(not p.is_relative_to(state) and not state.is_relative_to(p),"phase input overlaps fixed state")
    require(not roots["read_set"].is_relative_to(roots["capsule"])
            and not roots["capsule"].is_relative_to(roots["read_set"]),"word roots overlap")
    return roots

def strict_state_snapshot(h,inputs,root):
    pending=[(Path(root),"")];result={};directories={}
    while pending:
        parent,prefix=pending.pop();before=parent.lstat()
        require(stat.S_ISDIR(before.st_mode),"state directory required")
        with os.scandir(parent) as entries:
            selected=sorted(entries,key=lambda e:e.name)
        for entry in selected:
            name=prefix+entry.name;path=Path(entry.path);info=path.lstat()
            if stat.S_ISDIR(info.st_mode):
                result[name]={"kind":"directory","mode":format(stat.S_IMODE(info.st_mode),"04o")}
                pending.append((path,name+"/"))
            else:
                require(stat.S_ISREG(info.st_mode) and info.st_nlink==1,"nonregular state member refused")
                raw=inputs.read(path)
                require(stamp(info)==stamp(path.lstat()),"state member identity changed")
                result[name]={"kind":"file","mode":format(stat.S_IMODE(info.st_mode),"04o"),**pin(raw)}
        require(stamp(before)==stamp(parent.lstat()),"state directory changed during enumeration")
        directories[str(parent)]=stamp(before)
    return result,directories

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--plan",type=Path,required=True)
    parser.add_argument("--plan-bytes",type=int,required=True)
    parser.add_argument("--plan-sha256",required=True)
    a=parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not os.environ.get("PYTHONPYCACHEPREFIX"),
            "original isolated no-bytecode interpreter required")
    require(type(a.plan_bytes) is int and 0<a.plan_bytes<=1<<20 and digest(a.plan_sha256),"explicit bounded plan pin required")
    expected={"bytes":a.plan_bytes,"sha256":a.plan_sha256}
    plan_raw,plan_stamp=capture(a.plan,expected);plan=decode(plan_raw);output=validate_plan(plan)
    require(output.parent.resolve(strict=True)==output.parent and not output.exists(),"new canonical evidence output required")
    helper_ref=plan["source_helper"];helper_raw,helper_stamp=capture(helper_ref["path"],HELPER_PIN)
    h=load_module(helper_raw,Path(helper_ref["path"]),EXTERNAL_NAMES[0])
    require(sys.executable==h.PYTHON and h.importlib.metadata.version("jsonschema")=="4.26.0","original interpreter/dependency selection differs")
    inputs=h.Inputs()
    inputs.captured[str(a.plan)]=(plan_raw,plan_stamp)
    inputs.captured[helper_ref["path"]]=(helper_raw,helper_stamp)
    captured_refs={key:inputs.read(plan[key]["path"],file_ref(plan[key])) for key in REF_NAMES}
    authority=validate_authority(captured_refs["authority"])
    config_raw=captured_refs["run_inputs"];config=h.decode(config_raw)
    context,core,runtime,core_rows,runtime_rows,phase=h.admit(config,inputs,output)
    require(context["expected_core_commit"]==CORE["commit"] and context["expected_core_tree"]==CORE["tree"]
            and context["expected_runtime_commit"]==RUNTIME["commit"] and context["expected_runtime_tree"]==RUNTIME["tree"]
            and type(phase) is dict and phase["phase"]=="ordinary" and set(phase["files"])==set(SLOTS),
            "complete ordinary same-pair nine-slot phase required")
    roots=roots_are_separate(plan,core,runtime,phase,output)
    require(a.plan.resolve(strict=True)==a.plan and all(not a.plan.is_relative_to(r) for r in (core,runtime,output,Path(STATE_ROOT))),
            "plan overlaps immutable or generated source/state")
    output.mkdir(mode=0o700)
    primary=None;before=None;state=None;component_inputs=None;pc=None;package=None;entry=None;q=None;finder=None
    retained=[];external=[(h,Path(helper_ref["path"]),True)];original_functions=None
    state_custody=None;state_directories={};path_before=list(sys.path);argv_before=list(sys.argv)
    started=time.monotonic_ns()
    report={"schema":SCHEMA,"status":"STARTED","passed":False,"core":CORE,"runtime":RUNTIME,
        "catalog":h.CATALOG_PIN,"phase":"input-admission","plan":{**expected,"path":str(a.plan)},
        "binding":pin(config_raw),"authority":plan["authority"],"state_root":STATE_ROOT,
        "original_component_roots":plan["word_roots"],"native_calls":[],"controls":[],
        "budgets":BUDGETS,"evidence_errors":[],"source_after":False,"native_seed_started":False,
        "native_store_ready_observed":False,"native_store_seed_completed":False,
        "ordinary_worker_executed":False,"native_worker_stdio_invoked":False,
        "runtime_provider_integrated":False,"python_store_used":False,"python_worker_used":False,
        "subject_issued":False,"native_qualification_inherited":False,"release_qualified":False,
        **{key:False for key in h.FALSE_FIELDS}}
    try:
        source_rows={"core":pin(inputs.read(context["core_source_rows"])),"runtime":pin(inputs.read(context["runtime_source_rows"]))}
        report.update(source_rows=source_rows,source_files={"core":len(core_rows),"runtime":len(runtime_rows)},
                      phase_inputs={"path":context["phase_inputs"],**pin(inputs.read(context["phase_inputs"]))})
        before={"core":h.snapshot(core,core_rows),"runtime":h.snapshot(runtime,runtime_rows)}
        save(output/"SOURCE_BEFORE.json",h.pretty(before))
        save(output/"PLAN.original.json",plan_raw);save(output/"RUN_INPUTS.original.json",config_raw)
        own=Path(__file__).absolute();report["driver"]={"path":str(own),**pin(inputs.read(own))}
        projection=load_module(captured_refs["projection"],Path(plan["projection"]["path"]),EXTERNAL_NAMES[1])
        reader=load_module(captured_refs["ordinary_reader"],Path(plan["ordinary_reader"]["path"]),EXTERNAL_NAMES[2])
        external.extend(((projection,Path(plan["projection"]["path"]),True),(reader,Path(plan["ordinary_reader"]["path"]),True)))
        require(reader.OBSERVER_PIN==HELPER_PIN and reader.PRODUCER_PIN==PRODUCER_PIN and tuple(reader.SLOTS)==SLOTS,
                "original reader source/helper scope differs")
        producer_name=h.PACKAGE+LOGICAL
        require({k:runtime_rows[producer_name][k] for k in ("bytes","sha256")}==PRODUCER_PIN,"actual producer source row differs")
        producer_raw=inputs.read(runtime/producer_name,PRODUCER_PIN)
        prepared=projection.prepare(producer_raw,captured_refs["ordinary_reader"],authority["worker_state_root"])
        require(tuple(projection.CASES)==CASES and prepared["metadata"]["original_run_cases_prefix_statements"]==26
                and prepared["metadata"]["state_coordinate_replacements"]=={"owned_call":1,"run_cases_prefix":4,"verify_call":1},
                "original seven-call coordinate projection differs")
        report["projection"]=prepared["metadata"]
        entry,package,pc=bootstrap_package(h,inputs,context,runtime,runtime_rows)
        external.append((entry,runtime/ENTRY,False))
        package.activate(pc);finder=package.CapturedPackageFinder(pc)
        sys.path[:0]=pc.import_roots();sys.meta_path.insert(0,finder)
        pc.admit_loaded_package_sources()
        q=importlib.import_module(MODULE)
        require(q.__file__==str(pc.source_path(LOGICAL)) and q.__spec__.origin==q.__file__
                and isinstance(q.__loader__,package.CapturedPackageLoader)
                and pc.capture_source(LOGICAL)==producer_raw,"original captured producer namespace differs")
        pc.admit_loaded_package_sources()
        state=q.snapshot();manifest,manifest_raw=state[3],state[4]
        require(manifest["budgets"]==BUDGETS and len(manifest["physical_files"])==27,"original budgets/installed closure differs")
        component_inputs=q.capture_inputs(roots,state,retained)
        report["antecedent"]=check_prior(h,inputs,plan,context,source_rows,manifest,manifest_raw,component_inputs)
        report.update(source_manifest=pin(manifest_raw),complete_core_snapshot=manifest["core_snapshot"],
            complete_core_source_files=len(state[2]),author_sources=state[5],loaded_repository_sources=state[6],
            original_components=manifest["components"],release_set=manifest["release_set"],native_identity=manifest["native_identity"],
            identity_bindings=component_inputs["identity"]["bindings"],capsule=manifest["capsule"],
            installed_root=str(component_inputs["installed"]))

        q.save(output/"capsule.bin",component_inputs["capsule"],0o400)
        q.save(output/"native-identity.json",component_inputs["identity_bytes"],0o400)
        (output/"calls").mkdir(mode=0o700)
        state_custody=create_state_root(Path(STATE_ROOT))
        projected=dict(q.__dict__);projected.update(prepared["globals"])
        original_functions={name:q.__dict__[name] for name in ("owned_call","run_cases")}
        exec(compile(prepared["calls_ast"],"fixed-store-coordinate-projection:"+q.__file__,"exec",dont_inherit=True),projected)
        require(set(projected)-set(q.__dict__)=={projection.STATE_NAME}
                and all(q.__dict__[name] is function for name,function in original_functions.items()),
                "original producer namespace was modified")
        report.update(phase="original-seven-native-calls",native_seed_started=True)
        projected["run_cases"](output,component_inputs,state,report)
        artifacts=check_seed_result(h,report)
        expected_names={reference["sha256"] for reference in artifacts.values()}
        require({p.name for p in (Path(STATE_ROOT)/"artifacts").iterdir()}==expected_names,"native artifact namespace differs")
        actual_artifacts={}
        for label,reference in artifacts.items():
            row=next(r for r in report["native_calls"] if r["case"]=="artifact-put-"+label)
            path=Path(STATE_ROOT)/"artifacts"/reference["sha256"]
            raw=inputs.read(path,row["input"])
            require(stat.S_IMODE(path.lstat().st_mode)==0o400 and pin(raw)["sha256"]==reference["sha256"],
                    "native-published artifact bytes/mode differ")
            actual_artifacts[label]={"reference":reference,"path":str(path),**pin(raw)}
        state_raw=inputs.read(output/"state-before-read.json")
        selected_state,state_directories=strict_state_snapshot(h,inputs,Path(STATE_ROOT))
        require(q.canonical(selected_state)==state_raw,"complete native state differs from original prefix observation")
        report.update(status="PASS",passed=True,phase="completed",native_store_seed_completed=True,
            completed_native_processes=7,completed_controls=2,actual_artifacts=actual_artifacts,
            original_state_record=pin(state_raw),actual_state_snapshot=pin(q.canonical(selected_state)),
            original_producer_namespace_unchanged=True,ordinary_read_tail_executed=False)
    except BaseException as error:
        primary=error;report.update(status="FAIL",passed=False,error={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()})
    finally:
        actions=[]
        if q is not None:
            for domain,name,expected,mode,raw,identity in retained:
                def recheck_item(domain=domain,name=name,expected=expected,mode=mode,raw=raw,identity=identity):
                    found,now=q.capture_original(roots[domain],name,expected,mode)
                    require(found==raw and now==identity,"original component custody changed: "+domain+"/"+name)
                actions.append(("component:"+domain+"/"+name,recheck_item))
        if q is not None and component_inputs is not None:
            def installed_after():
                require(q.read_set.recheck_members(component_inputs["installed"],state[3]["physical_files"])==component_inputs["members"],
                        "all 27 installed objects changed")
                for name,raw in (("capsule.bin",component_inputs["capsule"]),("native-identity.json",component_inputs["identity_bytes"])):
                    require(q.read_file(output/name,pin(raw),0o400,1<<20)==raw,"captured authority copy changed")
            actions.append(("installed27-and-authority",installed_after))
        if state is not None:actions.append(("original-source-and-phase",lambda:q.recheck_sources(state)))
        if pc is not None:
            actions.extend((("captured-package-origin",lambda:report.update(loaded_package_sources_after=pc.admit_loaded_package_sources())),
                            ("captured-context-source-and-nine-data",pc.recheck)))
        if original_functions is not None:
            actions.append(("producer-namespace",lambda:require(all(q.__dict__[name] is f for name,f in original_functions.items()),
                                                               "original producer functions were replaced")))

        for module,path,registered in external:
            actions.append(("bootstrap-origin:"+module.__name__,lambda m=module,p=path,r=registered:module_origin(m,p,r)))
        if state_custody is not None:actions.append(("fixed-state-root",lambda:recheck_state_root(state_custody)))
        for path,identity in state_directories.items():
            actions.append(("state-directory:"+path,lambda p=path,s=identity:require(stamp(Path(p).lstat())==s,"state directory changed")))
        actions.append(("independent-inputs",inputs.recheck))
        after={}
        if before is not None:
            actions.extend((("complete-core-source",lambda:after.update(core=h.snapshot(core,core_rows))),
                            ("complete-runtime-source",lambda:after.update(runtime=h.snapshot(runtime,runtime_rows)))))
        for label,action in actions:
            try:action();report[label+"_after"]=True
            except BaseException as error:primary=add_error(primary,report,label,error);report[label+"_after"]=False
        report["complete_source_unchanged"]=before is not None and after==before
        report["source_after"]=report["complete_source_unchanged"] and report.get("original-source-and-phase_after") is True
        if not report["source_after"]:
            primary=add_error(primary,report,"source-closure",ValueError("complete original source closure did not complete"))
        if finder is not None:
            try:require(sys.meta_path and sys.meta_path[0] is finder,"captured source finder order changed")
            except BaseException as error:primary=add_error(primary,report,"finder-order",error)
            try:sys.meta_path.remove(finder)
            except BaseException as error:primary=add_error(primary,report,"finder-retirement",error)
        sys.path[:],sys.argv[:]=path_before,argv_before
        if state_custody is not None:
            for name in ("state_fd","parent_fd"):
                try:os.close(state_custody[name])
                except BaseException as error:primary=add_error(primary,report,"state-descriptor-close:"+name,error)
        report["elapsed_ns"]=time.monotonic_ns()-started
        report["external_loaded_origins"]=[{"name":m.__name__,"path":str(p),"registered":r} for m,p,r in external]
        for name,producer in (("SOURCE_AFTER.json",lambda:pretty(after)),
             ("CAPTURED_INPUTS.json",lambda:pretty({p:pin(raw) for p,(raw,_st) in inputs.captured.items()}))):
            try:save(output/name,producer())
            except BaseException as error:primary=add_error(primary,report,"evidence:"+name,error)
        if primary is not None:report["primary_notes"]=getattr(primary,"__notes__",[])
        try:
            raw=pretty(report);result=save(output/"SEED.json",raw)
            print(json.dumps({"status":report["status"],"passed":report["passed"],"seed":str(output/"SEED.json"),**result},sort_keys=True),flush=True)
        except BaseException as error:
            if primary is None:primary=error
            else:primary.add_note("SEED publication: "+repr(error))
    if primary is not None:raise primary
    require(report["passed"] is True and report["status"]=="PASS","fixed Store seed failed")
if __name__=="__main__":main()
