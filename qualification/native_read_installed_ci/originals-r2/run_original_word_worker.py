"""Observe the original finite pipe-facing Read Worker and its complete inputs.

The selected unchanged package executes every native operation. This reader
checks its original child receipts and full streams, then applies only captured
original data parsers. It neither supplies Worker replies nor reruns a producer.
"""
from __future__ import annotations
import argparse,ast,base64,copy,hashlib,json,os,stat,struct,sys,time,traceback,types
from pathlib import Path,PurePosixPath
from hashlib import sha256

OBSERVER_PIN={'bytes': 29786, 'sha256': '248248ff333339db1e53c96367631181523ba89c15d2a06df58b67248d8f8c92'}
NATIVE_PIN={'bytes': 31285, 'sha256': 'a54d1a091bc0147d4403efb905559b4dcbce0174fc41e87bef12cd73212bf968'}
BASELINE_PIN={'bytes': 45987, 'sha256': 'f7ec7e4812d92f3cf1df8b9eccc90475c266cb7c5b7338f70df1d757324500b2'}
WORD_PIN={'bytes': 45670, 'sha256': '0b12baefc5da80f3a4a79d09121a1affe0afdba34912e30172a5342c9413e1c3'}
INSTALL_PIN={'bytes': 51976, 'sha256': 'ee970134ab4a532e06392408420c3eeaa0f2d395ae4b98210bfc799d7fcb9f33'}
CAPSULE_PIN={'bytes': 51753, 'sha256': 'abdec8f94da56b54b3a3ae2fc8cd83653a34053717278cb90671da3a8c954833'}
PRODUCER_PIN={"bytes":61043,"sha256":"d45a8143cdece865893f49510eaaf182bff2c61d2503e6da91dbfeb0614fc679"}
TEMPLATE_PIN={"bytes":10131,"sha256":"1deac2c223ddbea39b3cbb07d75c25ae30c58fe1cf560959d527d609521a5c82"}
FIXTURE_PIN={"bytes":44084,"sha256":"696e1618035b02bfdc5dd1b13a7665856424edd8ecc2a04062aac0ba56a85bc8"}
TEMPLATE_ROOT="experiments/hia_native_worker_read_82624_v1/"
HISTORICAL_ROOT="experiments/hia_native_worker_read_recovery_v1/historical/"
SCHEMA="hepta.hia.declared-word-read-worker-development.v1"
PROFILE="declared-native-word-read-worker-development-v1"
ENV={"PATH":"","LANG":"C","LC_ALL":"C","TZ":"UTC"}
CAPACITY=8<<20
FILE_BYTES=(64<<20)+4096
BUDGETS={"wall_seconds":20,"cleanup_seconds":3,"native_process_seconds":3,"CPU_seconds":10,
         "address_bytes":2<<30,"output_bytes":CAPACITY,"file_bytes":FILE_BYTES}
PROCESS_BOUNDARY={"protocol":"same-owner-inherited-admission-fd-exec.v1",
 "deadline_start":"before-pipe-allocation-and-fork","deadline_nanoseconds":3000000000,
 "child_source_check":"complete-current-core-and-frozen-extensions-before-exec",
 "child_call_check":"original-request-capsule-and-all-27-installed-members",
 "stdio":"three-real-pipes","completion":"original-child-waitpid-and-pipe-eof-before-deadline"}
SLOTS=("GENERATED_PROGRAMS.json","CURRENT_INVENTORY_INPUTS.json","READ_SET_INPUTS.json",
 "CAPSULE_SOURCE_PINS.json","WORD_LAUNCHER_INSTALL_FIXTURES.json","WORD_READ_SET_INPUTS.json",
 "WORD_CAPSULE_INPUTS.json","WORD_READ_WORKER_INPUTS.json","WORD_READ_WORKER_ORIGINAL_FIXTURES.json")
PURE_FUNCTIONS=("wire","command","text_bindings","store_replies","expected_command",
                "admit_fork_timing","request_body","terminal","completed_content")
HISTORICAL_FIXTURES=("store-reopen-artifacts.stdout.bin","trace-r2.child-limits.json",
                     "trace-r2.file-limit-failure.txt")
CALL_FILES={"request.json":0o400,"native.stdout.bin":0o600,"native.stderr.bin":0o600,
 "native-process.json":0o600,"entry-ready.json":0o400,"owner.json":0o600,
 "owner.json.request.json":0o600,"owner.stdout.bin":0o600,"owner.stderr.bin":0o600}
OWNER_DIAGNOSTICS=("owner.json.stdout.log","owner.json.stderr.log")
BASE_CALL_FIELDS={"case","mode","tool","request","input","program","passed","native_returncode",
                  "owner","stdout","stderr","pipe_boundary_observed","original_after_ECHILD","files"}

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

def fixed_module(path,expected,name):
    raw=initial(path,expected)
    module=types.ModuleType(name);module.__file__=str(path);sys.modules[name]=module
    exec(compile(raw,str(path),"exec",dont_inherit=True),module.__dict__)
    return module,raw

def data_pin(row):
    return {k:row[k] for k in ("bytes","sha256")}

def exact(h,actual,expected,message):
    """Canonical byte equality also distinguishes bool from integer fields."""
    h.require(h.pretty(actual)==h.pretty(expected),message)

def closed_pin(h,value,maximum=64<<20):
    h.require(type(value) is dict and set(value)=={"bytes","sha256"}
        and type(value["bytes"]) is int and 0<value["bytes"]<=maximum
        and h.digest(value["sha256"],64),"closed bounded complete input pin required")
    return value



def pure_parsers(h,wc,raw,manifest):
    h.require(h.pin(raw)==PRODUCER_PIN,"complete original Worker source differs")
    declared=wc.declarations(raw,("PROFILE","SCHEMA","ENV","CAPACITY","FILE_BYTES","BUDGETS","PROCESS_BOUNDARY"),{})
    exact(h,declared,{"PROFILE":PROFILE,"SCHEMA":SCHEMA,"ENV":ENV,"CAPACITY":CAPACITY,
        "FILE_BYTES":FILE_BYTES,"BUDGETS":BUDGETS,"PROCESS_BOUNDARY":PROCESS_BOUNDARY},
        "original native resource or process declarations differ")
    tree=ast.parse(raw)
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in PURE_FUNCTIONS]
    h.require([n.name for n in nodes]==list(PURE_FUNCTIONS)
        and all(not n.decorator_list for n in nodes),"unique captured original data parser inventory required")
    namespace={"json":json,"struct":struct,"sha256":sha256,"base64":base64,"Path":Path,"os":os,
        "require":h.require,"admission":types.SimpleNamespace(unique_object=h.unique,pin=h.pin),
        "current":types.SimpleNamespace(CATALOG=h.CATALOG_PIN),"load_inputs":lambda:(manifest,None)}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),"<captured-original-worker-data-parsers>",
                 "exec",dont_inherit=True),namespace)
    return types.SimpleNamespace(**{name:namespace[name] for name in PURE_FUNCTIONS})

def source_projection(h,wc,base,inputs,runtime,runtime_rows,authority,manifest):
    logical=h.PACKAGE+h.LOGICAL
    raw=inputs.read(runtime/(logical+"qualify_word_read_worker.py"),PRODUCER_PIN)
    h.require(data_pin(runtime_rows[logical+"qualify_word_read_worker.py"])==PRODUCER_PIN,
              "Runtime does not contain the original selected Worker source")
    projection,capsule_extensions=wc.pure_projection(h,inputs,runtime,runtime_rows,authority,base)
    inventory=wc.declarations(inputs.read(runtime/(logical+"current_inventory.py"),
        data_pin(runtime_rows[logical+"current_inventory.py"])),("DRIVERS","EXTENSIONS"),{})
    _baseline,baseline_extensions=base.pure_projection(h,inputs,runtime,runtime_rows,authority)
    word=wc.declarations(inputs.read(runtime/(logical+"build_word_launcher.py"),
        data_pin(runtime_rows[logical+"build_word_launcher.py"])),("EXTENSIONS",),
        {"capsule":types.SimpleNamespace(EXTENSIONS=baseline_extensions)})
    installation=wc.declarations(inputs.read(runtime/(logical+"install_word_read_set.py"),
        data_pin(runtime_rows[logical+"install_word_read_set.py"])),("EXTRA_FILES","EXTENSIONS"),
        {"inventory":types.SimpleNamespace(EXTENSIONS=inventory["EXTENSIONS"]),
         "word_launcher":types.SimpleNamespace(EXTENSIONS=word["EXTENSIONS"]),"str":str,"Path":PurePosixPath})
    selected=wc.declarations(raw,("EXTENSIONS",),
        {"read_set":types.SimpleNamespace(EXTENSIONS=installation["EXTENSIONS"]),
         "capsule":types.SimpleNamespace(EXTENSIONS=capsule_extensions)})
    h.require(len(installation["EXTENSIONS"])==30 and len(capsule_extensions)==32
        and len(selected["EXTENSIONS"])==36,"complete ordinary Worker source inventory differs")
    return pure_parsers(h,wc,raw,manifest),projection,tuple(selected["EXTENSIONS"]),capsule_extensions



def admit_worker_manifests(h,wc,base,inputs,phase,core,core_rows,expected_runtime):
    h.require(phase["phase"]=="ordinary" and set(phase["files"])==set(SLOTS),
              "ordinary Worker needs exactly nine selected data slots")
    authority,araw,_inventory,_iraw,installation,iraw=wc.admit_manifests(
        h,inputs,phase,core,core_rows,expected_runtime,base)
    template_raw=inputs.read(core/(TEMPLATE_ROOT+"WORD_READ_WORKER_INPUTS.json"),TEMPLATE_PIN)
    fixture_raw=inputs.read(core/(TEMPLATE_ROOT+"WORD_READ_WORKER_ORIGINAL_FIXTURES.json"),FIXTURE_PIN)
    h.require(data_pin(core_rows[TEMPLATE_ROOT+"WORD_READ_WORKER_INPUTS.json"])==TEMPLATE_PIN
        and data_pin(core_rows[TEMPLATE_ROOT+"WORD_READ_WORKER_ORIGINAL_FIXTURES.json"])==FIXTURE_PIN,
        "original complete Core template sources differ")
    template=h.decode(template_raw);history=h.decode(fixture_raw)
    h.require(h.pretty(template)==template_raw and h.pretty(history)==fixture_raw,
              "original template encoding differs")
    selected,raw=wc.phase_data(h,inputs,phase,"WORD_READ_WORKER_INPUTS.json")
    fixtures,fraw=wc.phase_data(h,inputs,phase,"WORD_READ_WORKER_ORIGINAL_FIXTURES.json")
    file_contract=copy.deepcopy(template["file_resource_contract"])
    h.require(file_contract["resource"]=="RLIMIT_FSIZE"
        and file_contract["soft_bytes"]==file_contract["hard_bytes"]==FILE_BYTES
        and file_contract["launcher_platform"]==authority["launcher_platform"]
        and set(file_contract["retained_sources"])=={
            "examples/hia_bootstrap/agent_read_launcher_packer.hepta",
            "examples/hia_bootstrap/release_stage_read_adapters/read-store.S",
            "examples/hia_bootstrap/release_stage_read_adapters/read-external.S"},
        "original three-source file-resource contract differs")
    for name,row in file_contract["retained_sources"].items():
        key=HISTORICAL_ROOT+name
        h.require(set(row)=={"bytes","sha256","git_blob","mode"}
            and core_rows[key]=={**data_pin(row),"blob":row["git_blob"],"mode":row["mode"]},
            "file-resource source is outside the independent complete Core")
        captured=inputs.read(core/key,data_pin(row))
        h.require(h.blob(captured)==row["git_blob"] and row["mode"]=="100644",
                  "retained complete file-resource bytes differ")
    h.require(type(selected.get("components")) is dict and set(selected["components"])=={"read_set","capsule"},
              "complete two-component Worker selection required")
    components={}
    for name,schema,profile in (("read_set",wc.INSTALL_SCHEMA,wc.INSTALL_PROFILE),
                                ("capsule",wc.SCHEMA,wc.PROFILE)):
        row=selected["components"][name]
        h.require(type(row) is dict and set(row)=={"commit","tree","schema","profile","report"},
                  "closed same-source component selection required")
        components[name]={**expected_runtime,"schema":schema,"profile":profile,
                          "report":closed_pin(h,row["report"])}
    expected=copy.deepcopy(template)
    expected.update(schema=SCHEMA+".inputs",profile=PROFILE,core=h.CORE,catalog=h.CATALOG_PIN,
        core_snapshot=authority["core_snapshot"],read_set_manifest=h.pin(iraw),capsule_manifest=h.pin(araw),
        physical_files=installation["physical_files"],role_names=installation["role_names"],
        release_set=authority["installation_original_collection"],
        capsule=closed_pin(h,selected.get("capsule"),1<<20),
        native_identity=closed_pin(h,selected.get("native_identity"),1<<20),
        file_resource_contract=file_contract,components=components)
    exact(h,selected,expected,"complete current Worker input or retained limit/ABI differs")
    h.require(raw==h.pretty(expected) and selected["budgets"]==BUDGETS
        and selected["process_boundary"]==PROCESS_BOUNDARY
        and all(type(v) is int for v in selected["budgets"].values())
        and all(selected[k] is False for k in (*h.FALSE_FIELDS,"python_store_used","python_worker_used","runtime_provider_integrated")),
        "closed original budgets and authority boundaries required")
    h.require(type(fixtures) is dict and set(fixtures)==set(history)
        and fixtures["schema"]=="hepta.hia.declared-word-read-worker-originals.v1"
        and {"commit":fixtures["producer"],"tree":fixtures["tree"]}==expected_runtime
        and set(fixtures["original_files"])==set(history["original_files"]),
        "closed current/historical Worker fixture selection differs")
    for name in HISTORICAL_FIXTURES:
        exact(h,fixtures["original_files"][name],history["original_files"][name],
              "historical fixture bytes/provenance may not be relabelled")
    for name in ("retained_c245_fixture","retained_original_fixture"):
        exact(h,fixtures[name],history[name],"historical fixture authority changed")
    return selected,raw,fixtures,fraw,authority,araw,installation,iraw

def validate_current_fixtures(h,wi,fixtures,runtime,manifest,capsule_build,identity,launcher):
    values={"BUILD.json":capsule_build,"native-identity.json":identity,
            "installed-hia-agent-read-launcher":launcher}
    for name,raw in values.items():
        row=fixtures["original_files"][name]
        expected={"bytes","sha256","encoding","data","producer"}
        if name=="installed-hia-agent-read-launcher":expected.add("installed_set")
        h.require(type(row) is dict and set(row)==expected and row["producer"]==runtime["commit"],
                  "current full-byte fixture producer differs")
        if "installed_set" in row:
            h.require(row["installed_set"]==manifest["release_set"]["sha256"],
                      "current launcher fixture selected a different installed set")
        wi.decoded_fixture(h,{k:row[k] for k in ("bytes","sha256","encoding","data")},raw)
    return {name:h.pin(raw) for name,raw in values.items()}



def original_capsule(h,wc,base,native,word,wi,inputs,directories,path,digest,context,phase,
                     expected_runtime,source_rows,core_rows,runtime_rows,manifest,authority,araw,
                     installation_raw,read_set_root,capsule_root,compiler,output,projection,extensions):
    raw,record=wc.checked_report(h,inputs,path,digest)
    h.require(path.name=="REPORT.json" and record.get("schema")=="hepta.audit.declared-native-read-original-component.v1"
        and record.get("status")=="PASS" and record.get("phase")=="word_capsule"
        and record.get("core")==h.CORE and record.get("runtime")==expected_runtime
        and record.get("source_rows")==source_rows
        and record.get("source_files")=={"core":len(core_rows),"runtime":len(runtime_rows)}
        and record.get("package_map")==h.pin(inputs.read(context["package_map"]))
        and record.get("complete_source_unchanged") is True and record.get("evidence_errors")==[]
        and record.get("native_execution_observed") is True
        and type(record.get("observed_native_call_count")) is int and record["observed_native_call_count"]==31
        and record.get("original_outer_seconds")==150 and record.get("cleanup_seconds")==3
        and type(record.get("commands")) is list and len(record["commands"])==1
        and all(record.get(k+"_after") is True for k in
                ("independent-inputs","component-directories","core-source","runtime-source"))
        and all(record.get(k) is False for k in
                ("native_qualification_inherited","live_executed","whole_worker_release_qualified","release_qualified")),
        "complete same-source original word capsule observation required")
    folder=path.parent
    inputs.read(folder/"DRIVER.py",CAPSULE_PIN)
    exact(h,record.get("observer_sources"),{"source":OBSERVER_PIN,"native":NATIVE_PIN,
        "baseline":BASELINE_PIN,"word":WORD_PIN,"install":INSTALL_PIN},
        "word capsule reader closure differs")
    config_raw=inputs.read(folder/"INPUTS.original.json",record["binding"])
    prior_context,_core,_runtime,cr,rr,prior_phase=h.admit(h.decode(config_raw),inputs,output)
    h.require(cr==core_rows and rr==runtime_rows and prior_phase["phase"]=="word_capsule"
        and set(prior_phase["files"])==set(wc.SLOTS)
        and prior_phase["files"]=={n:phase["files"][n] for n in wc.SLOTS}
        and all(prior_context[n]==context[n] for n in h.INPUT_NAMES if n not in
                ("phase_inputs","phase_inputs_sha256")),"word capsule predecessor seven-slot/source selection differs")
    praw=inputs.read(prior_context["phase_inputs"])
    h.require(record.get("phase_inputs")=={"path":prior_context["phase_inputs"],**h.pin(praw)}
        and inputs.read(folder/"PHASE_INPUTS.original.json")==praw,
        "word capsule original phase bytes differ")
    h.require(record.get("capsule_manifest")=={"path":phase["files"]["WORD_CAPSULE_INPUTS.json"]["path"],**h.pin(araw)}
        and record.get("retained_compiler")=={"path":str(compiler),**wc.B3},
        "word capsule selected a different manifest or retained compiler")
    products=folder/"products"
    h.require(capsule_root==products and record.get("build",{}).get("path")==str(products/"BUILD.json"),
              "actual word capsule product root differs")
    built_raw=inputs.read(products/"BUILD.json",data_pin(record["build"]))
    built=h.decode(built_raw)
    h.require(h.pretty(built)==built_raw and inputs.read(folder/"BUILD.json.original")==built_raw
        and manifest["components"]["capsule"]["report"]==h.pin(built_raw),
        "complete original capsule BUILD/selected Worker component differs")
    prior=record["installation_report"]
    h.require(type(prior) is dict and set(prior)=={"path","bytes","sha256"},
              "closed original word installation observation pin required")
    release_set=read_set_root/"collection.hiaset"
    installed=read_set_root/"depot"/manifest["release_set"]["sha256"]
    selected,install_build=wc.original_installation(h,inputs,directories,Path(prior["path"]),prior["sha256"],
        prior_context,prior_phase,expected_runtime,source_rows,authority,installation_raw,release_set,installed,
        output,core_rows,runtime_rows,compiler,native,base,word,wi)
    h.require(prior==selected and Path(prior["path"]).parent/"products"==read_set_root
        and manifest["components"]["read_set"]["report"]==h.pin(inputs.read(read_set_root/"BUILD.json"))
        and record.get("installed_root")==str(installed)
        and record.get("release_set")=={"path":str(release_set),**manifest["release_set"]},
        "original two component roots or complete installed lineage differs")
    raw_set,images,compiled_authority=wc.capture_installation(h,inputs,directories,release_set,
        installed,authority,projection)
    tail=["--core-source-root",context["core_root"],"--release-set",str(release_set),
          "--installed-root",str(installed),"--output",str(products)]
    wc.prior_command(h,inputs,folder,record["commands"][0],h.module_argv(prior_context,"build_word_capsule",tail),150)
    observed=wc.validate_capsule(h,inputs,directories,built,prior_phase,
        {**prior_context,"capsule_release_set":str(release_set),"capsule_installed_root":str(installed)},
        core_rows,runtime_rows,products,authority,araw,raw_set,images,compiled_authority,projection,extensions)
    exact(h,record.get("native_observation"),observed,"complete original capsule observations differ")
    h.require(built.get("products")=={"capsule.bin":manifest["capsule"],"native-identity.json":manifest["native_identity"]}
        and install_build.get("collection")==manifest["release_set"],
        "original authority bytes do not match selected Worker manifest")
    cap,_=directories.member(products,"capsule.bin",manifest["capsule"],0o400)
    identity_raw,_=directories.member(products,"native-identity.json",manifest["native_identity"],0o400)
    return {"report":{"path":str(path),**h.pin(raw)},"build":built_raw,"installation_build":install_build,
        "native_observation":observed,"installed":installed,"raw_set":raw_set,"images":images,
        "capsule":cap,"identity_raw":identity_raw,"identity":h.decode(identity_raw)}



def validate_limits(h,entry):
    expected={"CORE":[0,0],"CPU":[10,10],"AS":[2<<30,2<<30],"STACK":[8<<20,8<<20],
              "FSIZE":[FILE_BYTES,FILE_BYTES]}
    value=entry.get("resource_limits")
    h.require(type(value) is dict and set(value)=={*expected,"NOFILE"},"complete applied native limits required")
    exact(h,{k:value[k] for k in expected},expected,"original applied native limits differ")
    nofile=value["NOFILE"]
    h.require(type(nofile) is list and len(nofile)==2 and all(type(n) is int for n in nofile)
        and all(n==-1 or n>0 for n in nofile)
        and (nofile[1]==-1 or 0<nofile[0]<=nofile[1]),"original inherited NOFILE observation malformed")
    exact(h,entry.get("resource_budgets"),BUDGETS,"native resource budget differs")

def verify_call(h,wc,inputs,directories,parsers,row,case,mode,tool,data,digest,products,installed,
                images,manifest,manifest_raw,extensions,context):
    h.require(type(row) is dict and BASE_CALL_FIELDS<=set(row)
        and row.get("case")==case and row.get("mode")==mode and row.get("tool")==tool
        and row.get("passed") is True and row.get("pipe_boundary_observed") is True
        and row.get("original_after_ECHILD") is True,"original finite native call identity differs")
    folder=products/"calls"/case
    directories.directory(folder)
    h.require(stat.S_IMODE(folder.lstat().st_mode)==0o700
        and {p.name for p in folder.iterdir()}=={*CALL_FILES,*OWNER_DIAGNOSTICS,"program","input.bin"},
        "original native call file inventory differs")
    for diagnostic in OWNER_DIAGNOSTICS:
        captured,_=directories.member(folder,diagnostic,h.pin(b""),0o600)
        h.require(captured==b"","original process-owner diagnostics must be complete and empty")
    expected_request={"schema":SCHEMA+".call","case":case,"mode":mode,"tool":tool,
        "program":h.pin(images[tool]),"input":h.pin(data),
        "locations":{"state":str(products/"state"),"installed":str(installed),"capsule":str(products/"capsule.bin")},
        "digest":digest,"capsule_sha256":"0"*64 if case=="capsule-mismatch" else manifest["capsule"]["sha256"],
        "core":h.CORE,"catalog":h.CATALOG_PIN,"root":context["core_root"],"extensions":extensions,
        "budgets":BUDGETS,"manifest":h.pin(manifest_raw)}
    request_raw,_=directories.member(folder,"request.json",h.pin(h.pretty(expected_request)),0o400)
    h.require(request_raw==h.pretty(expected_request) and len(request_raw)<=1<<20,
              "complete original native request bytes differ")
    request=h.decode(request_raw);request_pin=h.pin(request_raw)
    exact(h,{k:row[k] for k in ("request","input","program")},
        {"request":request_pin,"input":h.pin(data),"program":h.pin(images[tool])},
        "native row/request/actual byte pins differ")
    program,_=directories.member(folder,"program",request["program"],0o500)
    body,_=directories.member(folder,"input.bin",request["input"],0o400)
    h.require(program==images[tool] and body==data and len(data)<=CAPACITY,
              "full original native program/input differs")
    h.require(type(row.get("files")) is dict and set(row["files"])==set(CALL_FILES),
              "complete original native file pins required")
    captured={}
    for name,mode_value in CALL_FILES.items():
        expected=row["files"][name]
        maximum=CAPACITY if name=="native.stdout.bin" else (1<<16 if name=="native.stderr.bin" else 4<<20)
        h.require(type(expected) is dict and set(expected)=={"bytes","sha256"}
            and type(expected["bytes"]) is int and 0<=expected["bytes"]<=maximum
            and h.digest(expected["sha256"],64),"bounded complete native file pin required")
        captured[name],_=directories.member(folder,name,expected,mode_value)
    h.require(captured["request.json"]==request_raw and captured["owner.stdout.bin"]==captured["owner.stderr.bin"]==b"",
              "native owner emitted diagnostics or used another request")
    owner_raw=captured["owner.json"];owner=h.decode(owner_raw)
    owner_request_raw=captured["owner.json.request.json"];owner_request=h.decode(owner_request_raw)
    returned=row.get("owner")
    h.require(type(returned) is dict and h.completed(returned,20)
        and returned.get("implementation_sha256")==h.OWNER_PIN["sha256"]
        and returned.get("receipt_sha256")==h.pin(owner_raw)["sha256"]
        and returned.get("request_sha256")==h.pin(owner_request_raw)["sha256"],
        "original 20/3 owner/custody/implementation differs")
    exact(h,owner,{k:v for k,v in returned.items() if k not in ("receipt_sha256","supervisor_returncode")},
          "actual original owner receipt differs")
    argv=h.module_argv(context,"qualify_word_read_worker",["--observe-call",str(folder),
        "--request-sha256",request_pin["sha256"],"--request-bytes",str(request_pin["bytes"])])
    h.require(owner_request.get("command")==argv and owner_request.get("cwd")==str(folder)
        and owner_request.get("env")==ENV and owner_request.get("qualification_seconds")==20
        and owner_request.get("cleanup_seconds")==3
        and type(owner_request.get("started_ns")) is int and type(owner_request.get("deadline_ns")) is int
        and owner_request["deadline_ns"]-owner_request["started_ns"]==20000000000,
        "original private native owner argv/environment/deadline differs")
    stdout=captured["native.stdout.bin"];stderr=captured["native.stderr.bin"]
    process_raw=captured["native-process.json"];process=h.decode(process_raw)
    expected_fields={"schema","case","request","command","timeout_seconds","environment","completed",
        "timed_out","returncode","process_boundary","timing","source_after","stdout","stderr"}
    h.require(type(process) is dict and set(process)==expected_fields and h.pretty(process)==process_raw
        and process.get("schema")==SCHEMA+".fork-process" and process.get("case")==case
        and process.get("request")==request_pin and process.get("command")==parsers.expected_command(folder,request)
        and type(process.get("timeout_seconds")) is int and process["timeout_seconds"]==3
        and process.get("environment")==ENV and process.get("completed") is True
        and process.get("timed_out") is False and type(process.get("returncode")) is int
        and process.get("source_after") is True and process.get("process_boundary")==PROCESS_BOUNDARY
        and process.get("stdout")==h.pin(stdout) and process.get("stderr")==h.pin(stderr),
        "complete original three-second native process/pipe record differs")
    timing=parsers.admit_fork_timing(process,owner)
    h.require(type(owner.get("qualification_pid")) is int and owner["qualification_pid"]>0,
              "original process owner PID required")



    entry_raw=captured["entry-ready.json"];entry=h.decode(entry_raw)
    entry_fields={"schema","case","request","program","input","command","environment","program_identity",
        "program_close_on_exec","stdin_pipe","stdout_pipe","stderr_pipe","source_after","native_target_entries",
        "resource_limits","resource_budgets","process_protocol","process_boundary","entry_monotonic_ns",
        "native_pid","source_admission_inherited"}
    h.require(type(entry) is dict and set(entry)==entry_fields and h.pretty(entry)==entry_raw
        and entry.get("schema")==SCHEMA+".entry" and entry.get("case")==case
        and entry.get("request")==request_pin and entry.get("program")==request["program"]
        and entry.get("input")==request["input"] and entry.get("command")==process["command"]
        and entry.get("environment")==ENV and entry.get("source_after") is True
        and type(entry.get("native_target_entries")) is int and entry["native_target_entries"]==0
        and entry.get("process_protocol")==PROCESS_BOUNDARY["protocol"]
        and entry.get("process_boundary")=={k:timing[k] for k in ("started_ns","deadline_ns")}
        and type(entry.get("entry_monotonic_ns")) is int
        and timing["started_ns"]<=entry["entry_monotonic_ns"]<=timing["child_reaped_ns"]
        and entry["entry_monotonic_ns"]<timing["deadline_ns"]
        and type(entry.get("native_pid")) is int and entry["native_pid"]==timing["child_pid"]
        and all(entry.get(k) is True for k in ("source_admission_inherited","program_close_on_exec",
                                             "stdin_pipe","stdout_pipe","stderr_pipe")),
        "actual original installed FD/entry/stdio relation differs")
    installed_body,identity=directories.member(installed,tool,request["program"],0o500)
    h.require(installed_body==program,"installed image bytes differ from captured original program")
    exact(h,entry["program_identity"],identity["file"],"original executable FD identity changed")
    validate_limits(h,entry)
    exact(h,{k:row[k] for k in ("native_returncode","stdout","stderr")},
        {"native_returncode":process["returncode"],"stdout":h.pin(stdout),"stderr":h.pin(stderr)},
        "original native row differs from its complete pipe record")
    return process["returncode"],stdout,stderr,{"case":case,"process":h.pin(process_raw),
        "entry":h.pin(entry_raw),"owner":h.pin(owner_raw),"request":request_pin,
        "original_child_pid":timing["child_pid"],"original_parent_pid":timing["parent_pid"],
        "elapsed_native_ns":timing["completed_ns"]-timing["started_ns"]}

def state_snapshot(h,inputs,directories,root):
    root=Path(root);directories.directory(root)
    h.require(stat.S_IMODE(root.lstat().st_mode)==0o700,"original private state mode differs")
    found={}
    def fail(error):raise error
    for parent,children,files in os.walk(root,topdown=True,followlinks=False,onerror=fail):
        parent=Path(parent);directories.directory(parent)
        for name in sorted(children):
            path=parent/name;directories.directory(path)
            found[path.relative_to(root).as_posix()]={"kind":"directory","mode":format(stat.S_IMODE(path.lstat().st_mode),"04o")}
        for name in sorted(files):
            path=parent/name;relative=path.relative_to(root).as_posix();before=path.lstat()
            h.require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=64<<20,
                      "original state has a special, linked or oversized member")
            raw=inputs.read(path)
            h.require(h.stamp(before)==h.stamp(path.lstat()),"original state member changed during capture")
            found[relative]={"kind":"file","mode":format(stat.S_IMODE(before.st_mode),"04o"),**h.pin(raw)}
    directories.recheck()
    return dict(sorted(found.items()))

def validate_state_record(h,value):
    h.require(type(value) is dict and value,"complete original finite state snapshot required")
    for name,row in value.items():
        h.require(type(name) is str and name and PurePosixPath(name).as_posix()==name
            and not name.startswith("/") and "\\" not in name
            and all(p not in ("",".","..") for p in name.split("/")),"canonical state member required")
        h.require(type(row) is dict and row.get("kind") in ("file","directory")
            and type(row.get("mode")) is str and len(row["mode"])==4
            and all(c in "01234567" for c in row["mode"]),"closed original state member shape differs")
        if row["kind"]=="directory":
            h.require(set(row)=={"kind","mode"},"directory state metadata differs")
        else:
            h.require(set(row)=={"kind","mode","bytes","sha256"} and type(row["bytes"]) is int
                and 0<=row["bytes"]<=64<<20 and h.digest(row["sha256"],64),"file state metadata differs")
    return value



def semantic_observation(h,parsers,build,products,installed,manifest,identity,invoke,publication):
    """Recheck saved full streams with the original wire/Store/terminal parsers.

    invoke only reads a selected completed original call. It must never execute
    a replacement program or manufacture a response for this reconstruction.
    """
    controls=[]
    operator={"schema":SCHEMA+".operator","profile":PROFILE,"implementation":"native-hia-read",
        "entry":str(installed/"hia-agent-read-launcher"),"state_root":str(products/"state"),
        "installed_root":str(installed),"capsule_path":str(products/"capsule.bin"),
        "capsule":manifest["capsule"],"native_identity":manifest["native_identity"],"catalog":h.CATALOG_PIN,
        "budgets":BUDGETS,"public_tools":["hia_read"],"resource_tools":["hia_resource_read"]}
    exact(h,build.get("operator_profile_sha256"),sha256(parsers.wire(operator)).hexdigest(),
          "original operator profile binding differs")
    def finish(row,extra=None):
        extra={} if extra is None else extra
        h.require(set(row)==BASE_CALL_FIELDS|set(extra),"native case includes unexpected result fields")
        exact(h,{name:row[name] for name in extra},extra,"original semantic observation differs")
    def successful(case,mode,tool,body=b"",digest=None):
        code,out,err,row=invoke(case,mode,tool,body,digest)
        h.require(code==0 and err==b"","actual native operation failed: "+case)
        return out,row
    out,row=successful("store-initialize","init","hia-agent-store-init")
    h.require(out[:8]==b"HIAWNA01","native initializer did not emit its original readiness header")
    finish(row)
    controls.append({"name":"native-store-initialized","passed":True,"receipt":h.pin(out)})
    payloads={"text":b"Current native Read retained bytes.\n"*31,"binary":b"\x00HIA\xff"+bytes(range(64))}
    references={};values=[]
    for name,payload in payloads.items():
        digest=sha256(payload).hexdigest()
        reference={"id":"native-read-"+name,"sha256":digest,"uri":"hia://artifacts/native-read-"+name}
        references[name]=reference
        out,row=successful("artifact-put-"+name,"put","hia-artifact",payload)
        exact(h,h.decode(out),{"sha256":digest,"bytes":len(payload)},"native artifact publication receipt differs")
        publication(digest,payload);finish(row)
        out,row=successful("artifact-get-"+name,"get","hia-artifact",digest=digest)
        h.require(out==payload,"full native artifact retrieval differs");finish(row)
        metadata={};key=sha256(parsers.wire({"sha256":digest,"kind":"input","metadata":metadata})).hexdigest()
        values.append((reference["id"],digest,reference["uri"],"input",parsers.wire(metadata).decode(),key))
    inserts=b"".join(parsers.command(index+1,27,1,
        parsers.text_bindings(b"HIAINS01",value,insert_table=9)) for index,value in enumerate(values))
    out,row=successful("store-seed-artifacts","store","hia-agent-store",inserts+parsers.command(3,2))
    finish(row,{"store":parsers.store_replies(out,[27,27,2],[],1,queries=[])})
    lookup=(parsers.command(1,27,5,parsers.text_bindings(b"HIAQPA01",(values[0][0],)))
        +parsers.command(2,27,6,parsers.text_bindings(b"HIAQPA01",(values[1][2],)))+parsers.command(3,3))
    out,row=successful("store-reopen-artifacts","store","hia-agent-store",lookup)
    finish(row,{"store":parsers.store_replies(out,[27,27,3],values,0,queries=[2,3])})
    controls.append({"name":"native-artifacts-published-and-committed","passed":True,
                     "artifacts":references,"actual_rows":2})
    def worker(case,tool,args):
        request,body=parsers.request_body(tool,args,operator)
        out,row=successful(case,"read","hia-agent-read-launcher",body)
        term,response=parsers.terminal(out,request,identity["bindings"])
        finish(row,{"terminal":term})
        return out,response
    def read_args(name,maximum=512,cursor=None):
        args={"catalog_sha256":h.CATALOG_PIN["sha256"],"artifact":references[name],"max_bytes":maximum}
        if cursor is not None:args["cursor"]=cursor
        return args
    first,response=worker("read-text-first","hia_read",read_args("text"))
    chunk,cursor,encoding=parsers.completed_content(response,references["text"])
    h.require(encoding=="utf8" and cursor is not None and chunk and payloads["text"].startswith(chunk),
              "actual first page/cursor differs")
    chunks=[chunk];seen={cursor};first_result=response["result"]
    replay,response=worker("read-text-reopen","hia_read",read_args("text"))
    again,again_cursor,again_encoding=parsers.completed_content(response,references["text"])
    h.require(response["result"]==first_result and again==chunk and again_cursor==cursor and again_encoding==encoding,
              "fresh native process did not reproduce the original complete page")
    controls.append({"name":"same-request-fresh-process","passed":True,"terminal_bytes_equal":replay==first,
                     "result_bytes_equal":True})
    page=1
    while cursor is not None:
        h.require(page<=16,"original finite pagination bound exceeded")
        _out,response=worker("read-text-page-"+str(page),"hia_read",read_args("text",cursor=cursor))
        chunk,next_cursor,encoding=parsers.completed_content(response,references["text"])
        h.require(chunk and encoding=="utf8" and (next_cursor is None or next_cursor not in seen),
                  "native pagination failed to advance")
        chunks.append(chunk)
        if next_cursor is not None:seen.add(next_cursor)
        cursor=next_cursor;page+=1
    h.require(b"".join(chunks)==payloads["text"],"complete recovered pages differ from native published bytes")
    controls.append({"name":"cursor-recovered-by-fresh-processes","passed":True,"pages":page,
                     "content":h.pin(b"".join(chunks))})



    _out,response=worker("read-binary","hia_read",read_args("binary"))
    data,cursor,encoding=parsers.completed_content(response,references["binary"])
    h.require(data==payloads["binary"] and cursor is None and encoding=="base64","original native binary Read differs")
    controls.append({"name":"binary-page","passed":True,"content":h.pin(data)})
    _out,response=worker("resource-read","hia_resource_read",{"uri":references["binary"]["uri"],"max_bytes":512})
    data,cursor,encoding=parsers.completed_content(response,references["binary"])
    h.require(data==payloads["binary"] and cursor is None and encoding=="base64","original native resource URI output differs")
    controls.append({"name":"resource-uri-read","passed":True,"content":h.pin(data),"public_catalog_tool":False})
    absent={"id":"native-read-missing","sha256":"0"*64,"uri":"hia://artifacts/native-read-missing"}
    _out,response=worker("read-missing-artifact","hia_read",{"catalog_sha256":h.CATALOG_PIN["sha256"],
                                                               "artifact":absent,"max_bytes":512})
    h.require(set(response)=={"contract_version","request_id","status","error"}
        and response["status"]=="rejected" and type(response["error"]) is dict
        and type(response["error"].get("code")) is str and response["error"]["code"],
        "missing native artifact was not rejected")
    controls.append({"name":"missing-artifact-rejected","passed":True,"error":response["error"]})
    _request,body=parsers.request_body("hia_read",read_args("text"),operator)
    code,out,err,row=invoke("capsule-mismatch","read","hia-agent-read-launcher",body,None)
    h.require(code==4 and out==b"" and 0<len(err)<=1<<16,"changed native capsule was not refused")
    finish(row)
    controls.append({"name":"capsule-pin-refusal-before-state-effects","passed":True,
                     "native_returncode":code,"diagnostic":h.pin(err)})
    out,row=successful("store-after-worker","store","hia-agent-store",lookup)
    finish(row,{"store":parsers.store_replies(out,[27,27,3],values,0,queries=[2,3])})
    exact(h,build.get("controls"),controls,"all eight original finite controls differ")
    exact(h,build.get("actual_artifacts"),references,"complete native artifact references differ")
    h.require(type(build.get("completed_controls")) is int and build["completed_controls"]==8,
              "complete original control count differs")
    return {"operator":operator,"controls":controls,"pages":page,"artifacts":references}

def validate_build(h,wc,inputs,directories,build,phase,context,core_rows,runtime_rows,products,
                   manifest,manifest_raw,predecessor,parsers,extensions):
    h.require(type(build) is dict and build.get("schema")==SCHEMA and build.get("profile")==PROFILE
        and build.get("core")==h.CORE and build.get("catalog")==h.CATALOG_PIN
        and build.get("passed") is True and build.get("phase")=="completed"
        and build.get("source_after") is True and build.get("cleanup_errors")==[]
        and type(build.get("complete_core_source_files")) is int
        and build["complete_core_source_files"]==len(core_rows)
        and build.get("complete_core_snapshot")==manifest["core_snapshot"]
        and build.get("source_manifest")==h.pin(manifest_raw)
        and all(build.get(k) is True for k in ("native_worker_stdio_invoked","finite_read_component_passed",
            "cursor_reopen_component_passed","artifact_reopen_component_passed","native_store_ready_observed",
            "complete_role_set_selected","original_installed_outputs_after"))
        and all(build.get(k) is False for k in (*h.FALSE_FIELDS,"runtime_provider_integrated",
            "python_worker_used","python_store_used","subject_issued")),
        "complete original finite Worker component report required")
    exact(h,build.get("budgets"),BUDGETS,"original Worker budget differs")
    expected_extensions={name:wc.source_pin(h,name,phase,core_rows,runtime_rows) for name in extensions}
    exact(h,build.get("author_sources"),expected_extensions,"complete original 36-member source closure differs")
    wc.loaded_sources(h,build.get("loaded_repository_sources"),phase,core_rows,runtime_rows,expected_extensions)
    h.require({"tools/hia_native_adapter_binding.py","tools/qualify_hia_selfhost_cli.py",
        "tools/hia_selfhost_process_owner.py","hepta/hia_module_compiler_v9_producer.py",
        h.LOGICAL+"qualify_word_read_worker.py"}<=set(build["loaded_repository_sources"]),
        "actual original Worker public/module/owner source load missing")
    installed=predecessor["installed"];images=predecessor["images"]
    exact(h,{k:build.get(k) for k in ("original_components","release_set","native_identity","identity_bindings","capsule","installed_root")},
        {"original_components":manifest["components"],"release_set":manifest["release_set"],
         "native_identity":manifest["native_identity"],"identity_bindings":predecessor["identity"]["bindings"],
         "capsule":manifest["capsule"],"installed_root":str(installed)},
        "original Worker component/authority identity differs")
    for name,raw in (("capsule.bin",predecessor["capsule"]),("native-identity.json",predecessor["identity_raw"])):
        saved,_=directories.member(products,name,h.pin(raw),0o400)
        h.require(saved==raw,"Worker copied authority differs from original capsule")
    calls=build.get("native_calls")
    h.require(type(calls) is list and 15<=len(calls)<=30
        and all(type(row) is dict for row in calls)
        and type(build.get("completed_native_processes")) is int and build["completed_native_processes"]==len(calls),
        "bounded complete native process inventory required")
    names=[row.get("case") for row in calls]
    h.require(all(type(name) is str and name and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in name)
                  for name in names) and len(names)==len(set(names)),"unique exact native case names required")
    directories.directory(products/"calls")
    h.require(stat.S_IMODE((products/"calls").lstat().st_mode)==0o700
        and {path.name for path in (products/"calls").iterdir()}==set(names),
        "actual original native call directory inventory differs")
    directories.directory(products/"state"/"store")
    verified=[];at=0
    def invoke(case,mode,tool,data,digest):
        nonlocal at
        h.require(at<len(calls),"original native call sequence ended early")
        row=calls[at];at+=1
        code,out,err,observed=verify_call(h,wc,inputs,directories,parsers,row,case,mode,tool,data,digest,
            products,installed,images,manifest,manifest_raw,expected_extensions,context)
        verified.append(observed)
        return code,out,err,row
    def publication(digest,body):
        saved,_=directories.member(products/"state"/"artifacts",digest,h.pin(body),0o400)
        h.require(saved==body,"complete native artifact publication differs")
    semantic=semantic_observation(h,parsers,build,products,installed,manifest,predecessor["identity"],invoke,publication)
    h.require(at==len(calls),"original native process inventory has an unselected suffix")
    operator,_=directories.member(products,"operator.json",h.pin(h.pretty(semantic["operator"])),0o400)
    h.require(operator==h.pretty(semantic["operator"]),"complete original operator configuration differs")
    snapshots={}
    for label in ("before","after"):
        name="state-"+label+"-read.json";raw=inputs.read(products/name)
        h.require(stat.S_IMODE((products/name).lstat().st_mode)==0o600,"original state record mode differs")
        value=validate_state_record(h,h.decode(raw))
        h.require(h.pretty(value)==raw,"original state record encoding differs")
        snapshots[label]={"value":value,"pin":h.pin(raw)}
    actual=state_snapshot(h,inputs,directories,products/"state")
    exact(h,snapshots["after"]["value"],actual,"complete actual final state differs from retained original observation")
    return {"native_call_count":len(calls),"completed_controls":8,"finite_pages":semantic["pages"],
        "all_full_pipe_outputs_reconciled":True,"original_inner_seconds":20,"native_process_seconds":3,
        "cleanup_seconds":3,"processes":verified,"original_state_records":{k:v["pin"] for k,v in snapshots.items()},
        "actual_final_state":h.pin(h.pretty(actual)),"operator_profile_sha256":build["operator_profile_sha256"],
        "original_no_effect_control_checked":True,"intermediate_no_effect_snapshots_exported":False,
        "scope":"finite Read component; original source checked the intermediate no-effect snapshots",
        "runtime_provider_integrated":False,"whole_worker_release_qualified":False},actual



def prerequisites(h,wc,inputs,a,context,phase,source_rows,runtime,config_raw):
    author_raw,author=wc.checked_report(h,inputs,a.authors_report,a.authors_report_sha256)
    h.require(author.get("schema")=="hepta.audit.declared-native-read-source-gate.v1"
        and author.get("status")=="PASS" and author.get("action")=="authors" and author.get("group") is None
        and author.get("core")==h.CORE and author.get("runtime")==runtime
        and author.get("core_source_rows")==source_rows["core"]
        and author.get("runtime_source_rows")==source_rows["runtime"]
        and author.get("programs")==12 and author.get("schema_partitions")==2
        and author.get("complete_source_unchanged") is True and len(author.get("commands",[]))==2,
        "same-source complete original 180/3 author write/check required")
    grow=phase["files"]["GENERATED_PROGRAMS.json"]
    generated=inputs.read(grow["path"],author["generated_programs"])
    h.require(author["generated_path"]==grow["path"] and h.pin(generated)==data_pin(grow),
              "actual generated bytes are not this phase input")
    base_context=dict(context);base_context.update(phase_inputs=None,phase_inputs_sha256=None)
    for mode,row in zip(("write","check"),author["commands"]):
        tail=["--"+mode,"--evidence",str(a.authors_report.parent/mode)]
        if mode=="check":tail += ["--expected-generated",grow["path"],"--expected-generated-sha256",grow["sha256"]]
        wc.prior_command(h,inputs,a.authors_report.parent,row,h.module_argv(base_context,"refresh_sources",tail),180)
    control_raw,control=wc.checked_report(h,inputs,a.source_report,a.source_report_sha256)
    suites=[{"module":h.MODULE+n,"tests":c,"failures":0,"errors":0,"skipped":0}
            for n,c in h.GROUPS["ordinary"]]
    h.require(control.get("schema")==author["schema"] and control.get("status")=="PASS"
        and control.get("action")=="helper-controls" and control.get("group")=="ordinary"
        and control.get("binding")==h.pin(config_raw) and control.get("core")==h.CORE
        and control.get("runtime")==runtime and control.get("core_source_rows")==source_rows["core"]
        and control.get("runtime_source_rows")==source_rows["runtime"]
        and control.get("suites")==suites and control.get("tests")==35 and control.get("skipped")==0
        and control.get("complete_source_unchanged") is True and len(control.get("commands",[]))==len(suites),
        "all 35 original ordinary source controls required")
    for (name,count),row in zip(h.GROUPS["ordinary"],control["commands"]):
        wc.prior_command(h,inputs,a.source_report.parent,row,h.module_argv(context,name,["-v"]),90)
        h.validate_suite(inputs.read(a.source_report.parent/(row["label"]+".stderr"),row["stderr"]),count)
    return {"authors_report":{"path":str(a.authors_report),**h.pin(author_raw)},
        "source_controls_report":{"path":str(a.source_report),**h.pin(control_raw)},
        "generated_programs":{"path":grow["path"],**h.pin(generated)}}

def preserve_originals(h,inputs,output,products,report,primary):
    report["original_artifacts"]={}
    for name in ("BUILD.json","operator.json","state-before-read.json","state-after-read.json",
                 "capsule.bin","native-identity.json"):
        try:
            path=products/name
            try:path.lstat()
            except FileNotFoundError:continue
            raw=inputs.read(path)
            report["original_artifacts"][name]={"path":str(path),**h.pin(raw)}
            h.save(output/(name+".original"),raw)
            if name=="BUILD.json":
                value=h.decode(raw)
                if type(value.get("native_calls")) is list:
                    report["recorded_unverified_native_attempts"]=len(value["native_calls"])
        except BaseException as error:
            report["status"]="FAIL";report["evidence_errors"].append(name+" preservation: "+repr(error))
            if primary is None:primary=error
            else:primary.add_note(name+" preservation: "+repr(error))
    return primary



def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ("observer","native-observer","baseline-observer","word-observer","install-observer",
                 "capsule-observer","inputs","authors-report","source-report","compiler","capsule-report",
                 "read-set-root","capsule-root","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    for name in ("inputs-sha256","runtime-commit","runtime-tree","authors-report-sha256",
                 "source-report-sha256","capsule-report-sha256"):
        parser.add_argument("--"+name,required=True)
    parser.add_argument("--phase",choices=("ordinary",),required=True)
    a=parser.parse_args()
    wc,_=fixed_module(a.capsule_observer,CAPSULE_PIN,"ordinary_capsule_reader")
    native,_=fixed_module(a.native_observer,NATIVE_PIN,"ordinary_first7_reader")
    base,_=fixed_module(a.baseline_observer,BASELINE_PIN,"ordinary_baseline_reader")
    word,_=fixed_module(a.word_observer,WORD_PIN,"ordinary_launcher_reader")
    wi,_=fixed_module(a.install_observer,INSTALL_PIN,"ordinary_install_reader")
    h,_=wc.source_helper(a.observer)
    h.require(sys.flags.isolated and sys.dont_write_bytecode and sys.executable==h.PYTHON,
              "original isolated interpreter required")
    h.require(not os.environ.get("PYTHONPYCACHEPREFIX"),"ambient bytecode refused")
    output=a.output.absolute()
    h.require(output.parent.resolve(strict=True)==output.parent and not output.exists(),
              "new private evidence directory required")
    inputs=h.Inputs();directories=wc.Directories(h,inputs)
    config_raw=wc.asserted_pin(h,inputs,a.inputs,a.inputs_sha256);config=h.decode(config_raw)
    for name in ("core_root","runtime_root"):
        root=Path(config["context"][name])
        h.require(root.is_absolute() and root.resolve(strict=True)==root
            and not output.is_relative_to(root) and not root.is_relative_to(output),"output overlaps frozen source")
    output.mkdir(mode=0o700);products=output/"products"
    started=time.monotonic_ns();primary=None;before=None;final_state=None
    report={"schema":"hepta.audit.declared-native-read-original-component.v1","status":"STARTED",
        "phase":"ordinary","commands":[],"evidence_errors":[],"native_command_started":False,
        "native_execution_observed":False,"original_outer_seconds":150,"cleanup_seconds":3,
        "native_qualification_inherited":False,"live_executed":False,
        "whole_worker_release_qualified":False,"release_qualified":False}
    try:
        pinned={"source":(a.observer,OBSERVER_PIN),"native":(a.native_observer,NATIVE_PIN),
            "baseline":(a.baseline_observer,BASELINE_PIN),"word":(a.word_observer,WORD_PIN),
            "install":(a.install_observer,INSTALL_PIN),"capsule":(a.capsule_observer,CAPSULE_PIN)}
        for path,pin in pinned.values():inputs.read(path,pin)
        report["observer_sources"]={name:pin for name,(_path,pin) in pinned.items()}
        context,core,runtime,core_rows,runtime_rows,phase=h.admit(config,inputs,output)
        expected_runtime={"commit":a.runtime_commit,"tree":a.runtime_tree}
        h.require(all(h.digest(v,40) for v in expected_runtime.values())
            and context["expected_runtime_commit"]==a.runtime_commit
            and context["expected_runtime_tree"]==a.runtime_tree
            and type(phase) is dict and phase["phase"]=="ordinary" and set(phase["files"])==set(SLOTS),
            "explicit same-source ordinary phase differs")
        compiler=a.compiler
        h.require(compiler.is_absolute() and compiler.resolve(strict=True)==compiler
            and not compiler.is_relative_to(output),"canonical independent retained compiler required")
        inputs.read(compiler,wc.B3)
        source_rows={"core":h.pin(inputs.read(context["core_source_rows"])),
                     "runtime":h.pin(inputs.read(context["runtime_source_rows"]))}
        report.update(core=h.CORE,runtime=expected_runtime,binding=h.pin(config_raw),source_rows=source_rows,
            source_files={"core":len(core_rows),"runtime":len(runtime_rows)},
            retained_compiler={"path":str(compiler),**wc.B3},package_map=h.pin(inputs.read(context["package_map"])))
        before={"core":h.snapshot(core,core_rows),"runtime":h.snapshot(runtime,runtime_rows)}
        h.save(output/"SOURCE_BEFORE.json",h.pretty(before))
        h.save(output/"DRIVER.py",inputs.read(Path(__file__).absolute()))
        h.save(output/"INPUTS.original.json",config_raw)
        h.save(output/"CORE_SOURCE_ROWS.original.json",inputs.read(context["core_source_rows"]))
        h.save(output/"RUNTIME_SOURCE_ROWS.original.json",inputs.read(context["runtime_source_rows"]))
        report.update(prerequisites(h,wc,inputs,a,context,phase,source_rows,expected_runtime,config_raw))
        manifest,mraw,fixtures,_fraw,authority,araw,_installation,iraw=admit_worker_manifests(
            h,wc,base,inputs,phase,core,core_rows,expected_runtime)
        parsers,projection,extensions,capsule_extensions=source_projection(
            h,wc,base,inputs,runtime,runtime_rows,authority,manifest)
        roots={"read_set":a.read_set_root,"capsule":a.capsule_root}
        h.require(len(set(roots.values()))==2,"two distinct actual component roots required")
        for path in roots.values():
            h.require(path.is_absolute() and path.resolve(strict=True)==path
                and all(not path.is_relative_to(root) and not root.is_relative_to(path)
                        for root in (core,runtime,output)),"actual component root overlaps source or output")
        predecessor=original_capsule(h,wc,base,native,word,wi,inputs,directories,a.capsule_report,
            a.capsule_report_sha256,context,phase,expected_runtime,source_rows,core_rows,runtime_rows,
            manifest,authority,araw,iraw,roots["read_set"],roots["capsule"],compiler,output,
            projection,capsule_extensions)
        fixture_pins=validate_current_fixtures(h,wi,fixtures,expected_runtime,manifest,predecessor["build"],
            predecessor["identity_raw"],predecessor["images"]["hia-agent-read-launcher"])
        report.update(capsule_report=predecessor["report"],capsule_native_observation=predecessor["native_observation"],
            original_component_roots={name:str(path) for name,path in roots.items()},
            current_fixture_bytes=fixture_pins,worker_manifest={"path":phase["files"]["WORD_READ_WORKER_INPUTS.json"]["path"],**h.pin(mraw)},
            phase_inputs={"path":context["phase_inputs"],**h.pin(inputs.read(context["phase_inputs"]))},
            pure_projection_source=PRODUCER_PIN,pure_projection_functions=list(PURE_FUNCTIONS))
        h.save(output/"PHASE_INPUTS.original.json",inputs.read(context["phase_inputs"]))
        owner_raw=inputs.read(core/h.OWNER,h.OWNER_PIN)
        owner=types.ModuleType("ordinary_original_owned_process")
        owner.__file__=str(core/h.OWNER);sys.modules[owner.__name__]=owner
        exec(compile(owner_raw,owner.__file__,"exec",dont_inherit=True),owner.__dict__)
        tail=["--read-set-root",str(roots["read_set"]),"--capsule-root",str(roots["capsule"]),"--output",str(products)]
        report.update(native_command_started=True,native_execution_observed=None)
        h.run_command(owner,inputs,output,context,"qualify_word_read_worker",tail,150,"native",report)
        built_raw=inputs.read(products/"BUILD.json");built=h.decode(built_raw)
        h.require(h.pretty(built)==built_raw,"complete original Worker BUILD encoding differs")
        report["build"]={"path":str(products/"BUILD.json"),**h.pin(built_raw)}
        observation,final_state=validate_build(h,wc,inputs,directories,built,phase,context,core_rows,runtime_rows,
            products,manifest,mraw,predecessor,parsers,extensions)
        report.update(native_observation=observation,status="PASS",native_execution_observed=True,
                      observed_native_call_count=observation["native_call_count"])



    except BaseException as error:
        primary=error
        report.update(status="FAIL",error={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()})
    finally:
        if report["native_command_started"]:
            primary=preserve_originals(h,inputs,output,products,report,primary)
        after={}
        actions=[]
        if final_state is not None:
            actions.append(("final-state",lambda:exact(h,state_snapshot(h,inputs,directories,products/"state"),
                final_state,"original final state changed during outer observation")))
        actions += [("independent-inputs",inputs.recheck),("component-directories",directories.recheck)]
        if before is not None:
            actions += [("core-source",lambda:after.update(core=h.snapshot(core,core_rows))),
                        ("runtime-source",lambda:after.update(runtime=h.snapshot(runtime,runtime_rows)))]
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
        for name,produce in (("SOURCE_AFTER.json",lambda:h.pretty(after)),
            ("CAPTURED_INPUTS.json",lambda:h.pretty({n:h.pin(raw) for n,(raw,_st) in inputs.captured.items()}))):
            try:h.save(output/name,produce())
            except BaseException as error:
                report["status"]="FAIL";report["evidence_errors"].append(name+": "+repr(error))
                if primary is None:primary=error
                else:primary.add_note(name+": "+repr(error))
        try:
            raw=h.pretty(report);h.save(output/"REPORT.json",raw)
            print(json.dumps({"status":report["status"],"phase":"ordinary","report":str(output/"REPORT.json"),
                              **h.pin(raw)},sort_keys=True),flush=True)
        except BaseException as error:
            if primary is None:primary=error
            else:primary.add_note("final report: "+repr(error))
    if primary is not None:raise primary
    h.require(report["status"]=="PASS","ordinary finite component qualification failed")

if __name__=="__main__":main()
