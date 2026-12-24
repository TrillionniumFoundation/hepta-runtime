"""Observe the original baseline capsule without changing its source or reports.

The installed set, original owners, all 31 native observations and complete
source closures stay independently captured. Only four captured, pure producer
functions are reused for deterministic byte projections; no module is imported.
"""
from __future__ import annotations
import argparse, ast, hashlib, json, os, stat, struct, sys, time, traceback, types
from pathlib import Path, PurePosixPath
from hashlib import sha256
OBSERVER_PIN={'bytes': 29786, 'sha256': 'f7dfbb32f24b75aeeea6c14e6ce8b09ba965fb01e7b9fa71ed0c7f82aa0dd543'}
PRODUCER_PIN={"bytes":32043,"sha256":"152b262d4f4336f08b6d5d19502cbed46fbe42400ba603b3f360ba92ab8f6404"}
RETAINED_PIN={"bytes":11059,"sha256":"cfd110382a216a82be1505c6978dd7dc1c137081b93ee4c96b603b1cbc5db88d"}
B3={"bytes":628108,"sha256":"b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"}
SCHEMA="hepta.hia.declared-native-read-capsule.v1"
PROFILE="declared-native-read-capsule-development-v1"
INSTALL_SCHEMA="hepta.hia.current-native-read-set-install-development.v1"
INSTALL_PROFILE="declared-native-read-set-install-development-v1"
SLOTS=("GENERATED_PROGRAMS.json","CURRENT_INVENTORY_INPUTS.json","READ_SET_INPUTS.json","CAPSULE_SOURCE_PINS.json")
CATALOG="docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
RETAINED="experiments/hia_native_worker_read_recovery_v1/CAPSULE_SOURCE_PINS.json"
OUTER_ARGV=("launcher","absolute_state_root","absolute_release_root","absolute_capsule_path","lowercase_capsule_sha256")
DOMAINS={name:"hepta.hia.native-read."+name+".v1" for name in ("backend","helpers","worker","installation")}
PURE_FUNCTIONS=("wire","check_release_set","make_identity","make_capsule")
ABI_FIELDS=("authority_image","launcher_platform","role_names","identity_domains","integer_decimal_limit",
            "native_helpers_present","catalog_path","capsule_included_in_release_set","python_installation_identity_used")
CALL_KEYS={"name","operation","ordinal","input","selected_sha256","extent","returncode",
           "expected_returncode","input_unchanged","output_flags_unchanged","guards_unchanged",
           "code_unchanged","digest_written"}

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


class Directories:
    def __init__(self,h,inputs):
        self.h=h;self.inputs=inputs;self.captured={}
    def directory(self,path):
        path=Path(path);h=self.h
        h.require(path.is_absolute() and path.resolve(strict=True)==path,"canonical original directory required")
        value=path.lstat()
        h.require(stat.S_ISDIR(value.st_mode),"ordinary original directory required")
        identity=h.stamp(value);key=str(path)
        if key in self.captured:h.require(self.captured[key]==identity,"original directory custody changed")
        else:self.captured[key]=identity
        return list(identity)
    def member(self,root,name,expected,mode):
        root=Path(root);h=self.h
        h.require(type(name) is str and name and PurePosixPath(name).as_posix()==name
            and not name.startswith("/") and "\\" not in name
            and all(p not in ("",".","..",".git") for p in name.split("/"))
            and all(32<=ord(c)<127 for c in name),"canonical component member required")
        parts=name.split("/");root_identity=self.directory(root);parents=[];path=root
        for part in parts[:-1]:
            path=path/part;parents.append({"name":part,"identity":self.directory(path)})
        path=path/parts[-1]
        raw=self.inputs.read(path,expected);value=path.lstat()
        h.require(type(mode) is int and stat.S_IMODE(value.st_mode)==mode,"component member mode differs")
        identity={"root":root_identity,"parents":parents,"file":list(h.stamp(value))}
        self.recheck()
        return raw,identity
    def recheck(self):
        for name,before in self.captured.items():
            path=Path(name)
            self.h.require(path.resolve(strict=True)==path and self.h.stamp(path.lstat())==before,
                           "captured directory identity changed")


def data_pin(row):
    return {key:row[key] for key in ("bytes","sha256")}


def phase_data(h,inputs,phase,name):
    row=phase["files"][name];raw=inputs.read(row["path"],data_pin(row));value=h.decode(raw)
    h.require(h.pretty(value)==raw,"original data encoding differs: "+name)
    return value,raw


def source_pin(h,name,phase,core_rows,runtime_rows):
    if name.startswith(h.LOGICAL):
        relative=name[len(h.LOGICAL):]
        if relative in phase["files"]:return data_pin(phase["files"][relative])
        h.require(h.PACKAGE+name in runtime_rows,"unselected package source")
        return data_pin(runtime_rows[h.PACKAGE+name])
    h.require(name in core_rows,"unselected official Core source")
    return data_pin(core_rows[name])


def declarations(raw, selected, bindings):
    """Evaluate only fixed source declarations; never import a producer."""
    tree=ast.parse(raw)
    nodes=[]
    for name in selected:
        matches=[n for n in tree.body if isinstance(n,ast.Assign)
                 and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)
                 and n.targets[0].id==name]
        if len(matches)!=1:raise ValueError("unique original declaration required: "+name)
        nodes.append(matches[0])
    namespace={"__builtins__":{"tuple":tuple,"set":set,"sorted":sorted},**bindings}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),"<captured-pure-declarations>","exec",dont_inherit=True),namespace)
    return {name:namespace[name] for name in selected}


def pure_projection(h,inputs,runtime,runtime_rows,manifest):
    logical=h.PACKAGE+h.LOGICAL
    raws={name:inputs.read(runtime/(logical+name),data_pin(runtime_rows[logical+name]))
          for name in ("build_current_capsule.py","build_current_launcher.py","build_carrier.py")}
    raw=raws["build_current_capsule.py"]
    h.require(h.pin(raw)==PRODUCER_PIN,"exact original capsule source differs")
    carrier=declarations(raws["build_carrier.py"],("ROLE_NAMES","DRIVERS","EXTENSIONS"),{})
    launcher=declarations(raws["build_current_launcher.py"],("PLATFORM","OUTER_ARGV","DRIVERS","EXTENSIONS"),
        {"carrier":types.SimpleNamespace(EXTENSIONS=carrier["EXTENSIONS"])})
    capsule=declarations(raw,("EXTENSIONS",),
        {"launcher":types.SimpleNamespace(EXTENSIONS=launcher["EXTENSIONS"])})
    h.require(list(carrier["ROLE_NAMES"])==manifest["role_names"]
        and launcher["PLATFORM"]==manifest["launcher_platform"]
        and launcher["OUTER_ARGV"]==OUTER_ARGV,"original role/platform declarations differ")
    tree=ast.parse(raw)
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in PURE_FUNCTIONS]
    h.require([n.name for n in nodes]==list(PURE_FUNCTIONS),"four original pure projections required")
    namespace={"json":json,"struct":struct,"sha256":sha256,"require":h.require,
        "admission":types.SimpleNamespace(pin=h.pin),"current":types.SimpleNamespace(CATALOG=h.CATALOG_PIN),
        "launcher":types.SimpleNamespace(OUTER_ARGV=OUTER_ARGV,PLATFORM=launcher["PLATFORM"]),
        "ROLE_NAMES":tuple(manifest["role_names"]),"DOMAINS":DOMAINS,"FALSE_BOUNDARIES":h.FALSE_FIELDS}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),str(runtime/(logical+"build_current_capsule.py")),
                 "exec",dont_inherit=True),namespace)
    return types.SimpleNamespace(**{n:namespace[n] for n in PURE_FUNCTIONS}),tuple(capsule["EXTENSIONS"])


def admit_manifests(h,inputs,phase,core,core_rows,expected_runtime):
    data={name:phase_data(h,inputs,phase,name) for name in SLOTS}
    inventory,iraw=data["CURRENT_INVENTORY_INPUTS.json"]
    install,rraw=data["READ_SET_INPUTS.json"]
    value,raw=data["CAPSULE_SOURCE_PINS.json"]
    retained_raw=inputs.read(core/RETAINED,RETAINED_PIN)
    h.require(data_pin(core_rows[RETAINED])==RETAINED_PIN,"independent retained source pin differs")
    retained=h.decode(retained_raw)
    snapshot=h.pin(h.pretty({n:data_pin(row) for n,row in core_rows.items()}))
    h.require(type(value) is dict and value.get("schema")==SCHEMA.replace(".v1","-inputs.v1")
        and value.get("profile")==PROFILE and value.get("core")==h.CORE
        and value.get("catalog")==h.CATALOG_PIN and value.get("core_snapshot")==snapshot
        and value.get("retained_B3")==B3 and value.get("installation_source")==expected_runtime
        and value.get("retained_capsule_manifest")==RETAINED_PIN
        and value.get("base_inventory")==h.pin(iraw) and value.get("installation_inputs")==h.pin(rraw)
        and value.get("identity_domains")==DOMAINS and value.get("catalog_path")==CATALOG
        and type(value.get("role_names")) is list and len(value["role_names"])==19
        and len(set(value["role_names"]))==19
        and all(value.get(k)==retained[k] for k in ABI_FIELDS)
        and all(value.get(k) is False for k in h.FALSE_FIELDS),"closed current capsule/retained ABI differs")
    for row in (inventory,install):
        h.require(all(row.get(k)==value[k] for k in ("core","core_snapshot","catalog","retained_B3","role_names"))
            and all(row.get(k) is False for k in h.FALSE_FIELDS),"capsule predecessor source differs")
    h.require(inventory.get("schema")=="hepta.hia.current-native-read-component-inventory-inputs.v1"
        and inventory.get("profile")=="declared-native-read-component-inventory-development-v1"
        and install.get("schema")==INSTALL_SCHEMA+".inputs" and install.get("profile")==INSTALL_PROFILE
        and install.get("inventory_source_manifest")==h.pin(iraw),"original inventory/installation domain differs")
    physical=value.get("physical_files")
    h.require(type(physical) is dict and len(physical)==27 and list(physical)==sorted(physical)
        and set(value["role_names"])<=set(physical)
        and set(inventory["physical_files"])==set(physical)-{"hia-agent-read-launcher"}
        and install.get("physical_files")=={n:{k:r[k] for k in ("bytes","sha256","mode","kind")}
                                           for n,r in physical.items()}
        and all({k:r[k] for k in ("bytes","sha256","mode","kind","component")}==physical[n]
                for n,r in inventory["physical_files"].items()),"all 27 physical members must match original predecessors")
    components=value.get("components")
    h.require(type(components) is dict and set(components)=={"request","business","store","artifact","carrier","launcher"}
        and inventory.get("components")=={n:r for n,r in components.items() if n!="launcher"}
        and all(r.get("producer")==expected_runtime for r in components.values()),
        "current complete component producer tuple differs")
    launcher=components["launcher"];prior_launcher=install["components"]["launcher"]
    h.require(type(launcher.get("native_compile_or_pack_calls")) is int
        and launcher["native_compile_or_pack_calls"]==3
        and launcher["producer"]=={k:prior_launcher[k] for k in ("commit","tree")}
        and all(launcher[k]==prior_launcher[k] for k in ("schema","profile","report")),
        "original installed launcher lineage differs")
    return value,raw,inventory,iraw,install,rraw


def capture_installation(h,inputs,directories,release_set,installed,manifest,projection):
    release_set=Path(release_set);installed=Path(installed)
    h.require(release_set.is_absolute() and release_set.resolve(strict=True)==release_set,
              "canonical original release set required")
    raw=inputs.read(release_set)
    images=projection.check_release_set(raw,manifest["physical_files"])
    directories.directory(installed)
    h.require(installed.name==h.pin(raw)["sha256"] and stat.S_IMODE(installed.lstat().st_mode)==0o500
        and {p.name for p in installed.iterdir()}==set(images),"exact digest-named installed set required")
    for name,row in manifest["physical_files"].items():
        body,_=directories.member(installed,name,data_pin(row),int(row["mode"],8))
        h.require(body==images[name],"installed original member bytes differ: "+name)
    binary=images["hia-agent-read-launcher"]
    platform_size=manifest["launcher_platform"]["bytes"]
    h.require(len(binary)==176+platform_size+manifest["authority_image"]["bytes"]
        and binary[:5]==b"\x7fELF\x02"
        and h.pin(binary[176:176+platform_size])==manifest["launcher_platform"]
        and h.pin(binary[176+platform_size:])==manifest["authority_image"],
        "actual launcher platform/authority extent differs")
    return raw,images,binary[176+platform_size:]


def original_installation(h,inputs,directories,path,digest,context,phase,expected_runtime,
                          source_rows,manifest,rraw,release_set,installed,output):
    raw,record=checked_report(h,inputs,path,digest)
    h.require(record.get("schema")=="hepta.audit.declared-native-read-original-component.v1"
        and record.get("status")=="PASS" and record.get("phase")=="install"
        and record.get("core")==h.CORE and record.get("runtime")==expected_runtime
        and record.get("source_rows")==source_rows and record.get("complete_source_unchanged") is True
        and record.get("evidence_errors")==[] and record.get("native_execution_observed") is True
        and record.get("observed_native_call_count")==4 and record.get("original_outer_seconds")==150
        and record.get("cleanup_seconds")==3 and len(record.get("commands",[]))==1,
        "complete same-source original installation observation required")
    previous_raw=inputs.read(path.parent/"INPUTS.original.json",record["binding"])
    prior_context,core,runtime,core_rows,runtime_rows,prior_phase=h.admit(h.decode(previous_raw),inputs,output)
    h.require(prior_phase["phase"]=="install"
        and set(prior_phase["files"])==set(SLOTS)-{"CAPSULE_SOURCE_PINS.json"}
        and all(prior_context[n]==context[n] for n in h.INPUT_NAMES if n not in ("phase_inputs","phase_inputs_sha256"))
        and all(prior_phase["files"][n]==phase["files"][n] for n in prior_phase["files"]),
        "installation used different G/I/R or independent source context")
    roots_pin=record["component_roots"]
    roots_raw=inputs.read(roots_pin["path"],data_pin(roots_pin));roots=h.decode(roots_raw)
    h.require(h.canonical(roots)==roots_raw and set(roots)=={"schema","phase","core","runtime","package_map","roots"}
        and roots["schema"]=="hepta.hia.native-read-original-component-roots.v1"
        and roots["phase"]=="install" and roots["core"]==h.CORE and roots["runtime"]==expected_runtime
        and roots["package_map"]==phase["package_map"] and set(roots["roots"])=={"inventory","launcher","collection"},
        "original installation root closure differs")
    built_path=Path(record["build"]["path"])
    h.require(built_path.name=="BUILD.json" and built_path.parent==path.parent/"products",
              "original installed BUILD location differs")
    built_raw=inputs.read(built_path,data_pin(record["build"]));built=h.decode(built_raw)
    installation=h.decode(rraw)
    tail=[]
    for name in ("inventory","launcher","collection"):
        row=roots["roots"][name]
        h.require(set(row)=={"path","report"} and row["report"]==installation["components"][name]["report"],
                  "original installation input report differs")
        directories.directory(Path(row["path"]))
        inputs.read(Path(row["path"])/"BUILD.json",row["report"])
        tail += ["--"+name+"-build",row["path"]]
    tail += ["--output",str(built_path.parent)]
    prior_command(h,inputs,path.parent,record["commands"][0],
                  h.module_argv(prior_context,"install_current_read_set",tail),150)
    h.require(h.pretty(built)==built_raw and built.get("schema")==INSTALL_SCHEMA
        and built.get("profile")==INSTALL_PROFILE and built.get("core")==h.CORE
        and built.get("catalog")==h.CATALOG_PIN and built.get("passed") is True
        and built.get("phase")=="completed" and built.get("source_after") is True
        and built.get("cleanup_errors")==[] and built.get("source_manifest")==h.pin(rraw)
        and built.get("core_snapshot",built.get("complete_core_snapshot"))==manifest["core_snapshot"]
        and built.get("components")==installation["components"]
        and built.get("collection_path")==str(release_set) and built.get("installed_root")==str(installed)
        and built.get("collection")==h.pin(inputs.read(release_set))
        and built.get("completed_native_operations")==4 and built.get("native_target_entries")==4
        and all(built.get(k) is True for k in ("original_inputs_after","copied_outputs_after",
                 "installed_outputs_after","installed_collection_byte_exact"))
        and all(built.get(k) is False for k in h.FALSE_FIELDS),"original installation BUILD did not close")
    calls=built.get("native_calls")
    h.require(type(calls) is list and len(calls)==4
        and [r.get("phase") for r in calls]==["source-pack","install","verify","installed-pack"]
        and all(r.get("passed") is True and h.completed(r.get("owner",{}),20) for r in calls),
        "original four native install owners required")
    observed=record.get("native_observation",{})
    h.require(observed.get("native_target_entries")==4 and observed.get("physical_files")==27
        and observed.get("role_names")==manifest["role_names"] and observed.get("collection")==built["collection"]
        and observed.get("physical_manifest")==built["physical_manifest"] and len(observed.get("calls",[]))==4,
        "original installation observer does not bind this collection")
    return {"path":str(path),**h.pin(raw)},built


def expected_native_calls(h,capsule,roles):
    cases=[]
    def add(name,raw,operation,ordinal,accepted,selected=None,extent=None,hashed=True):
        cases.append({"name":name,"operation":operation,"ordinal":ordinal,"input":h.pin(raw),
          "selected_sha256":(sha256(raw).digest() if selected is None else selected).hex(),
          "extent":len(raw) if extent is None else extent,"returncode":int(accepted),
          "expected_returncode":int(accepted),"input_unchanged":True,"output_flags_unchanged":True,
          "guards_unchanged":True,"code_unchanged":True,"digest_written":hashed})
    h.require(type(roles) is dict and len(roles)==19,"exact ordered 19 roles required")
    add("capsule",capsule,1,0,True)
    for ordinal,(name,raw) in enumerate(roles.items(),1):add("role-"+name,raw,2,ordinal,True)
    first=next(iter(roles.values()))
    def other(raw):
        digest=bytearray(sha256(raw).digest());digest[0]^=1;return bytes(digest)
    add("capsule-digest-differs",capsule,1,0,False,other(capsule))
    add("role-digest-differs",first,2,1,False,other(first))
    dossier=40+48*len(roles)
    for name,offset,value in (("role-count",16,18),("helpers-presence",dossier+16,2),
                              ("decimal-limit",dossier+8,639),("role-order",40,2)):
        changed=bytearray(capsule);struct.pack_into("<Q",changed,offset,value)
        add(name,bytes(changed),1,0,False,hashed=False)
    add("unknown-operation",first,3,1,False,hashed=False)
    add("zero-role",first,2,0,False,hashed=False)
    add("out-of-range-role",first,2,20,False,hashed=False)
    changed=bytearray(first);changed[4]=1;add("elf-class",bytes(changed),2,1,False,hashed=False)
    add("input-extent",first,2,1,False,extent=len(first)+1,hashed=False)
    h.require(len(cases)==31 and sum(r["returncode"] for r in cases)==20,"original finite call inventory differs")
    return cases


def native_records(h,result,build,expected):
    calls=result.get("native_calls")
    h.require(type(calls) is list and len(calls)==31 and calls==expected and build.get("native_calls")==calls,
              "all 31 original argument/result records must agree")
    for row,correct in zip(calls,expected):
        h.require(type(row) is dict and set(row)==CALL_KEYS
            and all(type(row[k]) is type(correct[k]) for k in correct)
            and type(row["input"]) is dict and set(row["input"])=={"bytes","sha256"}
            and type(row["input"]["bytes"]) is int,"closed native control record types differ")
    return {"native_call_count":31,"positive_calls":20,"refusal_calls":11,
            "all_arguments_and_guards_checked":True}


def loaded_sources(h,value,phase,core_rows,runtime_rows,extensions):
    h.require(type(value) is dict and value
        and h.LOGICAL+"current_profile.py" in value
        and "experiments/hia_native_worker_release_recovery_v1/source_admission.py" in value,
        "original loaded source inventory required")
    for name,row in value.items():
        h.require(type(name) is str and name.endswith(".py") and (name in core_rows or name in extensions)
            and row==source_pin(h,name,phase,core_rows,runtime_rows),"original loaded source is outside selected closure")


def validate_capsule(h,inputs,directories,build,phase,context,core_rows,runtime_rows,
                     products,manifest,manifest_raw,raw_set,images,authority,projection,extension_names):
    snapshot=h.pin(h.pretty({n:data_pin(row) for n,row in core_rows.items()}))
    extensions={name:source_pin(h,name,phase,core_rows,runtime_rows) for name in extension_names}
    h.require(len(extension_names)==len(set(extension_names)) and len(extensions)==23
        and build.get("driver_sources")==extensions,"complete original capsule driver closure differs")
    python=Path(h.PYTHON).resolve(strict=True)
    interpreter={"path":str(python),**h.pin(inputs.read(python))}
    baseline_path=Path(context["runtime_root"])/(h.PACKAGE+h.LOGICAL+"CURRENT_CORE_PINS.json")
    baseline_raw=inputs.read(baseline_path,data_pin(runtime_rows[h.PACKAGE+h.LOGICAL+"CURRENT_CORE_PINS.json"]))
    request_raw=inputs.read(products/"request.json")
    request=h.decode(request_raw)
    required={"schema":SCHEMA+".request","root":context["core_root"],"core":h.CORE,
      "catalog":h.CATALOG_PIN,"manifest":h.pin(baseline_raw),"extensions":extensions,
      "inputs":h.pin(manifest_raw),"python":interpreter,
      "release_set":{"path":context["capsule_release_set"],**h.pin(raw_set)},
      "installed_root":context["capsule_installed_root"]}
    h.require(h.pretty(request)==request_raw and request==required,"complete original capsule request differs")
    h.require(build.get("schema")==SCHEMA and build.get("profile")==PROFILE
        and build.get("core")==h.CORE and build.get("catalog")==h.CATALOG_PIN
        and build.get("passed") is True and build.get("source_after") is True
        and build.get("mappings_closed") is True and build.get("cleanup_errors")==[]
        and build.get("request")==h.pin(request_raw) and build.get("python")==interpreter
        and build.get("release_set")==h.pin(raw_set) and build.get("input_manifest")==h.pin(manifest_raw)
        and type(build.get("qualification_seconds")) is int and build["qualification_seconds"]==20
        and type(build.get("cleanup_seconds")) is int and build["cleanup_seconds"]==3
        and type(build.get("complete_core_source_files")) is int and build["complete_core_source_files"]==len(core_rows)
        and build.get("complete_core_snapshot")==snapshot==manifest["core_snapshot"]
        and all(build.get(k) is True for k in ("capsule_issued","all_19_role_images_authenticated",
                  "all_27_physical_files_bound_by_collection","original_outputs_reconciled_after_ECHILD"))
        and all(build.get(k) is False for k in (*h.FALSE_FIELDS,"complete_role_set_loaded","python_installation_identity_used")),
        "complete current capsule BUILD or original authority boundary differs")
    pre=build.get("source_import_preflight",{})
    h.require(pre.get("schema")==SCHEMA+".preflight" and pre.get("profile")==PROFILE
        and pre.get("core")==h.CORE and pre.get("catalog")==h.CATALOG_PIN
        and pre.get("complete_core_source_files")==len(core_rows) and pre.get("physical_files")==27
        and pre.get("role_names")==manifest["role_names"] and pre.get("identity_domains")==DOMAINS
        and type(pre.get("native_target_entries")) is int and pre["native_target_entries"]==0
        and pre.get("passed") is True and pre.get("source_after") is True
        and all(pre.get(k) is False for k in h.FALSE_FIELDS),"original source import preflight differs")
    owner=build.get("owner",{})
    owner_raw=inputs.read(products/"owner.json")
    owner_request_raw=inputs.read(products/"owner.json.request.json")
    original_owner=h.decode(owner_raw);owner_request=h.decode(owner_request_raw)
    h.require(h.completed(owner,20) and owner.get("implementation_sha256")==h.OWNER_PIN["sha256"]
        and h.pin(owner_raw)["sha256"]==owner.get("receipt_sha256")
        and h.pin(owner_request_raw)["sha256"]==owner.get("request_sha256")
        and original_owner=={k:v for k,v in owner.items() if k not in ("receipt_sha256","supervisor_returncode")},
        "original capsule owner did not reconcile to retained bytes")
    pure_context={n:context[n] for n in h.INPUT_NAMES}
    argv=h.module_argv(pure_context,"build_current_capsule",["--child",str(products),"--request-sha256",h.pin(request_raw)["sha256"]])
    h.require(owner_request.get("command")==argv and owner_request.get("cwd")==str(products)
        and owner_request.get("env")=={"PATH":"","LC_ALL":"C","PYTHONDONTWRITEBYTECODE":"1"}
        and owner_request.get("qualification_seconds")==20 and owner_request.get("cleanup_seconds")==3
        and type(owner_request.get("started_ns")) is int and type(owner_request.get("deadline_ns")) is int
        and owner_request["deadline_ns"]==owner_request["started_ns"]+20_000_000_000,
        "original capsule child command or absolute deadline differs")
    result_raw=inputs.read(products/"native-result.json",build["native_result"])
    result=h.decode(result_raw)
    h.require(h.pretty(result)==result_raw and result.get("schema")==SCHEMA+".native"
        and result.get("request_sha256")==h.pin(request_raw)["sha256"]
        and result.get("profile")==PROFILE and result.get("core")==h.CORE and result.get("catalog")==h.CATALOG_PIN
        and result.get("release_set")==h.pin(raw_set) and result.get("authority")==h.pin(authority)
        and result.get("passed") is True and result.get("source_after") is True
        and result.get("mappings_closed") is True and result.get("cleanup_errors")==[]
        and all(type(result.get(k)) is int and result[k]==v for k,v in
                (("native_call_count",31),("native_positive_calls",20),("native_refusal_calls",11),("physical_files_captured",27)))
        and all(type(build.get(k)) is int and build[k]==v for k,v in (("native_positive_calls",20),("native_refusal_calls",11)))
        and all(result.get(k) is True for k in ("capsule_issued","native_helpers_presence",
                  "all_19_role_images_authenticated","all_27_physical_files_bound_by_collection"))
        and all(result.get(k) is False for k in (*h.FALSE_FIELDS,"complete_role_set_loaded","python_installation_identity_used")),
        "all original native capsule outcomes required")
    catalog=inputs.read(Path(context["core_root"])/CATALOG,h.CATALOG_PIN)
    roles={name:images[name] for name in manifest["role_names"]}
    identity=projection.make_identity(raw_set,manifest)
    capsule=projection.make_capsule(catalog,identity,roles)
    expected_products={"capsule.bin":capsule,"native-identity.json":projection.wire(identity)}
    pins={name:h.pin(raw) for name,raw in expected_products.items()}
    h.require(build.get("products")==result.get("products")==pins
        and build.get("identity_bindings")==result.get("identity_bindings")==identity["bindings"],
        "original capsule and four independent identity bindings differ")
    for name,raw in expected_products.items():
        saved,_=directories.member(products,name,pins[name],0o400)
        h.require(saved==raw,"complete native product differs from captured pure source projection")
    h.require(inputs.read(products/"child.stdout")==b"" and inputs.read(products/"child.stderr")==b"",
              "original capsule child streams are not empty")
    observed=native_records(h,result,build,expected_native_calls(h,capsule,roles))
    for value in (pre.get("loaded_sources"),build.get("loaded_sources"),result.get("loaded_sources")):
        loaded_sources(h,value,phase,core_rows,runtime_rows,extensions)
    return {**observed,"physical_files":27,"role_names":manifest["role_names"],
        "release_set":h.pin(raw_set),"authority":h.pin(authority),"products":pins,
        "identity_bindings":identity["bindings"],"native_result":h.pin(result_raw),
        "owner":h.pin(owner_raw),"owner_request":h.pin(owner_request_raw),"request":h.pin(request_raw),
        "inner_original_seconds":20,"cleanup_seconds":3}


def preserve_originals(h,inputs,output,products,report,primary):
    """Preserve partial original results without turning recorded attempts into PASS."""
    report["original_artifacts"]={}
    for name in ("BUILD.json","request.json","owner.json","owner.json.request.json",
                 "child.stdout","child.stderr","native-result.json","capsule.bin","native-identity.json"):
        try:
            path=products/name
            try:path.lstat()
            except FileNotFoundError:continue
            raw=inputs.read(path)
            report["original_artifacts"][name]={"path":str(path),**h.pin(raw)}
            h.save(output/(name+".original"),raw)
            if name in ("BUILD.json","native-result.json"):
                value=h.decode(raw)
                calls=value.get("native_calls")
                if type(calls) is list:
                    report.setdefault("recorded_unverified_call_inventories",{})[name]=len(calls)
        except BaseException as error:
            report["status"]="FAIL";report["evidence_errors"].append(name+" preservation: "+repr(error))
            if primary is None:primary=error
            else:primary.add_note(name+" preservation: "+repr(error))
    return primary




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
    p.add_argument("--phase",choices=("capsule",),required=True)
    p.add_argument("--compiler",type=Path,required=True)
    p.add_argument("--installation-report",type=Path,required=True)
    p.add_argument("--installation-report-sha256",required=True)
    p.add_argument("--release-set",type=Path,required=True)
    p.add_argument("--installed-root",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();h,observer_raw=source_helper(a.observer)
    h.require(sys.flags.isolated and sys.dont_write_bytecode and sys.executable==h.PYTHON,
              "original isolated interpreter required")
    h.require(not os.environ.get("PYTHONPYCACHEPREFIX"),"ambient bytecode refused")
    output=a.output.absolute()
    h.require(output.parent.resolve(strict=True)==output.parent and not output.exists(),"new private evidence directory required")
    inputs=h.Inputs();directories=Directories(h,inputs)
    config_raw=asserted_pin(h,inputs,a.inputs,a.inputs_sha256)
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
            and set(phase["files"])==set(SLOTS),"explicit same-source phase selection differs")
        compiler=a.compiler
        h.require(compiler.is_absolute() and compiler.resolve(strict=True)==compiler
            and not compiler.is_relative_to(output),"canonical original retained compiler required")
        inputs.read(compiler,B3)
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
            and control.get("suites")==expected_suites and control.get("tests")==11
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
        manifest,manifest_raw,inventory,inventory_raw,installation,installation_raw=admit_manifests(
            h,inputs,phase,core,core_rows,expected_runtime)
        projection,extensions=pure_projection(h,inputs,runtime,runtime_rows,manifest)
        for path in (a.release_set,a.installed_root):
            h.require(path.is_absolute() and path.resolve(strict=True)==path
                and all(not path.is_relative_to(root) and not root.is_relative_to(path)
                        for root in (core,runtime,output)),"installed inputs overlap source or new output")
        prior,prior_build=original_installation(h,inputs,directories,a.installation_report,
            a.installation_report_sha256,context,phase,expected_runtime,report["source_rows"],
            manifest,installation_raw,a.release_set,a.installed_root,output)
        raw_set,images,authority=capture_installation(h,inputs,directories,a.release_set,
            a.installed_root,manifest,projection)
        h.require(h.pin(raw_set)==prior_build["collection"],"same original installed set required")
        report.update(installation_report=prior,release_set={"path":str(a.release_set),**h.pin(raw_set)},
            installed_root=str(a.installed_root),capsule_manifest={"path":phase["files"]["CAPSULE_SOURCE_PINS.json"]["path"],
                **h.pin(manifest_raw)},pure_projection_source=PRODUCER_PIN,pure_projection_functions=list(PURE_FUNCTIONS),
            phase_inputs={"path":context["phase_inputs"],**h.pin(inputs.read(context["phase_inputs"]))})
        h.save(output/"PHASE_INPUTS.original.json",inputs.read(context["phase_inputs"]))
        tail=["--core-source-root",str(core),"--release-set",str(a.release_set),
              "--installed-root",str(a.installed_root),"--output",str(products)]
        report.update(native_command_started=True,native_execution_observed=None)
        h.run_command(owner,inputs,output,context,"build_current_capsule",tail,150,"native",report)
        build_raw=inputs.read(products/"BUILD.json");build=h.decode(build_raw)
        h.require(h.pretty(build)==build_raw,"original BUILD encoding differs")
        report["build"]={"path":str(products/"BUILD.json"),**h.pin(build_raw)}
        observation_context={**context,"capsule_release_set":str(a.release_set),
                             "capsule_installed_root":str(a.installed_root)}
        report["native_observation"]=validate_capsule(h,inputs,directories,build,phase,observation_context,
            core_rows,runtime_rows,products,manifest,manifest_raw,raw_set,images,authority,projection,extensions)
        report.update(status="PASS",native_execution_observed=True,observed_native_call_count=31)

    except BaseException as error:
        primary=error
        report.update(status="FAIL",error={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()})
    finally:
        if report["native_command_started"]:
            primary=preserve_originals(h,inputs,output,products,report,primary)
        after={}
        actions=[("independent-inputs",inputs.recheck),("component-directories",directories.recheck)]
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
