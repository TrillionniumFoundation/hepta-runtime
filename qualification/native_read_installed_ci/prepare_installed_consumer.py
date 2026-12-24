#!/usr/bin/env python3
"""Prepare installed NativeRead inputs in two stages; start no process."""
import argparse, hashlib, json, os, re, stat, sys, time, traceback
from pathlib import Path
SCHEMA="hepta.audit.native-read-ci-consumer-preparation.v1"
DRIVER_SCHEMA="hepta.audit.real-rust-installed-native-read-mcp.v1"
TERMINAL_SCHEMA="hepta.audit.real-rust-installed-native-read-terminal.v1"
RUNTIME_COMMIT = '3fd632b7da24959d0fffeff05c463baacfa9ffb5'
RUNTIME_TREE = '4df53d2f528271dad507e17a804e91fb31d87c64'
CORE_COMMIT="c55348220e0195db2ba6c14cf171e3a92dbe392d"
CORE_TREE="3ff1ad07a5a9665ce055f954b0fa3cc12295d8e1"
DRIVER_REL="tools/native_read_installed_qualification/qualify_real_rust_installed_native_read.py"
OBSERVER_REL="tools/native_read_installed_qualification/qualify_original_installed_success_terminal.py"
TRANSPORT_REL="src/mcp/runtime/hia_native_read_release_ledger_transport.py"
DRIVER_PIN=(32522,"b3e6c4031fecefd7c81fdee6c330b14789847e547f2e14d75e32b167015243e2")
OBSERVER_PIN=(66939,"5fc443168900e37ba494528b4ea2000dcb828b3748576f60037e01e36a689b54")
TRANSPORT_SHA="0448c2599e085a1746ed91d1622f542853dc89edb8905b398e5bbbe32146e7d4"
SUCCESS_PROFILE="same-boot-native-read-system-manager-installed-gateway-success-development-v1"
INSTALLATION_PROFILE="same-boot-system-manager-installed-gateway-development-v1"
SUCCESS_COMPILER="b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"
SUCCESS_SOURCE="794c8001fc6c26d8f3c0184d61ecac36ab4ac5bbeefcc986713a727c1bb2e632"
SUCCESS_IMAGE="1be709704664768c64d5ae4e5b27e24b8020bc05be95cba7399ec6a6a5c2d872"
AUTHORITY_FIELDS={"host","ssh_target","remote_state_dir","execution_mode","controller_state_dir","worker_state_root"}
NATIVE_LIMITS={"native_process_seconds":3,"wall_seconds":20,"cleanup_seconds":3,"CPU_seconds":10,"address_bytes":2147483648,"stack_bytes":8388608,"core_bytes":0,"file_bytes":67112960,"output_bytes":8388608,"stderr_bytes":65536,"request_bytes":524288,"nofile":"inherit-and-check"}
def require(value,message):
    if not value:raise ValueError(message)
def exact(value,fields,message):
    require(type(value)is dict and set(value)==set(fields),message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def digest(value):return type(value)is str and re.fullmatch("[0-9a-f]{64}",value)is not None and value!="0"*64
def wire(value):return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode()
def canonical(value):return wire(value)+b"\n"
def pairs(items):
    value={}
    for key,item in items:
        require(key not in value,"duplicate JSON key");value[key]=item
    return value
def decode(raw):
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda value:(_ for _ in ()).throw(ValueError("nonfinite JSON")))

def absolute(value):
    path = Path(value)
    require(path.is_absolute() and str(path) == os.path.normpath(str(path)),
            "canonical absolute pathname required")
    require(not any(char in str(path) for char in "\0\r\n"), "invalid pathname")
    for parent in (path, *path.parents):
        require(not parent.is_symlink(), "symlink pathname or ancestor")
    return path

def stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_uid, value.st_gid, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns)

def read_regular(path, cap, expected_links=None):
    path = absolute(path)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    primary = None
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink > 0
                and 0 <= before.st_size <= cap, "regular input extent/type")
        if expected_links is not None:
            require(before.st_nlink == expected_links, "original link count differs")
        chunks, count = [], 0
        while True:
            chunk = os.read(fd, min(65536, cap + 1 - count))
            if not chunk:
                break
            chunks.append(chunk)
            count += len(chunk)
            require(count <= cap, "input grew past bound")
        raw = b"".join(chunks)
        require(stamp(before) == stamp(os.fstat(fd)) == stamp(os.lstat(path))
                and len(raw) == before.st_size, "input changed during read")
        return raw, stamp(before)
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            os.close(fd)
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note("original input close: " + repr(error))



def file_pin(row):
    require(type(row) is dict and {"path","bytes","sha256"} <= set(row),
            "complete file pin required")
    require(type(row["path"]) is str and type(row["bytes"]) is int
            and row["bytes"] >= 0 and digest(row["sha256"]), "invalid file pin")
    absolute(row["path"])
    return {key:row[key] for key in ("path","bytes","sha256")}

def locator(row):
    return {key:file_pin(row)[key] for key in ("path","sha256")}

def measure(path, raw):
    return {"path":str(path),"bytes":len(raw),"sha256":sha(raw)}

def save(path, raw, mode=0o600):
    path=absolute(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC|os.O_NOFOLLOW,mode)
    primary=None
    try:
        view=memoryview(raw)
        while view:
            count=os.write(fd,view)
            require(count>0,"output write made no progress")
            view=view[count:]
        os.fchmod(fd,mode);os.fsync(fd)
    except BaseException as error:
        primary=error;raise
    finally:
        try:os.close(fd)
        except BaseException as error:
            if primary is None:raise
            primary.add_note("output close: "+repr(error))
    actual,_=read_regular(path,max(1,len(raw)),1)
    require(actual==raw,"published output bytes differ")
    return measure(path,raw)

class Inputs:
    def __init__(self):
        self.files={}
        self.directories={}
    def read(self,row,cap=4<<20):
        selected=file_pin(row)
        raw,physical=read_regular(selected["path"],cap,1)
        require(measure(selected["path"],raw)==selected,"pinned file differs: "+selected["path"])
        if "mode" in row:
            require(type(row["mode"]) is int and stat.S_IMODE(physical[2])==row["mode"],
                    "pinned mode differs")
        old=self.files.get(selected["path"])
        value={"pin":selected,"physical":list(physical),"cap":cap}
        if old is not None:
            require(old["pin"]==selected and old["physical"]==list(physical),
                    "input was replaced between captures")
            value["cap"]=max(cap,old["cap"])
        self.files[selected["path"]]=value
        return raw
    def discover(self,path,cap=4<<20):
        raw,physical=read_regular(path,cap,1)
        row=measure(path,raw)
        retained=self.read(row,cap)
        require(self.files[row["path"]]["physical"]==list(physical),
                "input replaced after discovery")
        return retained,row
    def document(self,row,cap=4<<20,canonical_lf=False):
        raw=self.read(row,cap);value=decode(raw)
        require(type(value) is dict,"JSON object required")
        if canonical_lf:require(raw==canonical(value),"canonical JSON plus LF required")
        return value,raw
    def directory(self,path,mode=None):
        path=absolute(path);info=os.lstat(path)
        require(stat.S_ISDIR(info.st_mode),"directory required")
        if mode is not None:require(stat.S_IMODE(info.st_mode)==mode,"directory mode differs")
        value=list(stamp(info))
        previous=self.directories.get(str(path))
        require(previous is None or previous==value,"input directory changed")
        self.directories[str(path)]=value
    def finish(self):
        for item in tuple(self.files.values()):
            raw,physical=read_regular(item["pin"]["path"],item["cap"],1)
            require(list(physical)==item["physical"] and measure(item["pin"]["path"],raw)==item["pin"],
                    "original input bytes or physical identity changed")
        for path,identity in self.directories.items():
            require(list(stamp(os.lstat(absolute(path))))==identity,"input directory changed")
    def retained(self):
        return [self.files[path] for path in sorted(self.files)]

def source_pair(cfg):
    output={}
    for name,commit,tree,count in (
        ("runtime",RUNTIME_COMMIT,RUNTIME_TREE,11702),
        ("core",CORE_COMMIT,CORE_TREE,4781)):
        row=cfg[name+"_source"]
        exact(row,{"path","commit","tree","file_count"},"closed source locator required")
        root=absolute(row["path"])
        require(root.is_dir() and row["commit"]==commit and row["tree"]==tree
                and type(row["file_count"]) is int and row["file_count"]==count,
                "frozen source identity differs")
        output[name]=dict(row)
    roots=[Path(row["path"]) for row in output.values()]
    require(not roots[0].is_relative_to(roots[1]) and not roots[1].is_relative_to(roots[0]),
            "source roots overlap")
    return output

def same_pair(value):
    require(type(value) is dict and set(value)=={"core","runtime"},"source pair missing")
    for name,commit,tree in (("core",CORE_COMMIT,CORE_TREE),("runtime",RUNTIME_COMMIT,RUNTIME_TREE)):
        require(type(value[name]) is dict and value[name].get("commit")==commit
                and value[name].get("tree")==tree,"original source pair differs")

def project_pair(value):
    return {name:{key:value[name][key] for key in ("commit","tree")} for name in ("core","runtime")}

def pinned_code(inputs,pair):
    root=Path(pair["runtime"]["path"]);result={}
    for name,relative,expected in (
        ("driver",DRIVER_REL,DRIVER_PIN),("observer",OBSERVER_REL,OBSERVER_PIN),
        ("ledger_transport",TRANSPORT_REL,None)):
        raw,row=inputs.discover(root/relative,1<<20)
        require((len(raw),sha(raw))==expected if expected is not None else sha(raw)==TRANSPORT_SHA,
                "frozen consumer source differs: "+name)
        result[name]=row
    return result

def owner_completed(value, seconds):
    return (
        value.get("schema") == "hepta.hia.selfhost-process-owner.v1"
        and all(type(value.get(field)) is int for field in
                ("qualification_seconds", "cleanup_seconds", "returncode", "supervisor_returncode"))
        and value.get("status") == "OWNED_PROCESS_COMPLETED"
        and value.get("qualification_seconds") == seconds
        and value.get("cleanup_seconds") == 3
        and value.get("returncode") == 0
        and value.get("supervisor_returncode") == 0
        and value.get("qualification_started") is True
        and value.get("subreaper_enabled") is True
        and value.get("exit_observed_before_deadline") is True
        and value.get("timed_out") is False
        and value.get("interrupted_signals") == []
        and value.get("event_overflow") is False
        and "owner_error" not in value
        and value.get("cleanup", {}).get("complete") is True
        and value.get("cleanup", {}).get("observed_echild") is True
        and value.get("cleanup", {}).get("leader_reaped") is True
        and value.get("cleanup", {}).get("deadline_exceeded") is False
        and value.get("cleanup", {}).get("errors") == []
        and value.get("cleanup", {}).get("remaining_direct_children") == []
    )


def validate_build_owner(inputs,item,seconds,environment,implementation):
    require(item.get("qualification_seconds")==seconds and item.get("cleanup_seconds")==3
            and owner_completed(item.get("observed",{}),seconds),"build owner incomplete")
    files=item.get("original_files")
    exact(files,{"receipt","request","supervisor_stdout","supervisor_stderr","stdout","stderr"},
          "original build file inventory differs")
    raw={name:inputs.read(row,64<<20) for name,row in files.items()}
    receipt=decode(raw["receipt"]);request=decode(raw["request"]);observed=item["observed"]
    require(receipt=={key:value for key,value in observed.items()
                     if key not in ("receipt_sha256","supervisor_returncode")}
            and sha(raw["receipt"])==observed.get("receipt_sha256")
            and sha(raw["request"])==observed.get("request_sha256"),
            "original build owner receipt or request differs")
    require(request.get("command")==item.get("argv") and request.get("cwd")==item.get("cwd")
            and request.get("env")==environment and request.get("qualification_seconds")==seconds
            and request.get("cleanup_seconds")==3 and type(request.get("started_ns")) is int
            and request.get("deadline_ns")==request["started_ns"]+seconds*1_000_000_000
            and request.get("implementation_sha256")==observed.get("implementation_sha256")==implementation
            and all(request.get(key+"_path")==files[key]["path"] for key in ("receipt","stdout","stderr")),
            "original build owner invocation differs")


def validate_build(inputs,cfg,pair):
    report,_=inputs.document(cfg["build_receipt"])
    require(report.get("schema")=="hepta.audit.native-read-ci-release-build.v1"
            and all(report.get(key) is True for key in (
                "passed","actual_build_completed","source_unchanged","original_inputs_unchanged","fresh_target"))
            and report.get("target_cache_restored") is False and report.get("errors")==[]
            and report.get("build_seconds")==1800 and report.get("cleanup_seconds")==3,
            "original 1800+3 release build did not complete")
    same_pair(report.get("source_pair"))
    owners=report.get("owners")
    require(type(owners) is list and [item.get("name") for item in owners]==
            ["cargo-version","rustc-version","cargo-release"],"original build owners differ")
    original_owner=inputs.read(report["original_owner"],65536)
    require(len(original_owner)==21476 and sha(original_owner)==
            "415fc329ce3feae64dc6d3dc10aa1863a992d7b6ac1e83bc0df6a4fbaf72ceea",
            "original Core build owner source differs")
    projected=inputs.read(report["build_owner"],65536)
    old=b"QUALIFICATION_SECONDS = 180\n";new=b"QUALIFICATION_SECONDS = 1800\n"
    require(original_owner.count(old)==1 and new not in original_owner
            and projected==original_owner.replace(old,new,1),"declared build owner projection differs")
    for item,seconds in zip(owners,(30,30,1800)):
        validate_build_owner(inputs,item,seconds,report["build_environment"],sha(projected))
    for name in ("core","runtime"):
        before=inputs.read(report["source_before"][name],16<<20)
        after=inputs.read(report["source_after"][name],16<<20)
        require(before==after,"build source snapshot changed")
    binary=file_pin(cfg["binary"])
    require(cfg["binary"].get("source_commit")==RUNTIME_COMMIT
            and cfg["binary"].get("source_tree")==RUNTIME_TREE,"copied binary source association differs")
    original=report.get("binary")
    require(type(original) is dict and original.get("source_commit")==RUNTIME_COMMIT
            and original.get("source_tree")==RUNTIME_TREE
            and all(original.get(key)==binary[key] for key in ("bytes","sha256")),
            "binary content differs from original release build")
    raw=inputs.read(cfg["binary"],1<<30)
    require(raw[:6]==b"\x7fELF\x02\x01" and len(raw)>20
            and int.from_bytes(raw[18:20],"little")==62,"actual x86-64 ELF binary required")
    require(stat.S_IMODE(os.lstat(binary["path"]).st_mode)&0o111,"selected binary is not executable")
    return {**binary,"source_commit":RUNTIME_COMMIT,"source_tree":RUNTIME_TREE}

def validate_authority(inputs,cfg):
    authority,raw=inputs.document(cfg["authority"],65536)
    exact(authority,AUTHORITY_FIELDS,"closed six-field Authority required")
    require(raw==wire(authority),"Authority requires canonical compact JSON without LF")
    require(all(type(value) is str and value for value in authority.values()),"Authority strings differ")
    require(authority["execution_mode"]=="operator","explicit operator execution required")
    for key in ("remote_state_dir","controller_state_dir","worker_state_root"):absolute(authority[key])
    base,_=inputs.document(cfg["ordinary_runtime_config"],1<<20)
    require(base.get("state_dir")==authority["controller_state_dir"]
            and type(base.get("hosts")) is dict and authority["host"] in base["hosts"],
            "ordinary Runtime configuration has another Authority")
    require(not {"hia_native_read","hia_worker_terminal","hia_worker"} & set(base),
            "ordinary Runtime configuration already has a worker selection")
    host=base["hosts"][authority["host"]]
    require(type(host) is dict and all(host.get(key)==authority[key]
            for key in ("ssh_target","remote_state_dir","execution_mode")),
            "ordinary SSH Authority differs")
    require(host.get("allow_execute") is True and host.get("allow_write") is True
            and host.get("allow_pty") is False and host.get("allow_detached_fallback") is False,
            "ordinary explicit host execution contract differs")
    return authority,base

def validate_installation(inputs,cfg,authority,pair):
    installation,raw=inputs.document(cfg["installation"],65536,True)
    path=absolute(cfg["installation"]["path"]);info=os.lstat(path)
    require(info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o644,
            "original root-owned INSTALLATION.json required")
    require(installation.get("schema")=="hepta.hia.worker-manager-installation.v1"
            and installation.get("profile")==INSTALLATION_PROFILE
            and installation.get("runtime_commit")==RUNTIME_COMMIT
            and installation.get("runtime_tree")==RUNTIME_TREE
            and installation.get("core_commit")==CORE_COMMIT,"installed source selection differs")
    uid,gid=installation.get("operator_uid"),installation.get("operator_gid")
    state=os.lstat(absolute(authority["worker_state_root"]))
    require(type(uid) is int and type(gid) is int and uid>0 and gid>0
            and state.st_uid==uid and state.st_gid==gid and stat.S_ISDIR(state.st_mode),
            "installation operator differs from actual Store owner")
    token=installation.get("installation_id")
    require(digest(token) and path==Path("/usr/local/libexec/hepta-worker-manager")/("u"+str(uid))/token/"INSTALLATION.json",
            "original installation locator differs")
    require(installation.get("state_root")=="/var/lib/hepta-worker-manager-gateway",
            "manager root state changed")
    result,_=inputs.document(cfg["installation_result"],65536,True)
    require(result.get("schema")=="hepta.hia.worker-manager-install-result.v1"
            and result.get("status")=="INSTALLED" and result.get("installation")==str(path)
            and result.get("installation_sha256")==sha(raw)
            and result.get("gateway")==str(path.parent/"gateway"),"original installer output differs")
    retained,retained_pin=inputs.discover(path.parent/"INSTALLER_RECEIPT.json",65536)
    receipt=decode(retained)
    require(retained==canonical(receipt) and result.get("receipt")==receipt
            and receipt.get("schema")=="hepta.hia.worker-manager-installation-receipt.v1"
            and receipt.get("installation")==str(path)
            and receipt.get("installation_sha256")==sha(raw),"installed receipt differs from original stdout")
    require(all(receipt.get(key) is False for key in (
        "original_worker_execution_qualified","default_route_enabled","apparmor_policy_changed","global_sysctl_changed")),
        "installation receipt crosses its qualification scope")
    for name,mode,key in (("policy.py",0o644,"policy"),("gateway",0o755,"gateway")):
        row=installation[key]
        inputs.read({"path":str(path.parent/name),**row,"mode":mode},32<<20)
    source=Path(pair["runtime"]["path"])/"deploy/worker-manager-gateway"
    for name,key in (("install.py","installer_sha256"),("gateway.py","policy_sha256")):
        captured,_=inputs.discover(source/name,1<<20)
        require(sha(captured)==receipt.get(key),"installed reviewed source differs")
    return file_pin(cfg["installation"])


NATIVE_PROFILE="linux-x86_64-native-read-word-declared-operator-snapshot-v2"
LEDGER_MODULES={
    "hepta.hia_loaded_source","hepta.hia_native_admission_io","hepta.hia_json_preflight_native",
    "hepta.hia_installed_release_ledger_protocol","hepta.hia_installed_release_ledger_native",
    "hepta.hia_installed_release_journal","hepta.hia_native_read_release_subject",
    "hepta.hia_native_read_release_journal","hepta.hia_native_read_release_helper_ops"}
REPORT_CONTRACTS={
    "installation":("hepta.hia.declared-word-read-set-install-development.v1","declared-native-word-read-set-install-development-v1"),
    "capsule":("hepta.hia.declared-native-word-read-capsule.v1","declared-native-word-read-capsule-development-v1"),
    "ordinary_read":("hepta.hia.declared-word-read-worker-development.v1","declared-native-word-read-worker-development-v1")}

def validate_native(inputs,cfg,pair,authority):
    products=cfg["native_products"]
    exact(products,{"domain","subject","ledger_config","ordinary_report","store_seed",
                    "installed_root","collection","capsule","native_identity"},"closed native products required")
    domain,domain_raw=inputs.document(products["domain"],65536,True)
    exact(domain,{"schema","profile","source_prefix","source_files","source","evidence"},"closed source declaration required")
    require(domain["schema"]=="hepta.hia.native-read-evidence-domain.v1"
            and domain["profile"]=="native-read-word-declared-source-domain-v1"
            and domain["source_prefix"]=="experiments/hia_native_worker_read_declared_v1/"
            and type(domain["source_files"]) is int and domain["source_files"]==4781,
            "declared source family differs")
    source=domain["source"]
    exact(source,{"core","core_snapshot","retained_b3","catalog","source_profiles"},"closed domain source required")
    require(source["core"]==project_pair(pair)["core"],"declared Core source differs")
    exact(source["source_profiles"],{"artifact","business","carrier","launcher","request","store"},
          "six original source producers required")
    require(all(row==project_pair(pair)["runtime"] for row in source["source_profiles"].values()),
            "declared Runtime producers differ")
    require(source["retained_b3"].get("sha256")==SUCCESS_COMPILER,"retained B3 differs")
    subject,subject_raw=inputs.document(products["subject"],1<<20,True)
    exact(subject,{"schema","profile","selection_kind","implementation","target","source","collection",
          "installation","roles","capsule","native_identity","identity","capsule_authority",
          "launcher_platform","evidence","evidence_domain","limits"},"closed declared subject required")
    require(subject["schema"]=="hepta.hia.worker-release-subject.v2"
            and subject["profile"]==NATIVE_PROFILE
            and subject["selection_kind"]=="operator-pinned-native-read-declared-v2"
            and subject["implementation"]=="native-hia-read"
            and subject["target"]=="linux-x86_64-lp64" and subject["source"]==source
            and subject["evidence_domain"]=={"bytes":len(domain_raw),"sha256":sha(domain_raw),"declaration":domain}
            and subject["limits"]==NATIVE_LIMITS,"actual subject differs from original declaration/limits")
    identity=subject["identity"]
    exact(identity,{"worker_sha256","backend_sha256","catalog_sha256","native_helpers_sha256"},
          "closed native identity required")
    require(all(digest(value) for value in identity.values())
            and identity["catalog_sha256"]==source["catalog"].get("sha256"),"native identity differs")
    exact(domain["evidence"],REPORT_CONTRACTS,"declared reports differ")
    exact(subject["evidence"],REPORT_CONTRACTS,"subject reports differ")
    for name,(schema,profile) in REPORT_CONTRACTS.items():
        declared=domain["evidence"][name];evidence=subject["evidence"][name]
        require(declared=={"schema":schema,"profile":profile,"producer":project_pair(pair)["runtime"]},
                "declared report producer differs")
        exact(evidence,{"schema","producer","report"},"closed evidence record required")
        require(evidence["schema"]==schema and evidence["producer"]==declared["producer"],
                "subject report producer differs")
        report,_=inputs.document(evidence["report"],16<<20)
        require(report.get("schema")==schema and report.get("profile")==profile
                and report.get("passed") is True,"actual native report did not pass")
    collection=subject["collection"]
    exact(collection,{"format","bytes","sha256","volumes","members","manifest_bytes","manifest_sha256"},
          "closed native collection required")
    require(collection["format"]=="HIASET01" and collection["volumes"]==1 and collection["members"]==27,
            "original one-volume 27-member collection required")
    collection_raw=inputs.read({"path":products["collection"],"bytes":collection["bytes"],
                               "sha256":collection["sha256"]},64<<20)
    require(collection_raw.startswith(b"HIASET01"),"native collection header differs")
    installed=subject["installation"]
    exact(installed,{"root","inventory","inventory_sha256","launcher"},"closed native installation required")
    root=absolute(products["installed_root"])
    require(installed["root"]==str(root) and root.name==collection["sha256"],
            "installed collection locator differs")
    inventory=installed["inventory"]
    exact(inventory,{"files","directories"},"closed native inventory required")
    require(type(inventory["files"]) is list and len(inventory["files"])==27
            and inventory["directories"]==[{"path":"","mode":0o500}]
            and sha(canonical(inventory))==installed["inventory_sha256"],"actual installed inventory differs")
    inputs.directory(root,0o500);names=set();rows={}
    for row in inventory["files"]:
        exact(row,{"path","bytes","sha256","mode","kind","component"},"closed installed member required")
        name=row["path"]
        require(type(name) is str and name not in ("",".","..") and "/" not in name
                and name not in names and type(row["mode"]) is int,"flat distinct installed member required")
        inputs.read({**row,"path":str(root/name)},64<<20);names.add(name);rows[name]=row
    require({item.name for item in root.iterdir()}==names,"extra or missing installed member")
    require(installed["launcher"] in inventory["files"],"original launcher is not installed")
    require(type(subject["roles"]) is list and len(subject["roles"])==19,"original 19 roles required")
    role_names=set()
    for index,row in enumerate(subject["roles"],1):
        exact(row,{"ordinal","name","bytes","sha256"},"closed original role required")
        require(row["ordinal"]==index and row["name"] in rows and row["name"] not in role_names
                and all(row[key]==rows[row["name"]][key] for key in ("bytes","sha256")),
                "role order or actual member differs")
        role_names.add(row["name"])
    for name in ("capsule","native_identity"):
        require(subject[name]["path"]==products[name],"external native locator differs")
        raw=inputs.read(subject[name],4<<20)
        if name=="native_identity":
            native=decode(raw)
            require(native.get("bindings")==identity,"native identity bytes differ from subject")
    ledger,_=inputs.document(products["ledger_config"],1<<20,True)
    exact(ledger,{"schema","subject","evidence_domain","policy_image","policy_source","helper",
                  "modules","authority_sha256","journal_root"},"closed ledger config required")
    require(ledger["schema"]=="hepta.hia.installed-release-ledger-helper-config.v3"
            and ledger["subject"]==locator(products["subject"])
            and ledger["evidence_domain"]==locator(products["domain"])
            and ledger["authority_sha256"]==cfg["authority"]["sha256"],"ledger Authority/subject differs")
    absolute(ledger["journal_root"])
    exact(ledger["modules"],LEDGER_MODULES,"original nine ledger modules required")
    for selected in [ledger[key] for key in ("policy_image","policy_source","helper")]+list(ledger["modules"].values()):
        exact(selected,{"path","sha256"},"closed ledger locator required")
        raw,_=inputs.discover(selected["path"],64<<20)
        require(sha(raw)==selected["sha256"],"actual ledger input differs")
    ordinary,_=inputs.document(products["ordinary_report"],16<<20)
    require(file_pin(products["ordinary_report"])==file_pin(subject["evidence"]["ordinary_read"]["report"])
            and ordinary.get("schema")==REPORT_CONTRACTS["ordinary_read"][0]
            and ordinary.get("profile")==REPORT_CONTRACTS["ordinary_read"][1]
            and ordinary.get("passed") is True and ordinary.get("phase")=="completed"
            and ordinary.get("source_after") is True and ordinary.get("cleanup_errors")==[],
            "actual original ordinary BUILD did not pass")
    profile={"schema":"hepta.hia.native-read-operator-profile.v2","implementation":subject["implementation"],
             "host":authority["host"],"state_root":authority["worker_state_root"],"artifact_roots":[],
             "selection":{"profile":subject["profile"],"subject":locator(products["subject"]),
                          "ledger":locator(products["ledger_config"]),"evidence_domain":locator(products["domain"])},
             "identity":identity,"limits":subject["limits"]}
    return profile,ordinary,subject


SEED_CASES=("store-initialize","artifact-put-text","artifact-get-text","artifact-put-binary",
            "artifact-get-binary","store-seed-artifacts","store-reopen-artifacts")
def validate_seed(inputs,cfg,authority,ordinary,subject):
    row=cfg["native_products"]["store_seed"];seed,_=inputs.document(row,16<<20)
    require(seed.get("schema")=="hepta.audit.native-read-fixed-store-seed.v1"
            and seed.get("status")=="PASS" and seed.get("phase")=="completed"
            and all(seed.get(key) is True for key in ("passed","source_after","native_seed_started",
                "native_store_ready_observed","native_store_seed_completed","original_producer_namespace_unchanged"))
            and seed.get("evidence_errors")==[],"original Store seed did not complete")
    same_pair({name:seed.get(name) for name in ("core","runtime")})
    require(file_pin(seed["authority"])==file_pin(cfg["authority"])
            and seed.get("state_root")==authority["worker_state_root"],"Store seed Authority differs")
    antecedent=seed.get("antecedent")
    require(type(antecedent) is dict
            and file_pin(antecedent["build"])==file_pin(cfg["native_products"]["ordinary_report"]),
            "Store seed ordinary BUILD antecedent differs")
    outer,_=inputs.document(antecedent["report"],16<<20)
    require(outer.get("schema")=="hepta.audit.declared-native-read-original-component.v1"
            and outer.get("phase")=="ordinary" and outer.get("status")=="PASS"
            and outer.get("complete_source_unchanged") is True
            and outer.get("native_execution_observed") is True and outer.get("evidence_errors")==[]
            and file_pin(outer["build"])==file_pin(antecedent["build"]),
            "original ordinary observer does not bind BUILD")
    same_pair({name:outer.get(name) for name in ("core","runtime")})
    require(seed.get("identity_bindings")==subject["identity"]
            and seed.get("installed_root")==subject["installation"]["root"],
            "Store seed native installation differs")
    calls=seed.get("native_calls");controls=seed.get("controls")
    require(type(calls) is list and [item.get("case") for item in calls]==list(SEED_CASES)
            and seed.get("completed_native_processes")==7,"seven original Store calls required")
    for item in calls:
        require(item.get("passed") is True and type(item.get("native_returncode")) is int
                and item["native_returncode"]==0 and owner_completed(item.get("owner",{}),20)
                and item.get("pipe_boundary_observed") is True and item.get("original_after_ECHILD") is True,
                "original Store call or owner did not complete")
    require(type(controls) is list and [item.get("name") for item in controls]==
            ["native-store-initialized","native-artifacts-published-and-committed"]
            and seed.get("completed_controls")==2 and all(item.get("passed") is True for item in controls)
            and controls[1].get("actual_rows")==2,"original Store controls differ")
    actual=seed.get("actual_artifacts")
    exact(actual,{"text","binary"},"two actual native artifacts required")
    references=controls[1].get("artifacts");exact(references,{"text","binary"},"native artifact references differ")
    state=seed.get("original_state_record")
    require(type(state) is dict and set(state)=={"bytes","sha256"}
            and seed.get("actual_state_snapshot")==state,"original Store snapshot differs")
    inputs.read({"path":str(Path(row["path"]).parent/"state-before-read.json"),**state},16<<20)
    result={};payloads={}
    for name in ("text","binary"):
        item=actual[name]
        exact(item,{"reference","path","bytes","sha256"},"closed actual artifact required")
        ref=item["reference"]
        exact(ref,{"id","sha256","uri"},"closed actual artifact reference required")
        require(ref==references[name] and ref["sha256"]==item["sha256"]
                and type(ref["id"]) is str and ref["id"]
                and ref["uri"]=="hia://artifacts/"+ref["id"],"Store artifact reference differs")
        require(item["path"]==str(Path(authority["worker_state_root"])/"artifacts"/ref["sha256"]),
                "artifact is not from actual native Store")
        raw=inputs.read({**item,"mode":0o400},4<<20)
        result[name]={"reference":dict(ref),"payload":file_pin(item)};payloads[name]=raw
    require(len(payloads["text"])>512 and b"\0" in payloads["binary"],
            "original pagination and binary controls absent")
    require(seed.get("ordinary_worker_executed") is False and seed.get("native_worker_stdio_invoked") is False
            and seed.get("release_qualified") is False,"seed report crosses its actual execution scope")
    return result


def validate_success_policy(inputs,cfg,pair,installation):
    build,_=inputs.document(cfg["success_policy"],4<<20)
    require(build.get("schema")=="hepta.audit.native-read-ci-success-policy-build.v1"
            and build.get("status")=="PASS" and build.get("errors")==[]
            and all(build.get(key) is True for key in
                    ("actual_policy_compile","source_unchanged","inputs_unchanged")),
            "original success policy compilation did not pass")
    same_pair(build.get("source_pair"))
    owned=build.get("owner",{});owner=owned.get("observed",{})
    require(owner_completed(owner,20) and owned.get("qualification_seconds")==20
            and owned.get("cleanup_seconds")==3,"original success policy 20+3 owner incomplete")
    ownerfiles=owned.get("original_files")
    exact(ownerfiles,{"receipt","request","supervisor_stdout","supervisor_stderr","stdout","stderr"},
          "original success policy owner files required")
    owner_raw={name:inputs.read(row,8<<20) for name,row in ownerfiles.items()}
    owner_receipt=decode(owner_raw["receipt"]);owner_request=decode(owner_raw["request"])
    require(owner_receipt=={key:value for key,value in owner.items()
                          if key not in ("receipt_sha256","supervisor_returncode")}
            and sha(owner_raw["receipt"])==owner.get("receipt_sha256")
            and sha(owner_raw["request"])==owner.get("request_sha256"),
            "original policy owner receipt or request differs")
    require(owner_request.get("qualification_seconds")==20 and owner_request.get("cleanup_seconds")==3
            and type(owner_request.get("started_ns")) is int
            and owner_request.get("deadline_ns")==owner_request["started_ns"]+20_000_000_000
            and owner_request.get("command")==owned.get("argv")
            and owner_request.get("cwd")==owned.get("cwd")
            and owner_request.get("env")==owned.get("env"),"original policy owner invocation differs")
    for name in ("core","runtime"):
        require(inputs.read(build["source_before"][name],16<<20)==
                inputs.read(build["source_after"][name],16<<20),"policy source snapshot changed")
    files=build.get("original_files")
    names={"image.bin","input.bin","output.bin","request.json","receipt.json","stdout.log","stderr.log"}
    exact(files,names,"original seven native success policy files required")
    originals={name:inputs.read(row,2<<20) for name,row in files.items()}
    compiler=inputs.read(build["compiler"],1<<20)
    source=inputs.read(build["source"],1<<20)
    image=inputs.read(build["image"],1<<20)
    require(sha(compiler)==SUCCESS_COMPILER and sha(source)==SUCCESS_SOURCE and sha(image)==SUCCESS_IMAGE
            and source==originals["input.bin"] and image==originals["image.bin"]
            and originals["output.bin"].startswith(image)
            and file_pin(build["image"])==file_pin(files["image.bin"]),
            "fixed policy source/image/compiler differ")
    receipt=decode(originals["receipt.json"]);request=decode(originals["request.json"])
    require(receipt.get("status")=="returned" and type(receipt.get("abi_status")) is int
            and receipt["abi_status"]==0 and receipt.get("source_unchanged") is True
            and receipt.get("forbidden_compiler_modules_loaded")==[]
            and receipt.get("produced_sha256")==SUCCESS_IMAGE and receipt.get("produced_bytes")==len(image)
            and receipt.get("input_sha256")==SUCCESS_SOURCE and receipt.get("artifact_sha256")==SUCCESS_COMPILER,
            "original native policy receipt differs")
    require(request.get("image")==build["compiler"]["path"] and request.get("image_sha256")==SUCCESS_COMPILER
            and request.get("source")==files["input.bin"]["path"] and request.get("source_sha256")==SUCCESS_SOURCE
            and request.get("output")==files["output.bin"]["path"],"original native policy request differs")
    manifest={
        "schema":"hepta.hia.worker-terminal-success-native-manifest.v1",
        "profile":SUCCESS_PROFILE,"compiler_sha256":sha(compiler),
        "policy_source":locator(build["source"]),"policy_image":locator(build["image"]),
        "compiler_input":locator(files["input.bin"]),"compiler_output":locator(files["output.bin"]),
        "compiler_receipt":locator(files["receipt.json"]),"manager_installation":locator(installation),
        "cold_qualified":False,"whole_stack_closure":False}
    paths=[manifest[key]["path"] for key in ("policy_source","policy_image","compiler_input",
           "compiler_output","compiler_receipt","manager_installation")]
    require(len(set(paths))==6,"original installed manifest members overlap")
    return manifest


DRIVER_PREPARATION_FIELDS={"schema","runtime_source","core_source","binary","build_receipt","authority",
    "ordinary_runtime_config","installation","installation_result","success_policy","native_products"}
TERMINAL_PREPARATION_FIELDS={"schema","driver_preparation","qualification_report","qualification_input"}

def prepare_driver(inputs,cfg,out,report):
    exact(cfg,DRIVER_PREPARATION_FIELDS,"closed driver preparation input required")
    require(cfg["schema"]==SCHEMA+".input","driver preparation schema differs")
    pair=source_pair(cfg);code=pinned_code(inputs,pair)
    binary=validate_build(inputs,cfg,pair)
    authority,runtime=validate_authority(inputs,cfg)
    installation=validate_installation(inputs,cfg,authority,pair)
    profile,ordinary,subject=validate_native(inputs,cfg,pair,authority)
    artifacts=validate_seed(inputs,cfg,authority,ordinary,subject)
    manifest=validate_success_policy(inputs,cfg,pair,installation)
    inputs.finish()
    manifest_pin=save(out/"TERMINAL_MANIFEST.json",canonical(manifest))
    runtime["hia_native_read"]=profile
    runtime["hia_worker_terminal"]={"profile":SUCCESS_PROFILE,"manifest":manifest_pin["path"],
                                    "manifest_sha256":manifest_pin["sha256"]}
    runtime_pin=save(out/"RUNTIME_CONFIG.json",canonical(runtime))
    execution=out/"execution"
    require(not execution.exists(),"actual driver output already exists")
    value={"schema":DRIVER_SCHEMA+".input","output":str(execution),
           "runtime_source":pair["runtime"],"core_source":pair["core"],"binary":binary,
           "build_receipt":file_pin(cfg["build_receipt"]),"expected_authority":file_pin(cfg["authority"]),
           "runtime_config":runtime_pin,"artifacts":artifacts}
    report.update(source_pair=pair,consumer_sources=code,manifest=manifest_pin,
                  runtime_config=runtime_pin,execution_output=str(execution))
    return value

def validate_driver_result(qr,qc,report_pin,input_pin):
    require(qr.get("schema")==DRIVER_SCHEMA and all(qr.get(key) is True for key in (
            "passed","complete_source_pair_unchanged","actual_rust_owner_capture_observed",
            "same_request_same_owner_after_rust_restart")),"actual complete original Rust qualification required")
    exact(qc,{"schema","output","runtime_source","core_source","binary","build_receipt",
              "expected_authority","runtime_config","artifacts"},"closed original driver input required")
    require(qc["schema"]==DRIVER_SCHEMA+".input"
            and str(Path(qc["output"])/"REPORT.json")==report_pin["path"]
            and str(Path(qc["output"])/"INPUT.json")==input_pin["path"],
            "actual qualification paths differ")
    sessions=qr.get("sessions")
    require(type(sessions) is list and len(sessions)==2 and all(
            type(item.get("returncode")) is int and item["returncode"]==0
            and item.get("actions")==["stdin_eof"] and item.get("reader_closed") is True
            for item in sessions),"actual Rust sessions did not close by original stdin EOF")
    cases=qr.get("cases")
    require(type(cases) is list and 1<=len(cases)<=32 and
            {"text-first","text-same-request-after-rust-restart","binary","resource","missing-artifact"}
            <= {item.get("name") for item in cases},"actual Rust case inventory differs")

def prepare_terminal(inputs,cfg,out,report):
    exact(cfg,TERMINAL_PREPARATION_FIELDS,"closed terminal preparation input required")
    require(cfg["schema"]==SCHEMA+".terminal-input","terminal preparation schema differs")
    previous,_=inputs.document(cfg["driver_preparation"],4<<20,True)
    require(previous.get("schema")==SCHEMA and previous.get("stage")=="driver"
            and previous.get("passed") is True and previous.get("original_inputs_unchanged") is True
            and previous.get("native_execution_started") is False,
            "original driver preparation did not complete")
    original_inputs=previous.get("original_inputs")
    require(type(original_inputs) is list and 1<=len(original_inputs)<=256,
            "original preparation input closure absent")
    for item in original_inputs:
        exact(item,{"pin","physical","cap"},"closed retained input required")
        require(type(item["cap"]) is int and 0<item["cap"]<=1<<30,"retained input cap differs")
        inputs.read(item["pin"],item["cap"])
        require(inputs.files[item["pin"]["path"]]["physical"]==item["physical"],
                "original preparation input physical identity changed")
    original_raw=inputs.read(previous["consumer_input"],1<<20)
    qr,_=inputs.document(cfg["qualification_report"],16<<20)
    qc,actual_raw=inputs.document(cfg["qualification_input"],1<<20)
    require(actual_raw==original_raw,"executed driver input differs from original prepared bytes")
    validate_driver_result(qr,qc,file_pin(cfg["qualification_report"]),file_pin(cfg["qualification_input"]))
    require(qc["output"]==previous.get("execution_output"),"actual original execution output differs")
    pair=source_pair(qc);code=pinned_code(inputs,pair)
    require(code==previous.get("consumer_sources") and pair==previous.get("source_pair"),
            "frozen source association differs")
    for name in ("runtime_config","manifest"):inputs.read(previous[name],1<<20)
    inputs.finish()
    require(not (out/"execution").exists(),"terminal execution output already exists")
    value={"schema":TERMINAL_SCHEMA+".input","output":str(out/"execution"),
           "qualification_report":file_pin(cfg["qualification_report"]),
           "qualification_input":file_pin(cfg["qualification_input"]),**code}
    report.update(source_pair=pair,consumer_sources=code,
                  original_driver_preparation=file_pin(cfg["driver_preparation"]),
                  actual_driver_report=file_pin(cfg["qualification_report"]),
                  actual_driver_input=file_pin(cfg["qualification_input"]),
                  execution_output=value["output"])
    return value


def protected_output_roots(inputs,cfg,stage):
    """Read transitive state/source locators before any output creation."""
    selected=cfg
    if stage=="terminal":
        exact(cfg,TERMINAL_PREPARATION_FIELDS,"closed terminal preparation input required")
        require(cfg["schema"]==SCHEMA+".terminal-input","terminal preparation schema differs")
        previous,_=inputs.document(cfg["driver_preparation"],4<<20,True)
        require(previous.get("schema")==SCHEMA and previous.get("stage")=="driver"
                and previous.get("passed") is True,"original driver preparation required")
        selected,_=inputs.document(previous["preparation_input"],1<<20)
    exact(selected,DRIVER_PREPARATION_FIELDS,"closed driver preparation input required")
    require(selected["schema"]==SCHEMA+".input","driver preparation schema differs")
    authority,raw=inputs.document(selected["authority"],65536)
    exact(authority,AUTHORITY_FIELDS,"closed six-field Authority required")
    require(raw==wire(authority),"Authority requires canonical compact JSON without LF")
    products=selected["native_products"]
    ledger,_=inputs.document(products["ledger_config"],1<<20,True)
    subject,_=inputs.document(products["subject"],1<<20,True)
    installation,_=inputs.document(selected["installation"],65536,True)
    roots=[authority[key] for key in ("remote_state_dir","controller_state_dir","worker_state_root")]
    roots.extend((ledger["journal_root"],subject["installation"]["root"],installation["state_root"],
                  str(Path(selected["installation"]["path"]).parent)))
    for key in ("build_receipt","success_policy"):
        document,_=inputs.document(selected[key],4<<20)
        same_pair(document.get("source_pair"))
        for row in document["source_pair"].values():
            if "path" in row:roots.append(row["path"])
    return [absolute(value) for value in roots]

def require_output_disjoint(out,roots):
    for root in roots:
        require(not out.is_relative_to(root) and not root.is_relative_to(out),
                "preparation output overlaps original state or source root: "+str(root))


def input_paths(value):
    if type(value) is dict:
        for item in value.values():yield from input_paths(item)
    elif type(value) is list:
        for item in value:yield from input_paths(item)
    elif type(value) is str and value.startswith("/"):
        yield absolute(value)

def run(args):
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "use the isolated no-site no-bytecode interpreter")
    require(digest(args.expected_input_sha256),"explicit preparation input SHA256 required")
    input_path=absolute(args.input);out=absolute(args.output)
    raw,physical=read_regular(input_path,1<<20,1)
    require(sha(raw)==args.expected_input_sha256,"preparation input SHA256 differs")
    cfg=decode(raw)
    require(type(cfg) is dict,"preparation input must be an object")
    require(not out.exists() and out.parent.is_dir(),"new output under an existing directory required")
    for selected in [input_path,*input_paths(cfg)]:
        require(not selected.is_relative_to(out) and not out.is_relative_to(selected),
                "preparation output overlaps an original input")
    if args.stage=="terminal":
        for key in ("driver_preparation","qualification_report"):
            if key in cfg:
                require(not out.is_relative_to(Path(cfg[key]["path"]).parent),
                        "terminal preparation is inside original qualification output")
    inputs=Inputs()
    inputs.read(measure(input_path,raw),1<<20)
    require(inputs.files[str(input_path)]["physical"]==list(physical),"preparation input replaced before preflight")
    require_output_disjoint(out,protected_output_roots(inputs,cfg,args.stage))
    os.mkdir(out,0o700);os.chmod(out,0o700)
    report={"schema":SCHEMA,"stage":args.stage,"passed":False,
            "original_inputs_unchanged":False,"native_execution_started":False,
            "manager_operation_started":False,"ledger_state_changed":False,"store_state_changed":False,
            "full_product_qualified":False,"errors":[],"started_monotonic_ns":time.monotonic_ns()}
    try:
        inputs.read(measure(input_path,raw),1<<20)
        require(inputs.files[str(input_path)]["physical"]==list(physical),"preparation input replaced before admission")
        _,own_pin=inputs.discover(Path(__file__).absolute(),1<<20)
        report["author"]=own_pin
        report["preparation_input"]=save(out/"PREPARATION_INPUT.json",raw)
        value=(prepare_driver if args.stage=="driver" else prepare_terminal)(inputs,cfg,out,report)
        report["consumer_input"]=save(out/"INPUT.json",canonical(value))
        report["consumer_input_sha256_file"]=save(out/"INPUT.sha256",
                                                  (report["consumer_input"]["sha256"]+"\n").encode())
        report["prepared"]=True
    except BaseException as error:
        report["errors"].append({"type":type(error).__name__,"message":str(error)})
        save(out/"failure.txt",traceback.format_exc().encode())
    finally:
        try:
            inputs.finish();report["original_inputs_unchanged"]=True
        except BaseException as error:
            report["errors"].append({"phase":"original-input-closure","type":type(error).__name__,"message":str(error)})
        report["original_inputs"]=inputs.retained()
        report["passed"]=bool(report.get("prepared") and report["original_inputs_unchanged"] and not report["errors"])
        report["finished_monotonic_ns"]=time.monotonic_ns()
        pin=save(out/"REPORT.json",canonical(report))
        print(json.dumps({"passed":report["passed"],"stage":args.stage,"report":pin},sort_keys=True),flush=True)
    return 0 if report["passed"] else 1

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--stage",choices=("driver","terminal"),required=True)
    for name in ("input","expected-input-sha256","output"):parser.add_argument("--"+name,required=True)
    return run(parser.parse_args())
if __name__=="__main__":raise SystemExit(main())
