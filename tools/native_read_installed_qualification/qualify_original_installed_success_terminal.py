#!/usr/bin/env python3
"""Read-only qualification of original Rust NativeRead terminal proofs and released leases."""
import base64,hashlib,json,math,os,pathlib,re,selectors,shlex,signal,stat,struct,subprocess,sys,time,traceback,types,uuid
SCHEMA="hepta.audit.real-rust-installed-native-read-terminal.v1"
DRIVER_SHA="b3e6c4031fecefd7c81fdee6c330b14789847e547f2e14d75e32b167015243e2"
TRANSPORT_SHA="0448c2599e085a1746ed91d1622f542853dc89edb8905b398e5bbbe32146e7d4"
MODULES=("hepta.hia_loaded_source","hepta.hia_native_admission_io","hepta.hia_json_preflight_native","hepta.hia_installed_release_ledger_protocol","hepta.hia_installed_release_ledger_native","hepta.hia_installed_release_journal","hepta.hia_native_read_release_subject","hepta.hia_native_read_release_journal","hepta.hia_native_read_release_helper_ops")
FILE_LIMITS={"request.json":4<<20,"launch.json":16384,"started.json":16384,"worker-release-cgroup.json":16384,"exit.json":1<<20,"exit.witness.json":4096,"worker-terminal-success-custody.json":16384,"worker-terminal-success-custody-proof.json":32768,"worker-terminal-success-retain.bin":256,"worker-success-system-manager-observations.jsonl":131072,"stdout.log":8<<20,"stderr.log":65536}
BINDING_KEYS={"owner_key","owner_sha256","job_id","job_dir","unit","request_digest","subject_sha256","collection_sha256","inventory_sha256","authority_sha256","lease_sha256","job_sha256"}
EVIDENCE_KEYS={"schema","job_id","launch_nonce","unit","invocation_id","request_digest","subject_sha256","origin_sha256","exit_sha256","witness_sha256","original_cgroup","events_before","events_after","unit_before","unit_after","kernel_cgroup_empty","observation_monotonic_ns","lease_release_authorized","installed_release_deletion_authorized","business_effect_success_claimed","hostile_operator_containment_claimed"}
ORIGIN_KEYS={"schema","job_id","launch_nonce","unit","request_digest","subject_sha256","invocation_id","boot_id","cgroup_path","cgroup_device","cgroup_inode","cgroup_namespace","supervisor_pid","supervisor_uid","supervisor_start_ticks"}
LEDGER_KEYS={"schema","operation","status","subject_sha256","collection_sha256","worker_inventory_sha256","authority_sha256","sequence","phase","current_reference","rollback_reference","state_sha256","state_bytes","lease_sha256","body_sha256","job_sha256","retained_lease","changed","pending_intent","recovered_original_update","process_launch_authorized","installed_release_deletion_authorized","config_sha256","helper_sha256","policy_image_sha256","policy_source_sha256","module_sha256","captured_sources_rechecked","native_policy","private_helper_deadline_seconds","evidence_domain"}
OUTER_KEYS={"result_json","elapsed_seconds","child_exit_code","child_reaped","deadline_seconds","worker_process_started","process_launch_authorized"}
REQUEST_KEYS={"args","cpu_quota_percent","cwd","env","executable","host","memory_max_bytes","nice","stdin","timeout_seconds"}

def require(value,message):
    if not value:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def wire(value):return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def canonical(value):return wire(value)+b"\n"
def unique(items):
    value={}
    for key,item in items:
        require(key not in value,"duplicate JSON field: "+key);value[key]=item
    return value
def decode(raw):
    return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda x:(_ for _ in ()).throw(ValueError("nonfinite JSON number")))
def uint(value,minimum=0):return type(value) is int and minimum<=value<1<<64
def digest(value):return type(value) is str and re.fullmatch("[0-9a-f]{64}",value) is not None and value!="0"*64
def exact(value,keys,message):require(type(value) is dict and set(value)==set(keys),message)
def identity(info):
    return [info.st_dev,info.st_ino,info.st_mode,info.st_nlink,info.st_uid,info.st_gid,info.st_size,info.st_mtime_ns,info.st_ctime_ns]
def path_parts(path):
    require(type(path) is str and path.startswith("/") and path!="/" and "\0" not in path and all(p not in ("",".","..") for p in path.split("/")[1:]),"canonical absolute file required")
    return path.split("/")[1:]
def cleanup_actions(primary,actions):
    errors=[]
    for label,action in actions:
        try:action()
        except BaseException as error:errors.append((label,error))
    if errors:
        if primary is not None:
            for label,error in errors:primary.add_note(label+": "+repr(error))
        else:
            first=errors[0][1];first.add_note(errors[0][0])
            for label,error in errors[1:]:first.add_note(label+": "+repr(error))
            raise first
def read_file(path,cap=4<<20,private=False):
    parts=path_parts(path);parents=[];fd=None;primary=None
    try:
        parent=os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC);parents.append(parent)
        for part in parts[:-1]:
            parent=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent);parents.append(parent)
        fd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<=before.st_size<=cap,"ordinary bounded single-link file required")
        if private:require(before.st_uid==os.geteuid() and stat.S_IMODE(before.st_mode)==0o600,"original private file custody differs")
        raw=bytearray()
        while len(raw)<before.st_size:
            piece=os.read(fd,min(65536,before.st_size-len(raw)))
            require(bool(piece),"original file truncated");raw.extend(piece)
        require(not os.read(fd,1),"original file grew")
        require(identity(before)==identity(os.fstat(fd))==identity(os.stat(parts[-1],dir_fd=parent,follow_symlinks=False))==identity(os.lstat(path)),"original file changed")
        return bytes(raw),identity(before)
    except BaseException as error:
        primary=error;raise
    finally:
        actions=[]
        if fd is not None:actions.append(("file close",lambda fd=fd:os.close(fd)))
        actions.extend(("ancestor close",lambda fd=fd:os.close(fd)) for fd in reversed(parents))
        cleanup_actions(primary,actions)

def pinned(row,cap=4<<20):
    require(type(row) is dict and {"path","bytes","sha256"}<=set(row),"pin missing")
    require(uint(row["bytes"]) and digest(row["sha256"]),"invalid input pin")
    raw,physical=read_file(row["path"],cap)
    require(len(raw)==row["bytes"] and sha(raw)==row["sha256"],"input pin differs: "+row["path"])
    return raw,physical
def save(path,raw,mode=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode);primary=None
    try:
        view=memoryview(raw)
        while view:
            count=os.write(fd,view);require(count>0,"output write made no progress");view=view[count:]
        os.fchmod(fd,mode);os.fsync(fd)
    except BaseException as error:
        primary=error;raise
    finally:cleanup_actions(primary,[("output close",lambda:os.close(fd))])
    actual,physical=read_file(str(path),max(len(raw),1))
    require(actual==raw,"retained output differs")
    return {"path":str(path),"bytes":len(raw),"sha256":sha(raw),"mode":stat.S_IMODE(physical[2])}
def namespace(raw,name):
    module=types.ModuleType(name);module.__file__="<pinned:"+name+">"
    exec(compile(raw,module.__file__,"exec",dont_inherit=True,optimize=0),module.__dict__)
    return module
def request_digest(params):
    exact(params,REQUEST_KEYS|{"idempotency_key"},"closed original process request required")
    return sha(wire({key:params[key] for key in REQUEST_KEYS}))

INSTALLED_SUCCESS_PROFILE="same-boot-native-read-system-manager-installed-gateway-success-development-v1"
INSTALLED_SUCCESS_SCOPE="system-manager-installed-gateway-success-v1"
SUCCESS_COMPILER="b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"
SUCCESS_SOURCE="794c8001fc6c26d8f3c0184d61ecac36ab4ac5bbeefcc986713a727c1bb2e632"
SUCCESS_IMAGE="1be709704664768c64d5ae4e5b27e24b8020bc05be95cba7399ec6a6a5c2d872"

def installed_terminal_selection(value):
    require(type(value) is dict and set(value)=={"profile","manifest","manifest_sha256"} and
            value["profile"]==INSTALLED_SUCCESS_PROFILE,"explicit installed native Read success profile required")
    path=value["manifest"]
    require(type(path) is str and path.startswith("/") and path!="/" and
            all(p not in ("",".","..") for p in path.split("/")[1:]),"canonical installed terminal locator required")
    require(type(value["manifest_sha256"]) is str and re.fullmatch("[0-9a-f]{64}",value["manifest_sha256"]) is not None and
            value["manifest_sha256"]!="0"*64,"complete installed terminal pin required")
    return value

def installed_terminal_capture(owner,config):
    required={"schema","owner_key","job_id","authority","tool","transport_arguments","prepared","capture",
              "lease_subject","ledger","terminal","manager_scope"}
    require(type(owner) is dict and set(owner)==required and owner["manager_scope"]==INSTALLED_SUCCESS_SCOPE,
            "closed installed native Read owner required")
    selection=installed_terminal_selection(config["hia_worker_terminal"])
    capture=owner["terminal"]
    require(type(capture) is dict and set(capture)=={"selection","manifest_json"} and capture["selection"]==selection,
            "original installed terminal selection differs")
    raw=capture["manifest_json"]
    require(type(raw) is str and 0<len(raw.encode())<=65536 and sha(raw.encode())==selection["manifest_sha256"],
            "complete installed terminal manifest capture differs")
    manifest=decode(raw)
    required={"schema","profile","compiler_sha256","policy_source","policy_image","compiler_input",
              "compiler_output","compiler_receipt","manager_installation","cold_qualified","whole_stack_closure"}
    require(type(manifest) is dict and set(manifest)==required and canonical(manifest)==raw.encode() and
            manifest["schema"]=="hepta.hia.worker-terminal-success-native-manifest.v1" and
            manifest["profile"]==INSTALLED_SUCCESS_PROFILE and manifest["compiler_sha256"]==SUCCESS_COMPILER and
            manifest["cold_qualified"] is False and manifest["whole_stack_closure"] is False,
            "installed success manifest domain differs")
    paths={selection["manifest"]}
    for name in ("policy_source","policy_image","compiler_input","compiler_output","compiler_receipt","manager_installation"):
        row=manifest[name]
        require(type(row) is dict and set(row)=={"path","sha256"},"closed installed success member pin required")
        path=row["path"]
        require(type(path) is str and path.startswith("/") and path!="/" and
                all(p not in ("",".","..") for p in path.split("/")[1:]) and path not in paths,
                "installed success member locators overlap or differ")
        paths.add(path)
        require(type(row["sha256"]) is str and re.fullmatch("[0-9a-f]{64}",row["sha256"]) is not None and
                row["sha256"]!="0"*64,"installed success member identity differs")
    require(manifest["policy_source"]["sha256"]==manifest["compiler_input"]["sha256"]==SUCCESS_SOURCE and
            manifest["policy_image"]["sha256"]==SUCCESS_IMAGE,"fixed native success source or image differs")
    return manifest

PROOF_NAME="worker-terminal-success-custody-proof.json"
CUSTODY_NAME="worker-terminal-success-custody.json"
RETAIN_NAME="worker-terminal-success-retain.bin"
MANAGER_NAME="worker-success-system-manager-observations.jsonl"

def digest_bytes(raw):
    return hashlib.sha256(raw).digest()

def decoded_hex(value,size,label):
    require(type(value) is str and len(value)==2*size and re.fullmatch("[0-9a-f]*",value) is not None,label+" extent or encoding differs")
    return bytes.fromhex(value)

def decoded_events(value,expected):
    exact(value,{"raw","sha256"}|set(line.split(" ",1)[0] for line in value.get("raw","").splitlines()),"closed original cgroup event record required")
    raw=value["raw"]
    require(type(raw) is str and len(raw.encode("ascii"))<=4096 and sha(raw.encode())==value["sha256"],"original cgroup event bytes differ")
    rows={}
    for line in raw.splitlines():
        parts=line.split(" ")
        require(len(parts)==2 and re.fullmatch("[a-z_]+",parts[0]) is not None and re.fullmatch("[0-9]+",parts[1]) is not None and parts[0] not in rows,"original event rows differ")
        rows[parts[0]]=parts[1]
    require(rows.get("populated")==expected and all(value[k]==v for k,v in rows.items()),"original cgroup population differs")
    return rows

def descriptor(value,initial,path,kind):
    exact(value,{"device","inode","mode","mount_id","link"},"closed original descriptor required")
    require(all(uint(value[k],0 if k=="device" else 1) for k in ("device","inode","mode","mount_id")),"original descriptor numeric identity differs")
    require((stat.S_ISDIR(value["mode"]) if kind=="directory" else stat.S_ISREG(value["mode"])) and type(value["link"]) is str,"original descriptor kind differs")
    if initial is not None:
        require(all(value[k]==initial[k] for k in ("device","inode","mode","mount_id")),"original descriptor identity replaced")
    if path is not None:require(value["link"]==path,"original descriptor locator differs")

def parent_properties_record(value,parent,invocation,active):
    expected={"Id":parent,"LoadState":"loaded","ActiveState":"active" if active else "inactive","SubState":"active" if active else "dead",
              "ControlGroup":"/"+parent if active else "","StopWhenUnneeded":"no","FragmentPath":"","SourcePath":"","DropInPaths":"","Transient":"no"}
    exact(value,set(expected)|{"InvocationID"},"closed original parent manager properties required")
    require(all(value[k]==v for k,v in expected.items()) and value["InvocationID"] in ((invocation,) if active else ("",invocation)),"original parent manager incarnation differs")

def retained_parent_kernel(value,initial,path):
    exact(value,{"directory","events_fd","state","events"},"closed original empty parent required")
    require(value["state"]=="retained_empty_original","original parent emptiness was not observed")
    descriptor(value["directory"],initial["directory"],"/sys/fs/cgroup"+path,"directory")
    descriptor(value["events_fd"],initial["events_fd"],"/sys/fs/cgroup"+path+"/cgroup.events","events")
    decoded_events(value["events"],"0")

def removed_parent_kernel(value,initial,path):
    exact(value,{"directory","events_fd","state","events_read_errno","original_path_errno"},"closed original parent removal required")
    require(value["state"]=="removed_original_kernel_object" and type(value["events_read_errno"]) is int and value["events_read_errno"]==19 and type(value["original_path_errno"]) is int and value["original_path_errno"]==2,"original kernel removal errors differ")
    descriptor(value["directory"],initial["directory"],"/sys/fs/cgroup"+path+" (deleted)","directory")
    descriptor(value["events_fd"],initial["events_fd"],None,"events")
    require(value["events_fd"]["link"] in ("/sys/fs/cgroup"+path+"/cgroup.events","/sys/fs/cgroup"+path+"/cgroup.events (deleted)"),"removed original events descriptor changed")

def original_error(value,kind,number):
    exact(value,{"error"},"closed original failed syscall required")
    error=value["error"]
    exact(error,{"type","errno","message"},"closed original syscall error required")
    require(error["type"]==kind and type(error["errno"]) is int and error["errno"]==number and type(error["message"]) is str and len(error["message"].encode())<=4096,"original syscall error differs")

def raw_parent_observation(value,kernel,path):
    exact(value,{"schema","cgroup_path","started_monotonic","directory","events_fd","events_read","path_reopen","finished_monotonic"},"closed original parent syscall observation required")
    require(value["schema"]=="hia.system-manager.terminal-observation.v1" and value["cgroup_path"]==path and
            all(type(value[k]) in (float,int) and math.isfinite(value[k]) and value[k]>=0 for k in ("started_monotonic","finished_monotonic")) and
            value["started_monotonic"]<=value["finished_monotonic"],"original parent observation interval differs")
    require(value["directory"]==kernel["directory"] and value["events_fd"]==kernel["events_fd"],"original parent observation descriptors differ")
    if kernel["state"]=="retained_empty_original":
        require(value["events_read"]==kernel["events"] and value["path_reopen"]=={"opened":True,"device":kernel["directory"]["device"],"inode":kernel["directory"]["inode"]},"original retained-parent syscall values differ")
    else:
        original_error(value["events_read"],"OSError",19)
        exact(value["path_reopen"],{"opened","error"},"closed original absent path observation required")
        require(value["path_reopen"]["opened"] is False,"removed original parent locator was replaced")
        original_error({"error":value["path_reopen"]["error"]},"FileNotFoundError",2)

def validate_parent_cleanup(cleanup,observations,request,origin,b,request_raw):
    exact(cleanup,{"schema","manager_scope","parent_unit","parent_invocation","unit_invocation","initial","terminal_zero","before_cleanup_zero","removed","cleanup_complete","cleanup_errors"},"closed original owned-parent cleanup required")
    parent="hiaworker"+sha(canonical({k:request[k] for k in ("job_id","launch_nonce","request_digest")}))[:32]+".slice"
    path="/"+parent;invocation=cleanup["parent_invocation"]
    require(cleanup["schema"]=="hepta.hia.worker-owned-parent-cleanup.v1" and cleanup["manager_scope"]==INSTALLED_SUCCESS_SCOPE and
            cleanup["parent_unit"]==parent and type(invocation) is str and re.fullmatch("[0-9a-f]{32}",invocation) is not None and
            cleanup["unit_invocation"]==origin["invocation_id"] and cleanup["cleanup_complete"] is True and cleanup["cleanup_errors"]==[] and
            origin["cgroup_path"]==path+"/"+b["unit"]+".service","original parent cleanup identity differs")
    initial=cleanup["initial"];exact(initial,{"directory","events_fd","events"},"closed original live-opened parent descriptors required")
    descriptor(initial["directory"],None,"/sys/fs/cgroup"+path,"directory")
    descriptor(initial["events_fd"],None,"/sys/fs/cgroup"+path+"/cgroup.events","events")
    require(initial["directory"]["device"]==initial["events_fd"]["device"] and initial["directory"]["mount_id"]==initial["events_fd"]["mount_id"],"original parent descriptor pair differs")
    decoded_events(initial["events"],"0")
    zeros=cleanup["terminal_zero"];require(type(zeros) is list and len(zeros)==2,"both original terminal zero observations required")
    for row in [*zeros,cleanup["before_cleanup_zero"]]:
        exact(row,{"manager","kernel"},"closed original zero observation required")
        parent_properties_record(row["manager"],parent,invocation,True)
        retained_parent_kernel(row["kernel"],initial,path)
    removed=cleanup["removed"];exact(removed,{"manager","kernel","manager_representation"},"closed original removal observation required")
    parent_properties_record(removed["manager"],parent,invocation,False)
    removed_parent_kernel(removed["kernel"],initial,path)
    require(removed["manager_representation"]==("synthesized_inactive" if removed["manager"]["InvocationID"]=="" else "inactive_original_invocation"),"original removed parent representation differs")
    lines=observations.splitlines(keepends=True);require(9<=len(lines)<=64,"complete bounded manager observation sequence required")
    rows=[]
    for line in lines:
        row=decode(line);exact(row,{"schema","bindings","request_sha256","kind","value"},"closed original manager event required")
        require(canonical(row)==line and row["schema"]=="hepta.hia.worker-system-manager-observation.v1" and row["bindings"]==b and
                row["request_sha256"]==sha(request_raw),"original manager event bytes or binding differ")
        rows.append(row)
    names=["preflight","start_intent","created","before_exec","terminal_before","terminal_after","before_cleanup","after_stop"]
    require([r["kind"] for r in rows[:8]]==names and all(r["kind"]=="after_stop" for r in rows[8:]),"original lifecycle/cleanup event order differs")
    pre=rows[0]["value"];exact(pre,{"manager","path","path_errno"},"closed preflight required")
    parent_properties_record(pre["manager"],parent,"",False)
    require(pre["path"]==path and type(pre["path_errno"]) is int and pre["path_errno"]==2,"original parent absence differs")
    require(rows[1]["value"]=={"parent_unit":parent,"launch_deadline_monotonic_ns":request["system_manager_owner"]["launch_deadline_monotonic_ns"]},"original parent start intent differs")
    require(rows[2]["value"]=={"manager":zeros[0]["manager"],"initial":initial},"original parent creation differs")
    live=rows[3]["value"];exact(live,{"manager","directory","events_fd","events"},"closed pre-exec parent observation required")
    parent_properties_record(live["manager"],parent,invocation,True)
    descriptor(live["directory"],initial["directory"],"/sys/fs/cgroup"+path,"directory")
    descriptor(live["events_fd"],initial["events_fd"],"/sys/fs/cgroup"+path+"/cgroup.events","events")
    decoded_events(live["events"],"1")
    for row,value in zip(rows[4:7],[*zeros,cleanup["before_cleanup_zero"]]):raw_parent_observation(row["value"],value["kernel"],path)
    for row in rows[7:]:raw_parent_observation(row["value"],removed["kernel"],path)
    return parent

def success_binding(q,request_raw,started_raw,origin_raw,custody_raw,b,origin):
    namespace=int(re.fullmatch(r"cgroup:\[([0-9]+)\]",origin["cgroup_namespace"])[1])
    description="Hepta Runtime job "+b["job_id"]+" "+origin["launch_nonce"]
    wire=digest_bytes(b"hepta.hia.worker-terminal-success-custody-binding.v1\0"+canonical(q)+request_raw+started_raw+origin_raw+custody_raw)
    wire+=bytes.fromhex(b["owner_sha256"])
    wire+=b"".join(bytes.fromhex(b[k]) for k in ("request_digest","subject_sha256","lease_sha256","job_sha256","authority_sha256"))
    wire+=bytes.fromhex(origin["launch_nonce"])+bytes.fromhex(origin["invocation_id"])+uuid.UUID(origin["boot_id"]).bytes
    wire+=struct.pack("<6Q",namespace,origin["cgroup_device"],origin["cgroup_inode"],origin["supervisor_pid"],int(origin["supervisor_start_ticks"]),origin["supervisor_uid"])
    wire+=digest_bytes(origin["unit"].encode())+digest_bytes(origin["cgroup_path"].encode())+digest_bytes(description.encode())+digest_bytes(request_raw)
    require(len(wire)==448,"complete original success binding extent differs")
    return wire

def success_kernel_packet(facts,origin,description):
    fields={"properties","events","processes","boot_id","namespace","device","inode","nlink_diagnostic_only","original_descriptor_identities","events_errno","processes_errno","original_member_open_errno","original_path_open_errno"}
    exact(facts,fields,"closed original native kernel observation required")
    namespace=int(re.fullmatch(r"cgroup:\[([0-9]+)\]",origin["cgroup_namespace"])[1])
    require(facts["boot_id"]==origin["boot_id"] and facts["namespace"]==namespace and
            facts["device"]==origin["cgroup_device"] and facts["inode"]==origin["cgroup_inode"] and
            all(uint(facts[k],0 if k in ("device","nlink_diagnostic_only") else 1) for k in ("namespace","device","inode","nlink_diagnostic_only")),"original kernel object differs")
    props=facts["properties"]
    expected={"LoadState":"loaded","ActiveState":"active","SubState":"exited","Result":"success","MainPID":"0",
              "ExecMainPID":str(origin["supervisor_pid"]),"InvocationID":origin["invocation_id"],"Description":description,
              "RemainAfterExit":"yes","Restart":"no","KillMode":"control-group","ProtectControlGroups":"yes","NoNewPrivileges":"yes","Delegate":"no"}
    exact(props,set(expected)|{"ControlGroup"},"closed original unit properties required")
    require(all(props[k]==v for k,v in expected.items()) and props["ControlGroup"] in ("",origin["cgroup_path"]),"original unit incarnation or restrictions differ")
    errors=[facts[k] for k in ("events_errno","processes_errno","original_member_open_errno","original_path_open_errno")]
    require(all(type(v) is int for v in errors) and errors in ([0,0,0,0],[19,19,2,2]),"original retained/removed descriptor observation differs")
    require(type(facts["events"]) is str and type(facts["processes"]) is str and facts["processes"]=="","original unit still has members")
    if errors[0]==0:
        events(facts["events"]);populated=0
    else:
        require(facts["events"]=="","removed original events bytes differ");populated=1<<63
    identities=facts["original_descriptor_identities"]
    require(type(identities) is list and len(identities)==3 and all(type(row) is list and len(row)==5 and all(uint(x) for x in row) for row in identities),"original descriptor custody identities differ")
    require(identities[0][0:2]==[origin["cgroup_device"],origin["cgroup_inode"]] and stat.S_ISDIR(identities[0][2]) and
            all(row[0]==origin["cgroup_device"] and row[1]>0 and stat.S_ISREG(row[2]) for row in identities[1:]),"original native descriptor objects differ")
    raw=uuid.UUID(facts["boot_id"]).bytes+struct.pack("<3Q",namespace,facts["device"],facts["inode"])+bytes.fromhex(props["InvocationID"])
    raw+=struct.pack("<13Q",int(props["ExecMainPID"]),0,1,2,1,1,1,0,1,1,1,0,populated)
    raw+=digest_bytes(origin["unit"].encode())+digest_bytes(props["ControlGroup"].encode())+digest_bytes(description.encode())
    require(len(raw)==256,"kernel packet extent differs")
    descriptor=struct.pack("<8Q",1,*errors,1,1,1)
    return raw,descriptor

def success_receipt(raw,operation,b,binding,exit_raw,origin_raw):
    require(type(raw) is bytes and len(raw)==256,"original native success receipt extent differs")
    expected=struct.pack("<8Q",int.from_bytes(b"HHTSRS01","little"),1,0,operation,4,operation,0,0)
    expected+=binding[:32]+digest_bytes(exit_raw)+digest_bytes(origin_raw)+bytes.fromhex(SUCCESS_SOURCE)
    expected+=bytes.fromhex(b["request_digest"])+bytes.fromhex(b["lease_sha256"])
    require(raw==expected,"complete native success decision differs")
    return raw

def bind(owner_raw,job,authority):
    owner=decode(owner_raw)
    installed_terminal_capture(owner,{"hia_worker_terminal":owner.get("terminal",{}).get("selection")})
    require(owner_raw==wire(owner) and owner["schema"]=="hepta.hia.worker-release-request-owner.v2" and owner["authority"]==authority,"original owner canonical authority differs")
    key=owner["owner_key"];job_id=owner["job_id"];params=owner["prepared"]["params"]
    require(type(key) is str and re.fullmatch("hia-agent-[0-9a-f]{64}",key) is not None,"original owner key invalid")
    require(type(job_id) is str and re.fullmatch("[A-Za-z0-9_-]{1,96}",job_id) is not None,"original job ID invalid")
    require(owner["manager_scope"]==INSTALLED_SUCCESS_SCOPE and "execution_protocol" not in owner,"different installed success execution selection")
    rd=request_digest(params)
    expected={"id":job_id,"host":authority["host"],"ssh_target":authority["ssh_target"],"execution_mode":"operator","unit":"hepta-runtime-job-"+job_id,"remote_job_dir":authority["remote_state_dir"]+"/jobs/"+job_id,"idempotency_key":key,"request_digest":rd,"request_fingerprint":int(rd[:16],16),"executable":params["executable"],"args":params["args"],"cwd":params["cwd"],"env_keys":sorted(params["env"]),"launch_state":"launched"}
    require(type(job) is dict and all(job.get(k)==v for k,v in expected.items()),"actual Rust JobRecord differs from original owner")
    require(job.get("system_jobctl") is False and job.get("manager_scope")==INSTALLED_SUCCESS_SCOPE and job.get("launch_error") is None and "hia_worker_execution_protocol" not in job and "hia_native_read_execution_protocol" not in job,"original installed Rust execution route differs")
    lease=owner["lease_subject"];exact(lease,{"subject_sha256","collection_sha256","inventory_sha256","authority_sha256"},"complete lease subject required")
    require(all(digest(v) for v in lease.values()) and lease["authority_sha256"]==sha(wire(authority)),"original lease authority pin differs")
    release={"schema":"hepta.hia.worker-release-lease.v1","owner_key":key,"job_id":job_id,"subject_sha256":lease["subject_sha256"],"authority_sha256":lease["authority_sha256"]}
    b={"owner_key":key,"owner_sha256":sha(owner_raw),"job_id":job_id,"job_dir":expected["remote_job_dir"],"unit":expected["unit"],"request_digest":rd,**lease,"lease_sha256":sha(wire(release)),"job_sha256":sha(b"hepta.hia.worker-release-job.v1\0"+job_id.encode())}
    exact(b,BINDING_KEYS,"complete terminal binding required")
    return owner,b
def events(value):
    require(type(value) is str and len(value.encode("ascii"))<=4096,"bounded ASCII cgroup events required")
    result={}
    for line in value.splitlines():
        fields=line.split(" ")
        require(len(fields)==2 and fields[0] not in result and re.fullmatch("[a-z_]+",fields[0]) is not None and re.fullmatch("[0-9]+",fields[1]) is not None,"unique cgroup event rows required")
        result[fields[0]]=fields[1]
    require(result.get("populated")=="0","retained cgroup was populated")
def validate_proof(files,b,owner,source_pair):
    require(set(files)==set(FILE_LIMITS),"complete installed success original members required")
    objects={name:decode(raw) for name,raw in files.items() if name.endswith(".json")}
    request=objects["request.json"];started=objects["started.json"];origin=objects["worker-release-cgroup.json"]
    terminal=objects["exit.json"];witness=objects["exit.witness.json"];proof=objects[PROOF_NAME];custody=objects[CUSTODY_NAME]
    manifest=installed_terminal_capture(owner,{"hia_worker_terminal":owner["terminal"]["selection"]})
    require(type(request) is dict and all(request.get(k)==b[k] for k in ("job_id","job_dir","unit","request_digest")) and
            type(request.get("hia_worker_cgroup_protocol")) is int and request["hia_worker_cgroup_protocol"]==1 and
            request.get("manager_scope")==INSTALLED_SUCCESS_SCOPE,"original installed request binding differs")
    selection=request.get("hia_worker_release")
    require(type(selection) is dict and selection.get("subject_sha256")==b["subject_sha256"] and
            selection.get("subject_json")==owner["capture"]["subject_json"] and sha(selection["subject_json"].encode())==b["subject_sha256"],
            "original complete native Read subject differs")
    launch=objects["launch.json"]
    require(launch.get("backend")=="systemd_system_owned_parent" and launch.get("manager_scope")==INSTALLED_SUCCESS_SCOPE and
            launch.get("unit")==b["unit"] and launch.get("launcher_pid") is None,"original installed launch route differs")
    q={"schema":"hepta.hia.worker-terminal-success-custody-request.v1","bindings":b,"ledger":owner["ledger"],
       "terminal":owner["terminal"],"timeout_seconds":min(owner["prepared"]["profile"]["limits"]["wall_seconds"],15),
       "custody_seconds":owner["prepared"]["params"]["timeout_seconds"]+60}
    require(q["timeout_seconds"]==15 and q["custody_seconds"]==80 and request.get("hia_worker_terminal")==q and
            request.get("timeout_seconds")==20,"original success custody query or budget differs")
    sources=request.get("hia_worker_terminal_sources")
    require(type(sources) is dict and set(sources)=={"protocol","native","capture","terminal","directory","custody","manager"} and
            all(type(value) is str and 0<len(value.encode())<=1<<20 for value in sources.values()),"complete seven-source installed closure missing")
    manager=request.get("system_manager_owner")
    exact(manager,{"schema","scope","uid","gid","parent_unit","launch_deadline_monotonic_ns","authority"},"closed original installed manager owner required")
    require(manager["schema"]=="hepta.hia.worker-system-manager-owner.v1" and manager["scope"]==INSTALLED_SUCCESS_SCOPE and
            uint(manager["uid"],1) and uint(manager["gid"],1) and uint(manager["launch_deadline_monotonic_ns"],1),"original installed manager identity differs")
    authority=manager["authority"]
    exact(authority,{"schema","manager_source_sha256","source_closure_sha256","sudo","configuration","installation","members"},"closed installed gateway authority required")
    require(authority["schema"]=="hepta.hia.worker-installed-manager-authority.v1" and
            authority["manager_source_sha256"]==sha(sources["manager"].encode()) and authority["source_closure_sha256"]==sha(canonical(sources)),
            "original installed source closure differs")
    installation=authority["installation"]
    require(type(installation) is dict and installation.get("path")==manifest["manager_installation"]["path"] and
            installation.get("sha256")==manifest["manager_installation"]["sha256"] and
            all(type(installation.get(k)) is int for k in ("uid","gid","mode")) and
            installation["uid"]==installation["gid"]==0 and installation["mode"]==0o644,"root installed configuration capture differs")
    configuration=authority["configuration"]
    require(type(configuration) is dict and configuration.get("schema")=="hepta.hia.worker-manager-installation.v1" and
            configuration.get("profile")=="same-boot-system-manager-installed-gateway-development-v1" and
            configuration.get("runtime_commit")==source_pair["runtime"]["commit"] and configuration.get("runtime_tree")==source_pair["runtime"]["tree"] and
            configuration.get("core_commit")==source_pair["core"]["commit"] and type(configuration.get("operator_uid")) is int and
            type(configuration.get("operator_gid")) is int and configuration.get("operator_uid")==manager["uid"] and
            configuration.get("operator_gid")==manager["gid"] and sha(canonical(configuration))==installation["sha256"],
            "installed manager source pair, operator or immutable authority differs")
    nonce=request.get("launch_nonce");unit=b["unit"]+".service"
    require(type(nonce) is str and re.fullmatch("[0-9a-f]{32}",nonce) is not None,"original nonce invalid")
    require(started.get("job_id")==b["job_id"] and started.get("launch_nonce")==nonce and type(started.get("invocation_id")) is str and
            re.fullmatch("[0-9a-f]{32}",started["invocation_id"]) is not None and uint(started.get("supervisor_pid"),2) and
            started["supervisor_pid"]<=2147483647 and started.get("supervisor_uid")==manager["uid"],"original installed supervisor identity differs")
    exact(origin,ORIGIN_KEYS,"closed original cgroup origin required")
    require(origin["schema"]=="hepta.hia.worker-cgroup-origin.v1","original cgroup origin version differs")
    for name,value in {"job_id":b["job_id"],"launch_nonce":nonce,"unit":unit,"request_digest":b["request_digest"],"subject_sha256":b["subject_sha256"],
                       "invocation_id":started["invocation_id"],"supervisor_pid":started["supervisor_pid"],"supervisor_uid":started["supervisor_uid"]}.items():
        require(type(origin[name]) is type(value) and origin[name]==value,"origin binding differs: "+name)
    require(type(origin["boot_id"]) is str and re.fullmatch("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",origin["boot_id"]) is not None and
            type(origin["cgroup_namespace"]) is str and re.fullmatch(r"cgroup:\[[0-9]+\]",origin["cgroup_namespace"]) is not None,"original kernel identities invalid")
    require(uint(origin["cgroup_device"]) and uint(origin["cgroup_inode"],1) and type(origin["supervisor_start_ticks"]) is str and
            re.fullmatch("[0-9]+",origin["supervisor_start_ticks"]) is not None,"original physical cgroup invalid")
    require(started.get("supervisor_identity")=={"kind":"proc_start_ticks","value":origin["boot_id"]+":"+origin["supervisor_start_ticks"]},"supervisor lifetime differs")
    exact(witness,{"terminal_publication_protocol","job_id","launch_nonce","exit_sha256"},"closed terminal witness required")
    for value in (terminal,witness):
        require(type(value.get("terminal_publication_protocol")) is int and value["terminal_publication_protocol"]==1 and
                value.get("job_id")==b["job_id"] and value.get("launch_nonce")==nonce,"terminal publication identity differs")
    require(witness["exit_sha256"]==sha(files["exit.json"]),"exit witness differs")
    require(type(terminal.get("exit_code")) is int and terminal["exit_code"]==0 and terminal.get("timed_out") is False and
            terminal.get("cancelled") is False and terminal.get("output_complete") is True and terminal.get("output_durable") is True and
            terminal.get("status_authoritative") is True and terminal.get("launch_confirmed") is True and terminal.get("child_reaped") is True and
            terminal.get("effect_unknown") is False and terminal.get("effect_outcome")!="unknown" and
            terminal.get("supervisor_error") is None and terminal.get("supervisor_cleanup_errors",[])==[],"original successful durable physical exit absent")
    exact(custody,{"schema","bindings","query_sha256","request_sha256","pid","start_ticks","uid","boot_id","socket","expires_monotonic_ns","profile","cold_qualified","cross_boot_qualified"},"closed original keeper record required")
    require(canonical(custody)==files[CUSTODY_NAME] and custody["schema"]=="hepta.hia.worker-terminal-success-original-keeper.v1" and
            custody["bindings"]==b and custody["query_sha256"]==sha(canonical(q)) and custody["request_sha256"]==sha(files["request.json"]) and
            uint(custody["pid"],2) and uint(custody["start_ticks"],1) and uint(custody["uid"],1) and custody["uid"]==manager["uid"] and custody["boot_id"]==origin["boot_id"] and
            custody["profile"]==INSTALLED_SUCCESS_PROFILE and custody["cold_qualified"] is False and custody["cross_boot_qualified"] is False and
            custody["socket"]=="hepta-terminal-success-"+sha(canonical({"owner":b["owner_sha256"],"job":b["job_id"],"nonce":nonce})) and
            uint(custody["expires_monotonic_ns"],1),"original keeper incarnation or domain differs")
    binding=success_binding(q,files["request.json"],files["started.json"],files["worker-release-cgroup.json"],files[CUSTODY_NAME],b,origin)
    metadata=terminal.get("hia_terminal");exact(metadata,{"bindings_hex","child_wait_errno","child_exit_code","log_sha256"},"closed original success exit binding required")
    require(decoded_hex(metadata["bindings_hex"],448,"original exit binding")==binding and type(metadata["child_wait_errno"]) is int and
            metadata["child_wait_errno"]==10 and type(metadata["child_exit_code"]) is int and metadata["child_exit_code"]==0,"original child exit/reap binding differs")
    exact(metadata["log_sha256"],{"stdout","stderr"},"both original stream hashes required")
    for name in ("stdout","stderr"):
        raw=files[name+".log"];counts=terminal["log_bytes"][name]
        require(type(counts["seen"]) is int and type(counts["stored"]) is int and counts["seen"]==counts["stored"]==len(raw) and
                terminal["log_synced"][name] is True and terminal["log_truncated"][name] is False and
                terminal["log_errors"][name] is None and metadata["log_sha256"][name]==sha(raw),"complete original "+name+" differs")
    exact(proof,{"schema","bindings","query_sha256","config_sha256","terminal_source_sha256","terminal_image_sha256","terminal_request_hex","native_result_hex","observations","manager_scope","owned_parent_cleanup"},"closed original installed success proof required")
    require(canonical(proof)==files[PROOF_NAME] and proof["schema"]=="hepta.hia.worker-terminal-success-custody-proof.v1" and
            proof["bindings"]==b and proof["query_sha256"]==sha(canonical(q)) and proof["config_sha256"]==owner["ledger"]["config_sha256"] and
            proof["terminal_source_sha256"]==SUCCESS_SOURCE and proof["terminal_image_sha256"]==SUCCESS_IMAGE and
            proof["manager_scope"]==INSTALLED_SUCCESS_SCOPE,"complete original installed success proof differs")
    packet=decoded_hex(proof["terminal_request_hex"],3008,"native terminal input")
    native=decoded_hex(proof["native_result_hex"],256,"native terminal result")
    facts=proof["observations"];exact(facts,{"before","after","input_sha256","private_evidence_sha256"},"closed original success observations required")
    expected_facts={label:sha(files[name]) for label,name in (("request","request.json"),("started","started.json"),("origin","worker-release-cgroup.json"),
                    ("exit","exit.json"),("witness","exit.witness.json"),("custody",CUSTODY_NAME))}
    expected_facts["query"]=sha(canonical(q))
    require(facts["input_sha256"]==sha(packet) and facts["private_evidence_sha256"]==expected_facts,"original private evidence hash closure differs")
    header=list(struct.unpack("<32Q",packet[:256]))
    expected_header=[int.from_bytes(b"HHTSRQ01","little"),1,2,1,1,1,1,1,1,1,0,0,0,0,0,0,
                     len(files["stdout.log"]),len(files["stdout.log"]),len(files["stdout.log"]),1,
                     len(files["stderr.log"]),len(files["stderr.log"]),len(files["stderr.log"]),1,0,0,0,10,
                     header[28],header[29],1,0]
    require(header==expected_header and 0<header[28]<=header[29]<custody["expires_monotonic_ns"] and header[29]-header[28]<=15_000_000_000,"original success header or observation interval differs")
    description="Hepta Runtime job "+b["job_id"]+" "+nonce
    before,bd=success_kernel_packet(facts["before"],origin,description)
    after,ad=success_kernel_packet(facts["after"],origin,description)
    require(facts["before"]["original_descriptor_identities"]==facts["after"]["original_descriptor_identities"],"original descriptors changed between terminal reads")
    prior=success_receipt(files[RETAIN_NAME],1,b,binding,files["exit.json"],files["worker-release-cgroup.json"])
    tail=binding+binding+before+after
    tail+=digest_bytes(files["exit.json"])*3+digest_bytes(files["exit.witness.json"])
    tail+=digest_bytes(files["request.json"])+bytes.fromhex(b["owner_sha256"])+digest_bytes(files["worker-release-cgroup.json"])
    tail+=bytes.fromhex(SUCCESS_SOURCE)*3+bytes(64)+prior+binding
    for name in ("stdout","stderr"):tail+=digest_bytes(files[name+".log"])*2
    tail+=bd+ad
    require(packet==struct.pack("<32Q",*expected_header)+tail,"complete original 3008-byte native input differs")
    success_receipt(native,2,b,binding,files["exit.json"],files["worker-release-cgroup.json"])
    parent=validate_parent_cleanup(proof["owned_parent_cleanup"],files[MANAGER_NAME],request,origin,b,files["request.json"])
    require(manager["parent_unit"]==parent,"original launch and cleanup parents differ")
    return proof

def ledger_config(owner,b):
    captured=owner["ledger"];exact(captured,{"config_path","config_sha256","config_json"},"closed captured ledger required")
    raw=captured["config_json"].encode();config=decode(raw)
    exact(config,{"schema","subject","policy_image","policy_source","helper","authority_sha256","journal_root","modules","evidence_domain"},"closed declared ledger configuration required")
    require(config["schema"]=="hepta.hia.installed-release-ledger-helper-config.v3" and sha(raw)==captured["config_sha256"] and canonical(config)==raw and config["authority_sha256"]==b["authority_sha256"],"original captured ledger config differs")
    for row in (config["subject"],config["policy_image"],config["policy_source"],config["helper"],config["evidence_domain"],*config["modules"].values()):
        exact(row,{"path","sha256"},"closed original source locator required");path_parts(row["path"]);require(digest(row["sha256"]),"source locator pin invalid")
    require(set(config["modules"])==set(MODULES) and config["subject"]["sha256"]==b["subject_sha256"],"original dependency set or subject differs")
    domain_raw=owner["capture"]["domain_json"].encode()
    require(sha(domain_raw)==config["evidence_domain"]["sha256"] and 0<len(domain_raw)<=65536,"independent declaration differs")
    require(owner["prepared"]["profile"]["selection"]["ledger"]=={"path":captured["config_path"],"sha256":captured["config_sha256"]} and owner["prepared"]["profile"]["selection"]["evidence_domain"]==config["evidence_domain"],"owner selected another config or domain")
    return config,domain_raw
def validate_ledger(outer,owner,b,proof_sha):
    exact(outer,OUTER_KEYS,"closed original helper transport result required")
    require(type(outer["child_exit_code"]) is int and outer["child_exit_code"]==0 and outer["child_reaped"] is True and type(outer["deadline_seconds"]) in (int,float) and outer["deadline_seconds"]==15 and type(outer["elapsed_seconds"]) in (int,float) and math.isfinite(outer["elapsed_seconds"]) and 0<=outer["elapsed_seconds"]<=15 and outer["worker_process_started"] is False and outer["process_launch_authorized"] is False,"original helper budget, exit or authority differs")
    require(type(outer["result_json"]) is str and 0<len(outer["result_json"].encode())<=65536,"helper result extent")
    raw=outer["result_json"].encode();result=decode(raw);exact(result,LEDGER_KEYS,"closed original declared observation required")
    require(canonical(result)==raw,"helper observation is not canonical")
    config,domain_raw=ledger_config(owner,b)
    expected={"schema":"hepta.hia.installed-release-ledger-helper-result.v3","operation":"observe","status":"OBSERVED","subject_sha256":b["subject_sha256"],"collection_sha256":b["collection_sha256"],"worker_inventory_sha256":b["inventory_sha256"],"authority_sha256":b["authority_sha256"],"lease_sha256":b["lease_sha256"],"body_sha256":b["request_digest"],"job_sha256":b["job_sha256"],"config_sha256":owner["ledger"]["config_sha256"],"helper_sha256":config["helper"]["sha256"],"policy_image_sha256":config["policy_image"]["sha256"],"policy_source_sha256":config["policy_source"]["sha256"],"module_sha256":{name:config["modules"][name]["sha256"] for name in MODULES},"evidence_domain":{"bytes":len(domain_raw),"sha256":sha(domain_raw)}}
    require(all(result[key]==value for key,value in expected.items()),"helper observation changed original identity")
    require(uint(result["sequence"],3) and type(result["phase"]) is int and result["phase"] in (1,2) and uint(result["state_bytes"],464) and result["state_bytes"]<=320+144*4096 and (result["state_bytes"]-320)%144==0 and digest(result["state_sha256"]),"released native state extent, phase or sequence invalid")
    for key in ("changed","pending_intent","recovered_original_update","process_launch_authorized","installed_release_deletion_authorized"):require(result[key] is False,"observation mutated or authorized work: "+key)
    for key in ("captured_sources_rechecked","native_policy"):require(result[key] is True,"original helper evidence missing: "+key)
    for key in ("current_reference","rollback_reference"):require(type(result[key]) is bool,"reference field type differs")
    require(type(result["private_helper_deadline_seconds"]) is int and result["private_helper_deadline_seconds"]==15,"original helper deadline differs")
    expected_lease={"lease":b["lease_sha256"],"body":b["request_digest"],"job":b["job_sha256"],"receipt":proof_sha,"state":3}
    exact(result["retained_lease"],expected_lease,"complete retained lease required")
    require(type(result["retained_lease"]["state"]) is int and result["retained_lease"]==expected_lease,"original lease not released against its exact proof")
    return result

def remote_observe(q):
    started=time.monotonic()
    exact(q,{"schema","owner_json","job","authority","transport_source","source_pair"},"closed remote observation input required")
    exact(q["source_pair"],{"core","runtime"},"complete original source pair required")
    for row in q["source_pair"].values():
        exact(row,{"commit","tree"},"closed original source identity required")
        require(all(type(v) is str and re.fullmatch("[0-9a-f]{40}",v) is not None and v!="0"*40 for v in row.values()),"original source object identity differs")
    require(q["schema"]==SCHEMA+".remote-request" and sys.platform=="linux" and os.uname().machine=="x86_64" and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"fixed isolated remote interpreter required")
    owner,b=bind(q["owner_json"].encode(),q["job"],q["authority"])
    raw=q["transport_source"].encode();require(sha(raw)==TRANSPORT_SHA,"original compiled transport source differs")
    transport=namespace(raw,"hia_retained_ledger_transport")
    files={};physical={}
    for name,limit in FILE_LIMITS.items():files[name],physical[name]=read_file(b["job_dir"]+"/"+name,limit,True)
    require(decode(files["started.json"])["supervisor_uid"]==os.geteuid(),"original supervisor account differs")
    validate_proof(files,b,owner,q["source_pair"]);proof_sha=sha(files[PROOF_NAME])
    config,domain_raw=ledger_config(owner,b);domain_path=config["evidence_domain"]["path"]
    actual_domain,domain_physical=read_file(domain_path,65536)
    require(actual_domain==domain_raw,"actual independent domain file differs")
    request={"schema":"hepta.hia.installed-release-ledger-helper-request.v3","operation":"observe","subject_sha256":b["subject_sha256"],"lease_sha256":b["lease_sha256"],"body_sha256":b["request_digest"],"job_sha256":b["job_sha256"],"evidence_domain_sha256":sha(domain_raw)}
    query={"operation":"observe_original",**owner["ledger"],"helper_path":config["helper"]["path"],"helper_sha256":config["helper"]["sha256"],"request_json":canonical(request).decode(),"timeout_seconds":15}
    require(time.monotonic()-started<4,"remote input capture exhausted original outer budget")
    outer=transport.run(query);result=validate_ledger(outer,owner,b,proof_sha)
    for name,limit in FILE_LIMITS.items():require(read_file(b["job_dir"]+"/"+name,limit,True)==(files[name],physical[name]),"original job evidence changed during observation")
    require(read_file(domain_path,65536)==(domain_raw,domain_physical),"independent domain changed during observation")
    elapsed=time.monotonic()-started;require(elapsed<20,"remote outer observation deadline exceeded")
    return {"schema":SCHEMA+".remote-result","passed":True,"bindings":b,"proof_sha256":proof_sha,"files":{name:{"bytes":len(files[name]),"sha256":sha(files[name]),"raw_base64":base64.b64encode(files[name]).decode(),"physical":physical[name]} for name in FILE_LIMITS},"ledger_transport":outer,"ledger_observation":result,"elapsed_seconds":elapsed,"original_inputs_unchanged":True,"process_launch_authorized":False,"installed_release_deletion_authorized":False,"fresh_kernel_observation_performed":False}
def audit_for(raw,b,proof_sha,observed_sequence,host):
    require(raw.endswith(b"\n"),"original audit log is incomplete");rows=[]
    for index,line in enumerate(raw.splitlines()):
        row=decode(line)
        if row.get("host")==host and row.get("subject")==b["job_id"] and row.get("action") in ("hia_release_terminal_intent","hia_release_terminal_result"):rows.append((index,row))
    require(len(rows)>=2 and rows[-1][1]["action"]=="hia_release_terminal_result","original terminal audit result absent or still pending")
    index,row=rows[-1];outcome=row["outcome"]
    exact(outcome,{"status","proof_sha256","sequence","changed","installed_release_deletion_authorized"},"closed terminal audit outcome required")
    require(outcome["status"]=="RELEASED" and outcome["proof_sha256"]==proof_sha and uint(outcome["sequence"],3) and outcome["sequence"]<=observed_sequence and type(outcome["changed"]) is bool and outcome["installed_release_deletion_authorized"] is False,"original terminal audit did not confirm matching release")
    intents=[(i,r) for i,r in rows[:-1] if r["action"]=="hia_release_terminal_intent"]
    require(bool(intents),"original terminal audit intent absent");intent_index,intent=intents[-1]
    require(intent["outcome"]=={"lease_sha256":b["lease_sha256"],"owner_sha256":b["owner_sha256"],"process_launch_authorized":False,"installed_release_deletion_authorized":False},"original terminal audit intent binding differs")
    return {"intent_line":intent_index+1,"result_line":index+1,"intent":intent,"result":row}
def exchange(child,payload,out,err):
    deadline=time.monotonic()+20;offset=0;counts={"stdout":0,"stderr":0};sinks={"stdout":out,"stderr":err};caps={"stdout":16<<20,"stderr":1<<20}
    primary=None
    try:
        with selectors.DefaultSelector() as selected:
            for name in ("stdin","stdout","stderr"):
                stream=getattr(child,name);os.set_blocking(stream.fileno(),False)
                selected.register(stream,selectors.EVENT_WRITE if name=="stdin" else selectors.EVENT_READ,name)
            while selected.get_map():
                left=deadline-time.monotonic();require(left>0,"original SSH observer deadline exceeded")
                for key,_ in selected.select(left):
                    require(time.monotonic()<deadline,"original SSH observer pipe deadline exceeded");stream,name=key.fileobj,key.data
                    if name=="stdin":
                        try:count=os.write(stream.fileno(),payload[offset:offset+65536])
                        except BlockingIOError:continue
                        require(count>0,"observer input made no progress");offset+=count
                        if offset==len(payload):selected.unregister(stream);stream.close()
                    else:
                        try:data=os.read(stream.fileno(),min(65536,caps[name]-counts[name]+1))
                        except BlockingIOError:continue
                        if not data:selected.unregister(stream);stream.close();continue
                        counts[name]+=len(data);require(counts[name]<=caps[name],"observer output bound exceeded");sinks[name].write(data)
        child.wait(timeout=max(0.001,deadline-time.monotonic()))
        require(time.monotonic()<deadline and child.returncode==0,"original SSH observer failed or timed out")
    except BaseException as error:
        primary=error;raise
    finally:
        actions=[]
        if child.returncode is None:
            def kill_original():
                try:os.killpg(child.pid,signal.SIGKILL)
                except ProcessLookupError:pass
            actions.extend((("original helper kill",kill_original),("original helper wait",lambda:child.wait(timeout=3))))
        for stream in (child.stdin,child.stdout,child.stderr):
            if not stream.closed:actions.append(("original helper stream close",stream.close))
        for stream in (out,err):
            actions.append(("retained stream flush",stream.flush))
            actions.append(("retained stream fsync",lambda stream=stream:os.fsync(stream.fileno())))
        cleanup_actions(primary,actions)
    return counts
def remote_once(out,label,source,q):
    payload=canonical(q);require(len(payload)<=1<<20,"remote original input exceeds bound")
    save(out/(label+".remote-input.json"),payload)
    command="import base64;exec(compile(base64.b64decode("+repr(base64.b64encode(source).decode())+"),'<pinned:terminal-observer>','exec',dont_inherit=True,optimize=0))"
    argv=["/usr/bin/ssh","-T","-o","BatchMode=yes","-o","ConnectTimeout=5","-o","ConnectionAttempts=1","-o","ServerAliveInterval=5","-o","ServerAliveCountMax=2",q["authority"]["ssh_target"],"/usr/bin/python3 -I -S -B -c "+shlex.quote(command)+" --remote-observe"]
    outpath=out/(label+".remote-stdout.json");errpath=out/(label+".remote-stderr.txt")
    with open(outpath,"xb",buffering=0) as output,open(errpath,"xb",buffering=0) as error:
        os.fchmod(output.fileno(),0o600);os.fchmod(error.fileno(),0o600)
        child=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0,start_new_session=True)
        counts=exchange(child,payload,output,error)
    raw,physical=read_file(str(outpath),16<<20,True);value=decode(raw)
    require(canonical(value)==raw and value.get("schema")==SCHEMA+".remote-result" and value.get("passed") is True,"remote original observation not successful")
    owner,b=bind(q["owner_json"].encode(),q["job"],q["authority"])
    require(value["bindings"]==b and value["original_inputs_unchanged"] is True and value["process_launch_authorized"] is False and value["installed_release_deletion_authorized"] is False and value["fresh_kernel_observation_performed"] is False,"remote original observer authority differs")
    exact(value["files"],FILE_LIMITS,"all retained remote files required");files={}
    for name,row in value["files"].items():
        exact(row,{"bytes","sha256","raw_base64","physical"},"closed remote file observation required")
        data=base64.b64decode(row["raw_base64"],validate=True)
        require(len(data)==row["bytes"] and len(data)<=FILE_LIMITS[name] and sha(data)==row["sha256"],"retained remote file bytes differ")
        files[name]=data;save(out/(label+"."+name),data)
    validate_proof(files,b,owner,q["source_pair"])
    require(value["proof_sha256"]==sha(files[PROOF_NAME]),"remote proof digest differs")
    ledger=validate_ledger(value["ledger_transport"],owner,b,value["proof_sha256"])
    require(value["ledger_observation"]==ledger,"remote decoded ledger differs from original result bytes")
    return value,{"path":str(outpath),"bytes":len(raw),"sha256":sha(raw),"stream_bytes":counts,"ssh_exit_code":child.returncode,"ssh_reaped":True}

def controller():
    input_raw,input_physical=read_file(os.environ["HEPTA_REAL_RUST_NATIVE_READ_TERMINAL_INPUT"],1<<20);cfg=decode(input_raw)
    exact(cfg,{"schema","output","qualification_report","qualification_input","driver","observer","ledger_transport"},"closed terminal qualification input required")
    require(cfg["schema"]==SCHEMA+".input","terminal qualification input version differs")
    out=pathlib.Path(cfg["output"]);out.mkdir(mode=0o700,parents=False,exist_ok=False)
    report={"schema":SCHEMA,"passed":False,"started_ns":time.monotonic_ns(),"jobs":[],"full_product_qualified":False,"qualification_scope":"actual original installed Rust audit, complete success custody/native input/removed parent proof and read-only exact released lease"}
    held=[];originals=[];source_before=None;h=None;qc=None;audit_raw=None;audit_path=None;audit_physical=None
    try:
        save(out/"INPUT.json",input_raw);raws={}
        for name in ("qualification_report","qualification_input","driver","observer","ledger_transport"):
            raw,physical=pinned(cfg[name],16<<20);raws[name]=raw;held.append((cfg[name],physical));save(out/(name+".captured"),raw)
        require(sha(raws["driver"])==DRIVER_SHA and sha(raws["ledger_transport"])==TRANSPORT_SHA,"qualified original driver or compiled transport differs")
        require(read_file(__file__,1<<20)[0]==raws["observer"],"executed observer differs from pinned source")
        h=namespace(raws["driver"],"hia_actual_rust_mcp_driver")
        qr=decode(raws["qualification_report"]);qc=decode(raws["qualification_input"])
        require(qr.get("schema")=="hepta.audit.real-rust-installed-native-read-mcp.v1" and qr.get("passed") is True and qr.get("complete_source_pair_unchanged") is True and qr.get("actual_rust_owner_capture_observed") is True and qr.get("same_request_same_owner_after_rust_restart") is True,"actual complete original Rust qualification required")
        require(qc.get("schema")=="hepta.audit.real-rust-installed-native-read-mcp.v1.input" and pathlib.Path(qc["output"])/"REPORT.json"==pathlib.Path(cfg["qualification_report"]["path"]) and pathlib.Path(qc["output"])/"INPUT.json"==pathlib.Path(cfg["qualification_input"]["path"]),"original qualification paths differ")
        require(len(qr["sessions"])==2 and all(x["returncode"]==0 and x["actions"]==["stdin_eof"] and x["reader_closed"] is True for x in qr["sessions"]),"original Rust sessions did not close normally")
        runtime_raw,runtime_physical=pinned(qc["runtime_config"]);authority_raw,authority_physical=pinned(qc["expected_authority"])
        held.extend(((qc["runtime_config"],runtime_physical),(qc["expected_authority"],authority_physical)))
        runtime=decode(runtime_raw);authority=decode(authority_raw)
        exact(authority,h.AUTHORITY_SCHEMA_KEYS,"closed original authority required")
        require(authority_raw==wire(authority) and runtime["state_dir"]==authority["controller_state_dir"],"original authority bytes or controller path differ")
        transport_path=qc["runtime_source"]["path"]+"/src/mcp/runtime/hia_native_read_release_ledger_transport.py"
        actual_transport,transport_physical=read_file(transport_path,1<<20)
        require(actual_transport==raws["ledger_transport"],"transport source is not from the qualified Runtime pair")
        originals.append((transport_path,1<<20,False,actual_transport,transport_physical));source_before={}
        for name in ("core","runtime"):
            snapshot_path=str(pathlib.Path(qc["output"])/(name+"-source-after.json"))
            previous,physical=read_file(snapshot_path,16<<20)
            source_before[name]=decode(previous);originals.append((snapshot_path,16<<20,False,previous,physical))
            require(h.source_snapshot(qc[name+"_source"])==source_before[name],"current source pair differs from complete original Rust qualification")
        audit_path=runtime["state_dir"]+"/audit/events.jsonl";audit_raw,audit_physical=read_file(audit_path,16<<20,True)
        save(out/"original-audit.jsonl",audit_raw)
        cases=qr["cases"];require(type(cases) is list and 1<=len(cases)<=32,"bounded original Rust cases required")
        require({"text-first","text-same-request-after-rust-restart","binary","resource","missing-artifact"}<=set(row["name"] for row in cases),"original Rust qualification cases missing");groups={}
        for case in cases:
            label=case["name"];require(type(label) is str and re.fullmatch("[a-z0-9-]{1,96}",label) is not None,"invalid retained case name")
            retained=case["rust_owner"];require(retained.get("present") is True,"original Rust owner missing")
            raw,physical=pinned(retained["owner"]);owner=decode(raw)
            current=h.read_owner(runtime,owner["tool"],owner["transport_arguments"],authority,out,label)
            for key in ("owner_key","job_id","request_sha256","owner_physical","lease_physical","authority_sha256"):
                require(current[key]==retained[key],"original Rust owner physical or request identity changed: "+key)
            for key in ("owner","lease"):
                require(current[key]["sha256"]==retained[key]["sha256"] and current[key]["bytes"]==retained[key]["bytes"],"original retained Rust owner or lease bytes changed")
            job_path=runtime["state_dir"]+"/jobs/"+owner["job_id"]+".json";job_raw,job_physical=read_file(job_path,4<<20,True);job=decode(job_raw)
            owner,b=bind(raw,job,authority)
            for original_path,cap in ((str(pathlib.Path(runtime["state_dir"])/"hia-worker-release-owners"/(owner["owner_key"]+".json")),4<<20),(str(pathlib.Path(runtime["state_dir"])/"hia-worker-release-owners"/(owner["owner_key"]+".lease.json")),4<<20)):
                original_raw,original_physical=read_file(original_path,cap,True);originals.append((original_path,cap,True,original_raw,original_physical))
            originals.append((job_path,4<<20,True,job_raw,job_physical))
            if owner["job_id"] in groups:
                require(groups[owner["job_id"]]["bindings"]==b,"duplicate case replaced original binding");groups[owner["job_id"]]["cases"].append(label)
            else:groups[owner["job_id"]]={"owner_raw":raw,"job":job,"bindings":b,"cases":[label]}

        for index,(job_id,group) in enumerate(groups.items()):
            row={"job_id":job_id,"cases":group["cases"],"passed":False}
            try:
                q={"schema":SCHEMA+".remote-request","owner_json":group["owner_raw"].decode(),"job":group["job"],"authority":authority,"transport_source":raws["ledger_transport"].decode(),"source_pair":{name:{key:qc[name+"_source"][key] for key in ("commit","tree")} for name in ("core","runtime")}}
                value,receipt=remote_once(out,"job-"+str(index),raws["observer"],q)
                audit=audit_for(audit_raw,group["bindings"],value["proof_sha256"],value["ledger_observation"]["sequence"],authority["host"])
                row.update(passed=True,remote=receipt,proof_sha256=value["proof_sha256"],lease=value["ledger_observation"]["retained_lease"],sequence=value["ledger_observation"]["sequence"],audit=audit,original_inputs_unchanged=True)
            except BaseException as exc:row["failure"]={"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()}
            report["jobs"].append(row)
        require(bool(report["jobs"]) and all(x["passed"] for x in report["jobs"]),"one or more original terminal leases did not qualify")
        report["actual_rust_mcp_terminal_qualified"]=True;report["passed"]=True
    except BaseException as exc:report["failure"]={"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()}
    finally:
        try:
            for row,physical in held:require(pinned(row,16<<20)[1]==physical,"pinned qualification input changed")
            for path,cap,private,raw,physical in originals:require(read_file(path,cap,private)==(raw,physical),"original controller record or source changed")
            if audit_raw is not None:require(read_file(audit_path,16<<20,True)==(audit_raw,audit_physical),"original audit changed during terminal observation")
            if source_before is not None:
                require({name:h.source_snapshot(qc[name+"_source"]) for name in ("core","runtime")}==source_before,"complete qualified source pair changed");report["complete_source_pair_unchanged"]=True
            require(read_file(os.environ["HEPTA_REAL_RUST_NATIVE_READ_TERMINAL_INPUT"],1<<20)==(input_raw,input_physical),"terminal input changed")
        except BaseException as exc:report["final_closure_failure"]=repr(exc);report["passed"]=False;report["actual_rust_mcp_terminal_qualified"]=False
        report["elapsed_seconds"]=(time.monotonic_ns()-report["started_ns"])/1e9;result=save(out/"REPORT.json",canonical(report))
        print(json.dumps({"report":result,"passed":report["passed"],"jobs":len(report["jobs"]),"elapsed_seconds":report["elapsed_seconds"]},sort_keys=True),flush=True)
    return 0 if report["passed"] else 1
def main():
    if sys.argv[1:]==["--remote-observe"]:
        raw=sys.stdin.buffer.read((1<<20)+1);require(0<len(raw)<=1<<20,"bounded remote input required")
        sys.stdout.buffer.write(canonical(remote_observe(decode(raw))));return 0
    require(sys.argv[1:]==[],"unknown qualification arguments")
    return controller()
if __name__=="__main__":raise SystemExit(main())
