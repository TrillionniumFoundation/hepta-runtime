# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Create-only metadata source materialization; never imports a supplied module."""
import sys,time,signal,resource
START=time.monotonic()
DEADLINE=START+20.0
resource.setrlimit(resource.RLIMIT_CPU,(15,16))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
def expired(*_):
    raise TimeoutError("SOURCE_MATERIALIZATION_ABSOLUTE_20_SECONDS")
signal.signal(signal.SIGALRM,expired)
signal.setitimer(signal.ITIMER_REAL,max(.001,DEADLINE-time.monotonic()))
import ast,hashlib,json,os,stat
from pathlib import Path

ROOT=Path("/home/qian-qi/HeptaRuntimeTasks/wsp-pocket768-sdk-route-bd719729-v3")
PYTHON="/home/qian-qi/.local/share/ndu-natural-residual-env-recovery-ca8ebade3ce1-v3/venv/bin/python"
PAYLOAD_SHA="b6fdd2983d39a983cf489c96ecdd36fb05f5e3de7c2c930a66165ae1ccb03568"
FREEZE_SHA="d78b4bca455b96757c2a0ec9d9be386c156dc7a0c942c00755e07f0784bb9424"
REVIEW_SHA="8b34e232163c7ec78b81ad7f686c37db1b5ca5f19b6cd6b7913250e8956e0ed5"
CONFIG_SHA="785a28e77d1b8d9290da6957d6319c0d4f7408d38a3477934745807479076c67"
ADMISSION_SHA="732cb9fc4d7902cbc9df95376df28b82412f12e8be121b90d0918f9b175f6a3a"
INPUT_BINDING={"path":"/home/qian-qi/HeptaRuntimeTasks/wsp-pocket768-binding-bd719729-20261231-v2/ACTUAL_INPUT_ENVIRONMENT_BINDING.json","bytes":404726,"sha256":"b5c47132632d6005628d2ee559e8cad89ab9c016ba6f0556405cac2954e8cc0a"}
COMPILER_FREEZE={"path":"/home/qian-qi/HeptaRuntimeTasks/wsp-pocket768-isolated-sdk-bd719729-v3/COMPILER_SOURCE_FREEZE.json","bytes":382780,"sha256":"f5393ea9b18305606dde82af70cbd2310ddebb7edc012df7ae95c971b11e2aee"}
COMPILER_ROOT=Path("/home/qian-qi/HeptaRuntimeTasks/wsp-pocket768-isolated-sdk-bd719729-v3/compiler_329f")
MARKER_SHA="97b48ef4d10f96bab48f1149d8f4093e4080c4bfb9cb361a9e4951bbbf54eb0e"
SUPPLEMENT_SHA="52874888062453912b66378f78dcf7616e5902632a72d2ccae0be86999849c33"
LIMIT=4*1024*1024
SOURCE_NAMES={"sdk_route_common.py","phase_metadata.py","phase_qualification.py","phase_transactions.py","phase_worker.py","sdk_supervisor.py","PROTOCOL_ZH.md","NUMERIC_CONTRACT.json","CONFIG_TEMPLATES.json","bound_open_guard.py","OPEN_GUARD_DESIGN_ZH.md","OPEN_GUARD_CASES.json","COMPILER_RESOURCE_SUPPLEMENT.json","SOURCE_FREEZE.json"}
ROOT_NAMES={"INDEPENDENT_SOURCE_REVIEW.json":REVIEW_SHA,"RUN_METADATA_CONFIG.json":CONFIG_SHA,"ROOT_METADATA_ADMISSION.json":ADMISSION_SHA}
STAGING_KEY="wsp-bd719729-pocket768-sdk-source-staging-v3"
def due():
    if time.monotonic()>=DEADLINE:
        expired()
def need(value,reason):
    if not value:
        raise ValueError(reason)
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def wire(value):
    return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode("utf-8")
def pairs(items):
    result={}
    for key,value in items:
        need(key not in result,"DUPLICATE_JSON_KEY")
        result[key]=value
    return result
def bad_constant(_):
    raise ValueError("NONFINITE_JSON")
def decode(raw):
    need(len(raw)<=LIMIT,"BOUNDED_JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad_constant)
def file_identity(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
def exact_read(path,expected_bytes,expected_sha):
    due()
    path=Path(path)
    need(path.is_absolute() and path.resolve()==path,"CANONICAL_NO_SYMLINK_READ")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size==expected_bytes and 0<=expected_bytes<=LIMIT,"BOUNDED_REGULAR_FILE")
        with os.fdopen(fd,"rb",closefd=False) as stream:
            raw=stream.read(LIMIT+1)
        after=os.fstat(fd)
        need(file_identity(before)==file_identity(after),"SOURCE_CHANGED_WHILE_READING")
    finally:
        os.close(fd)
    need(len(raw)==expected_bytes and sha(raw)==expected_sha,"EXACT_BYTES_AND_SHA")
    due()
    return raw
def directory_sync(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
def create(path,raw):
    due()
    need(len(raw)<=LIMIT,"BOUNDED_CREATE")
    need(path.parent in {ROOT,ROOT/"source"} and path.parent.resolve()==path.parent,"FIXED_CREATE_PARENT")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as stream:
            stream.write(raw);stream.flush();os.fsync(stream.fileno())
    finally:
        os.close(fd)
    directory_sync(path.parent)
    exact_read(path,len(raw),sha(raw))
    due()
def block(event,args):
    if event=="import" and args and str(args[0]).split(".")[0] in {
        "hepta","torch","numpy","scipy","ctypes","subprocess","random","secrets"
    }:
        raise PermissionError("SOURCE_STAGING_ONLY_NO_SDK_OR_MODEL")
    if event in {"subprocess.Popen","os.system","os.fork","os.forkpty","os.posix_spawn","os.exec","ctypes.dlopen","socket.connect","socket.bind"}:
        raise PermissionError("SOURCE_STAGING_NO_CHILD_NETWORK_OR_NATIVE_LOAD")
sys.addaudithook(block)
os.umask(0o077)

def main():
    due()
    need(tuple(sys.version_info[:3])==(3,12,3) and sys.executable==PYTHON,"FIXED_PYTHON_3_12_3_PATH")
    need(sys.flags.isolated==1 and sys.dont_write_bytecode,"ISOLATED_NO_BYTECODE_WRITES")
    need(sys.platform=="linux" and os.uname().machine=="x86_64" and sys.byteorder=="little","FIXED_LINUX_X86_64_LE")
    raw=sys.stdin.buffer.read(LIMIT+1)
    need(len(raw)<=LIMIT and sha(raw)==PAYLOAD_SHA,"EXACT_BOUNDED_STDIN")
    plan=decode(raw)
    need(plan["schema"]=="hepta.pocket768.sdk-source-staging-plan.v3" and plan["task_root"]==str(ROOT),"PLAN_SCHEMA_AND_ROOT")
    need(plan["source_freeze_sha256"]==FREEZE_SHA and plan["fixed_python_executable"]==PYTHON,"FIXED_PLAN_BINDING")
    need(plan["bound_input_environment"]==INPUT_BINDING,"ORIGINAL_ENVIRONMENT_DESCRIPTOR")
    need(plan["fixed_python_version"]==[3,12,3],"PLAN_PYTHON_VERSION")
    need(plan["expected_source_file_count"]==14 and plan["expected_root_metadata_file_count"]==3 and plan["expected_Python_AST_parses"]==7,"FIXED_COUNTS")
    for key in ("Python_source_module_execution","SDK_import","service_constructor","compile_target","VM_reference","target_native","automatic_next_phase"):
        need(plan[key] is False,"NO_EXECUTION_FLAG_"+key)
    env_doc=decode(exact_read(INPUT_BINDING["path"],INPUT_BINDING["bytes"],INPUT_BINDING["sha256"]))
    env=env_doc["actual_environment"]
    need(sys.version==env["python"] and sys.executable==env["executable"],"ORIGINAL_COMPLETE_PYTHON_VERSION")
    source_rows=plan["source_files"];metadata_rows=plan["root_metadata_files"]
    need(type(source_rows) is list and len(source_rows)==14 and type(metadata_rows) is list and len(metadata_rows)==3,"FILES_COUNTS")
    sources={};metadata={}
    for rows,store,allowed in ((source_rows,sources,SOURCE_NAMES),(metadata_rows,metadata,set(ROOT_NAMES))):
        for item in rows:
            due()
            name=item["path"]
            need(type(name) is str and name in allowed and name not in store and Path(name).name==name,"FLAT_EXACT_MEMBER")
            need(type(item["raw"]) is str and type(item["bytes"]) is int and item["bytes"]>=0,"FILE_RECORD_TYPES")
            value=item["raw"].encode("utf-8")
            need(len(value)<=LIMIT and len(value)==item["bytes"] and sha(value)==item["sha256"],"FROZEN_TEXT_IDENTITY")
            store[name]=value
        need(set(store)==allowed,"EXACT_MEMBER_SET")
    need(sha(sources["SOURCE_FREEZE.json"])==FREEZE_SHA,"FREEZE_SHA")
    freeze=decode(sources["SOURCE_FREEZE.json"])
    need(freeze["schema"]=="hepta.pocket768.sdk-route-source-freeze.v1" and freeze["revision"]==3,"NEW_FREEZE_REVISION")
    closure=freeze["files"]
    need(len(closure)==13 and len({x["path"] for x in closure})==13 and {x["path"] for x in closure}==SOURCE_NAMES-{"SOURCE_FREEZE.json"},"FULL_13_SOURCE_CLOSURE")
    for d in closure:
        value=sources[d["path"]]
        need(len(value)==d["bytes"] and sha(value)==d["sha256"],"FREEZE_CONSUMER_CLOSURE")
    for name,expected in ROOT_NAMES.items():
        need(sha(metadata[name])==expected,"BOUND_ROOT_METADATA")
    review=decode(metadata["INDEPENDENT_SOURCE_REVIEW.json"])
    need(review["schema"]=="hepta.pocket768.sdk-route-source-review.v1" and review["review_pass"] is True and review["revision"]==3 and review["source_freeze_sha256"]==FREEZE_SHA,"V3_INDEPENDENT_REVIEW")
    config=decode(metadata["RUN_METADATA_CONFIG.json"])
    need(config["schema"]=="hepta.pocket768.sdk-route-config.v1" and config["revision"]==3 and config["phase"]=="metadata","METADATA_CONFIG_ONLY")
    need(config["source_root"]==str(ROOT/"source") and config["output_root"]==str(ROOT/"metadata_once") and config["service_root"]==str(ROOT/"metadata_service"),"NEW_V3_PHASE_PATHS")
    need(config["source_freeze"]=={"path":str(ROOT/"SOURCE_FREEZE.json"),"bytes":len(sources["SOURCE_FREEZE.json"]),"sha256":FREEZE_SHA},"CONFIG_FREEZE_DESCRIPTOR")
    need(config["source_review"]=={"path":str(ROOT/"INDEPENDENT_SOURCE_REVIEW.json"),"bytes":len(metadata["INDEPENDENT_SOURCE_REVIEW.json"]),"sha256":REVIEW_SHA},"CONFIG_REVIEW_DESCRIPTOR")
    need(config["input_binding"]==INPUT_BINDING,"CONFIG_ORIGINAL_ENVIRONMENT")
    admission=decode(metadata["ROOT_METADATA_ADMISSION.json"])
    need(admission["schema"]=="hepta.pocket768.sdk-root-phase-admission.v1" and admission["revision"]==3 and admission["phase"]=="metadata","ROOT_METADATA_ADMISSION_SCHEMA")
    need(admission["run_config_sha256"]==CONFIG_SHA and admission["source_freeze_sha256"]==FREEZE_SHA and admission["source_review_sha256"]==REVIEW_SHA,"ROOT_ADMISSION_CLOSURE")
    need(admission["metadata_execution_admitted"] is True and admission["scientific_execution_admitted"] is False and admission["maximum_target_native_calls"]==0 and admission["production_adoption_admitted"] is False,"METADATA_ONLY_ADMISSION")
    supplement=decode(sources["COMPILER_RESOURCE_SUPPLEMENT.json"])
    need(sha(sources["COMPILER_RESOURCE_SUPPLEMENT.json"])==SUPPLEMENT_SHA,"SUPPLEMENT_ORIGINAL_BYTES")
    need(config["compiler_resource_supplement"]=={"path":str(ROOT/"source"/"COMPILER_RESOURCE_SUPPLEMENT.json"),"bytes":len(sources["COMPILER_RESOURCE_SUPPLEMENT.json"]),"sha256":SUPPLEMENT_SHA},"CONFIG_SUPPLEMENT_DESCRIPTOR")
    need(config["compiler_freeze"]==COMPILER_FREEZE and supplement["original_compiler_freeze"]==COMPILER_FREEZE,"ORIGINAL_COMPILER_FREEZE_DESCRIPTOR")
    compiler_freeze_raw=exact_read(COMPILER_FREEZE["path"],COMPILER_FREEZE["bytes"],COMPILER_FREEZE["sha256"])
    compiler_freeze=decode(compiler_freeze_raw)
    need(compiler_freeze["source_repository"]=="TrillionniumFoundation/Hepta" and compiler_freeze["source_commit"]=="329f2fa161091262ae6f24bff91256a66047e4f5" and compiler_freeze["compiler_root"]==str(COMPILER_ROOT),"FIXED_COMPILER_COMMIT_AND_ROOT")
    original_files=compiler_freeze["files"]
    need(compiler_freeze["selected_files"]==492 and compiler_freeze["selected_bytes"]==30163227 and len(original_files)==492 and len({d["path"] for d in original_files})==492,"ORIGINAL_492_INVENTORY")
    original_map={}
    for d in original_files:
        rel=Path(d["path"])
        need(not rel.is_absolute() and ".." not in rel.parts and str(COMPILER_ROOT/rel)==d["absolute_path"],"ORIGINAL_COMPILER_PATH")
        original_map[d["path"]]=d
        exact_read(d["absolute_path"],d["bytes"],d["sha256"])
    need(sum(d["bytes"] for d in original_files)==30163227,"ORIGINAL_COMPILER_TOTAL_BYTES")
    required=supplement["required_resources"]
    need(len(required)==198 and len({d["path"] for d in required})==198 and supplement["required_resources_count"]==198,"FIXED_198_RESOURCE_INVENTORY")
    for d in required:
        prior=original_map.get(d["path"])
        need(prior is not None and all(prior[k]==d[k] for k in ("bytes","sha256","git_blob_sha")),"ALL_198_ALREADY_IN_ORIGINAL_492")
    need("pyproject.toml" not in original_map,"MARKER_IS_A_SUPPLEMENT_NOT_A_CHANGED_492_ENTRY")
    marker=plan["compiler_checkout_marker"]
    marker_raw=marker["raw"].encode("utf-8")
    marker_path=COMPILER_ROOT/"pyproject.toml"
    need(marker["path"]==str(marker_path) and marker["bytes"]==426 and marker["sha256"]==MARKER_SHA and len(marker_raw)==426 and sha(marker_raw)==MARKER_SHA,"EXACT_ORIGINAL_MARKER_BYTES")
    need(supplement["marker"]["path"]==str(marker_path) and supplement["marker"]["bytes"]==426 and supplement["marker"]["sha256"]==MARKER_SHA,"SUPPLEMENT_MARKER_DESCRIPTOR")
    need(COMPILER_ROOT.is_dir() and COMPILER_ROOT.resolve()==COMPILER_ROOT,"EXISTING_CANONICAL_COMPILER_ROOT")
    marker_preexisting=os.path.lexists(marker_path)
    if marker_preexisting:
        exact_read(marker_path,426,MARKER_SHA)
    need(ROOT.parent.is_dir() and ROOT.parent.resolve()==ROOT.parent and not os.path.lexists(ROOT),"CREATE_ONLY_NEW_ROOT")
    due()
    ROOT.mkdir(mode=0o700,exist_ok=False)
    directory_sync(ROOT.parent)
    (ROOT/"source").mkdir(mode=0o700,exist_ok=False)
    directory_sync(ROOT)
    intent={"schema":"hepta.pocket768.sdk-source-staging-intent.v3","idempotency_key":STAGING_KEY,"payload_sha256":PAYLOAD_SHA,"source_freeze_sha256":FREEZE_SHA,"pid":os.getpid(),"ppid":os.getppid(),"pgid":os.getpgrp(),"deadline_monotonic_seconds":DEADLINE,"source_module_execution_permitted":False,"service_metadata_started":False}
    create(ROOT/"STAGING_INTENT.json",wire(intent))
    if not marker_preexisting:
        due()
        fd=os.open(marker_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            with os.fdopen(fd,"wb",closefd=False) as stream:
                stream.write(marker_raw);stream.flush();os.fsync(stream.fileno())
        finally:
            os.close(fd)
        directory_sync(COMPILER_ROOT)
    exact_read(marker_path,426,MARKER_SHA)
    need(marker_path.is_file(),"SOURCE_CHECKOUT_MARKER_REGULAR_FILE")
    output_rows=[];parses=0
    for item in source_rows+metadata_rows:
        due()
        name=item["path"]
        value=sources[name] if name in sources else metadata[name]
        target=(ROOT/name) if name=="SOURCE_FREEZE.json" or name in metadata else (ROOT/"source"/name)
        create(target,value)
        if name in sources and name.endswith(".py"):
            ast.parse(value,filename=str(target),mode="exec")
            parses+=1
        output_rows.append({"path":str(target),"bytes":len(value),"sha256":sha(value),"role":"frozen_source" if name in sources else "bound_phase_metadata"})
    need(len(output_rows)==17 and parses==7,"FINAL_FILE_AND_AST_COUNTS")
    for d in output_rows:
        exact_read(d["path"],d["bytes"],d["sha256"])
    for d in original_files:
        exact_read(d["absolute_path"],d["bytes"],d["sha256"])
    exact_read(COMPILER_FREEZE["path"],COMPILER_FREEZE["bytes"],COMPILER_FREEZE["sha256"])
    exact_read(marker_path,426,MARKER_SHA)
    directory_sync(ROOT/"source");directory_sync(ROOT);directory_sync(ROOT.parent);directory_sync(COMPILER_ROOT)
    due()
    receipt={"schema":"hepta.pocket768.sdk-source-materialization.v3","status":"completed_create_only_source_and_metadata_materialization","source_freeze_sha256":FREEZE_SHA,"source_review_sha256":REVIEW_SHA,"payload_sha256":PAYLOAD_SHA,"config_sha256":CONFIG_SHA,"root_metadata_admission_sha256":ADMISSION_SHA,"files":output_rows,"compiler_checkout_marker":{"path":str(marker_path),"bytes":426,"sha256":MARKER_SHA,"created_this_request":not marker_preexisting,"preexisting_exact_bytes":marker_preexisting},"original_compiler_files_verified_before_and_after":[492,492],"original_compiler_freeze_preserved":True,"fixed_resource_subset_verified":198,"frozen_original_files":14,"additional_bound_metadata_files":3,"Python_AST_parses":parses,"Python_supplied_module_execution":0,"SDK_imports":0,"service_constructor_attempts":0,"target_compiler_calls":0,"VM_reference_calls":0,"target_native_calls":0,"scientific_admissions_created":0,"metadata_admission_files_created":1,"service_metadata_dispatched":False,"python":sys.version,"executable":sys.executable,"platform":{"system":sys.platform,"machine":os.uname().machine,"byteorder":sys.byteorder},"wall_seconds":20,"CPU_soft_hard_seconds":[15,16],"AS_bytes":268435456,"elapsed_before_receipt_fsync_seconds":time.monotonic()-START,"complete_task_disk_file_count_including_intent_and_this_receipt":19,"counts_on_failure":"Only an authoritative external failure and surviving partial files may be reported; no success is inferred from a receipt alone."}
    result_raw=wire(receipt)
    create(ROOT/"SOURCE_MATERIALIZATION.json",result_raw)
    directory_sync(ROOT)
    due()
    print(json.dumps({"status":receipt["status"],"receipt_path":str(ROOT/"SOURCE_MATERIALIZATION.json"),"receipt_bytes":len(result_raw),"receipt_sha256":sha(result_raw),"bound_files":17,"frozen_original_files":14,"AST_parses":7,"service_metadata_dispatched":False,"elapsed_including_fsync_seconds":time.monotonic()-START},sort_keys=True,allow_nan=False),flush=True)
    due()
if __name__=="__main__":
    main()
