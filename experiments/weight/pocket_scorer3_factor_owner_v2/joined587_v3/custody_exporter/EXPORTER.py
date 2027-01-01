"""Read-only custody of a completed owner587 scope. Never imports task code."""
import time
START_NS=time.monotonic_ns()
import hashlib,json,os,re,resource,signal,stat,sys,traceback,zipfile
from pathlib import Path,PurePosixPath

WALL_NS=55_000_000_000
FILE_CAP=64*1024*1024
RAW_CAP=96*1024*1024
ZIP_CAP=128*1024*1024
READ_CAP=512*1024*1024
FILE_COUNT_CAP=6000
BASE="/home/qian-qi/HeptaRuntimeTasks/"
SOURCE=Path(BASE+"wsp-target-word-owner587-bd719729-v3")
META=Path(BASE+"wsp-target-word-owner587-bd719729-v3.metadata_once")
RUN=Path(BASE+"wsp-target-word-owner587-bd719729-v3.DIRECT_RIDGE_once")
OUT=Path(BASE+"wsp-target-word-owner587-v3-custody-bd719729-v1")
ROOTS={"source":SOURCE,"metadata":META,"run":RUN}
READ_BYTES=0
READ_FILES=0
IGNORED_LOCKS=[]
def need(v,c):
    if not v: raise ValueError(c)
def due():
    need(time.monotonic_ns()-START_NS<WALL_NS,"CUSTODY_ORIGINAL_ABSOLUTE_DEADLINE")
def alarm(*_): raise TimeoutError("custody fixed deadline or CPU")
def sha(raw): return hashlib.sha256(raw).hexdigest()
def wire(v): return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def ident(s): return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def canonical(p):
    p=Path(p)
    need(p.is_absolute() and p.resolve()==p and not p.is_symlink(),"EXACT_NO_SYMLINK_PATH")
    return p
def safe_member(s):
    p=PurePosixPath(s)
    need(type(s) is str and s and not p.is_absolute() and ".." not in p.parts
         and p.as_posix()==s and "\\" not in s and "\x00" not in s,"SAFE_MEMBER")
    return s
def read_file(p,expected=None,sink=None,retain=False,max_bytes=FILE_CAP):
    global READ_BYTES,READ_FILES
    due();p=canonical(p)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    chunks=[] if retain else None
    h=hashlib.sha256();n=0
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size<=max_bytes,"BOUNDED_REGULAR_INPUT")
        with os.fdopen(fd,"rb",closefd=False) as f:
            while True:
                due();block=f.read(1024*1024)
                if not block:break
                n+=len(block);READ_BYTES+=len(block)
                need(n<=max_bytes and READ_BYTES<=READ_CAP,"TOTAL_READ_BOUND")
                h.update(block)
                if sink is not None:sink.write(block)
                if retain:chunks.append(block)
        after=os.fstat(fd)
        need(ident(before)==ident(after) and n==before.st_size,"STABLE_FILE_DURING_READ")
    finally:os.close(fd)
    need(ident(os.stat(p,follow_symlinks=False))==ident(before),"STABLE_PATH_AFTER_READ")
    row={"path":str(p),"bytes":n,"sha256":h.hexdigest(),"stat_identity":list(ident(before)),
         "mode":stat.S_IMODE(before.st_mode)}
    if expected is not None:
        need(n==expected["bytes"] and row["sha256"]==expected["sha256"],"EXACT_EXPECTED_BYTES")
    READ_FILES+=1
    return row,(b"".join(chunks) if retain else None)
def read_json(d):
    row,raw=read_file(d["path"],d,retain=True)
    return json.loads(raw),row
def write_new(p,raw):
    due();p=canonical(p)
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:
            f.write(raw);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
    fsync_dir(p.parent)
    return {"path":str(p),"bytes":len(raw),"sha256":sha(raw)}
def fsync_dir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def tree_paths(root,label):
    root=canonical(root);need(root.is_dir(),"ORIGINAL_ROOT_DIRECTORY")
    found={}
    for base,dirs,names in os.walk(root,followlinks=False):
        due()
        for name in dirs:
            q=Path(base)/name
            need(not q.is_symlink() and q.is_dir(),"ORIGINAL_REGULAR_DIRECTORY")
        for name in sorted(names):
            q=Path(base)/name;rel=q.relative_to(root).as_posix()
            need(not q.is_symlink(),"NO_SYMLINK_MEMBER")
            s=q.stat(follow_symlinks=False)
            need(stat.S_ISREG(s.st_mode),"NO_SPECIAL_MEMBER")
            if re.fullmatch(r"\.hepta-lock-[0-9a-f]{24}",name):
                need(s.st_size==0,"ONLY_EMPTY_TOOL_LOCK_EXCLUSION")
                IGNORED_LOCKS.append({"root":label,"relative_path":rel,"stat_identity":list(ident(s))})
                continue
            safe_member(rel);found[rel]=str(q)
            need(len(found)<=FILE_COUNT_CAP,"TREE_COUNT_BOUND")
    return found
def zinfo(name):
    z=zipfile.ZipInfo(safe_member(name),(1980,1,1,0,0,0))
    z.create_system=3;z.external_attr=(stat.S_IFREG|0o600)<<16
    z.compress_type=zipfile.ZIP_DEFLATED
    return z

def main():
    global READ_BYTES
    signal.signal(signal.SIGALRM,alarm);signal.signal(signal.SIGXCPU,alarm)
    signal.setitimer(signal.ITIMER_REAL,max(.001,(START_NS+WALL_NS-time.monotonic_ns())/1e9))
    resource.setrlimit(resource.RLIMIT_CPU,(45,46))
    resource.setrlimit(resource.RLIMIT_AS,(512*1024*1024,512*1024*1024))
    resource.setrlimit(resource.RLIMIT_FSIZE,(ZIP_CAP,ZIP_CAP))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
    raw=sys.stdin.buffer.read(1024*1024+1)
    need(len(raw)<=1024*1024,"FROZEN_STDIN_LIMIT")
    envelope=json.loads(raw)
    need(set(envelope)=={"config","script_utf8"},"PAYLOAD_FIELDS")
    c=envelope["config"]
    script=envelope["script_utf8"].encode("utf-8")
    need(c["schema"]=="hepta.owner587.completed-custody-config.v1"
         and sha(script)==c["script_sha256"] and len(script)==c["script_bytes"],
         "FROZEN_EXPORTER_SOURCE")
    need(c["output_root"]==str(OUT) and c["source_root"]==str(SOURCE)
         and c["metadata_root"]==str(META) and c["run_root"]==str(RUN),"FIXED_SCOPE_ROOTS")
    need(c["custody_only_admitted"] is True and c["scientific_execution_admitted"] is False,
         "ROOT_CUSTODY_ONLY_ADMISSION")
    need(not OUT.exists() and OUT.parent.is_dir(),"NEW_OUTPUT_NO_REENTRY")
    provider=c["provider_observation"]
    need(type(provider) is dict and set(provider)=={"path","bytes","sha256"}
         and 0<provider["bytes"]<=1024*1024,"EXACT_ROOT_PROVIDER_OBSERVATION")
    # No task imports, subprocesses, network access or live SQLite handles.
    def deny(event,args):
        if event in ("subprocess.Popen","os.system","os.fork","os.forkpty","os.posix_spawn",
                     "os.exec","socket.__new__","socket.connect","ctypes.dlopen"):
            raise PermissionError("CUSTODY_NO_EXECUTION_OR_NETWORK")
        if event=="import" and args and str(args[0]).split(".")[0] in (
                "torch","numpy","scipy","random","secrets","hepta","hia"):
            raise PermissionError("CUSTODY_NO_TASK_OR_NUMERIC_IMPORT")
        if event=="open" and args and isinstance(args[0],(str,bytes)):
            p=Path(os.fsdecode(args[0]))
            need(p.is_absolute(),"NO_RELATIVE_FILE_OPEN")
            flags=args[2] if len(args)>2 and isinstance(args[2],int) else 0
            write=bool(flags&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND))
            if write:need(p.is_relative_to(OUT),"NO_ORIGINAL_WRITE")
    sys.addaudithook(deny)
    result,_=read_json(c["result"])
    terminal,_=read_json(c["external_terminal"])
    manifest,_=read_json(c["evidence_manifest"])
    source_freeze,_=read_json(c["source_freeze"])
    delivery,_=read_json(c["source_delivery_manifest"])
    metadata,_=read_json(c["metadata_result"])
    config,_=read_json(result["phase_config"])
    need(result["status"]=="completed_always_restored_587"
         and result["counts_finalized"] and result["total_native_calls"]==587
         and result["parameter_native_calls"]==5 and result["norm_native_calls"]==582
         and result["complete_F32_word_pairs"]==591104
         and result["all_new_leases_released"] and result["all_original_adapter_bytes_restored"],
         "COMPLETED_SCOPE_IDENTITY_NOT_INDEPENDENT_NUMERIC_RECHECK")
    need(terminal["status"]=="completed" and terminal["worker_exit_code"]==0
         and terminal["worker_reaped"] and terminal["worker_observed_WNOWAIT"]
         and terminal["deadline_pass"] and terminal["result"]==c["result"],
         "ORIGINAL_OUTER_TERMINAL")
    need(manifest["file_count"]==2546 and manifest["bytes"]==35441420
         and manifest["terminal_and_manifest_self_excluded"] is True
         and len(manifest["files"])==2546,"EXACT_ORIGINAL_MANIFEST")
    need(metadata["metadata_pass"] is True and metadata["native_calls"]==0
         and metadata["source_freeze_sha256"]==c["source_freeze"]["sha256"],
         "ORIGINAL_METADATA_IDENTITY")
    need(source_freeze["file_count"]==58 and len(source_freeze["files"])==58
         and delivery["file_count_excluding_manifest"]==64
         and len(delivery["files"])==64,"FIXED_SOURCE_CLOSURE_COUNTS")
    for row in delivery["files"]:
        read_file(SOURCE/safe_member(row["path"]),row)
    for row in source_freeze["files"]:
        read_file(SOURCE/safe_member(row["path"]),row)
    trees={label:tree_paths(root,label) for label,root in ROOTS.items()}
    source_expected={row["path"] for row in delivery["files"]}|{"SOURCE_DELIVERY_MANIFEST.json"}
    for d in c["additional_source_files"]:
        p=canonical(d["path"]);need(p.is_relative_to(SOURCE),"SOURCE_EXTRA_EXACT_ROOT")
        source_expected.add(p.relative_to(SOURCE).as_posix());read_file(p,d)
    need(set(trees["source"])==source_expected,"EXACT_SOURCE_PLUS_POSTEXECUTION_DOCUMENTS")
    meta_expected={"CURRENT_BINDING.private.json","INTENT.private.json","TARGET_WORD_IR.private.json"}
    for label,entry in metadata["current_store_bindings"].items():
        meta_expected.add("SQL_RAW.private/"+label+".sqlite3")
        for key in ("logical_rows","artifact_inventory"):
            if entry[key] is not None:
                p=canonical(entry[key]["path"]);need(p.is_relative_to(META),"METADATA_DESCRIPTOR_ROOT")
                meta_expected.add(p.relative_to(META).as_posix())
    need(set(trees["metadata"])==meta_expected,"EXACT_ELEVEN_METADATA_ORIGINALS")
    read_file(c["metadata_intent"]["path"],c["metadata_intent"])
    runrows={}
    for row in manifest["files"]:
        rel=safe_member(row["relative_path"])
        need(row["path"]==str(RUN/rel) and rel not in runrows,"EXACT_RUN_MANIFEST_PATH")
        runrows[rel]=row
    need(sum(r["bytes"] for r in runrows.values())==manifest["bytes"],"MANIFEST_BYTE_SUM")
    extra={"external/EVIDENCE_MANIFEST.private.json":c["evidence_manifest"],
           "external/EXTERNAL_TERMINAL.private.json":c["external_terminal"]}
    pp=canonical(provider["path"])
    if pp.is_relative_to(RUN):extra[pp.relative_to(RUN).as_posix()]=provider
    need(set(trees["run"])==set(runrows)|set(extra),"FULL_RUN_SET_NO_SILENT_OMISSION")
    pinned={str(RUN/k):v for k,v in {**runrows,**extra}.items()}
    for key in ("result","external_terminal","evidence_manifest","source_freeze",
                "source_delivery_manifest","metadata_result"):
        pinned[c[key]["path"]]=c[key]
    for label,entry in metadata["current_store_bindings"].items():
        # Metadata preserved old raw SQL; never re-read a now-mutated live SQL.
        sql=dict(entry["SQL"],path=str(META/"SQL_RAW.private"/(label+".sqlite3")))
        pinned[sql["path"]]=sql
        for key in ("logical_rows","artifact_inventory"):
            d=entry[key]
            if d is not None:pinned[d["path"]]=d
    pinned[metadata["target_word_ir"]["path"]]=metadata["target_word_ir"]
    pinned[result["phase_config"]["path"]]=result["phase_config"]
    pinned[result["root_admission"]["path"]]=result["root_admission"]
    pinned[config["source_review"]["path"]]=config["source_review"]
    # Preserve inherited immutable metadata descriptors; no tensor/model decode
    # and no current live-service database traversal.
    inherited={}
    for d in metadata["immutable_bindings"]:
        p=canonical(d["path"])
        if any(p.is_relative_to(root) for root in ROOTS.values()):continue
        need(d["path"] not in inherited,"UNIQUE_INHERITED_BINDING")
        inherited[d["path"]]=d
    rows=[];paths=set();total=0
    for label,files in trees.items():
        for rel,p in sorted(files.items()):
            row,_=read_file(p,pinned.get(p));row["member"]="original_"+label+"/"+safe_member(rel)
            rows.append(row);paths.add(p);total+=row["bytes"]
    for index,(p,d) in enumerate(sorted(inherited.items())):
        row,_=read_file(p,d);row["member"]="inherited_metadata/%03d_%s"%(index,Path(p).name)
        safe_member(row["member"]);rows.append(row);paths.add(p);total+=row["bytes"]
    if str(pp) not in paths:
        row,_=read_file(pp,provider);row["member"]="original_provider/ROOT_TOOL_OBSERVATIONS.private.json"
        rows.append(row);total+=row["bytes"]
    else:read_file(pp,provider)
    need(len(rows)<=FILE_COUNT_CAP and total<=RAW_CAP
         and len({r["member"] for r in rows})==len(rows),"COMPLETE_BOUNDED_UNIQUE_CUSTODY")
    due();OUT.mkdir(mode=0o700,parents=False,exist_ok=False);fsync_dir(OUT.parent)
    write_new(OUT/"EXPORTER.py",script)
    write_new(OUT/"ROOT_CONFIG.private.json",wire(c))
    index={"schema":"hepta.owner587.complete-original-custody-index.v1",
      "scope":"completed v3 source, metadata, run, closed retained stores and inherited metadata",
      "originals":rows,"original_count":len(rows),"original_bytes":total,
      "root_provider_observation":provider,"ignored_empty_tool_locks":IGNORED_LOCKS,
      "original_result":c["result"],"original_external_terminal":c["external_terminal"],
      "original_run_manifest":c["evidence_manifest"],
      "provider_history_is_original_serialized_tool_objects_not_network_wire":True,
      "contains_private_capability_values":True,
      "source_only_core_and_original_arrays_are_copied_not_executed_or_decoded":True,
      "live_original_SQL_or_service_tree_opened":False,
      "independent_numeric_audit_completed_by_this_exporter":False}
    indexraw=wire(index);indexdesc=write_new(OUT/"CUSTODY_INDEX.private.json",indexraw)
    archive=OUT/"OWNER587_V3_COMPLETE_ORIGINALS.private.zip"
    fd=os.open(archive,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as stream:
            with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=True) as z:
                for row in rows:
                    due()
                    with z.open(zinfo(row["member"]),"w",force_zip64=False) as dest:
                        actual,_=read_file(row["path"],row,sink=dest)
                        need(actual["stat_identity"]==row["stat_identity"],"SECOND_READ_ORIGINAL_UNCHANGED")
                    need(stream.tell()<=ZIP_CAP,"ZIP_SIZE_BOUND")
                z.writestr(zinfo("custody/CUSTODY_INDEX.private.json"),indexraw)
                z.writestr(zinfo("custody/EXPORTER.py"),script)
                z.writestr(zinfo("custody/ROOT_CONFIG.private.json"),wire(c))
            stream.flush();os.fsync(stream.fileno())
    finally:os.close(fd)
    fsync_dir(OUT)
    expected={r["member"]:r for r in rows}
    expected.update({"custody/CUSTODY_INDEX.private.json":{"bytes":len(indexraw),"sha256":sha(indexraw)},
        "custody/EXPORTER.py":{"bytes":len(script),"sha256":sha(script)},
        "custody/ROOT_CONFIG.private.json":{"bytes":len(wire(c)),"sha256":sha(wire(c))}})
    checked=0
    with zipfile.ZipFile(archive,"r") as z:
        names=z.namelist()
        need(len(names)==len(set(names)) and set(names)==set(expected),"EXACT_ZIP_MEMBER_SET")
        for info in z.infolist():
            due();d=expected[info.filename]
            need(not info.is_dir() and info.file_size==d["bytes"]
                 and stat.S_ISREG(info.external_attr>>16),"REGULAR_EXACT_ZIP_MEMBER")
            h=hashlib.sha256();n=0
            with z.open(info,"r") as f:
                while True:
                    block=f.read(1024*1024)
                    if not block:break
                    n+=len(block);READ_BYTES+=len(block);h.update(block);due()
                    need(READ_BYTES<=READ_CAP and n<=FILE_CAP,"ZIP_VERIFY_READ_BOUND")
            need(n==d["bytes"] and h.hexdigest()==d["sha256"],"ZIP_MEMBER_SHA_AND_CRC")
            checked+=1
    for row in rows:
        need(list(ident(os.stat(row["path"],follow_symlinks=False)))==row["stat_identity"],
             "ALL_ORIGINALS_FINAL_STAT_UNCHANGED")
    for label,root in ROOTS.items():
        need(tree_paths(root,label)==trees[label],"ORIGINAL_TREE_SET_UNCHANGED")
    ad,_=read_file(archive,max_bytes=ZIP_CAP)
    result={"schema":"hepta.owner587.completed-custody-result.v1","status":"completed_private_custody",
      "original_count":len(rows),"original_bytes":total,"zip_members_checked":checked,
      "archive":{k:ad[k] for k in ("path","bytes","sha256")},"index":indexdesc,
      "all_originals_two_byte_reads_equal":True,"all_originals_final_stat_equal":True,
      "complete_ZIP_member_SHA_and_CRC_pass":True,"no_live_store_write_or_SQL_open":True,
      "SDK_calls":0,"VM_calls":0,"native_calls":0,"model_calls":0,"tensor_value_decodes":0,
      "explicit_RNG_calls":0,"read_bytes":READ_BYTES,"read_files":READ_FILES,
      "independent_numeric_audit":False,"private_capabilities_require_separate_public_projection":True,
      "elapsed_before_result_fsync_seconds":(time.monotonic_ns()-START_NS)/1e9,
      "CPU_prefix_seconds":resource.getrusage(resource.RUSAGE_SELF).ru_utime+
                           resource.getrusage(resource.RUSAGE_SELF).ru_stime,
      "provider_terminal_parsed_by_exporter":False,"actual_provider_exit_still_required":True}
    write_new(OUT/"RESULT.private.json",wire(result));due()
    print(json.dumps({"status":result["status"],"archive":result["archive"],
                      "original_count":len(rows),"zip_members_checked":checked},sort_keys=True),flush=True)
    due()
    return 0

if __name__=="__main__":
    try:raise SystemExit(main())
    except BaseException as exc:
        if not isinstance(exc,SystemExit) or exc.code not in (0,None):
            if OUT.is_dir():
                try:
                    raw=wire({"schema":"hepta.owner587.custody-failure.v1","status":"failed_no_retry",
                         "type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc(),
                         "read_bytes":READ_BYTES,"read_files":READ_FILES,
                         "no_scientific_reexecution":True,"archive_may_be_partial":True})
                    fd=os.open(OUT/"FAILURE.private.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                    try:os.write(fd,raw);os.fsync(fd)
                    finally:os.close(fd)
                except BaseException:pass
        raise
