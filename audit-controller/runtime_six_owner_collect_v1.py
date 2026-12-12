"""Preserve original metadata bytes in bounded logs; never execute source or claim qualification."""
from __future__ import annotations
import base64,hashlib,json,os,stat,sys,time,traceback
from pathlib import Path,PurePosixPath
START=time.monotonic()
DEADLINE=START+60.0
MAX_RAW_BYTES=32*1024*1024
MAX_MEMBERS=512
CHUNK_BYTES=3072
BASE="93269cf7e158d4dd51125c3cee5929af6e3d32d7"
TREE="8f8f47c9442139993cadd224dd5cd00bb90cecc7"
def require(ok,message):
    if not ok:raise ValueError(message)
def sha(data):return hashlib.sha256(data).hexdigest()
def blob(data):return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
def wire(value):return (json.dumps(value,indent=2,sort_keys=True,ensure_ascii=False,allow_nan=False)+"\n").encode()
def remaining():require(time.monotonic()<DEADLINE,"collector60-second deadline exhausted")
def regular(path):
    remaining();path=Path(path);before=path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid==os.geteuid()
      and before.st_nlink==1 and not before.st_mode&0o022
      and before.st_size<=16*1024*1024,"owned bounded ordinary collection input required")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),"rb") as stream:
        opened=os.fstat(stream.fileno());data=stream.read(16*1024*1024+1);after=os.fstat(stream.fileno())
    final=path.lstat()
    state=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_uid,s.st_nlink,s.st_mode)
    require(state(before)==state(opened)==state(after)==state(final)
      and len(data)==before.st_size,"collection input changed")
    return data,before
def relative(name):
    path=PurePosixPath(name)
    require(type(name) is str and name and "\0" not in name and "\\" not in name
      and not path.is_absolute() and path.as_posix()==name
      and all(p not in ("",".","..",".git") for p in path.parts),"invalid collection path")
    return name
def record(path):
    raw,_=regular(path)
    return {"bytes":len(raw),"sha256":sha(raw),"git_blob":blob(raw)}
def emit(label,value):
    print(label+" "+json.dumps(value,sort_keys=True,separators=(",",":")),flush=True)
def main():
    require(len(sys.argv)==4,"frozen input, original SHA and original GitHub metadata step outcome required")
    require(os.environ.get("GITHUB_ACTIONS")=="true"
        and os.environ.get("GITHUB_REPOSITORY")=="TrillionniumFoundation/hepta-runtime",
        "hosted original metadata collection only")
    input_path=Path(sys.argv[1]);raw,_=regular(input_path)
    require(sha(raw)==sys.argv[2],"frozen hosted input differs")
    config=json.loads(raw);task=input_path.parent.parent
    require(input_path==task/"frozen-inputs/metadata-input.json"
        and config["metadata_task"]==str(task/"metadata-attempt01")
        and config["base_commit"]==BASE and config["base_tree"]==TREE
        and config["producer_commit"]=="04874475c36ef4548f99bbb9c6948d3bc3e7c0a5"
        and config["limits"]=={"total_seconds":180,"per_command_max":60,"cleanup_seconds":3},
        "exact declared Runtime task/source/budget boundary required")
    environment=config["execution_environment"]
    require(environment["controller_commit"]==os.environ["GITHUB_SHA"]
        and environment["run_id"]==os.environ["GITHUB_RUN_ID"]
        and environment["run_attempt"]==os.environ["GITHUB_RUN_ATTEMPT"],
        "collection belongs to another original run")
    manifest_raw,_=regular(task/"frozen-inputs/controller-method-manifest.json")
    methods=json.loads(manifest_raw)["methods"]
    for name,row in methods.items():
        require(record(task/"methods"/name)=={key:row[key] for key in ("bytes","sha256","git_blob")},
            "original controller method changed")
    metadata_task=Path(config["metadata_task"]);output=metadata_task/"evidence"
    candidate=metadata_task/"Runtime";owner_dir=task/"evidence/metadata-owner"
    declared=sorted(config["authoring_paths"]+config["derived_paths"])
    require(len(declared)==13 and len(set(declared))==13,"exact thirteen publication paths required")
    outcome=sys.argv[3]
    require(outcome in ("success","failure","cancelled","skipped"),"actual original GitHub metadata step outcome required")
    metadata_pass=False;diagnostic=None;publication=[]
    try:
        require(outcome=="success","original GitHub metadata step did not succeed")
        launcher_raw,_=regular(owner_dir/"launcher-summary.json");launcher=json.loads(launcher_raw)
        owner_raw,_=regular(owner_dir/"owned-result.json");owner=json.loads(owner_raw)
        summary_raw,_=regular(output/"metadata-summary.json");summary=json.loads(summary_raw)
        stdout_raw,_=regular(owner_dir/"workload.stdout");stdout=json.loads(stdout_raw)
        stderr_raw,_=regular(owner_dir/"workload.stderr")
        require(launcher["input_sha256"]==sys.argv[2] and launcher["method_before"]==launcher["method_after"]
            and launcher["owned"]=={"path":str(owner_dir/"owned-result.json"),"bytes":len(owner_raw),"sha256":sha(owner_raw)}
            and launcher["summary"]=={"path":str(output/"metadata-summary.json"),"bytes":len(summary_raw),"sha256":sha(summary_raw)}
            and launcher["original_stdout"]=={"path":str(owner_dir/"workload.stdout"),"bytes":len(stdout_raw),"sha256":sha(stdout_raw)}
            and launcher["original_stderr"]=={"path":str(owner_dir/"workload.stderr"),"bytes":len(stderr_raw),"sha256":sha(stderr_raw)},
            "original launcher/raw owner/summary/streams binding differs")
        require(launcher["status"]==summary["status"]==stdout["status"]=="PASS"
            and launcher["methods_unchanged"] is True and not stderr_raw
            and owner["schema"]=="hepta.audit.runtime-metadata.process-group-owner.v1"
            and owner["status"]=="COMPLETED" and owner["returncode"]==0
            and owner["exit_observed_before_deadline"] is True and owner["timed_out"] is False
            and owner["leader_reaped"] is True and owner["workload_group_absent"] is True
            and owner["cleanup_within_absolute_limit"] is True
            and owner["detached_descendant_containment"] is False and owner["echild_all_descendants_claimed"] is False,
            "original Runtime metadata process-group owner did not complete within its declared scope")
        require(owner["input_sha256"]==sys.argv[2] and owner["execution_environment"]==environment
            and owner["total_seconds"]==launcher["total_seconds"]==180
            and owner["cleanup_seconds"]==launcher["cleanup_seconds"]==3 and owner["per_command_max"]==60
            and owner["stdout"]==launcher["original_stdout"] and owner["stderr"]==launcher["original_stderr"]
            and owner["external_timeout"]==config["owner_timeout"]
            and owner["external_timeout_argv"]==["/usr/bin/timeout","--signal=TERM","--kill-after=3s","180s"],
            "original owner input/bounds/raw stream binding differs")
        require(stdout["summary"]==launcher["summary"]
            and stdout["candidate_tree"]==summary["candidate_tree"]
            and stdout["freeze"]==summary["freeze"]
            and summary["execution_environment"]==environment
            and summary["binding"]=={"path":str(input_path),"bytes":len(raw),"sha256":sha(raw)}
            and summary["budgets"]["total_seconds"]==180 and summary["budgets"]["per_command_max"]==60
            and summary["budgets"]["cleanup_seconds"]==3
            and summary["qualification_executed"] is False and summary["cargo_compilation"] is False
            and summary["tests_executed"]==0 and summary["ssh_calls"]==0,
            "original stdout/summary/environment/scope differs")
        require(all(row["status"]=="COMPLETED" and row["returncode"]==row["expected_exit"]
            for row in summary["commands"]),"original metadata command terminal differs")
        freeze_raw,_=regular(output/"candidate-freeze.json");freeze=json.loads(freeze_raw)
        source_raw,_=regular(output/"candidate-source.json");source=json.loads(source_raw)
        require(summary["freeze"]=={"path":str(output/"candidate-freeze.json"),"bytes":len(freeze_raw),"sha256":sha(freeze_raw)}
            and freeze["status"]=="METADATA_ONLY_UNQUALIFIED"
            and freeze["base_commit"]==BASE and freeze["base_tree"]==TREE
            and freeze["execution_environment"]==environment and freeze["binding_sha256"]==sys.argv[2]
            and freeze["candidate_tree"]==summary["candidate_tree"]
            and sorted(row["path"] for row in freeze["files"])==declared,
            "actual frozen source scope differs")
        require(freeze["source"]==summary["source"]
            and len(source_raw)==freeze["source"]["bytes"] and sha(source_raw)==freeze["source"]["sha256"]
            and len(source)==freeze["source"]["files"]==5365
            and sum(row["bytes"] for row in source.values())==freeze["source"]["source_bytes"],
            "entire candidate source map differs")
        require(summary["donor_before"]==summary["donor_after"]
            and summary["private_metadata_before"]==summary["private_metadata_after"]
            and summary["tools_before"]==summary["tools_after"]
            and summary["method_before"]==summary["method_after"]
            and freeze["rea_open"]==229 and freeze["rea_qualified"]==0
            and freeze["raw_reference_authenticity"]=="NOT_REVERIFIED"
            and freeze["generated_twice_idempotent"] is True
            and freeze["caller_inventory_semantic_review_pending"] is True,
            "original source/tool/idempotence/non-qualification boundary differs")
        require(sha(regular(output/"candidate-full.patch")[0])==summary["actual_patch"]["sha256"]
            and sha(regular(candidate/".git/index")[0])==freeze["private_metadata"]["index_sha256"],
            "actual full patch or private live index changed")
        expected_rows={row["path"]:row["after"] for row in freeze["files"]}
        for name in declared:
            data,info=regular(candidate/relative(name));row=source[name]
            require(len(data)==row["bytes"] and sha(data)==row["sha256"] and blob(data)==row["git_blob"]
                and bool(info.st_mode&0o111)==(row["mode"]=="100755") and expected_rows[name]==row,
                "actual publication bytes/mode differ: "+name)
            publication.append("metadata-attempt01/Runtime/"+name)
        metadata_pass=True
    except BaseException as error:
        diagnostic={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
    selected=set(publication) if metadata_pass else set()
    for evidence_root in (task/"evidence",output):
        if not evidence_root.exists():continue
        for directory,dirs,files in os.walk(evidence_root):
            dirs[:]=[name for name in dirs if name not in ("tmp","transport")]
            for name in dirs:require(not (Path(directory)/name).is_symlink(),"evidence directory symlink")
            for name in files:
                path=Path(directory)/name
                if name.endswith((".json",".patch",".stdout",".stderr",".partial")):
                    selected.add(path.relative_to(task).as_posix())
    selected.update("methods/"+name for name in methods)
    selected.update(("frozen-inputs/controller-method-manifest.json","frozen-inputs/metadata-input.json",
        "frozen-inputs/base-source-manifest.json","frozen-inputs/authoring-payload.json",
        "frozen-inputs/payload-original-envelope.json"))
    require(len(selected)<=MAX_MEMBERS,"bounded original evidence member count exceeded")
    members={name:record(task/relative(name)) for name in sorted(selected)}
    total=sum(row["bytes"] for row in members.values())
    require(total<=MAX_RAW_BYTES,"bounded inline raw evidence exceeds32MiB; truncation is not accepted")
    batch={"schema":"hepta.audit.runtime-six-owner.github-inline-originals.v1",
        "scope":"BYTE_PRESERVATION_ONLY_NOT_QUALIFICATION","metadata_original_pass":metadata_pass,
        "github_metadata_step_outcome":outcome,"source_parent":BASE,"parent_tree":TREE,
        "producer_commit":config["producer_commit"],"files":members,"raw_bytes":total,"file_count":len(members),
        "publication_file_count":len(publication) if metadata_pass else 0,"chunk_bytes":CHUNK_BYTES,
        "diagnostic":diagnostic,"binary_index_snapshots":"retained unchanged in artifact, not duplicated inline",
        "controller_commit":environment["controller_commit"],"run_id":environment["run_id"],
        "run_attempt":environment["run_attempt"],"tests_cargo_native_cold_solver_or_MCP_executions":0,
        "detached_descendant_containment":False,"echild_all_descendants_claimed":False}
    emit("HIA_METADATA_INLINE_BEGIN",{k:v for k,v in batch.items() if k!="files"})
    for name,row in members.items():
        data,_=regular(task/name)
        require({"bytes":len(data),"sha256":sha(data),"git_blob":blob(data)}==row
            and record(task/name)==row,"original evidence changed before framing")
        emit("HIA_METADATA_FILE_BEGIN",{"path":name,**row})
        for offset in range(0,len(data),CHUNK_BYTES):
            remaining();chunk=data[offset:offset+CHUNK_BYTES]
            emit("HIA_METADATA_FILE_CHUNK",{"path":name,"offset":offset,"bytes":len(chunk),
                "base64":base64.b64encode(chunk).decode("ascii")})
        emit("HIA_METADATA_FILE_END",{"path":name,**row,"complete":True})
    for name,row in members.items():require(record(task/name)==row,"original evidence changed while framing")
    remaining();batch.update(status="PASS" if metadata_pass else "FAIL",
        preservation_complete=True,seconds=time.monotonic()-START)
    receipt=task/"evidence/transport/inline-originals.json";receipt.parent.mkdir(mode=0o700)
    receipt_raw=wire(batch)
    with receipt.open("xb") as stream:stream.write(receipt_raw)
    emit("HIA_METADATA_INLINE_END",{"status":batch["status"],"preservation_complete":True,
        "file_count":len(members),"raw_bytes":total,"publication_file_count":batch["publication_file_count"],
        "receipt_bytes":len(receipt_raw),"receipt_sha256":sha(receipt_raw),"receipt_git_blob":blob(receipt_raw),
        "members":members})
    remaining()
    return 0 if metadata_pass else 1
if __name__=="__main__":
    code=1
    try:code=main()
    except BaseException as error:
        emit("HIA_METADATA_COLLECTION_ERROR",{"status":"FAIL","type":type(error).__name__,
            "message":str(error),"traceback":traceback.format_exc(),"seconds":time.monotonic()-START,
            "qualification_executed":False})
    raise SystemExit(code)
