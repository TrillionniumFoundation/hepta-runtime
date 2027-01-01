# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read-only original failed SDK observations; query only a private SQLite copy."""
import sys,time,signal,resource
START=time.monotonic()
DEADLINE=START+15.0
resource.setrlimit(resource.RLIMIT_CPU,(10,11))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
def expired(*_):raise TimeoutError("SAVED_DIAGNOSTIC_ABSOLUTE_15_SECONDS")
signal.signal(signal.SIGALRM,expired)
signal.setitimer(signal.ITIMER_REAL,max(.001,DEADLINE-time.monotonic()))
import hashlib,json,os,stat,sqlite3
from pathlib import Path
ROOT=Path("/home/qian-qi/HeptaRuntimeTasks/wsp-pocket768-sdk-route-bd719729-v3")
OUT=Path("/home/qian-qi/HeptaRuntimeTasks/wsp-pocket768-sdk-qualification-v3-diagnostic-once")
SOURCE=Path("/home/qian-qi/HeptaRuntimeTasks/wsp-pocket768-isolated-sdk-bd719729-v3/compiler_329f")
JOURNAL=ROOT/"code_once/SDK_CALLS.private.jsonl"
TERMINAL=ROOT/"code_once.external/EXTERNAL_TERMINAL.json"
DB=ROOT/"native_service/state.sqlite3"
PINS={
 "journal":(str(JOURNAL),66731,"f985914a986119b0176dbf019b38a3681211a44ddd81acc655073feac73185c9"),
 "outer":(str(TERMINAL),1232,"a2dc148c0905d29e80944c6bf28bc59503e7c96540376d2be32dc8925a866b82"),
 "service":(str(SOURCE/"hepta/hia_agent_service.py"),243296,"14f626182dc44715b00cb706a48e9ece25ab54d93c146916ebbaf6988928c621"),
 "store":(str(SOURCE/"hepta/hia_agent_store.py"),21825,"d51503beefbf043075deb7e626f1810b42d8842a51da21f4f71abddf1a3f0f9e"),
 "runner":(str(SOURCE/"hepta/hia_agent_runner.py"),22432,"9fed1cd0b443723cf4dd9de28c966ed04929180b665d0abe343a814fdb2d5091"),
 "execution_budget":(str(SOURCE/"hepta/hia_execution_budget.py"),3051,"c80e104b6b45dff989ba13c1ac523c0c780de7d23ce32e28c199cf627adf8ae4")}
MAX_DB=8*1024*1024
MAX_WAL=32*1024*1024
MAX_SHM=4*1024*1024
def need(v,c):
    if not v:raise ValueError(c)
def due():
    if time.monotonic()>=DEADLINE:expired()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def wire(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def ident(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def read_file(path,limit,expected=None):
    due();path=Path(path)
    need(path.is_absolute() and path.resolve()==path,"NO_SYMLINK_INPUT")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_size<=limit,"BOUNDED_REGULAR_INPUT")
        with os.fdopen(fd,"rb",closefd=False) as f:b=f.read(limit+1)
        z=os.fstat(fd);need(ident(a)==ident(z) and len(b)==a.st_size,"SOURCE_STABLE_DURING_READ")
    finally:os.close(fd)
    d={"path":str(path),"bytes":len(b),"sha256":sha(b),"stat_identity":list(ident(a))}
    if expected is not None:need((len(b),d["sha256"])==expected,"PINNED_ORIGINAL_BYTES")
    due();return b,d
def fsync_dir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def create(path,raw):
    due()
    need(path.parent.resolve()==path.parent and path.is_relative_to(OUT),"OUTPUT_ONLY")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(f.fileno())
    finally:os.close(fd)
    fsync_dir(path.parent)
    _,d=read_file(path,len(raw),(len(raw),sha(raw)))
    return {k:d[k] for k in ("path","bytes","sha256")}
def block(event,args):
    if event=="import" and args and str(args[0]).split(".")[0] in {
      "hepta","torch","numpy","scipy","ctypes","subprocess","random","secrets"}:
        raise PermissionError("SAVED_ONLY_NO_TARGET_IMPORT")
    if event in {"subprocess.Popen","os.system","os.fork","os.forkpty","os.posix_spawn","os.exec",
        "ctypes.dlopen","socket.connect","socket.bind","os.kill","os.killpg"}:
        raise PermissionError("SAVED_ONLY_NO_CHILD_NETWORK_NATIVE_OR_PROCESS_ACTION")
sys.addaudithook(block);os.umask(0o077)

def proc_bytes(path,limit):
    try:
        fd=os.open(path,os.O_RDONLY)
    except (FileNotFoundError,ProcessLookupError):return None,"ABSENT_AT_OBSERVATION"
    except PermissionError:return None,"PERMISSION_DENIED"
    try:
        if os.fstat(fd).st_uid!=os.geteuid():return None,"NOT_CURRENT_EUID_OWNED"
        raw=os.read(fd,limit+1)
    finally:os.close(fd)
    return (None,"OVER_LIMIT_NOT_READ_FURTHER") if len(raw)>limit else (raw,"READ")
def proc_observation(pid):
    base=Path("/proc")/str(pid);rows={"pid":pid,"historical_identity_not_proved_by_PID_alone":True}
    for name in ("stat","status","cgroup","cmdline","task/"+str(pid)+"/children"):
        raw,state=proc_bytes(base/name,16384)
        rows[name]={"observation":state,"text":None if raw is None else raw.decode("utf-8","replace")}
    return rows

def main():
    due()
    need(sys.version_info[:3]==(3,12,3) and sys.platform=="linux","FIXED_METADATA_INTERPRETER")
    need(sys.flags.isolated==1 and sys.dont_write_bytecode,"NO_BYTECODE_WRITES")
    need(OUT.parent.is_dir() and OUT.parent.resolve()==OUT.parent and not os.path.lexists(OUT),"CREATE_ONLY_DIAGNOSTIC_ROOT")
    pinned={};originals=[]
    for name,(path,size,digest) in PINS.items():
        raw,d=read_file(path,size,(size,digest));pinned[name]=raw;originals.append(d)
    journal=[json.loads(x) for x in pinned["journal"].splitlines()]
    need(len(journal)==25 and all(journal[2*i]["event"]=="TOOL_INTENT" and
         journal[2*i+1]["event"]=="TOOL_RETURN" for i in range(12))
         and journal[-1]["event"]=="TOOL_INTENT" and journal[-1]["tool"]=="hia_evaluate",
         "EXACT_SAVED_12_COMPLETE_PAIRS_PLUS_EVALUATE_INTENT")
    intent=journal[-1];context=intent["arguments"]["context"]["id"]
    need(type(context) is str and len(context)<=256,"BOUND_CONTEXT")
    terminal=json.loads(pinned["outer"])
    need(terminal["phase"]=="qualification" and terminal["status"]=="failed_or_unknown_not_retried"
         and terminal["exit_code"]==-24 and terminal["worker_reaped"] is True
         and terminal["worker_observed_with_WNOWAIT"] is True,"ORIGINAL_SIGXCPU_FAILURE")
    metadata={}
    for name in ("PROCESS_STARTED.json","DISPATCH_INTENT.json"):
        raw,d=read_file(ROOT/"code_once.external"/name,65536)
        metadata[name]=json.loads(raw);originals.append(d)
    worker_pid=metadata["PROCESS_STARTED.json"]["pid"]
    owner_pid=metadata["DISPATCH_INTENT.json"]["owner_pid"]
    need(type(worker_pid) is int and type(owner_pid) is int and worker_pid>1 and owner_pid>1,"OBSERVED_PID_TYPES")
    snapshots={}
    absent=[]
    for suffix,limit in (("",MAX_DB),("-wal",MAX_WAL),("-shm",MAX_SHM)):
        p=Path(str(DB)+suffix)
        if not os.path.lexists(p):
            need(suffix!="","DATABASE_REQUIRED");absent.append(str(p));continue
        raw,d=read_file(p,limit);snapshots["state.sqlite3"+suffix]=raw;originals.append(d)
    # Do not ask original SQLite to recover, checkpoint or create its SHM.
    # SQL will be opened only on the private bytes below.
    OUT.mkdir(mode=0o700);fsync_dir(OUT.parent)
    saved=OUT/"original_sqlite_bytes";saved.mkdir(mode=0o700)
    work=OUT/"sqlite_query_copy";work.mkdir(mode=0o700);fsync_dir(OUT)
    create(OUT/"DIAGNOSTIC_INTENT.json",wire({"schema":"hepta.pocket768.failed-qualification-diagnostic-intent.v1",
        "original_job":"1a2d0c410c2-5600-2dd","original_journal":originals[0],
        "operation":"COPY_BYTES_READONLY_QUERY_COPY_ONLY","deadline_monotonic_seconds":DEADLINE,
        "original_request_replayed":False,"HIA_imports":0,"native_calls":0}))
    copied=[]
    for name,raw in snapshots.items():
        copied.append(create(saved/name,raw))
        if not name.endswith("-shm"):
            copied.append(create(work/name,raw))
    conn=sqlite3.connect("file:"+str(work/"state.sqlite3")+"?mode=ro",uri=True,timeout=1)
    conn.row_factory=sqlite3.Row
    sql={}
    try:
        conn.execute("PRAGMA query_only=ON")
        for table,maximum in (("requests",64),("costs",128),("contexts",8),("execution_budgets",8),
                              ("slots",8),("versions",8),("leases",16)):
            due()
            rows=conn.execute("SELECT * FROM "+table+" LIMIT ?",(maximum+1,)).fetchall()
            need(len(rows)<=maximum,"BOUND_SQL_ROWS_"+table)
            sql[table]=[dict(row) for row in rows]
        rows=conn.execute("SELECT id,sha256,kind,length(metadata) AS metadata_bytes,length(uri) AS uri_bytes FROM artifacts LIMIT 257").fetchall()
        need(len(rows)<=256,"BOUND_ARTIFACT_ROWS")
        sql["artifacts"]=[dict(row) for row in rows]
        expected_eval=[row for row in sql["requests"] if row["tool"]=="hia_evaluate"]
        need(len(expected_eval)<=1,"ONE_FIXED_EVALUATE_REQUEST")
        actual_budgets=[row for row in sql["execution_budgets"] if row["context_id"]==context]
        need(len(actual_budgets)<=1,"UNIQUE_EVALUATION_BUDGET")
        artifact_reads=[]
        # Inspect only already-saved post-evaluation records if present. No SDK
        # reconstruction, program decode, VM or target .so load is performed.
        total=0
        for row in sql["artifacts"]:
            if row["kind"] not in ("measurements","evaluation-receipt","cost-ledger"):continue
            digest=row["sha256"]
            need(type(digest) is str and len(digest)==64 and all(c in "0123456789abcdef" for c in digest),"ARTIFACT_HASH_FILENAME")
            raw,d=read_file(ROOT/"native_service/artifacts"/digest,4*1024*1024)
            need(d["sha256"]==digest,"SAVED_ARTIFACT_BYTES");total+=len(raw)
            need(total<=8*1024*1024,"BOUNDED_POST_EVALUATION_ARTIFACTS")
            value=json.loads(raw)
            artifact_reads.append({"kind":row["kind"],"descriptor":d,"value":value})
            originals.append(d)
    finally:conn.close()
    process={"known_worker":proc_observation(worker_pid),"known_owner":proc_observation(owner_pid),
        "matching_runner_processes":[],"selection":"same effective UID and exact -m hepta.hia_agent_runner + old worker PID argument"}
    pids=[x for x in os.listdir("/proc") if x.isdigit()]
    need(len(pids)<=4096,"BOUNDED_PROC_INVENTORY")
    inspected=0;unreadable=0
    for value in pids:
        due();p=Path("/proc")/value
        try:
            if p.stat().st_uid!=os.geteuid():continue
        except (FileNotFoundError,ProcessLookupError,PermissionError):continue
        raw,state=proc_bytes(p/"cmdline",16384);inspected+=1
        if raw is None:unreadable+=1;continue
        args=raw.split(b"\0")
        matched=False
        for i in range(max(0,len(args)-2)):
            if args[i:i+3]==[b"-m",b"hepta.hia_agent_runner",str(worker_pid).encode()]:
                matched=True;break
        if matched:
            need(len(process["matching_runner_processes"])<16,"BOUND_MATCHING_RUNNERS")
            process["matching_runner_processes"].append(proc_observation(int(value)))
    process["same_uid_cmdline_reads_attempted"]=inspected
    process["unreadable_or_over_limit_cmdlines"]=unreadable
    process["absent_match_is_not_historical_terminal_proof"]=True
    # Verify original bytes again. No immutable=1 was used to ignore a WAL.
    for d in originals:
        _,after=read_file(d["path"],max(d["bytes"],1),(d["bytes"],d["sha256"]))
        need(after["stat_identity"]==d["stat_identity"],"ORIGINAL_METADATA_CHANGED_DURING_DIAGNOSTIC")
    need(all(not os.path.lexists(p) for p in absent),"ORIGINAL_SIDECAR_NAMESPACE_CHANGED")
    result={"schema":"hepta.pocket768.failed-qualification-readonly-diagnostic.v1",
        "status":"completed_saved_only_diagnostic","original_job":"1a2d0c410c2-5600-2dd",
        "original_failure_preserved":True,"journal_events":25,"complete_tool_pairs":12,
        "last_unreturned_tool":"hia_evaluate","evaluation_context_id":context,
        "sqlite_private_copy_readonly_queries":sql,
        "evaluate_request_rows":expected_eval,"evaluate_budget_rows":actual_budgets,
        "saved_post_evaluation_artifacts":artifact_reads,"process_observation":process,
        "original_files":originals,"original_absent_sidecars":absent,"copied_bytes":copied,
        "sqlite_original_opened_by_sqlite":False,
        "sqlite_copy_may_create_or_modify_its_own_SHM":True,
        "original_database_or_sidecars_written":False,
        "global_atomic_snapshot_claimed":False,
        "all_read_original_stat_and_bytes_rechecked":True,
        "original_source_rule_scope":"VM baseline then candidate precede native budget claim and native runs; saved evidence must locate actual progress",
        "historical_VM_completed_calls":None,"historical_native_completed_calls":None,
        "unknown_native_scope_resolved_automatically":False,
        "original_request_replayed_or_retired":False,"new_SDK_instances":0,"compiler_calls":0,
        "VM_reference_calls":0,"target_native_calls":0,"lease_changes":0,"training_or_head_calls":0,
        "private_record_contains_capability_references":True,
        "elapsed_before_receipt_fsync_seconds":time.monotonic()-START}
    rd=create(OUT/"DIAGNOSTIC_RESULT.private.json",wire(result));due()
    print(json.dumps({"status":result["status"],"result":rd,
        "original_job":"1a2d0c410c2-5600-2dd","original_failed_job_replayed":False,
        "new_native_or_VM_calls":0,"elapsed_including_fsync_seconds":time.monotonic()-START},
        sort_keys=True),flush=True);due()
if __name__=="__main__":main()
