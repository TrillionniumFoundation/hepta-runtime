"""One create-only scientific-gate fence; never launch a model or remove paths."""
from pathlib import Path
import datetime,hashlib,json,os,stat,subprocess,sys,time
PARENT=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery")
SOURCE=PARENT/"four_arm_source_v3"
TARGET=PARENT/"q26_b35_four_arm_science_attempt_v2"
CONTEXT=PARENT/"four_arm_v3_gate_fence_context_v1"
JOB="1a275cf71b8-10ced-1a9dd"
UNIT="hepta-runtime-job-"+JOB
JOB_DIR=Path("/home/qian-qi/.local/state/hepta-runtime-mac-worker/jobs")/JOB
DIGEST="6be81ee28f8ffea683dfb23a18a2890a7931c814287e0efca5598ae9174945e8"
PROTOCOL_SHA="3a73d25bcdbdeed40ff6ddfc8580817a6465292746b0eada48f5e0f0e4e697df"
LAUNCHER_SHA="382418020ddd84bcff7fece265785089d86d9119bf6b2204be1a0b5b780383ba"
OUTER_SHA="aa56c828b556c30299b8e3c318df028a01bfb8e2f138a1c9957ca9e14b70bffb"
COMMIT="8da02f320c25695967ac3324997d1f1353ad6907"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def regular(path,expected):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        before=os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode):raise ValueError("regular frozen source required")
        raw=f.read();after=os.fstat(f.fileno())
    if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
        raise ValueError("frozen source changed during read")
    if sha(raw)!=expected:raise ValueError("frozen source SHA")
    return raw
def write(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return dict(bytes=len(raw),sha256=sha(raw))
def metadata(path):
    try:s=path.lstat()
    except FileNotFoundError:return dict(exists=False)
    return dict(exists=True,device=s.st_dev,inode=s.st_ino,mode=stat.S_IMODE(s.st_mode),
        type="directory" if stat.S_ISDIR(s.st_mode) else "symlink" if stat.S_ISLNK(s.st_mode) else "regular" if stat.S_ISREG(s.st_mode) else "other",
        uid=s.st_uid,gid=s.st_gid,mtime_ns=s.st_mtime_ns,ctime_ns=s.st_ctime_ns)
def unit(scope):
    cmd=["/usr/bin/systemctl","--"+scope,"show",UNIT,"--no-pager",
         "--property=LoadState","--property=ActiveState","--property=SubState","--property=MainPID"]
    try:
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=4,check=False)
        return dict(scope=scope,returncode=result.returncode,stdout=result.stdout[:4096],stderr=result.stderr[:4096])
    except subprocess.TimeoutExpired:return dict(scope=scope,timed_out=True)
    except OSError as error:return dict(scope=scope,error_type=type(error).__name__,message=str(error))
def observe():
    return dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        original_job_directory=metadata(JOB_DIR),original_attempt=metadata(TARGET),
        original_units=[unit("user"),unit("system")])
def main():
    os.umask(0o077)
    protocol=json.loads(regular(SOURCE/"PROTOCOL_FROZEN.json",PROTOCOL_SHA))
    regular(SOURCE/"host_launcher.py",LAUNCHER_SHA)
    regular(SOURCE/"OUTER_PREFLIGHT.py",OUTER_SHA)
    for name,h in protocol["source_sha256"].items():regular(SOURCE/name,h)
    if protocol["fixed_new_attempt_directory_basename"]!=TARGET.name:
        raise ValueError("exact original scientific-gate path")
    parent_before=metadata(PARENT)
    if parent_before.get("type")!="directory":raise ValueError("existing task-owned parent required")
    CONTEXT.mkdir(mode=0o700,parents=False,exist_ok=False)
    started=dict(schema="four-arm-v3-scientific-gate-fence-start-v1",
        original_job=JOB,original_request_digest=DIGEST,original_publication_commit=COMMIT,
        original_protocol_sha256=PROTOCOL_SHA,target=str(TARGET),
        scientific_calls=0,original_request_replayed=False,
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    write(CONTEXT/"STARTED.json",started)
    before=observe();write(CONTEXT/"BEFORE.json",before)
    created=False;failure=None;fence_identity=None
    try:
        # The same pathname and exclusive mkdir semantics as the original launcher.
        try:TARGET.mkdir(mode=0o700,parents=False,exist_ok=False);created=True
        except FileExistsError:pass
        if created:
            fence=dict(schema="four-arm-original-scientific-gate-fence-v1",
                original_job=JOB,original_request_digest=DIGEST,original_protocol_sha256=PROTOCOL_SHA,
                original_launcher_sha256=LAUNCHER_SHA,original_outer_sha256=OUTER_SHA,
                directory_created_exclusively_by_fence=True,original_request_replayed=False,
                original_launcher_must_fail_at_pre_scientific_mkdir=True,
                source_invariant="bound original launcher and child have no operation removing/moving this claim directory; no unrelated actor may remove or replace it",
                historical_operator_execution_outcome="unknown",
                scientific_gate_closed_under_stated_directory_invariant=True,
                target_metadata=metadata(TARGET),
                utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
            fence_identity=write(TARGET/"SCIENCE_GATE_FENCE.json",fence)
            fd=os.open(TARGET,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(fd)
            finally:os.close(fd)
            fd=os.open(PARENT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(fd)
            finally:os.close(fd)
    except Exception as error:failure=dict(type=type(error).__name__,message=str(error))
    after=observe()
    parent_after=metadata(PARENT)
    same_parent=all(parent_after.get(k)==parent_before.get(k) for k in ("device","inode","type"))
    if not same_parent:failure=dict(type="ParentIdentityChanged",message="parent path binding changed")
    report=dict(schema="four-arm-v3-scientific-gate-fence-result-v1",
        original_job=JOB,original_request_digest=DIGEST,original_publication_commit=COMMIT,
        source_protocol_sha256=PROTOCOL_SHA,target=str(TARGET),before=before,after=after,
        parent_identity_stable=same_parent,exclusive_mkdir_succeeded=created,
        existing_path_never_overwritten=True,removed_or_renamed_paths=0,signals_sent=0,
        fence_receipt_identity=fence_identity,failure=failure,
        status="scientific_gate_fenced" if created and failure is None else "existing_path_observed_no_fence_created" if not created and failure is None else "fence_operation_incomplete",
        historical_operator_execution_outcome="unknown",original_request_replayed=False,
        scientific_calls=0,new_scientific_attempt_started=False,
        guarantee_scope="exclusive gate theorem under bound program/no-removal and stable-parent invariants; not a claim of global process quiescence")
    identity=write(CONTEXT/"RESULT.json",report)
    print(json.dumps(dict(status=report["status"],exclusive_mkdir_succeeded=created,
        result=str(CONTEXT/"RESULT.json"),result_identity=identity,fence_receipt_identity=fence_identity,
        historical_operator_execution_outcome="unknown",scientific_calls=0),sort_keys=True),flush=True)
    if report["status"]!="scientific_gate_fenced":raise SystemExit(1)
if __name__=="__main__":main()
