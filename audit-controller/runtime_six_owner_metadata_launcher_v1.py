"""Supervise only the reviewed Runtime metadata process-group scope, 180 seconds plus 3 cleanup."""
from __future__ import annotations
import hashlib,json,os,signal,stat,subprocess,sys,time,traceback
from pathlib import Path
START=time.monotonic();DEADLINE=START+180.0;CLEANUP_END=DEADLINE+3.0
class OuterDeadlineExpired(TimeoutError):pass
def stop_for_outer_deadline(signum,frame):
    raise OuterDeadlineExpired("external original 180-second owner requested cleanup")
signal.signal(signal.SIGTERM,stop_for_outer_deadline)
def require(ok,message):
    if not ok:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def wire(value):return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def regular(path,limit=16*1024*1024):
    path=Path(path);before=path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid==os.geteuid() and before.st_nlink==1
        and not before.st_mode&0o022 and before.st_size<=limit,"owned bounded ordinary metadata input required")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),"rb") as stream:
        opened=os.fstat(stream.fileno());raw=stream.read(limit+1);after=os.fstat(stream.fileno())
    final=path.lstat()
    state=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_uid,s.st_nlink)
    require(state(before)==state(opened)==state(after)==state(final) and len(raw)==before.st_size,
        "metadata input changed")
    return raw
def tool_identity(path):
    invocation=Path(path).absolute();resolved=invocation.resolve(strict=True)
    require(stat.S_ISREG(resolved.stat().st_mode),"ordinary external owner tool required")
    raw=resolved.read_bytes()
    return {"invocation":str(invocation),"resolved":str(resolved),"bytes":len(raw),"sha256":sha(raw)}
def create(path,data):
    with Path(path).open("xb") as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
def artifact(path):
    raw=regular(path)
    return {"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
def methods(task,manifest):
    result={}
    for name,row in manifest["methods"].items():
        raw=regular(task/"methods"/name)
        found={"bytes":len(raw),"sha256":sha(raw),"git_blob":blob(raw)}
        require(found==row,"original controller method changed: "+name)
        result[name]=found
    return result
def group_absent(pid):
    try:os.killpg(pid,0)
    except ProcessLookupError:return True
    except PermissionError:return False
    return False
def main():
    require(len(sys.argv)==3 and sys.flags.isolated==1 and sys.dont_write_bytecode
        and sys.flags.optimize==0,"frozen input and digest under original -I -B required")
    input_path=Path(sys.argv[1]);input_raw=regular(input_path)
    require(sha(input_raw)==sys.argv[2],"original hosted input differs")
    binding=json.loads(input_raw);task=input_path.parent.parent
    require(input_path==task/"frozen-inputs/metadata-input.json"
        and binding["schema"]=="hepta.audit.runtime-six-owner.github-metadata-input.v1"
        and binding["limits"]=={"total_seconds":180,"per_command_max":60,"cleanup_seconds":3}
        and binding["base_commit"]=="93269cf7e158d4dd51125c3cee5929af6e3d32d7"
        and binding["base_tree"]=="8f8f47c9442139993cadd224dd5cd00bb90cecc7"
        and binding["producer_commit"]=="04874475c36ef4548f99bbb9c6948d3bc3e7c0a5",
        "exact independent hosted Runtime input required")
    environment=binding["execution_environment"]
    require(os.environ.get("GITHUB_ACTIONS")=="true"
        and os.environ.get("GITHUB_REPOSITORY")=="TrillionniumFoundation/hepta-runtime"
        and environment["controller_commit"]==os.environ.get("GITHUB_SHA")
        and environment["run_id"]==os.environ.get("GITHUB_RUN_ID")
        and environment["run_attempt"]==os.environ.get("GITHUB_RUN_ATTEMPT"),
        "original GitHub owner identity differs")
    require(tool_identity("/usr/bin/timeout")==binding["owner_timeout"],"actual external owner tool differs")
    manifest_raw=regular(task/"frozen-inputs/controller-method-manifest.json")
    manifest=json.loads(manifest_raw);before=methods(task,manifest)
    workload=task/"methods/runtime_six_owner_metadata_v1.py"
    payload=task/"frozen-inputs/authoring-payload.json"
    require(sha(regular(payload))==binding["payload"]["sha256"],"source authoring payload changed")
    output=task/"evidence/metadata-owner";output.mkdir(mode=0o700)
    stdout_path=output/"workload.stdout";stderr_path=output/"workload.stderr"
    argv=[sys.executable,"-I","-B",str(workload),"--self-sha256",before[workload.name]["sha256"],
        "--payload",str(payload),"--payload-sha256",binding["payload"]["sha256"],
        "--binding",str(input_path),"--binding-sha256",sys.argv[2],
        "--absolute-deadline",str(DEADLINE)]
    owner={"schema":"hepta.audit.runtime-metadata.process-group-owner.v1","status":"STARTED",
        "argv":argv,"cwd":str(task),"absolute_monotonic_deadline":DEADLINE,
        "total_seconds":180,"cleanup_seconds":3,"per_command_max":60,
        "input_sha256":sys.argv[2],"method_before":before,
        "execution_environment":environment,"external_timeout":binding["owner_timeout"],
        "external_timeout_argv":["/usr/bin/timeout","--signal=TERM","--kill-after=3s","180s"],
        "timed_out":False,"returncode":None,
        "exit_observed_before_deadline":False,"leader_reaped":False,"workload_group_absent":False,
        "detached_descendant_containment":False,"echild_all_descendants_claimed":False,
        "scope":"Original Runtime per-command process groups and outer metadata process group only"}
    create(output/"request.json",wire(owner))
    proc=None;failure=None
    with stdout_path.open("xb") as stdout,stderr_path.open("xb") as stderr:
        try:
            require(time.monotonic()<DEADLINE,"metadata budget exhausted before process start")
            proc=subprocess.Popen(argv,cwd=task,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                env=os.environ.copy(),start_new_session=True)
            owner["pid"]=proc.pid
            proc.wait(timeout=max(.001,DEADLINE-time.monotonic()))
            owner["returncode"]=proc.returncode;owner["exit_observed_before_deadline"]=time.monotonic()<=DEADLINE
        except BaseException as error:
            failure=error;owner["error"]={"type":type(error).__name__,"message":str(error),
                "traceback":traceback.format_exc()}
            owner["timed_out"]=isinstance(error,(subprocess.TimeoutExpired,OuterDeadlineExpired))
        finally:
            if proc is not None and proc.poll() is None:
                cleanup_deadline=min(CLEANUP_END,time.monotonic()+3.0)
                try:
                    os.killpg(proc.pid,signal.SIGTERM);owner["sigterm_sent"]=True
                except ProcessLookupError:pass
                try:
                    proc.wait(timeout=max(.001,cleanup_deadline-time.monotonic()-.25))
                except subprocess.TimeoutExpired:pass
                if proc.poll() is None:
                    try:os.killpg(proc.pid,signal.SIGKILL);owner["sigkill_sent"]=True
                    except ProcessLookupError:pass
                    try:proc.wait(timeout=max(.001,cleanup_deadline-time.monotonic()))
                    except subprocess.TimeoutExpired:owner["cleanup_timeout"]=True
            if proc is not None:
                owner["returncode"]=proc.poll();owner["leader_reaped"]=proc.returncode is not None
                owner["workload_group_absent"]=group_absent(proc.pid)
            owner["seconds"]=time.monotonic()-START
    owner["stdout"]=artifact(stdout_path);owner["stderr"]=artifact(stderr_path)
    owner["cleanup_within_absolute_limit"]=time.monotonic()<=CLEANUP_END
    owner["status"]="COMPLETED" if failure is None and owner["returncode"]==0 and owner["exit_observed_before_deadline"] \
        and owner["leader_reaped"] and owner["workload_group_absent"] and owner["cleanup_within_absolute_limit"] else "FAILED"
    owner_path=output/"owned-result.json";create(owner_path,wire(owner))
    result={"schema":"hepta.audit.runtime-six-owner.github-metadata-launcher.v1","status":"FAIL",
        "input_sha256":sys.argv[2],"method_before":before,"owned":artifact(owner_path),
        "total_seconds":180,"cleanup_seconds":3,"qualification_executed":False,
        "detached_descendant_containment":False,"execution_environment":environment}
    try:
        result["method_after"]=methods(task,manifest)
        require(result["method_after"]==before and regular(input_path)==input_raw
            and regular(task/"frozen-inputs/controller-method-manifest.json")==manifest_raw
            and tool_identity("/usr/bin/timeout")==binding["owner_timeout"],
            "launcher methods/input changed")
        require(owner["status"]=="COMPLETED" and owner["stderr"]["bytes"]==0,"original metadata process did not complete cleanly")
        summary_path=Path(binding["metadata_task"])/"evidence/metadata-summary.json"
        summary_raw=regular(summary_path);summary=json.loads(summary_raw)
        original_stdout=json.loads(regular(stdout_path))
        require(original_stdout["status"]==summary["status"]=="PASS"
            and original_stdout["summary"]==artifact(summary_path)
            and summary["binding"]=={"path":str(input_path),"bytes":len(input_raw),"sha256":sha(input_raw)}
            and summary["execution_environment"]==environment
            and summary["qualification_executed"] is False and summary["cargo_compilation"] is False
            and summary["tests_executed"]==0 and summary["ssh_calls"]==0,
            "original workload stdout/summary/scope binding differs")
        require(summary["budgets"]["total_seconds"]==180 and summary["budgets"]["per_command_max"]==60
            and summary["budgets"]["cleanup_seconds"]==3
            and all(row["status"]=="COMPLETED" and row["returncode"]==row["expected_exit"]
                for row in summary["commands"]),"original command bounds or terminal evidence differ")
        require(original_stdout["candidate_tree"]==summary["candidate_tree"]
            and original_stdout["freeze"]==summary["freeze"],"original stdout/freeze binding differs")
        result.update(status="PASS",summary=artifact(summary_path),original_stdout=artifact(stdout_path),
            original_stderr=artifact(stderr_path),methods_unchanged=True)
    except BaseException as error:
        result["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
    result["seconds"]=time.monotonic()-START
    require(time.monotonic()<=CLEANUP_END,"outer owner/report exceeded original absolute cleanup bound")
    result_path=output/"launcher-summary.json";create(result_path,wire(result))
    print(json.dumps({"status":result["status"],"launcher":artifact(result_path),"owned":artifact(owner_path),
        "qualification_executed":False},sort_keys=True),flush=True)
    return 0 if result["status"]=="PASS" else 1
if __name__=="__main__":
    try:raise SystemExit(main())
    except Exception as error:
        print(json.dumps({"status":"FAIL","type":type(error).__name__,"message":str(error),
            "traceback":traceback.format_exc(),"qualification_executed":False},sort_keys=True),file=sys.stderr,flush=True)
        raise SystemExit(1)
