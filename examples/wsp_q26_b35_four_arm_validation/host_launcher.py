"""One fixed four-arm measurement; no repeated launch or numerical search."""
from pathlib import Path
import argparse,datetime,hashlib,json,os,re,signal,subprocess,sys,time,zipfile

KEY="wsp-q26-b35-four-arm-archive-fix-20261214-5177-v1"
PARENT=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery")
ATTEMPT=PARENT/"q26_b35_four_arm_science_attempt_v2"
ENV=Path("/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1")
RESEARCH=ENV/"research"
PATHS={
    "baseline":RESEARCH/"fit53_historical/value_edit/inputs/fit_53_A.json.gz",
    "q26-checkpoint":Path("/home/qian-qi/wsp27_warmstart_20261214_5177_v1/CANDIDATE.json.gz"),
    "snapshot":Path("/home/qian-qi/wsp30_platform_identity_20261214_5177_v1/run_v1/wsp30_platform_identity_evidence.zip"),
    "q26-forward-archive":PARENT/"wsp32_c543b3ae_science_attempt_v1/wsp32_snapshot_margin_evidence_private.zip",
    "b35-archive":PARENT/"wsp35_current_snapshot_science_attempt_v1/wsp35_capacity_evidence_private.zip",
}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def read(path):
    if not path.is_absolute() or path.is_symlink() or not path.is_file():raise ValueError("absolute regular input")
    return path.read_bytes()
def write(path,value):
    with path.open("x") as f:json.dump(value,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--protocol",type=Path,required=True)
    ap.add_argument("--protocol-sha256",required=True)
    ap.add_argument("--publication-commit",required=True)
    ap.add_argument("--attempt-key",required=True)
    args=ap.parse_args()
    if args.attempt_key!=KEY or not re.fullmatch("[0-9a-f]{40}",args.publication_commit):
        raise ValueError("fixed key and externally verified publication commit required")
    here=Path(__file__).resolve().parent
    os.umask(0o077);ATTEMPT.mkdir(mode=0o700,parents=False,exist_ok=False)
    started=time.monotonic();utc=datetime.datetime.now(datetime.timezone.utc).isoformat()
    write(ATTEMPT/"ATTEMPT_CLAIM.json",dict(key=KEY,publication_commit=args.publication_commit,
        protocol_sha256=args.protocol_sha256,utc=utc,pid=os.getpid(),no_retry=True,
        existing_WSP27_directory_is_only_the_previously_bound_Q26_input=True,
        no_WSP27_job_inspection_or_replay=True))
    child=None;code=None;failure=None;timed_out=False;before={};after={};progress=None
    child_start_attempted=False
    try:
        raw=read(args.protocol)
        if sha(raw)!=args.protocol_sha256:raise ValueError("frozen protocol SHA")
        p=json.loads(raw)
        if p["schema"]!="wsp-four-arm-fixed-Q26-B35-v1" or p["stage"]!="frozen":
            raise ValueError("frozen four-arm scope")
        for name,expected in p["source_sha256"].items():
            if sha(read(here/name))!=expected:raise ValueError("source SHA")
        if sha(read(here/"QUALIFICATION.json"))!=p["qualification_sha256"]:raise ValueError("qualification SHA")
        if sha(read(Path(sys.executable)))!=p["python_executable_sha256"]:raise ValueError("original Python image")
        for key,value in (("candidate_predict_calls_started",2008),("candidate_predict_calls_completed",2008),
                ("hidden_audit_calls_started",2008),("hidden_audit_calls_completed",2008),
                ("new_checkpoint_writes_completed",2),("LP_calls",0),("native_calls",0),
                ("baseline_or_Q26_forward_calls",0),("scale_searches",0)):
            if p["scientific_budget"][key]!=value:raise ValueError("fixed resource budget")
        wanted={
            "baseline":p["baseline_gzip_sha256"],"q26-checkpoint":p["Q26"]["gzip_sha256"],
            "snapshot":p["snapshot"]["archive_sha256"],"q26-forward-archive":p["Q26_forward_archive"]["sha256"],
            "b35-archive":p["B35_archive"]["sha256"],
        }
        for name,path in PATHS.items():
            before[name]=sha(read(path))
            if before[name]!=wanted[name]:raise ValueError("immutable input: "+name)
        os.sched_setaffinity(0,{0})
        env=os.environ.copy();env.pop("PYTHONHOME",None)
        env["PYTHONPATH"]=str(ENV/"deps");env["PYTHONDONTWRITEBYTECODE"]="1"
        for name in ("OMP_NUM_THREADS","OPENBLAS_NUM_THREADS","MKL_NUM_THREADS"):env[name]="1"
        command=[sys.executable,"-B",str(here/"run_four_arm.py"),
            "--protocol",str(args.protocol),"--protocol-sha256",args.protocol_sha256,
            "--research-root",str(RESEARCH),"--output",str(ATTEMPT/"evidence"),
            "--private-output",str(ATTEMPT/"private")]
        for name,path in PATHS.items():command.extend(["--"+name,str(path)])
        with (ATTEMPT/"science.stdout.log").open("xb") as out,(ATTEMPT/"science.stderr.log").open("xb") as err:
            child_start_attempted=True
            child=subprocess.Popen(command,cwd=str(here),env=env,stdout=out,stderr=err,start_new_session=True)
            try:code=child.wait(timeout=180)
            except subprocess.TimeoutExpired:
                timed_out=True;os.killpg(child.pid,signal.SIGKILL);code=child.wait(timeout=15)
        for name,path in PATHS.items():after[name]=sha(read(path))
        if after!=before:raise ValueError("scientific inputs changed")
        if timed_out or code!=0:raise RuntimeError("measurement child failed or timed out")
        result=json.loads((ATTEMPT/"evidence/RESULTS.json").read_text())
        complete=json.loads((ATTEMPT/"evidence/COMPLETE.json").read_text())
        progress=result["progress"]
        if (result["status"]!="measurement_complete" or not result["structural_execution_gates_pass"]
                or result["protocol_sha256"]!=args.protocol_sha256
                or complete["results_sha256"]!=sha((ATTEMPT/"evidence/RESULTS.json").read_bytes())
                or any(progress[k]!=v for k,v in p["scientific_budget"].items())):
            raise ValueError("measurement completion counters or identity")
    except Exception as error:
        failure=dict(exception=type(error).__name__,message=str(error))
    finally:
        if child is not None and child.poll() is None:
            try:os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=15)
            except (ProcessLookupError,subprocess.TimeoutExpired):pass
        if progress is None:
            f=ATTEMPT/"evidence/FAILURE.json"
            if f.is_file():
                try:progress=json.loads(f.read_text()).get("progress")
                except (ValueError,OSError):pass
            if progress is None:
                counters=ATTEMPT/"evidence/MEASUREMENT_COUNTERS.json"
                if counters.is_file():
                    try:progress=json.loads(counters.read_text()).get("progress")
                    except (ValueError,OSError):pass
        receipt=dict(schema="four-arm-single-attempt-transport-v1",attempt_key=KEY,
            publication_commit=args.publication_commit,protocol_sha256=args.protocol_sha256,
            started_utc=utc,finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            child_pid=None if child is None else child.pid,child_returncode=code,
            scientific_child_start_attempted=child_start_attempted,scientific_child_started=child is not None,
            new_forward_calls_completed_confirmed=None if progress is None else progress.get("candidate_predict_calls_completed"),
            new_forward_calls_possible_upper_bound=(2008 if child_start_attempted else 0) if progress is None else progress["candidate_predict_calls_started"],
            child_wall_limit_seconds=180,operator_wall_limit_seconds=240,timed_out=timed_out,
            input_sha256_before=before,input_sha256_after=after,progress=progress,
            failure=failure,completed_measurement=failure is None,
            measurement_completion_is_not_a_gain_or_adoption_claim=True,
            wall_seconds=time.monotonic()-started,no_retry=True,
            publication_identity_requires_external_root_verification=True)
        write(ATTEMPT/"HOST_TRANSPORT_RECEIPT.json",receipt)
        archive=ATTEMPT/"four_arm_evidence_private.zip"
        names=[]
        with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            for f in sorted(ATTEMPT.rglob("*")):
                if f==archive or not f.is_file():continue
                if f.is_symlink() or f.stat().st_size>16000000:raise ValueError("evidence file domain")
                name=str(f.relative_to(ATTEMPT));names.append(name);z.write(f,name)
        payload=archive.read_bytes()
        print(json.dumps(dict(status="completed_measurement" if failure is None else "failed",
            private_archive=str(archive),bytes=len(payload),sha256=sha(payload),members=len(names),
            child_returncode=code,no_retry=True,production_adoption=False),sort_keys=True),flush=True)
    if failure is not None:raise SystemExit(1)

if __name__=="__main__":main()
