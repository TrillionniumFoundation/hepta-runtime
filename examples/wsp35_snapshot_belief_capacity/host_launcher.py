"""Exclusive one-attempt transport for the sealed WSP35 capacity diagnosis."""
from pathlib import Path
import argparse, datetime, hashlib, json, os, re, signal, subprocess, sys, time, zipfile

def sha(b): return hashlib.sha256(b).hexdigest()
def read(p):
    if not p.is_absolute() or p.is_symlink() or not p.is_file(): raise ValueError("regular absolute input")
    return p.read_bytes()
def write(p,v):
    with p.open("x") as f: json.dump(v,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n")

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ("protocol","snapshot","baseline","attempt"):
        ap.add_argument("--"+n,type=Path,required=True)
    ap.add_argument("--protocol-sha256",required=True)
    ap.add_argument("--publication-commit",required=True)
    ap.add_argument("--attempt-key",required=True)
    args=ap.parse_args()
    here=Path(__file__).resolve().parent
    if not re.fullmatch("[0-9a-f]{40}",args.publication_commit): raise ValueError("publication commit syntax")
    if args.attempt_key!="wsp35-current-snapshot-one-lp-20261214-5177-v1":
        raise ValueError("exclusive frozen attempt key")
    for n in ("protocol","snapshot","baseline","attempt"): setattr(args,n,getattr(args,n).absolute())
    os.umask(0o077);args.attempt.mkdir(mode=0o700,parents=False,exist_ok=False)
    start_utc=datetime.datetime.now(datetime.timezone.utc).isoformat()
    write(args.attempt/"ATTEMPT_CLAIM.json",dict(key=args.attempt_key,
        publication_commit=args.publication_commit,protocol_sha256=args.protocol_sha256,
        started_utc=start_utc,pid=os.getpid(),
        no_retry=True,publication_identity_requires_external_root_verification=True))
    started=time.monotonic();child=None;code=None;failure=None;timed_out=False;source_preflight=False
    p=None;before={};after={}
    try:
        raw=read(args.protocol)
        if sha(raw)!=args.protocol_sha256: raise ValueError("frozen protocol SHA")
        p=json.loads(raw)
        if p["schema"]!="wsp35-frozen-snapshot-belief-capacity-v1": raise ValueError("protocol scope")
        for name,expected in p["source_sha256"].items():
            if sha(read(here/name))!=expected: raise ValueError("source SHA: "+name)
        if sha(read(here/"QUALIFICATION.json"))!=p["qualification_sha256"]: raise ValueError("qualification SHA")
        if sha(read(Path(sys.executable)))!=p["python_executable_sha256"]: raise ValueError("Python image SHA")
        if len(read(args.snapshot))!=p["snapshot"]["archive_bytes"]: raise ValueError("snapshot extent")
        for name,path,expected in (("snapshot",args.snapshot,p["snapshot"]["archive_sha256"]),
                ("baseline",args.baseline,p["baseline_gzip_sha256"])):
            before[name]=sha(read(path))
            if before[name]!=expected: raise ValueError("immutable input: "+name)
        source_preflight=True
        os.sched_setaffinity(0,{0})
        env=os.environ.copy();env.pop("PYTHONHOME",None)
        env["PYTHONPATH"]=p["deps_path"];env["PYTHONDONTWRITEBYTECODE"]="1"
        for key in ("OMP_NUM_THREADS","OPENBLAS_NUM_THREADS","MKL_NUM_THREADS"): env[key]="1"
        command=[sys.executable,"-B",str(here/"run_capacity.py"),"--protocol",str(args.protocol),
            "--protocol-sha256",args.protocol_sha256,"--snapshot",str(args.snapshot),
            "--baseline",str(args.baseline),"--output",str(args.attempt/"evidence"),
            "--private-output",str(args.attempt/"private")]
        with (args.attempt/"science.stdout.log").open("xb") as out,(args.attempt/"science.stderr.log").open("xb") as err:
            child=subprocess.Popen(command,cwd=str(here),env=env,stdout=out,stderr=err,start_new_session=True)
            try: code=child.wait(timeout=180.0)
            except subprocess.TimeoutExpired:
                timed_out=True;os.killpg(child.pid,signal.SIGKILL);code=child.wait(timeout=15)
        for name,path in (("snapshot",args.snapshot),("baseline",args.baseline)): after[name]=sha(read(path))
        if after!=before: raise ValueError("input bytes changed")
        if code!=0 or timed_out: raise RuntimeError("scientific child failed or timed out")
        result=json.loads((args.attempt/"evidence/RESULTS.json").read_text())
        complete=json.loads((args.attempt/"evidence/COMPLETE.json").read_text())
        if (result["status"]!="diagnosis_complete" or result["protocol_sha256"]!=args.protocol_sha256
                or complete["results_sha256"]!=sha((args.attempt/"evidence/RESULTS.json").read_bytes())
                or result["progress"]["solver_call_upper_bound"]>1
                or result["model_forward_calls"]!=0 or result["installed_B"]):
            raise ValueError("scientific completion counters or linkage")
    except Exception as error:
        failure=dict(exception=type(error).__name__,message=str(error))
    finally:
        if child is not None and child.poll() is None:
            try: os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=15)
            except (ProcessLookupError,subprocess.TimeoutExpired): pass
        receipt=dict(schema="wsp35-host-transport-v1",protocol_sha256=args.protocol_sha256,
            publication_commit=args.publication_commit,attempt_key=args.attempt_key,
            started_utc=start_utc,finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source_preflight=source_preflight,child_pid=None if child is None else child.pid,
            child_returncode=code,child_wall_limit_seconds=180,operator_wall_limit_seconds=240,
            timed_out=timed_out,input_sha256_before=before,input_sha256_after=after,
            failure=failure,diagnosis_completed=failure is None,
            wall_seconds=time.monotonic()-started,no_retry=True,
            publication_commit_external_verification_required=True)
        write(args.attempt/"HOST_TRANSPORT_RECEIPT.json",receipt)
        archive=args.attempt/"wsp35_capacity_evidence_private.zip"
        names=[]
        with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            for file in sorted(args.attempt.rglob("*")):
                if file==archive or not file.is_file(): continue
                if file.is_symlink() or file.stat().st_size>16000000: raise ValueError("evidence file domain")
                name=str(file.relative_to(args.attempt));names.append(name);z.write(file,name)
        raw=archive.read_bytes()
        print(json.dumps(dict(status="completed" if failure is None else "failed",
            private_archive=str(archive),bytes=len(raw),sha256=sha(raw),members=len(names),
            child_returncode=code,no_retry=True),sort_keys=True),flush=True)
    if failure is not None: raise SystemExit(1)

if __name__=="__main__": main()
