"""One bounded Colab child using the frozen preinstalled numerical environment."""
import argparse, ast, json, os, platform, signal, subprocess, sys, time, zipfile
from pathlib import Path
from io_support import document, need, prepare_public, read_json, sha, syncdir

def bounded_child(argv,root,env,wall,stem):
    started=time.monotonic()
    def limits():
        import resource
        os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
        resource.setrlimit(resource.RLIMIT_AS,(8589934592,8589934592))
        resource.setrlimit(resource.RLIMIT_CPU,(360,360))
    with (root/(stem+".stdout.log")).open("xb") as out,(root/(stem+".stderr.log")).open("xb") as err:
        proc=subprocess.Popen(argv,cwd=root,env=env,stdin=subprocess.DEVNULL,
            stdout=out,stderr=err,start_new_session=False,preexec_fn=limits)
        timeout=False
        try:
            document(root/(stem+"_STARTED.json"),{"pid":proc.pid,"argv":argv,"wall_seconds_limit":wall,
                     "automatic_retry":False,"provider_process_group_retained":True,
                     "descendant_processes_in_science":0})
            proc.wait(timeout=wall)
        except subprocess.TimeoutExpired:
            timeout=True;proc.kill();proc.wait(timeout=10)
        finally:
            if proc.poll() is None:proc.kill();proc.wait(timeout=10)
            out.flush();os.fsync(out.fileno());err.flush();os.fsync(err.fileno())
    receipt={"exit_code":proc.returncode,"timed_out":timeout,"wall_seconds":time.monotonic()-started,
             "stdout_bytes":(root/(stem+".stdout.log")).stat().st_size,
             "stderr_bytes":(root/(stem+".stderr.log")).stat().st_size}
    document(root/(stem+"_TRANSPORT.json"),receipt)
    return receipt

def pack(root,destination,protocol,verified_complete):
    files=[]
    for directory in (root/"source",root/"author",root/"science"):
        if directory.exists():
            for p in sorted(directory.rglob("*")):
                if p.is_file() and "__pycache__" not in p.parts and p.suffix!=".pyc":files.append(p)
    for p in sorted(root.iterdir()):
        if p.is_file() and p.name!="EVIDENCE_MANIFEST.json":files.append(p)
    files=sorted(set(files));members={};total=0
    batches={"diagnosis_meta.zip":[]}
    for i in range(3):batches["diagnosis_cases_"+str(i)+".zip"]=[]
    case_group={c["id"]:i//3 for i,c in enumerate(protocol["cases"])}
    for path in files:
        raw=path.read_bytes();total+=len(raw)
        need(total<=62914560 and len(raw)<=15728640,"bounded evidence extent")
        rel=str(path.relative_to(root));parts=path.relative_to(root).parts
        key=("diagnosis_cases_"+str(case_group[parts[2]])+".zip"
             if len(parts)>=4 and parts[:2]==("science","cases") else "diagnosis_meta.zip")
        batches[key].append(path)
        members[rel]={"bytes":len(raw),"sha256":sha(raw),"archive":key}
    document(root/"EVIDENCE_MANIFEST.json",{"files":members,"raw_images_and_dependencies_excluded":True,
             "complete_marker_present":(root/"science/COMPLETE.json").is_file(),
             "verified_complete_science":bool(verified_complete),
             "verification":"RESULTS status, COMPLETE results byte count and SHA256, and exact-count flag"})
    batches["diagnosis_meta.zip"].append(root/"EVIDENCE_MANIFEST.json")
    result={}
    for name,items in batches.items():
        need(sum(p.stat().st_size for p in items)<=15728640,"15-MiB payload per artifact")
        target=destination/name
        with zipfile.ZipFile(target,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
            for path in items:archive.write(path,str(path.relative_to(root)))
        with target.open("rb") as f:os.fsync(f.fileno())
        syncdir(destination)
        need(target.stat().st_size<=16777216,"16-MiB artifact cap")
        result[name]={"bytes":target.stat().st_size,"sha256":sha(target.read_bytes()),"members":len(items)}
    return result

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--root",type=Path,required=True)
    ap.add_argument("--protocol-sha256",required=True)
    ap.add_argument("--artifact-directory",type=Path,required=True)
    a=ap.parse_args();root=a.root
    protocol_raw=(root/"source/PROTOCOL.json").read_bytes()
    need(sha(protocol_raw)==a.protocol_sha256,"sealed protocol input")
    protocol=json.loads(protocol_raw);seal=read_json(root/"source/SOURCE_SEAL.json")
    for name,identity in seal["files"].items():
        need(Path(name).name==name,"flat source seal")
        raw=(root/"source"/name).read_bytes()
        need(len(raw)==identity["bytes"] and sha(raw)==identity["sha256"],"original source sealed")
        if name.endswith(".py"):ast.parse(raw,filename=name)
    need(protocol["status"]=="FROZEN_FOR_ONE_NUMERICAL_REPLAY","frozen setup protocol")
    need(list(sys.version_info[:2])==protocol["numerical_environment"]["python"],"qualified cloud Python")
    need(platform.python_version()==protocol["numerical_environment"]["python_full_version"],"qualified Python patch version")
    os.umask(0o077)
    started=time.monotonic();stage="public_input_setup";failure=None;science=None;verified=False
    env={k:v for k,v in os.environ.items() if k not in ("PYTHONPATH","PYTHONHOME")}
    env.update(PYTHONNOUSERSITE="1",PYTHONDONTWRITEBYTECODE="1",OMP_NUM_THREADS="1",
        OPENBLAS_NUM_THREADS="1",MKL_NUM_THREADS="1",PYTHONHASHSEED="0")
    def setup_alarm(signum,frame):raise TimeoutError("frozen setup wall budget exhausted")
    previous=signal.signal(signal.SIGALRM,setup_alarm)
    document(root/"SETUP_STARTED.json",{"python":sys.version,"executable":sys.executable,
        "platform":platform.platform(),"setup_seconds":180,"science_seconds":360,
        "cloud_profile_seconds":600,"retry_permitted":False,"package_installations":0,
        "environment_scope":"strict versions from independent metadata preflight; preinstalled packages",
        "input_scope":"only pinned public paper data and public checkpoints"})
    try:
        signal.setitimer(signal.ITIMER_REAL,180)
        prepare_public(protocol,root)
        signal.setitimer(signal.ITIMER_REAL,0)
        document(root/"SETUP_COMPLETE.json",{"wall_seconds":time.monotonic()-started,
            "package_installations":0,"global_environment_mutated":False,
            "public_input_hashes_verified":True,"uncompressed_IDX_written_to_disk":False})
        stage="science";env["PYTHONPATH"]=str(root/"source")
        science=bounded_child([sys.executable,"-B",str(root/"source/replay.py"),
            "--root",str(root),"--output",str(root/"science"),"--protocol",str(root/"source/PROTOCOL.json"),
            "--protocol-sha256",a.protocol_sha256],root,env,360,"science")
        need(science["exit_code"]==0 and not science["timed_out"],"one science child complete")
        result=read_json(root/"science/RESULTS.json");complete=read_json(root/"science/COMPLETE.json")
        raw=(root/"science/RESULTS.json").read_bytes()
        need(result["status"]=="COMPLETE" and complete["status"]=="COMPLETE"
             and complete["counts_exact"] is True
             and complete["results"]=={"bytes":len(raw),"sha256":sha(raw)},"complete numerical result identity")
        verified=True
    except BaseException as error:
        failure={"stage":stage,"type":type(error).__name__,"message":str(error)[:4096],
                 "science_transport":science,"retry_permitted":False,
                 "missing_detailed_counts_do_not_mean_zero_scientific_work":True}
        document(root/"BOOTSTRAP_FAILURE.json",failure)
    finally:
        signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,previous)
    document(root/"BOOTSTRAP_RECEIPT.json",{"complete":verified,
        "wall_seconds":time.monotonic()-started,"failure":failure,"science_transport":science,
        "protocol_sha256":a.protocol_sha256,"automatic_retry":False})
    artifacts=pack(root,a.artifact_directory,protocol,verified)
    print(json.dumps({"science_complete":verified,"artifacts":artifacts,
         "protocol_sha256":a.protocol_sha256},sort_keys=True),flush=True)
    return 0 if verified else 2

if __name__=="__main__":raise SystemExit(main())
