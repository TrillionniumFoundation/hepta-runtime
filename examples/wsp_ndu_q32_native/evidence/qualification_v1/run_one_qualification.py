"""One local supervised Q32 qualification; one child, no build, model or solver."""
import datetime,hashlib,json,os,pathlib,signal,subprocess,sys,time,traceback
ROOT=pathlib.Path("/tmp/hepta_wsp_q32_qualification_transport_5177_v1")
SOURCE=pathlib.Path("/workspace/scratch/51771058d29e/runtime-wsp-native/examples/wsp_ndu_q32_native")
BUILD=pathlib.Path("/tmp/hepta_wsp_q32_build_5177_v1")
OUTPUT=pathlib.Path("/tmp/hepta_wsp_q32_qualification_5177_v1")
PYTHON=pathlib.Path("/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3")
PROTO_SHA="368de19ce9f913fde9bb67cab8ddf3ec98525a6e0de0e557487ae3972952df74"
PUB="4b994db4169e5fb447c7630dca049abe40797ae9"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def write(path,record):
    with path.open("x",encoding="utf-8") as f:
        json.dump(record,f,sort_keys=True,indent=2,allow_nan=False);f.write("\n");f.flush();os.fsync(f.fileno())
def main():
    ROOT.mkdir(mode=0o700,parents=False,exist_ok=False)
    started=time.monotonic();child=None;receipt=None
    argv=[str(PYTHON),"-I","-B",str(SOURCE/"qualify.py"),str(BUILD),"--out",str(OUTPUT),
        "--source-protocol",str(SOURCE/"SOURCE_PROTOCOL.json"),"--protocol-sha256",PROTO_SHA,
        "--build-binding",str(BUILD/"BUILD_BINDING.json"),"--binding-sha256","f33a96f41729006e1cf922a9a2d4dc7cd346647fdc99fb2b1b0e6c284c8f8e68"]
    request=dict(schema="q32-local-single-qualification-request-v1",publication_commit=PUB,
        source_protocol_sha256=PROTO_SHA,compiler_commit="4eb5d1242f49745f5bceb2134e2db5f189952478",
        source_path=str(SOURCE),build_path=str(BUILD),output_path=str(OUTPUT),
        argv=argv,python_sha256="23bc148d2b48964b621c5561ff2b81c1d9c7b717967a7491efbf12f4304882b5",
        limits=dict(qualification_child_processes=1,shared_emissions=0,object_emissions=0,
            maximum_native_call_intents=86,host_refusals=8,CPU_affinity_count=1,address_space_bytes=268435456,
            child_CPU_seconds=30,operator_wall_seconds=60),
        source_support_paths=str(SOURCE.parent),build_binding_sha256="f33a96f41729006e1cf922a9a2d4dc7cd346647fdc99fb2b1b0e6c284c8f8e68",no_retry=True)
    write(ROOT/"REQUEST.json",request)
    try:
        if OUTPUT.exists():raise FileExistsError("qualification output must not already exist")
        if sha(PYTHON.resolve().read_bytes())!=request["python_sha256"]:raise ValueError("Python identity")
        raw=(SOURCE/"SOURCE_PROTOCOL.json").read_bytes()
        if sha(raw)!=PROTO_SHA:raise ValueError("protocol identity")
        binding=(BUILD/"BUILD_BINDING.json").read_bytes()
        if sha(binding)!=request["build_binding_sha256"]:raise ValueError("build binding identity")
        protocol=json.loads(raw)
        for name,digest in protocol["source_sha256"].items():
            if sha((SOURCE/name).read_bytes())!=digest:raise ValueError("source identity "+name)
        for name,digest in protocol["support_sha256"].items():
            if sha((SOURCE.parent/name).read_bytes())!=digest:raise ValueError("support identity "+name)
        os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
        env=dict(os.environ)
        for key in ("PYTHONPATH","PYTHONHOME","PYTHONSTARTUP"):env.pop(key,None)
        env.update(PYTHONDONTWRITEBYTECODE="1",PYTHONNOUSERSITE="1",
            OMP_NUM_THREADS="1",OPENBLAS_NUM_THREADS="1",MKL_NUM_THREADS="1")
        write(ROOT/"QUALIFICATION_CHILD_INTENT.json",dict(maximum_child_processes_after_intent=1,
            maximum_native_call_intents_after_intent=86,compiler_calls=0,argv=argv))
        remaining=60-(time.monotonic()-started)
        if remaining<=0:raise TimeoutError("preflight exhausted operator deadline")
        with (ROOT/"qualification.stdout.log").open("xb") as out,(ROOT/"qualification.stderr.log").open("xb") as err:
            child=subprocess.Popen(argv,cwd=SOURCE,env=env,stdout=out,stderr=err,start_new_session=True)
            write(ROOT/"CHILD_STARTED.json",dict(pid=child.pid,CPU_affinity=sorted(os.sched_getaffinity(0)),
                started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat()))
            print(json.dumps(dict(stage="QUALIFICATION_CHILD_STARTED",pid=child.pid,publication_commit=PUB)),flush=True)
            timeout=False
            try:rc=child.wait(timeout=max(.001,60-(time.monotonic()-started)))
            except subprocess.TimeoutExpired:
                timeout=True;os.killpg(child.pid,signal.SIGKILL);rc=child.wait()
        files={}
        if OUTPUT.exists():
            for f in sorted(OUTPUT.iterdir()):
                if f.is_file():files[f.name]=dict(bytes=f.stat().st_size,sha256=sha(f.read_bytes()))
        receipt=dict(schema="q32-local-single-qualification-receipt-v1",publication_commit=PUB,
            source_protocol_sha256=PROTO_SHA,child_pid=child.pid,child_return_code=rc,
            timed_out=timeout,child_reaped=True,qualification_children_started=1,
            native_call_limit=86,compiler_calls=0,
            wall_seconds=time.monotonic()-started,source_path=str(SOURCE),build_path=str(BUILD),
            output_path=str(OUTPUT),files=files,no_retry=True,
            stdout_sha256=sha((ROOT/"qualification.stdout.log").read_bytes()),
            stderr_sha256=sha((ROOT/"qualification.stderr.log").read_bytes()))
        write(ROOT/"RECEIPT.json",receipt)
        print(json.dumps(dict(stage="QUALIFICATION_PROCESS_COMPLETE",returncode=rc,timed_out=timeout,
            receipt_sha256=sha((ROOT/"RECEIPT.json").read_bytes()),files=files)),flush=True)
        if rc!=0 or timeout:raise SystemExit(rc if 0<rc<256 else 1)
    except BaseException as exc:
        if child is not None and child.poll() is None:
            os.killpg(child.pid,signal.SIGKILL);child.wait()
        if receipt is None:
            write(ROOT/"TRANSPORT_FAILURE.json",dict(error_type=type(exc).__name__,
                error=str(exc),child_started=child is not None,
                maximum_native_call_intents=86 if child is not None else 0,compiler_calls=0,no_retry=True))
        raise
if __name__=="__main__":main()
