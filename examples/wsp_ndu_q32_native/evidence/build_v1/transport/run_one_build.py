"""One local supervised Q32 build. Never invokes qualification or the native kernel."""
import datetime,hashlib,json,os,pathlib,signal,subprocess,sys,time,traceback
ROOT=pathlib.Path("/tmp/hepta_wsp_q32_build_transport_5177_v1")
SOURCE=pathlib.Path("/workspace/scratch/51771058d29e/runtime-wsp-native/examples/wsp_ndu_q32_native")
COMPILER=pathlib.Path("/tmp/hepta_wsp_q32_compiler_4eb_5177")
OUTPUT=pathlib.Path("/tmp/hepta_wsp_q32_build_5177_v1")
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
    argv=[str(PYTHON),"-I","-B",str(SOURCE/"build.py"),str(COMPILER),"--out",str(OUTPUT),
        "--source-protocol",str(SOURCE/"SOURCE_PROTOCOL.json"),"--protocol-sha256",PROTO_SHA]
    request=dict(schema="q32-local-single-build-request-v1",publication_commit=PUB,
        source_protocol_sha256=PROTO_SHA,compiler_commit="4eb5d1242f49745f5bceb2134e2db5f189952478",
        source_path=str(SOURCE),compiler_path=str(COMPILER),output_path=str(OUTPUT),
        argv=argv,python_sha256="23bc148d2b48964b621c5561ff2b81c1d9c7b717967a7491efbf12f4304882b5",
        limits=dict(build_child_processes=1,shared_emissions=1,object_emissions=0,
            native_calls=0,CPU_affinity_count=1,address_space_bytes=1073741824,
            child_CPU_seconds=120,operator_wall_seconds=180),
        source_support_paths=str(SOURCE.parent),kernel_qualification_forbidden=True,no_retry=True)
    write(ROOT/"REQUEST.json",request)
    try:
        if OUTPUT.exists():raise FileExistsError("build output must not already exist")
        if sha(PYTHON.resolve().read_bytes())!=request["python_sha256"]:raise ValueError("Python identity")
        raw=(SOURCE/"SOURCE_PROTOCOL.json").read_bytes()
        if sha(raw)!=PROTO_SHA:raise ValueError("protocol identity")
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
        write(ROOT/"BUILD_CHILD_INTENT.json",dict(maximum_child_processes_after_intent=1,
            maximum_shared_emissions_after_intent=1,native_calls=0,argv=argv))
        remaining=180-(time.monotonic()-started)
        if remaining<=0:raise TimeoutError("preflight exhausted operator deadline")
        with (ROOT/"build.stdout.log").open("xb") as out,(ROOT/"build.stderr.log").open("xb") as err:
            child=subprocess.Popen(argv,cwd=SOURCE,env=env,stdout=out,stderr=err,start_new_session=True)
            write(ROOT/"CHILD_STARTED.json",dict(pid=child.pid,CPU_affinity=sorted(os.sched_getaffinity(0)),
                started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat()))
            print(json.dumps(dict(stage="BUILD_CHILD_STARTED",pid=child.pid,publication_commit=PUB)),flush=True)
            timeout=False
            try:rc=child.wait(timeout=max(.001,180-(time.monotonic()-started)))
            except subprocess.TimeoutExpired:
                timeout=True;os.killpg(child.pid,signal.SIGKILL);rc=child.wait()
        files={}
        if OUTPUT.exists():
            for f in sorted(OUTPUT.iterdir()):
                if f.is_file():files[f.name]=dict(bytes=f.stat().st_size,sha256=sha(f.read_bytes()))
        receipt=dict(schema="q32-local-single-build-receipt-v1",publication_commit=PUB,
            source_protocol_sha256=PROTO_SHA,child_pid=child.pid,child_return_code=rc,
            timed_out=timeout,child_reaped=True,build_children_started=1,
            native_kernel_calls_by_transport=0,qualification_started=False,
            wall_seconds=time.monotonic()-started,source_path=str(SOURCE),compiler_path=str(COMPILER),
            output_path=str(OUTPUT),files=files,no_retry=True,
            stdout_sha256=sha((ROOT/"build.stdout.log").read_bytes()),
            stderr_sha256=sha((ROOT/"build.stderr.log").read_bytes()))
        write(ROOT/"RECEIPT.json",receipt)
        print(json.dumps(dict(stage="BUILD_PROCESS_COMPLETE",returncode=rc,timed_out=timeout,
            receipt_sha256=sha((ROOT/"RECEIPT.json").read_bytes()),files=files)),flush=True)
        if rc!=0 or timeout:raise SystemExit(rc if 0<rc<256 else 1)
    except BaseException as exc:
        if child is not None and child.poll() is None:
            os.killpg(child.pid,signal.SIGKILL);child.wait()
        if receipt is None:
            write(ROOT/"TRANSPORT_FAILURE.json",dict(error_type=type(exc).__name__,
                error=str(exc),child_started=child is not None,
                maximum_shared_emissions=1 if child is not None else 0,native_calls=0,no_retry=True))
        raise
if __name__=="__main__":main()
