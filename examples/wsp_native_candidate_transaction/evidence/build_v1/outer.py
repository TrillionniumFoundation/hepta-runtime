"""Single local build supervisor: one shared build, no native/model execution."""
import datetime,hashlib,json,os,pathlib,resource,signal,subprocess,sys,time
PREP=pathlib.Path("/tmp/hepta_wsp_txn_build_preparation_5177_v1")
REQUEST_SHA="7c071e82fe68f663dee65313a09dd2d68a0a3fc49e9ddc56625ec379801d8b1f"
ROOT=pathlib.Path("/tmp/hepta_wsp_txn_build_transport_5177_v1")
EXPECTED_COMMIT="4eb5d1242f49745f5bceb2134e2db5f189952478"

def sha(raw):return hashlib.sha256(raw).hexdigest()
def write(path,value):
    with path.open("x",encoding="utf-8") as f:
        json.dump(value,f,sort_keys=True,indent=2,allow_nan=False)
        f.write("\n");f.flush();os.fsync(f.fileno())
def child_limits():
    resource.setrlimit(resource.RLIMIT_AS,(1073741824,1073741824))
    resource.setrlimit(resource.RLIMIT_CPU,(120,120))

def main():
    started=time.monotonic()
    state={"child":None,"launch_attempted":False,"receipt_written":False}
    def hard_deadline(_signal,_frame):
        child=state["child"]
        if child is not None and child.poll() is None:
            os.killpg(child.pid,signal.SIGKILL);child.wait()
        raise TimeoutError("fixed 180-second outer hard deadline")
    signal.signal(signal.SIGALRM,hard_deadline)
    signal.setitimer(signal.ITIMER_REAL,180)
    ROOT.mkdir(mode=0o700,parents=False,exist_ok=False)
    try:
        raw=(PREP/"REQUEST.json").read_bytes()
        if sha(raw)!=REQUEST_SHA:raise ValueError("frozen request changed")
        request=json.loads(raw)
        if request["compiler_commit"]!=EXPECTED_COMMIT:raise ValueError("compiler pin")
        source=pathlib.Path(request["source_path"])
        compiler=pathlib.Path(request["compiler_path"])
        output=pathlib.Path(request["output_path"])
        python=pathlib.Path(request["python_path"])
        write(ROOT/"REQUEST.json",request)
        write(ROOT/"OUTER_IDENTITY.json",{
            "source_sha256":sha(pathlib.Path(__file__).read_bytes()),
            "source_path":str(pathlib.Path(__file__).resolve()),
            "request_source_sha256":REQUEST_SHA,
            "publication_commit":request["publication_commit"],
            "native_model_solver_calls":0,"no_retry":True})
        if output.exists():raise FileExistsError("fresh build output required")
        if sha(python.resolve().read_bytes())!=request["python_sha256"]:raise ValueError("Python identity")
        protocol_raw=(source/"SOURCE_PROTOCOL.json").read_bytes()
        if sha(protocol_raw)!=request["source_protocol_sha256"]:raise ValueError("protocol identity")
        protocol=json.loads(protocol_raw)
        for name,digest in protocol["source_sha256"].items():
            if sha((source/name).read_bytes())!=digest:raise ValueError("source identity "+name)
        for name,digest in protocol["support_sha256"].items():
            if sha((source.parent/name).read_bytes())!=digest:raise ValueError("support identity "+name)
        head=subprocess.check_output(["git","rev-parse","HEAD"],cwd=compiler,text=True,timeout=10).strip()
        dirty=subprocess.check_output(["git","status","--porcelain","--untracked-files=all","--",
            "hepta","tools","docs","pyproject.toml"],cwd=compiler,timeout=10)
        if head!=EXPECTED_COMMIT or dirty:raise ValueError("compiler source identity/cleanliness")
        os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
        env=dict(os.environ)
        for key in ("PYTHONPATH","PYTHONHOME","PYTHONSTARTUP"):env.pop(key,None)
        env.update(PYTHONDONTWRITEBYTECODE="1",PYTHONNOUSERSITE="1",
                   OMP_NUM_THREADS="1",OPENBLAS_NUM_THREADS="1",MKL_NUM_THREADS="1")
        write(ROOT/"BUILD_CHILD_INTENT.json",{
            "maximum_build_launch_attempts_after_intent":1,
            "maximum_shared_build_API_calls_after_intent":1,
            "separate_object_build_API_calls":0,"shared_internal_object_link":True,
            "native_calls":0,"argv":request["argv"],
            "CPU_affinity":sorted(os.sched_getaffinity(0))})
        with (ROOT/"build.stdout.log").open("xb") as stdout,(ROOT/"build.stderr.log").open("xb") as stderr:
            state["launch_attempted"]=True
            child=subprocess.Popen(request["argv"],cwd=source,env=env,stdout=stdout,stderr=stderr,
                start_new_session=True,preexec_fn=child_limits)
            state["child"]=child
            write(ROOT/"CHILD_STARTED.json",{"pid":child.pid,"build_children_started":1,
                "UTC":datetime.datetime.now(datetime.timezone.utc).isoformat()})
            print(json.dumps({"stage":"BUILD_CHILD_STARTED","pid":child.pid,
                "publication_commit":request["publication_commit"]}),flush=True)
            timed_out=False
            try:rc=child.wait(timeout=max(.001,180-(time.monotonic()-started)))
            except subprocess.TimeoutExpired:
                timed_out=True;os.killpg(child.pid,signal.SIGKILL);rc=child.wait()
        files={}
        if output.exists():
            for path in sorted(output.iterdir()):
                if path.is_file():
                    content=path.read_bytes()
                    files[path.name]={"bytes":len(content),"sha256":sha(content)}
        receipt={
            "schema":"wsp-native-transaction-local-build-receipt-v1",
            "publication_commit":request["publication_commit"],
            "request_source_sha256":REQUEST_SHA,
            "source_protocol_sha256":request["source_protocol_sha256"],
            "compiler_commit":head,"compiler_path":str(compiler),
            "child_pid":child.pid,"child_return_code":rc,"child_reaped":True,
            "timed_out":timed_out,"build_launch_attempts":1,"build_children_started":1,
            "native_model_solver_training_calls":0,"qualification_started":False,
            "output_path":str(output),"files":files,
            "stdout_sha256":sha((ROOT/"build.stdout.log").read_bytes()),
            "stderr_sha256":sha((ROOT/"build.stderr.log").read_bytes()),
            "wall_seconds":time.monotonic()-started,"no_retry":True}
        write(ROOT/"RECEIPT.json",receipt);state["receipt_written"]=True
        print(json.dumps({"stage":"BUILD_PROCESS_COMPLETE","returncode":rc,
            "receipt_sha256":sha((ROOT/"RECEIPT.json").read_bytes()),"files":files}),flush=True)
        if rc!=0 or timed_out:raise SystemExit(rc if 0<rc<256 else 1)
    except BaseException as error:
        child=state["child"]
        if child is not None and child.poll() is None:
            os.killpg(child.pid,signal.SIGKILL);child.wait()
        if not state["receipt_written"]:
            write(ROOT/"TRANSPORT_FAILURE.json",{
                "error_type":type(error).__name__,"error":str(error),
                "build_launch_attempted":state["launch_attempted"],
                "build_child_observed":child is not None,
                "shared_build_API_upper_bound":1 if state["launch_attempted"] else 0,
                "native_model_solver_calls":0,"no_retry":True,
                "wall_seconds":time.monotonic()-started})
        raise
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
if __name__=="__main__":main()
