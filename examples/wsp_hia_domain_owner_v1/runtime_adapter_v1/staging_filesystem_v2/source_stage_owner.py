"""Create one new source-only Runtime WSP staging workspace; no compile/test.
Fixed source closure, existing public Git objects, no network/install/reference update.
"""
import ctypes,hashlib,importlib.util,json,os,pathlib,resource,signal,subprocess,sys,time
ROOT=pathlib.Path("/home/qq/wsp_runtime_staging_fs_20261215_5177_v2")
REPOSITORY=pathlib.Path("/home/qq/wsp_runtime_adapter_public_objects_20261215_5177_v1/repository.git")
INPUT_SHA="87ab28daea4f1a3c32d3776c5b5286b97c613ce4278283fdc8ef4d61672544bf"
FILES=[{"path":"INTEGRATION_AFTER_UNIT_STAGE.diff","bytes":70977,"sha256":"eaaeda581093ce0e029f01ce46be1452474dccd2538b7a4e5a9ba3ccb5b3431b"},{"path":"original/mod.rs","bytes":1474,"sha256":"4d3fdf78e87a413a086da81f85131b0e549ab01b419aa77ec7ffa6ae186e012d"},{"path":"original/native_receipt_adapter_tests.rs","bytes":3146,"sha256":"1e5bc7d22a33214f3ccfe6b87d39e445cd86bd131ffcd5970b19754dbfe141e6"},{"path":"original/native_receipt_adapter.rs","bytes":5680,"sha256":"70debe17e4631deaabc54ae7a9dd25d7a87ecff1940be4e76d2a638e087222e8"},{"path":"original/owner_contract_tests.rs","bytes":7154,"sha256":"165efdbb0f0ceccb7a4cea1a91dea126f539ad18e287ce0d049f2fa76bba1810"},{"path":"original/owner_contract.rs","bytes":8941,"sha256":"7e2863c0bef329721ad9bb4b217ecad070a5ec0c14b474305214f0590e0e68d4"},{"path":"original/runtime_entry.rs","bytes":3324,"sha256":"40ae4085c9b09f828bba75f5eaa63636dcbd125fdf9b941fafa0db9ff107958e"},{"path":"prepare_test_workspace.py","bytes":8317,"sha256":"86acfffb86c759e879fed15d43c904a4e99494811e011d41793b2342eafc0b38"},{"path":"REPORT.md","bytes":8807,"sha256":"25cbc52cd99fcb42cb1fa0bdc788c244b0b23d503649e8080046eb41619ac386"},{"path":"run_staging_fs_tests.py","bytes":16332,"sha256":"82e7f4df5cb0cf4e81ea309e04eb1e863e16f9c4425c057a7edff8217565a1da"},{"path":"SOURCE_AUTHORITY.json","bytes":8747,"sha256":"74efebc463e27dd4e93cf01d5b295a84478235b511d2024371f2281cd7ac183d"}]
def need(x,m):
    if not x:raise RuntimeError(m)
def unique(pairs):
    d={}
    for k,v in pairs:
        need(k not in d,"DUPLICATE_JSON_KEY");d[k]=v
    return d
def digest(b):return hashlib.sha256(b).hexdigest()
def save(p,b):
    with p.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    p.chmod(0o400)
    return {"path":str(p),"bytes":len(b),"sha256":digest(b)}
def jbytes(v):return json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()+b"\n"
def main():
    os.umask(0o077)
    raw=sys.stdin.buffer.read(512*1024+1)
    need(len(raw)<=512*1024 and digest(raw)==INPUT_SHA,"FROZEN_SOURCE_INPUT")
    data=json.loads(raw,object_pairs_hook=unique)
    need(set(data)=={"schema","files"} and data["schema"]=="hepta.wsp-staging-source-stage-input.v2","CLOSED_STAGE_INPUT")
    need(isinstance(data["files"],list) and len(data["files"])==len(FILES),"SOURCE_FILE_COUNT")
    supplied={}
    for row in data["files"]:
        need(set(row)=={"path","utf8"} and isinstance(row["path"],str) and isinstance(row["utf8"],str),"SOURCE_ROW")
        need(row["path"] not in supplied,"DUPLICATE_SOURCE_PATH");supplied[row["path"]]=row["utf8"].encode()
    need(set(supplied)=={x["path"] for x in FILES},"EXACT_SOURCE_PATHS")
    for pin in FILES:
        b=supplied[pin["path"]];need(len(b)==pin["bytes"] and digest(b)==pin["sha256"],"EXACT_SOURCE:"+pin["path"])
    need(ROOT.parent.is_dir() and ROOT.parent.resolve()==ROOT.parent and not ROOT.exists(),"CREATE_ONLY_TASK_ROOT")
    need(REPOSITORY.is_dir() and REPOSITORY.resolve()==REPOSITORY,"EXACT_EXISTING_PUBLIC_GIT_DIRECTORY")
    import shutil
    memory=next(int(x.split()[1])*1024 for x in pathlib.Path("/proc/meminfo").read_text().splitlines() if x.startswith("MemAvailable:"))
    disk=shutil.disk_usage(ROOT.parent).free
    need(memory>=2*1024**3 and disk>=1024**3 and 0 in os.sched_getaffinity(0),"SOURCE_ONLY_RESOURCE_ADMISSION")
    resource.setrlimit(resource.RLIMIT_CPU,(360,360));resource.setrlimit(resource.RLIMIT_AS,(1024**3,1024**3))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_NOFILE,(512,512))
    os.sched_setaffinity(0,{0});ROOT.mkdir(mode=0o700)
    source=ROOT/"source_v2";source.mkdir(mode=0o700);logs=ROOT/"logs";logs.mkdir(mode=0o700)
    for pin in FILES:
        p=source/pin["path"];p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);save(p,supplied[pin["path"]])
    original_input=save(ROOT/"SOURCE_INPUT.original.json",raw)
    owner_source=save(ROOT/"SOURCE_STAGE_OWNER.original.py",sys.orig_argv[2].encode())
    spec=importlib.util.spec_from_file_location("fixed_staging_gate",source/"run_staging_fs_tests.py")
    gate=importlib.util.module_from_spec(spec);spec.loader.exec_module(gate)
    lib=ctypes.CDLL(None,use_errno=True);need(lib.prctl(36,1,0,0,0)==0,"SUBREAPER_REQUIRED")
    env=dict(os.environ)
    env.update(PYTHONDONTWRITEBYTECODE="1",GIT_NO_LAZY_FETCH="1",GIT_NO_REPLACE_OBJECTS="1",
      GIT_TERMINAL_PROMPT="0",GIT_ALLOW_PROTOCOL="",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null")
    runs=[];adopted=[];all_reaped=True;active=None;failure=None;result={};started=time.monotonic()
    def interrupt(sig,frame):raise TimeoutError("SOURCE_STAGE_OWNER_SIGNAL:"+str(sig))
    for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGALRM):signal.signal(sig,interrupt)
    signal.alarm(360)
    def run(label,argv,wall):
        nonlocal active,all_reaped
        stdout=logs/(label+".stdout");stderr=logs/(label+".stderr");start=time.monotonic();error=None;rc=None
        with stdout.open("xb") as so,stderr.open("xb") as se:
            try:
                parent=os.getpid()
                active=subprocess.Popen(argv,env=env,cwd=source,stdin=subprocess.DEVNULL,stdout=so,stderr=se,
                    preexec_fn=lambda:gate.child_setup(parent,0,300,1024**3))
                while active.poll() is None:
                    need(time.monotonic()-start<=wall,"SOURCE_STEP_WALL:"+label)
                    need(stdout.stat().st_size<=1024**2 and stderr.stat().st_size<=1024**2,"SOURCE_STEP_LOG_CAP")
                    time.sleep(.1)
                rc=active.wait()
            except BaseException as exc:error={"type":type(exc).__name__,"message":str(exc)}
            finally:
                if active is not None:rc=gate.stop(active) if active.poll() is None else active.wait()
                so.flush();se.flush();os.fsync(so.fileno());os.fsync(se.fileno())
        ended,clean=gate.reap();adopted.extend(ended);all_reaped=all_reaped and clean and rc is not None
        row={"label":label,"argv":argv,"returncode":rc,"error":error,"wall_seconds":time.monotonic()-start,
          "stdout":gate.identity(stdout,1024**2),"stderr":gate.identity(stderr,1024**2),
          "direct_child_reaped":rc is not None,"descendants_reaped":clean}
        active=None;runs.append(row);save(ROOT/(label+".json"),jbytes(row))
        need(error is None and rc==0 and clean,"SOURCE_STEP_FAILED:"+label)
    try:
        admission=save(ROOT/"ADMISSION.json",jbytes({"memory_available_bytes":memory,"disk_available_bytes":disk,
          "cpu":0,"parent_rlimit_as_bytes":1024**3,"outer_memory_max_bytes":2*1024**3,"source_input":original_input,
          "owner_source":owner_source,"network":False,"compile":False,"model":False,"old_workspace_touched":False}))
        stage=ROOT/"stage_v1"
        run("PREPARE",[sys.executable,str(source/"prepare_test_workspace.py"),"--repository",str(REPOSITORY),"--out",str(stage)],220)
        base_pin=gate.identity(stage/"STAGE_RESULT.json",1024**2)
        base=json.loads((stage/"STAGE_RESULT.json").read_bytes(),object_pairs_hook=unique)
        need(base["status"]=="COMPLETE" and base["whole_git_child_reaped"] is True and
             base["source_authority_sha256"]==gate.AUTHORITY_SHA,"EXACT_ORIGINAL_PREPARER_COMPLETE")
        workspace=pathlib.Path(base["workspace"]);need(workspace==stage/"workspace","NEW_OWNED_WORKSPACE")
        prefix=["git","--no-optional-locks","-c","core.hooksPath=/dev/null","-C",str(workspace)]
        patch=str(source/"INTEGRATION_AFTER_UNIT_STAGE.diff")
        run("PATCH_CHECK",prefix+["apply","--check",patch],15)
        run("PATCH_APPLY",prefix+["apply",patch],15)
        inventory=gate.bound(pathlib.Path(base["original_inventory"]["path"]),base["original_inventory"],parse=True)
        expected={x["path"]:x for x in inventory["files"]}
        for x in base["overlays"]:expected[x["relative_path"]]=x
        for x in gate.FS_TARGET_PINS:expected[x["path"]]=x
        actual=set()
        for p in workspace.rglob("*"):
            need(not p.is_symlink(),"NO_SOURCE_SYMLINK")
            if p.is_file():actual.add(p.relative_to(workspace).as_posix())
            else:need(p.is_dir(),"NO_SOURCE_SPECIAL_FILE")
        need(actual==set(expected) and len(actual)==11025,"EXACT_COMPLETE_FILE_SET")
        total=0
        for path,pin in expected.items():total+=gate.bound(workspace/path,pin,64*1024**2)["bytes"]
        need(total==250077896,"EXACT_COMPLETE_SOURCE_BYTES")
        for pin in gate.FS_TARGET_PINS:(workspace/pin["path"]).chmod(0o400)
        result={"status":"COMPLETE","workspace":str(workspace),"base_stage_result":base_pin,
          "source_after":{"files":len(actual),"bytes_hashed":total,"exact_targets":gate.FS_TARGET_PINS},
          "source_directory":str(source),"source_input":original_input,"owner_source":owner_source,"admission":admission,
          "suggested_test_output":str(ROOT/"test_attempt_v1"),"test_runner":str(source/"run_staging_fs_tests.py")}
    except BaseException as exc:failure={"type":type(exc).__name__,"message":str(exc)}
    finally:
        signal.alarm(0)
        if active is not None:gate.stop(active)
        ended,clean=gate.reap();adopted.extend(ended);all_reaped=all_reaped and clean
        result.update(schema="hepta.wsp-staging-source-stage-actual.v2",
          status="COMPLETE" if failure is None and result.get("status")=="COMPLETE" and all_reaped else "FAILED",
          failure=failure,runs=runs,adopted_children=adopted,all_descendants_reaped=all_reaped,
          wall_seconds=time.monotonic()-started,refs_changed=0,Rust_compile=0,Rust_tests=0,native_calls=0,model_calls=0,
          automatic_retry=False,old_successful_workspace_or_target_mutated=False)
        pin=save(ROOT/"SOURCE_STAGE_RESULT.json",jbytes(result))
        print(json.dumps({"result":pin,"status":result["status"],"all_reaped":all_reaped},sort_keys=True))
    return 0 if result["status"]=="COMPLETE" else 1
if __name__=="__main__":sys.exit(main())
