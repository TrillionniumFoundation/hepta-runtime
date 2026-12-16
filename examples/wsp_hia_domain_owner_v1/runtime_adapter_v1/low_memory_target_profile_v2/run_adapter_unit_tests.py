"""Execute only the 30 original pure adapter Rust tests in a real isolated crate.
Existing Rust 1.95.0 only; offline/locked; no model, H, install or MCP launch.
"""
import argparse,ctypes,hashlib,json,os,pathlib,re,resource,signal,subprocess,sys,time
AUTHORITY_SHA="74efebc463e27dd4e93cf01d5b295a84478235b511d2024371f2281cd7ac183d"
def need(x,msg):
    if not x:raise RuntimeError(msg)
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def identity(path,limit=1024**3):
    p=pathlib.Path(path);need(p.is_absolute() and p.resolve()==p and not p.is_symlink(),"REGULAR_CANONICAL_INPUT")
    h=hashlib.sha256();n=0
    with p.open("rb") as f:
        before=os.fstat(f.fileno())
        for b in iter(lambda:f.read(1024**2),b""):
            n+=len(b);need(n<=limit,"READ_BUDGET");h.update(b)
        after=os.fstat(f.fileno())
    need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
      (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"INPUT_CHANGED")
    return {"path":str(p),"bytes":n,"sha256":h.hexdigest()}
def bound(path,pin,limit=16*1024**2,parse=False):
    got=identity(path,limit)
    need(got["sha256"]==pin["sha256"] and ("bytes" not in pin or got["bytes"]==pin["bytes"]),"EXACT_INPUT:"+str(path))
    return json.loads(pathlib.Path(path).read_bytes()) if parse else got
def write(path,value):
    raw=canonical(value)+b"\n"
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    path.chmod(0o400);return {"path":str(path),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def child_setup(parent,cpu,seconds,space):
    os.setsid();os.sched_setaffinity(0,{cpu});lib=ctypes.CDLL(None,use_errno=True)
    if lib.prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent:os._exit(124)
    resource.setrlimit(resource.RLIMIT_CPU,(seconds,seconds))
    resource.setrlimit(resource.RLIMIT_AS,(space,space))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_FSIZE,(512*1024**2,512*1024**2))
def stop(p):
    if p.poll() is not None:return p.wait()
    for sig,delay in ((signal.SIGTERM,2),(signal.SIGKILL,8)):
        try:os.killpg(p.pid,sig)
        except ProcessLookupError:pass
        try:return p.wait(timeout=delay)
        except subprocess.TimeoutExpired:pass
    return None
def children():
    result=set()
    for p in pathlib.Path("/proc/self/task").glob("*/children"):
        try:result.update(int(x) for x in p.read_text().split())
        except FileNotFoundError:pass
    return result
def reap():
    ended=[];deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        while True:
            try:pid,status=os.waitpid(-1,os.WNOHANG)
            except ChildProcessError:return ended,True
            if not pid:break
            ended.append({"pid":pid,"status":status})
        live=children()
        if not live:return ended,True
        for pid in live:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
        time.sleep(.05)
    return ended,not children()
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--stage-result",required=True);ap.add_argument("--stage-sha256",required=True)
    ap.add_argument("--toolchain-probe",required=True);ap.add_argument("--toolchain-probe-sha256",required=True)
    ap.add_argument("--toolchain-index",required=True,type=int);ap.add_argument("--out",required=True)
    ap.add_argument("--cpu",type=int,default=0);a=ap.parse_args();os.umask(0o022)
    here=pathlib.Path(__file__).resolve().parent
    auth=bound(here/"SOURCE_AUTHORITY.json",{"sha256":AUTHORITY_SHA},parse=True)
    stage=bound(pathlib.Path(a.stage_result),{"sha256":a.stage_sha256},parse=True)
    probe=bound(pathlib.Path(a.toolchain_probe),{"sha256":a.toolchain_probe_sha256},parse=True)
    need(stage["status"]=="COMPLETE" and stage["source_authority_sha256"]==AUTHORITY_SHA and
      stage["commit"]==auth["commit"] and stage["tree"]==auth["tree"],"ACTUAL_EXACT_STAGE")
    need(probe["schema"]=="hepta.wsp-adapter-existing-toolchain-probe.v1","ACTUAL_TOOLCHAIN_PROBE")
    need(0<=a.toolchain_index<len(probe["actual_toolchains"]),"EXISTING_TOOLCHAIN_INDEX")
    tool=probe["actual_toolchains"][a.toolchain_index]
    need(tool["matches_required_1_95_0"] is True,"RUST_1_95_0_REQUIRED_NO_AUTO_INSTALL")
    for name in ("rustc","cargo"):bound(pathlib.Path(tool[name]["path"]),tool[name],512*1024**2)
    workspace=pathlib.Path(stage["workspace"]);out=pathlib.Path(a.out)
    need(workspace.is_dir() and workspace.resolve()==workspace and out.is_absolute() and
      out.parent.resolve()==out.parent and out.parent.is_dir() and not out.exists() and
      not out.is_relative_to(workspace),"CREATE_ONLY_ISOLATED_TEST_OUTPUT")
    need(a.cpu in os.sched_getaffinity(0),"ADMITTED_CPU")
    import shutil
    memory=next(int(x.split()[1])*1024 for x in pathlib.Path("/proc/meminfo").read_text().splitlines() if x.startswith("MemAvailable:"))
    disk=shutil.disk_usage(out.parent).free
    need(memory>=8*1024**3 and disk>=8*1024**3,"BUILD_RESOURCE_ADMISSION")
    out.mkdir(mode=0o700);logs=out/"logs";logs.mkdir(mode=0o700)
    lib=ctypes.CDLL(None,use_errno=True);need(lib.prctl(36,1,0,0,0)==0,"SUBREAPER")
    os.sched_setaffinity(0,{a.cpu});env=dict(os.environ)
    for name in list(env):
        if name.startswith(("RUSTFLAGS","RUSTDOCFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_ENCODED_RUSTFLAGS","CARGO_BUILD_RUSTC","CARGO_TARGET_")):
            env.pop(name,None)
    env.update(CARGO_NET_OFFLINE="true",CARGO_BUILD_JOBS="1",CARGO_INCREMENTAL="0",
      CARGO_TARGET_DIR=str(out/"target"),CARGO_PROFILE_DEV_DEBUG="0",CARGO_PROFILE_TEST_DEBUG="0",
      RUSTC=tool["rustc"]["path"],RUSTUP_SKIP_UPDATE_CHECK="1",RUST_BACKTRACE="0",NO_COLOR="1")
    need(pathlib.Path(tool["cargo"]["path"]).name=="cargo" and pathlib.Path(tool["rustc"]["path"]).name=="rustc","NO_RUSTUP_PROXY")
    runs=[];tests=[];failure=None;started=time.monotonic();active=None;all_reaped=True;adopted=[]
    def interrupted(sig,frame):raise TimeoutError("UNIT_OWNER_SIGNAL:"+str(sig))
    for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGALRM):signal.signal(sig,interrupted)
    signal.alarm(1800)
    def run(label,argv,wall,cpu,space):
        nonlocal active,all_reaped
        start=time.monotonic();rc=None;error=None
        stdout=logs/(label+".stdout");stderr=logs/(label+".stderr")
        with stdout.open("xb") as so,stderr.open("xb") as se:
            try:
                parent=os.getpid()
                active=subprocess.Popen(argv,cwd=workspace,env=env,stdin=subprocess.DEVNULL,stdout=so,stderr=se,
                  preexec_fn=lambda:child_setup(parent,a.cpu,cpu,space))
                while active.poll() is None:
                    need(time.monotonic()-start<=wall,"PROCESS_WALL:"+label)
                    need(stdout.stat().st_size<=32*1024**2 and stderr.stat().st_size<=16*1024**2,"PROCESS_OUTPUT_BOUND")
                    time.sleep(.1)
                rc=active.wait()
            except BaseException as exc:error={"type":type(exc).__name__,"message":str(exc)}
            finally:
                if active is not None:
                    rc=stop(active) if active.poll() is None else active.wait()
                so.flush();se.flush();os.fsync(so.fileno());os.fsync(se.fileno())
        more,clean=reap();adopted.extend(more);all_reaped=all_reaped and clean and rc is not None
        row={"label":label,"argv":argv,"returncode":rc,"error":error,
          "stdout":identity(stdout,32*1024**2),"stderr":identity(stderr,16*1024**2),
          "wall_seconds":time.monotonic()-start,"direct_child_reaped":rc is not None,"descendants_reaped":clean}
        runs.append(row);active=None;write(out/(label+".json"),row)
        need(error is None and rc is not None and clean,"PROCESS_OR_REAP_FAILED:"+label)
        return row
    def sources():
        inventory=bound(pathlib.Path(stage["original_inventory"]["path"]),stage["original_inventory"],parse=True)
        expected={x["path"]:x for x in inventory["files"]}
        for x in stage["overlays"]:expected[x["relative_path"]]=x
        need(len(expected)==auth["whole_workspace"]["blob_files"]+6,"WORKSPACE_FILE_SET")
        total=0
        for path,pin in expected.items():
            result=bound(workspace/path,pin,64*1024**2);total+=result["bytes"]
        return {"files":len(expected),"bytes_hashed":total,"original_tests_unchanged":30}
    result={}
    try:
        before=sources();write(out/"ADMISSION.json",{"stage_sha256":a.stage_sha256,
          "probe_sha256":a.toolchain_probe_sha256,"toolchain":tool,"memory_available_bytes":memory,
          "disk_available_bytes":disk,"cpu":a.cpu,"source_before":before,
          "compile_profile":{"debug_information":0,"jobs":1,"incremental":False,"locked":True,"offline":True,
            "target_package_override":{"package":"hepta-runtime","test_opt_level":0,"test_codegen_units":16},
            "dependency_profile_override":False,"diagnostic_verbose":2},
          "MCP_registered":0,"scientific_calls":0,"automatic_retry":False})
        command=[tool["cargo"]["path"],"--config","profile.test.package.hepta-runtime.opt-level=0",
          "--config","profile.test.package.hepta-runtime.codegen-units=16",
          "test","-vv","--offline","--locked","--all-features","--lib",
          "--no-run","--message-format=json"]
        build=run("BUILD",command,1200,1200,6*1024**3)
        need(build["returncode"]==0,"RUST_BUILD_FAILED")
        binaries=[];actual_profiles=[]
        for line in pathlib.Path(build["stdout"]["path"]).read_text().splitlines():
            try:item=json.loads(line)
            except json.JSONDecodeError:continue
            if item.get("reason")=="compiler-artifact" and item.get("profile",{}).get("test") is True and item.get("target",{}).get("name")=="hepta_runtime" and item.get("executable"):
                need(item["profile"].get("opt_level")=="0","ACTUAL_TARGET_OPT_LEVEL_REQUIRED")
                actual_profiles.append(item["profile"]);binaries.append(item["executable"])
        need(len(set(binaries))==1,"ONE_REAL_LIBRARY_TEST_BINARY")
        binary=pathlib.Path(binaries[0]).resolve()
        need(binary.is_relative_to(out/"target"),"OWNED_TEST_BINARY")
        binary_pin=identity(binary)
        listing=run("LIST",[str(binary),"mcp::wsp_domain_owner::","--list","--format=terse"],15,10,2*1024**3)
        need(listing["returncode"]==0,"REAL_TEST_LIST_FAILED")
        names=sorted(line[:-6] for line in pathlib.Path(listing["stdout"]["path"]).read_text().splitlines() if line.endswith(": test"))
        need(names==auth["expected_tests"] and len(names)==30,"EXACT_THIRTY_ORIGINAL_TESTS")
        for i,name in enumerate(names):
            test=run("TEST_%02d"%(i+1),[str(binary),name,"--exact","--nocapture","--test-threads=1","--color=never"],15,10,2*1024**3)
            text=pathlib.Path(test["stdout"]["path"]).read_text()
            passed=(test["returncode"]==0 and
              re.search(r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured;",text) is not None)
            tests.append({"name":name,"pass":passed,"run_label":test["label"],"returncode":test["returncode"]})
        after=sources()
        result={"source_after":after,"binary":binary_pin,"tests":tests,
          "actual_target_compiler_artifact_profiles":actual_profiles,
          "tests_discovered":len(names),"tests_executed":len(tests),"tests_passed":sum(t["pass"] for t in tests),
          "tests_failed":sum(not t["pass"] for t in tests)}
    except BaseException as exc:failure={"type":type(exc).__name__,"message":str(exc)}
    finally:
        signal.alarm(0)
        if active is not None:stop(active)
        more,clean=reap();adopted.extend(more);all_reaped=all_reaped and clean
        result.update(schema="hepta.wsp-adapter-rust-unit-actual.v1",
          status="PASS" if failure is None and len(tests)==30 and all(t["pass"] for t in tests) and all_reaped else "FAILED_OR_BLOCKED",
          failure=failure,tests=tests,tests_executed=len(tests),tests_passed=sum(t["pass"] for t in tests),
          tests_failed=sum(not t["pass"] for t in tests),runs=runs,all_descendants_reaped=all_reaped,
          adopted_children=adopted,wall_seconds=time.monotonic()-started,commit=auth["commit"],
          source_authority_sha256=AUTHORITY_SHA,stage_sha256=a.stage_sha256,
          toolchain_probe_sha256=a.toolchain_probe_sha256,schema_import_amendment=True,
          original_thirty_test_definitions_unchanged=True,compile_profile="ISOLATED_REAL_CRATE_TEST_TARGET_OPT0_CGU16",
          requested_target_codegen_units=16,dependency_profile_override=False,
          full_release_CI_claimed=False,production_MCP_registration=0,native_gate_calls=0,
          model_calls=0,checkpoint_tests=0,network_effect_tests=0,refs=0,automatic_retry=False)
        pin=write(out/"RESULTS.json",result)
        print(canonical({"result":pin,"status":result["status"],"tests_executed":len(tests),
          "tests_passed":sum(t["pass"] for t in tests),"all_reaped":all_reaped}).decode())
    return 0 if result["status"]=="PASS" else 1
if __name__=="__main__":sys.exit(main())
