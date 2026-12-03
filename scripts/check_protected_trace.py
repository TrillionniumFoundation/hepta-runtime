"""Bounded real observation experiment; no HIA product or acceptance gate executes."""
import hashlib,importlib.util,io,json,os,pathlib,re,signal,subprocess,sys,time,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
OUT=pathlib.Path(os.environ["RUNNER_TEMP"])/"r5-protected-trace-control"
OUT.mkdir(mode=0o700)
START=time.monotonic();END=START+300
SOURCE_PINS={"tests/hia_native_execution_trace.py":{"bytes":16024,"sha256":"f44cb510253ba5c7491ece4fcc8efee0649cfa235435de723866177e9f99fd90"},"tests/test_hia_native_execution_trace.py":{"bytes":14724,"sha256":"884b3d5b3bc08b506697677aef3db488678e0260d84c52cc9ad2d1de69ef4929"},"fixtures/protected_trace.c":{"bytes":3303,"sha256":"34f0e386507f76691a6a77f7224c13afaf4ac7cc2dad4816d7d53e071b49df97"},"tests/hia_native_helper_mcp_integration.py":{"bytes":74006,"sha256":"beb5f9f21deff25dd3822c1c73954f99ce9c2c82b3199e824e34de7579924ba5"},".github/scripts/hia_native_trace_environment.py":{"bytes":9103,"sha256":"13d49a11dcb1d8a58ede4cd5b1b78d24fe738d5673119581847dc5b7565c8344"}}
REPORT={"schema":"hia.real-protected-trace-observation-controls.v1","passed":False,"budget_seconds":300,"original_HIA_executed":False,"original_common_failure_retained":True,"production_activated":False,"source_pins":SOURCE_PINS,"cases":[],"commands":[]}
def need(ok,reason):
    if not ok:raise ValueError(reason)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def check():need(time.monotonic()<END,"same absolute source-control 300 second deadline")
def alarm(signum,frame):raise TimeoutError("same protected trace control deadline")
signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,300)
def command(argv,seconds,cleanup=False):
    started=time.monotonic()
    if not cleanup:check()
    result=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          timeout=seconds if cleanup else min(seconds,max(.001,END-time.monotonic())),check=False)
    record={"argv":argv,"returncode":result.returncode,"stdout":result.stdout.decode("utf-8","strict"),"stderr":result.stderr.decode("utf-8","strict"),"elapsed_seconds":time.monotonic()-started}
    REPORT["commands"].append(record)
    need(result.returncode==0,"external experiment setup/cleanup command failed")
    if not cleanup:check()
    return result.stdout
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def case(observer,label,protected,expected_success):
    directory=OUT/label;result=OUT/(label+".result.json")
    entry=OUT/"protected-trace"
    argv=[str(entry),str(result),"protected" if protected else "ordinary",str(os.getuid())]
    caught=None
    try:observer.observe(argv,directory=directory,source="24ddfd69abe1e7376a5790c1946f90f78ff4e549",stage="cold",timeout=10,result=result)
    except Exception as error:caught={"type":type(error).__name__,"message":str(error)}
    row=observer.read_json(directory/"observation.json")
    need(row["returncode"]==0 and row["observed_entry_process_terminal"] and not row["observer_timeout"]
         and row["observer_termination_requests"]==[] and row["stderr"]["bytes"]==0,"actual control entry must succeed without tracer intervention")
    value=observer.read_json(result)
    need(value["parent_pid"]==row["pid"] and value["uid"]==os.getuid()
         and value["tracee_effective_permitted_inheritable_capabilities"]==0
         and value["dumpability_disabled_before_exec"] is protected
         and value["before_and_after_exec_uid_caps_checked"] is True and value["sealed_image"] is True
         and value["descriptor_only_empty_path_exec"] is True,"actual unprivileged fixture behavior differs")
    trace=(directory/"execution.trace").read_bytes()
    need(trace.endswith(b"\n") and pin(trace)==row["trace_raw"],"complete actual original trace bytes")
    pointer_lines=[line for line in trace.decode("ascii").splitlines() if re.search(r'execveat\([0-9]+, 0x[0-9a-f]+, ',line)]
    if expected_success:
        need(caught is None and row["status"]=="OBSERVED_NATIVE_EXECUTION_PASS" and not pointer_lines,"strict original parser must see actual empty path")
        accepted=observer.admit_execution(directory,source=row["source_commit"],stage="cold",expected_argv=argv,expected_entry=observer.pin(entry),expected_result=result)
        need(accepted["trace"]["execve"]==1 and accepted["trace"]["execveat"]==1
             and accepted["trace"]["executed_processes"]==2 and accepted["trace"]["terminal_processes"]==2,"same complete entry and native descendant topology")
    else:
        need(protected and caught=={"type":"RuntimeError","message":"native descendants must execute through empty-path descriptors"}
             and row["status"]=="HOLD" and len(pointer_lines)==1,"actual baseline must reproduce exact original undecodable-pointer refusal")
        accepted=None
    REPORT["cases"].append({"label":label,"native_fixture":value,"observation":row,"strict_admission":accepted,"original_parser_error":caught,"complete_trace":pin(trace),"pointer_lines":pointer_lines})
    check()
cap_added=False
original_tracer=None
try:
    need(os.getuid()!=0,"fixture and observer must run as the original ordinary user")
    for name,wanted in SOURCE_PINS.items():need(pin((ROOT/name).read_bytes())==wanted,"fixed complete original or fixture source differs")
    tracer=pathlib.Path("/usr/bin/strace")
    need(tracer.is_file() and not tracer.is_symlink(),"ordinary installed strace required")
    original_tracer=pin(tracer.read_bytes());REPORT["tracer_binary"]=original_tracer
    need(command(["/usr/sbin/getcap","-n",str(tracer)],10)==b"","baseline tracer already has capabilities")
    REPORT["initial_tracer_capabilities_empty"]=True
    command(["/usr/bin/cc","-Wall","-Wextra","-Werror","-O2",str(ROOT/"fixtures/protected_trace.c"),"-o",str(OUT/"protected-trace")],30)
    REPORT["fixture_binary"]=pin((OUT/"protected-trace").read_bytes())
    observer=module("original_trace_observer",ROOT/"tests/hia_native_execution_trace.py")
    case(observer,"baseline-ordinary",False,True)
    case(observer,"baseline-protected",True,False)
    (OUT/"cap-change-intent").write_text("cap_sys_ptrace=ep\n")
    cap_added=True
    helper=ROOT/".github/scripts/hia_native_trace_environment.py"
    environment=OUT/"ci-environment"
    helper_arguments=[sys.executable,"-I","-B",str(helper)]
    identity_arguments=["--output",str(environment),"--source-commit",os.environ["GITHUB_SHA"]]
    command(helper_arguments+["prepare"]+identity_arguments,10)
    prepared=json.loads((environment/"prepare.json").read_bytes())
    need(prepared["status"]=="EXTERNAL_TRACER_PREPARED" and prepared["caller"]["uid"]==os.getuid() and all(int(value,16)==0 for value in prepared["caller"]["capabilities"].values()),"actual CI helper retains ordinary caller")
    REPORT["actual_ci_environment_prepare"]=pin((environment/"prepare.json").read_bytes())
    caps=command(["/usr/sbin/getcap","-n",str(tracer)],10).decode().strip()
    need(caps=="/usr/bin/strace cap_sys_ptrace=ep" and pin(tracer.read_bytes())==original_tracer,"only the external tracer gained the exact read capability")
    REPORT["capable_tracer"]=caps
    case(observer,"capable-ordinary",False,True)
    case(observer,"capable-protected",True,True)
    tests=module("exact_original_trace_controls",ROOT/"tests/test_hia_native_execution_trace.py")
    suite=unittest.defaultTestLoader.loadTestsFromModule(tests)
    ids=[]
    class Result(unittest.TextTestResult):
        def startTest(self,test):ids.append(test.id());super().startTest(test)
    stderr=io.StringIO()
    result=unittest.TextTestRunner(stream=stderr,verbosity=2,resultclass=Result).run(suite)
    (OUT/"original-ten-controls.stderr").write_text(stderr.getvalue())
    REPORT["original_controls"]={"run":result.testsRun,"ids":ids,"failures":len(result.failures),"errors":len(result.errors),"skipped":len(result.skipped),"stderr":pin(stderr.getvalue().encode())}
    need(result.wasSuccessful() and result.testsRun==10 and len(set(ids))==10 and not result.skipped,"all ten original controls remain required")
    REPORT["passed"]=True
except BaseException as error:
    REPORT["passed"]=False
    REPORT["error"]={"type":type(error).__name__,"message":str(error)}
finally:
    if not REPORT["passed"]:signal.setitimer(signal.ITIMER_REAL,0)
    try:
        if cap_added:
            command(helper_arguments+["restore"]+identity_arguments,3,cleanup=True)
            restored=json.loads((environment/"restore.json").read_bytes())
            need(restored["status"]=="EXTERNAL_TRACER_RESTORED" and restored["tracer_before"]==restored["tracer_after"],"actual CI helper restores exact original external reader")
            REPORT["actual_ci_environment_restore"]=pin((environment/"restore.json").read_bytes())
        final_caps=command(["/usr/sbin/getcap","-n","/usr/bin/strace"],3,cleanup=True)
        need(final_caps==b"","external tracer capability cleanup incomplete")
        if original_tracer is not None:need(pin(pathlib.Path("/usr/bin/strace").read_bytes())==original_tracer,"original tracer bytes changed")
        REPORT["tracer_capabilities_restored_empty"]=True
    except BaseException as error:
        REPORT["passed"]=False;REPORT["cleanup_error"]={"type":type(error).__name__,"message":str(error)}
try:
    if REPORT["passed"]:check()
    for name,wanted in SOURCE_PINS.items():need(pin((ROOT/name).read_bytes())==wanted,"original source changed during real controls")
    REPORT["elapsed_seconds"]=time.monotonic()-START
    raw=(json.dumps(REPORT,sort_keys=True,ensure_ascii=True)+"\n").encode()
    with (OUT/"report.json").open("xb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    if REPORT["passed"]:check()
    print("PROTECTED_TRACE_CONTROL "+json.dumps({"passed":REPORT["passed"],"report":pin(raw),"elapsed_seconds":REPORT["elapsed_seconds"],"cases":[{"label":c["label"],"native_fixture":c["native_fixture"],"strict_passed":c["strict_admission"] is not None,"original_error":c["original_parser_error"],"pointer_lines":c["pointer_lines"],"trace":c["complete_trace"]} for c in REPORT["cases"]],"original_controls":REPORT.get("original_controls"),"tracer_binary":REPORT.get("tracer_binary"),"capable_tracer":REPORT.get("capable_tracer"),"tracer_capabilities_restored_empty":REPORT.get("tracer_capabilities_restored_empty"),"error":REPORT.get("error"),"cleanup_error":REPORT.get("cleanup_error")},sort_keys=True),flush=True)
    if REPORT["passed"]:check()
except BaseException as error:
    signal.setitimer(signal.ITIMER_REAL,0)
    REPORT["passed"]=False
    hold={"passed":False,"error":{"type":type(error).__name__,"message":str(error)},"elapsed_seconds":time.monotonic()-START,"original_report_retained":pin(raw) if "raw" in globals() else None}
    (OUT/"terminal-hold.json").write_text(json.dumps(hold,sort_keys=True)+"\n")
    print("PROTECTED_TRACE_CONTROL_HOLD "+json.dumps(hold,sort_keys=True),flush=True)
finally:
    signal.setitimer(signal.ITIMER_REAL,0)
raise SystemExit(0 if REPORT["passed"] else 1)
