"""Fixed fake-adapter regression; no network, provider, credentials or store."""
from pathlib import Path
import ast, contextlib, hashlib, json, os, resource, signal, sys, time, types
ROOT=Path(__file__).resolve().parent

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

class FakeSubprocess:
    TimeoutExpired=TimeoutError
    PIPE=object()
    DEVNULL=object()
    def __init__(self):
        self.calls=[];self.response=None;self.error=None
    def run(self,*args,**kwargs):
        self.calls.append((args,kwargs))
        if self.error is not None:raise self.error
        return self.response

def load_static(path):
    # Extract exact source nodes. Do not import the router or instantiate Store.
    tree=ast.parse(path.read_bytes());wanted={"RouterError","Launcher","safe_http_error_observation"}
    nodes=[n for n in tree.body if isinstance(n,(ast.ClassDef,ast.FunctionDef)) and n.name in wanted]
    router=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=="Router")
    probe=next(n for n in router.body if isinstance(n,ast.FunctionDef) and n.name=="probe")
    nodes.append(ast.ClassDef(name="Router",bases=[],keywords=[],body=[probe],decorator_list=[]))
    fake=FakeSubprocess()
    import re
    ns={"Path":Path,"json":json,"re":re,"subprocess":fake,"now":lambda:"FIXED-TEST-TIME"}
    exec(compile(ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[])),str(path),"exec"),ns)
    return ns,fake

def setup(fake,payload,returncode=1):
    fake.calls=[];fake.error=None
    fake.response=types.SimpleNamespace(stdout=json.dumps(payload).encode(),stderr=b"PRIVATE-STDERR-MUST-NOT-ESCAPE",returncode=returncode)

def outcome(module,fake,payload,provider="kaggle",returncode=1):
    setup(fake,payload,returncode)
    try:
        return {"result":module["Launcher"](Path("/unused-fixture")).call(provider,"fixture",["batch","quota"])}
    except module["RouterError"] as exc:
        return {"code":exc.code,"details":exc.details}

def run_checks():
    old,of=load_static(ROOT/"before/tools/cloud-compute/router/hepta_compute.py")
    new,nf=load_static(ROOT/"after/tools/cloud-compute/router/hepta_compute.py")
    records=[]
    details={"rpc_action":"refresh","api_error_code":401,"api_error_status":"UNAUTHENTICATED","http_status":401,"remote_effect_unknown":True}
    quota={"ok":False,"error":{"code":"HTTP_ERROR","message":"Kaggle HTTP request failed.","details":details}}
    a=outcome(old,of,quota);b=outcome(new,nf,quota)
    assert a=={"code":"HTTP_ERROR","details":{}}
    assert b=={"code":"HTTP_ERROR","details":details}
    assert len(of.calls)==len(nf.calls)==1
    records.append({"group":"official_401_shape_retained","before":a,"after":b})
    probes=[]
    for mod,fake in ((old,of),(new,nf)):
        setup(fake,quota)
        router=mod["Router"]()
        router.store=types.SimpleNamespace(account_lock=lambda *_:contextlib.nullcontext())
        router.launcher=mod["Launcher"](Path("/unused-fixture"))
        result=router.probe("kaggle","fixture","cpu",60,"fixed-qualification")
        assert len(fake.calls)==1
        assert fake.calls[0][0][0][-2:]==["batch","quota"]
        probes.append(result)
    obs=probes[1].pop("provider_error_observation")
    assert obs=={"code":"HTTP_ERROR","details":details} and probes[0]==probes[1]
    assert probes[1]["ready"] is False and probes[1]["authenticated"] is False and probes[1]["blockers"]==["HTTP_ERROR"]
    records.append({"group":"probe_preserves_blockers_and_no_retry","only_new_field":obs,"provider_calls_each":1})
    hostile={"ok":False,"error":{"code":"HTTP_ERROR","message":"PRIVATE-MESSAGE","details":{"http_status":401,"remote_effect_unknown":True,"rpc_action":"PRIVATE-TOKEN","api_error_status":"PRIVATE-TOKEN","api_error_code":"401","headers":{"Authorization":"PRIVATE-TOKEN"},"token":"PRIVATE-TOKEN","url":"https://invalid/PRIVATE-TOKEN","account":"PRIVATE-ACCOUNT"}}}
    result=outcome(new,nf,hostile)
    assert result=={"code":"HTTP_ERROR","details":{"http_status":401,"remote_effect_unknown":True}}
    assert "PRIVATE" not in json.dumps(result)
    records.append({"group":"private_fields_and_unknown_strings_dropped","after":result})
    for value in (True,False,99,600,-1,401.0,"401",None,{"nested":401}):
        d=new["safe_http_error_observation"]("HTTP_ERROR",{"http_status":value,"api_error_code":value,"remote_effect_unknown":value,"api_error_status":value})
        assert "http_status" not in d and "api_error_code" not in d and "api_error_status" not in d
        assert d==({"remote_effect_unknown":value} if type(value) is bool else {})
    records.append({"group":"typed_public_fields_only","fixed_variants":9})
    for value in (None,True,["UNAUTHENTICATED"],"PRIVATE-TOKEN"):
        assert new["safe_http_error_observation"]("HTTP_ERROR",value)=={}
    assert new["safe_http_error_observation"]("OTHER_ERROR",details)=={}
    records.append({"group":"wrong_mapping_and_error_code_no_details","fixed_variants":5})
    for cursor,expected in (("generation-1:4096",{"next_cursor":"generation-1:4096"}),("https://invalid/token",{})):
        payload={"ok":False,"error":{"code":"LOG_REPLACED","details":{"next_cursor":cursor,**details}}}
        assert outcome(old,of,payload)==outcome(new,nf,payload)=={"code":"LOG_REPLACED","details":expected}
    records.append({"group":"log_replacement_cursor_unchanged","fixed_variants":2})
    success={"ok":True,"result":{"state":"COMPLETE","evidence":"fixture"}}
    assert outcome(old,of,success,returncode=7)==outcome(new,nf,success,returncode=7)=={"result":success["result"]}
    records.append({"group":"structured_success_nonzero_exit_unchanged"})
    blocked={"status":"blocked","error_code":"AUTH_KEYRING_LOCKED"}
    assert outcome(old,of,blocked,"colab")==outcome(new,nf,blocked,"colab")=={"code":"AUTH_KEYRING_LOCKED","details":{}}
    records.append({"group":"colab_auth_gate_unchanged"})
    error={"error":True,"code":"runtime_error"}
    assert outcome(old,of,error,"colab")==outcome(new,nf,error,"colab")=={"code":"COLAB_RUNTIME_ERROR","details":{}}
    records.append({"group":"colab_operation_error_unchanged"})
    for error,code in ((TimeoutError("fixture"),"PROVIDER_OBSERVATION_TIMEOUT"),(OSError("PRIVATE"),"PROVIDER_LAUNCH_FAILED")):
        for mod,fake in ((old,of),(new,nf)):
            fake.error=error;fake.calls=[]
            try:mod["Launcher"](Path("/unused-fixture")).call("kaggle","fixture",["batch","quota"])
            except mod["RouterError"] as exc:assert exc.code==code and exc.details=={}
            else:raise AssertionError("transport exception accepted")
            assert len(fake.calls)==1
    records.append({"group":"transport_failures_unchanged","fixed_variants":2})
    for mod,fake in ((old,of),(new,nf)):
        fake.error=None;fake.calls=[];fake.response=types.SimpleNamespace(stdout=b"not-json",stderr=b"PRIVATE",returncode=9)
        try:mod["Launcher"](Path("/unused-fixture")).call("kaggle","fixture",["batch","quota"])
        except mod["RouterError"] as exc:assert exc.code=="PROVIDER_RESPONSE_INVALID" and exc.details=={"returncode":9}
        else:raise AssertionError("invalid json accepted")
    records.append({"group":"malformed_json_still_rejected"})
    malformed={"ok":False,"error":"PRIVATE-STRING"}
    assert outcome(new,nf,malformed)=={"code":"PROVIDER_RESPONSE_INVALID","details":{}}
    records.append({"group":"nonmapping_error_explicitly_rejected"})
    assert len(records)==12
    return records

def main():
    protocol_raw=(ROOT/"REGRESSION_PROTOCOL.json").read_bytes();p=json.loads(protocol_raw)
    for name,pin in p["sources"].items():assert identity((ROOT/name).read_bytes())==pin
    output=ROOT/"regression_q1";output.mkdir(exist_ok=False)
    resource.setrlimit(resource.RLIMIT_CPU,(8,9));resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
    resource.setrlimit(resource.RLIMIT_FSIZE,(1<<20,1<<20));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))});n=os.getpriority(os.PRIO_PROCESS,0)
    if n<19:os.nice(19-n)
    def timeout(*_):raise TimeoutError("fixed 15 second regression cap")
    signal.signal(signal.SIGALRM,timeout);signal.setitimer(signal.ITIMER_REAL,15)
    started=time.monotonic();cpu=time.process_time();out={"passed":False}
    try:out.update(groups=run_checks(),passed=True)
    except BaseException as error:out.update(error_type=type(error).__name__,error=str(error))
    out.update(protocol=identity(protocol_raw),source_pins=p["sources"],CPU_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-started,RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,actual_provider_calls=0,actual_subprocess_calls=0,credential_reads=0,store_instantiations=0,model_Actor_world_fit_native_calls=0,deployed=False)
    for name,pin in p["sources"].items():assert identity((ROOT/name).read_bytes())==pin
    (output/"RESULT.json").write_text(json.dumps(out,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"passed":out["passed"],"groups":len(out.get("groups",[])),"CPU_seconds":out["CPU_seconds"]}),flush=True)
    signal.setitimer(signal.ITIMER_REAL,0)
    return 0 if out["passed"] else 1
if __name__=="__main__":raise SystemExit(main())
