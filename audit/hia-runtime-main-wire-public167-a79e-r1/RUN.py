from __future__ import annotations
import ast, hashlib, json, os, signal, stat, subprocess, sys, time, traceback
from pathlib import Path

START=time.monotonic_ns()
DEADLINE=START+60_000_000_000
def need(value,message):
    if not value: raise RuntimeError(message)
def checked_time():
    need(time.monotonic_ns()<DEADLINE,"whole 60-second deadline")
def unique(pairs):
    out={}
    for key,value in pairs:
        need(key not in out,"duplicate input key")
        out[key]=value
    return out
def wire(value):
    return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=False,allow_nan=False)+"\n").encode()
def native(st):
    return {key:int(getattr(st,"st_"+key)) for key in
            ("dev","ino","mode","nlink","uid","gid","size","mtime_ns","ctime_ns")}
def capture(path):
    checked_time()
    a=path.lstat()
    need(stat.S_ISREG(a.st_mode),"regular-file capture")
    raw=path.read_bytes()
    b=path.lstat()
    need(native(a)==native(b),"capture changed")
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"native":native(a)}
def publish(path,body):
    raw=body if isinstance(body,bytes) else wire(body)
    need(len(raw)<=1048576,"record byte limit")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    return {"name":path.name,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def methods(name,raw):
    tree=ast.parse(raw,filename=name)
    result={}
    if name.startswith("test_"):
        for cls in tree.body:
            if isinstance(cls,ast.ClassDef):
                for fn in cls.body:
                    if isinstance(fn,(ast.FunctionDef,ast.AsyncFunctionDef)) and fn.name.startswith("test_"):
                        result[name[:-3]+"."+cls.name+"."+fn.name]=ast.dump(fn,include_attributes=False)
    return tree,result
def group_exists(pid):
    try: os.killpg(pid,0);return True
    except ProcessLookupError:return False
def cleanup(p):
    started=time.monotonic_ns();deadline=started+3_000_000_000;sent=[]
    if p.poll() is None or group_exists(p.pid):
        try:os.killpg(p.pid,signal.SIGTERM);sent.append("SIGTERM")
        except ProcessLookupError:pass
    while time.monotonic_ns()<deadline:
        p.poll()
        if p.poll() is not None and not group_exists(p.pid):break
        if time.monotonic_ns()-started>1_000_000_000 and "SIGKILL" not in sent:
            try:os.killpg(p.pid,signal.SIGKILL);sent.append("SIGKILL")
            except ProcessLookupError:pass
        time.sleep(0.02)
    reaped=p.poll() is not None
    echild=False
    if reaped:
        try:os.waitpid(p.pid,os.WNOHANG)
        except ChildProcessError:echild=True
    return {"signals":sent,"reaped":reaped,"ECHILD":echild,
            "group_absent":not group_exists(p.pid),"elapsed_ns":time.monotonic_ns()-started}

raw=sys.stdin.buffer.read(1048577)
need(len(raw)<=1048576,"stdin bound")
data=json.loads(raw,object_pairs_hook=unique)
need(data["schema"]=="hepta.public-colab-integration-source-controls.v1","schema")
need(sys.flags.isolated and sys.dont_write_bytecode,"isolated no-bytecode Python")
need(data["whole_seconds"]==60 and data["unit_seconds"]==30 and data["cleanup_seconds"]==3,"fixed finite budgets")
output=Path(data["output"])
need(str(output)=="/Users/qianqi/hia-colab-main-wire167-unit20-a79e-r1","owned output identity")
os.umask(0o077)
output.mkdir(mode=0o700)
sources=output/"source";sources.mkdir(mode=0o700)
temp=output/"tmp";temp.mkdir(mode=0o700)
records=[]
records.append(publish(output/"INPUT.json",raw))
records.append(publish(output/"RUN.py",data.pop("driver_source").encode()))
python=Path(data["python"]["path"])
need(sys.executable==str(python) and tuple(sys.version_info[:3])==(3,14,3),"observed interpreter identity")
def interpreter_alias():
    result={"path":str(python),"native":native(python.lstat()),"resolved":str(python.resolve(strict=True))}
    if python.is_symlink():result["target"]=os.readlink(python)
    return result
python_alias_before=interpreter_alias()
python_before=capture(python.resolve(strict=True))
need(python_before["bytes"]==data["python"]["bytes"] and python_before["sha256"]==data["python"]["sha256"],"fixed interpreter changed")
report={"schema":data["schema"],"status":"FAIL","closure":[],"source_commit":None,
        "source_parents":data["source_parents"],"final_runtime_tuple":None,
        "full_linux167_executed":False,"actual_sdk17_executed":False,
        "actual_python":sys.version,"CPython_3_14_10_qualified":False,
        "provider_calls_are_fixtures":True,"live_provider_qualified":False,
        "science_executions":0,"whole_seconds":60,"unit_seconds":30,"cleanup_seconds":3}
p=None
try:
    need(len(data["sources"])==30,"complete public source count")
    all_methods={};parsed=0
    for name,entry in data["sources"].items():
        checked_time()
        need(Path(name).name==name and name not in (".",".."),"source filename")
        body=entry["utf8"].encode()
        need(len(body)==entry["bytes"] and hashlib.sha256(body).hexdigest()==entry["sha256"],"source full pin")
        need(hashlib.sha1(b"blob "+str(len(body)).encode()+b"\0"+body).hexdigest()==entry["git_blob"],"source Git blob pin")
        publish(sources/name,body)
        if name.endswith(".py"):
            tree,current=methods(name,entry["utf8"]);compile(tree,name,"exec");parsed+=1
            need(not set(all_methods)&set(current),"duplicate natural method")
            all_methods.update(current)
    need(sorted(all_methods)==data["expected_test_ids"] and len(all_methods)==167,"complete AST natural domain")
    old_methods={}
    for name,entry in data["parent_test_sources"].items():
        body=entry["utf8"].encode()
        need(len(body)==entry["bytes"] and hashlib.sha256(body).hexdigest()==entry["sha256"],"parent test source pin")
        old_methods.update(methods(name,entry["utf8"])[1])
    for key in data["preserved_regression_ids"]:
        need(old_methods[key]==all_methods[key],"lost SQLite or transaction-plan regression")
    before={name:capture(sources/name) for name in sorted(data["sources"])}
    records.append(publish(output/"BEFORE.json",before))
    records.append(publish(output/"DISCOVERY.json",{"all_test_ids":sorted(all_methods),
        "selected_test_ids":data["selected_test_ids"],"preserved_regression_ids":data["preserved_regression_ids"],
        "python_sources_compiled":parsed,"source_files":30,"source_bytes":sum(x["bytes"] for x in data["sources"].values())}))
    records.append(publish(output/"SELECTED.json",data["selected_test_ids"]))
    child=r'''import json, os, sys, time, unittest
from pathlib import Path
sys.path.insert(0,sys.argv[1])
expected=json.loads(Path(sys.argv[3]).read_text())
suite=unittest.defaultTestLoader.loadTestsFromNames(["test_fixed_kernel_connection","test_provider_fixed_connection","test_ledger_connection"])
def flatten(suite):
    for item in suite:
        if isinstance(item,unittest.TestSuite):yield from flatten(item)
        else:yield item
ids=sorted(test.id() for test in flatten(suite))
assert ids==expected and len(ids)==20
events=[]
class Result(unittest.TextTestResult):
    def startTest(self,test):
        events.append({"kind":"start","id":test.id()});super().startTest(test)
    def addSuccess(self,test):
        events.append({"kind":"pass","id":test.id()});super().addSuccess(test)
    def addFailure(self,test,err):
        events.append({"kind":"fail","id":test.id()});super().addFailure(test,err)
    def addError(self,test,err):
        events.append({"kind":"error","id":test.id()});super().addError(test,err)
    def addSkip(self,test,reason):
        events.append({"kind":"skip","id":test.id(),"reason":reason});super().addSkip(test,reason)
    def stopTest(self,test):
        events.append({"kind":"complete","id":test.id()});super().stopTest(test)
start=time.monotonic_ns()
r=unittest.TextTestRunner(verbosity=2,resultclass=Result).run(suite)
body={"testsRun":r.testsRun,"failures":len(r.failures),"errors":len(r.errors),"skips":len(r.skipped),
      "test_ids":ids,"events":events,"elapsed_ns":time.monotonic_ns()-start,"actual_python":sys.version}
raw=(json.dumps(body,sort_keys=True,indent=2)+"\n").encode()
fd=os.open(sys.argv[2],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
sys.exit(0 if r.wasSuccessful() and not r.skipped else 1)
'''
    records.append(publish(output/"UNIT_CHILD.py",child.encode()))
    env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TZ":"UTC",
         "PYTHONDONTWRITEBYTECODE":"1","TMPDIR":str(temp)}
    command=[str(python),"-I","-B","-W","default","-c",child,str(sources),str(output/"UNIT_REPORT.json"),str(output/"SELECTED.json")]
    print(json.dumps({"phase":"UNIT20_START","source_files":30,"ast_methods":167,"selected_methods":20}),flush=True)
    p=subprocess.Popen(command,cwd=output,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    timed_out=False
    try:stdout,stderr=p.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        timed_out=True;report["cleanup"]=cleanup(p)
        stdout,stderr=p.communicate(timeout=0.2)
    if "cleanup" not in report:report["cleanup"]=cleanup(p)
    need(len(stdout)<=1048576 and len(stderr)<=1048576,"unit output bound")
    records.append(publish(output/"UNIT.stdout.log",stdout))
    records.append(publish(output/"UNIT.stderr.log",stderr))
    report.update(returncode=p.returncode,timed_out=timed_out,
        stdout_sha256=hashlib.sha256(stdout).hexdigest(),stderr_sha256=hashlib.sha256(stderr).hexdigest())
    need(not timed_out and p.returncode==0,"selected unit child failed")
    need(report["cleanup"]["reaped"] and report["cleanup"]["ECHILD"] and report["cleanup"]["group_absent"],"child ownership not closed")
    unit=json.loads((output/"UNIT_REPORT.json").read_bytes(),object_pairs_hook=unique)
    need(unit["testsRun"]==20 and unit["failures"]==unit["errors"]==unit["skips"]==0,"selected natural unit result")
    need(unit["test_ids"]==data["selected_test_ids"],"selected identities changed")
    need(len(unit["events"])==60 and
         {x["id"] for x in unit["events"] if x["kind"]=="pass"}==set(data["selected_test_ids"]),"complete natural unit events")
    report.update(status="PASS_PUBLIC_SOURCE_AST167_AND_SELECTED_UNIT20",
                  parsed_python_sources=parsed,ast_methods=167,unit_methods=20,
                  unit_failures=0,unit_errors=0,unit_skips=0,preserved_regressions=6)
except BaseException as exc:
    report["closure"].append({"type":type(exc).__name__,"message":str(exc)})
    traceback.print_exc()
finally:
    if p is not None and p.poll() is None:report["cleanup"]=cleanup(p)
    try:
        after={name:capture(sources/name) for name in sorted(data["sources"])}
        records.append(publish(output/"AFTER.json",after))
        report["source_bookends_equal"]=before==after
        report["python_bookends_equal"]=(python_before==capture(python.resolve(strict=True)) and python_alias_before==interpreter_alias())
        need(report["source_bookends_equal"] and report["python_bookends_equal"],"bookend divergence")
    except BaseException as exc:
        report["closure"].append({"type":type(exc).__name__,"message":str(exc)})
    report["elapsed_ns"]=time.monotonic_ns()-START
    if report["closure"]:report["status"]="FAIL"
    if (output/"UNIT_REPORT.json").exists():
        b=(output/"UNIT_REPORT.json").read_bytes()
        records.append({"name":"UNIT_REPORT.json","bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()})
    result_pin=publish(output/"REPORT.json",report);records.append(result_pin)
    print(json.dumps({"status":report["status"],"report":result_pin,"records":records,
                      "elapsed_ns":report["elapsed_ns"],"closure":report["closure"]},sort_keys=True),flush=True)
sys.exit(0 if report["status"]=="PASS_PUBLIC_SOURCE_AST167_AND_SELECTED_UNIT20" else 1)
