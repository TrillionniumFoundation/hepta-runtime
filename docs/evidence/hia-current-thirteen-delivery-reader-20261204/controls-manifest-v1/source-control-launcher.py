import os,sys,json,hashlib,stat,time,io,contextlib,importlib.util,unittest,traceback,signal,resource
from pathlib import Path
raw=sys.stdin.buffer.read((1<<20)+1)
assert len(raw)<=(1<<20) and hashlib.sha256(raw).hexdigest()==sys.argv[1]
request=json.loads(raw)
assert request["schema"]=="hepta.runtime.current-distribution-controlled-source-request.v1"
assert sys.platform=="linux" and sys.flags.isolated==1 and sys.dont_write_bytecode and not sys.flags.optimize
root=Path(request["root"])
assert root.is_absolute() and root.parent.resolve(strict=True)==root.parent and not root.exists()
os.umask(0o077)
root.mkdir(mode=0o700)
source=root/"source"; source.mkdir(mode=0o700)
temporary=root/"tmp"; temporary.mkdir(mode=0o700)
os.environ["TMPDIR"]=str(temporary)
import tempfile
tempfile.tempdir=str(temporary)
def publish(path,data,mode=0o400):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(data);stream.flush();os.fsync(stream.fileno());os.fchmod(stream.fileno(),mode)
def stamp(s):
    return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def capture(path):
    before=path.lstat();assert stat.S_ISREG(before.st_mode)
    data=path.read_bytes();assert stamp(path.lstat())==stamp(before)
    return {"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"physical":stamp(before)}
publish(root/"REQUEST.json",raw)
for row in request["files"]:
    assert set(row)=={"name","raw","bytes","sha256","blob"}
    data=row["raw"].encode()
    assert len(data)==row["bytes"] and hashlib.sha256(data).hexdigest()==row["sha256"]
    assert hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==row["blob"]
    assert Path(row["name"]).name==row["name"]
    publish(source/row["name"],data)
before={row["name"]:capture(source/row["name"]) for row in request["files"]}
image=Path("/proc/self/exe").resolve(strict=True)
image_before=capture(image)
out,err=io.StringIO(),io.StringIO()
report={"schema":"hepta.runtime.current-distribution-controlled-source-result.v1","scope":request["scope"],"passed":False,
        "source_before":before,"python":{"version":sys.version,"image_path":str(image),"image":image_before},
        "native_product_qualified":False,"target_executions":0,"mcp_calls":0,"model_calls":0}
started=time.monotonic_ns()
resource.setrlimit(resource.RLIMIT_AS,(256<<20,256<<20))
resource.setrlimit(resource.RLIMIT_CPU,(30,30))
def alarm(signum,frame):raise TimeoutError("original 120-second controlled-source bound")
signal.signal(signal.SIGALRM,alarm);signal.alarm(120)
try:
    path=source/"test_hia_current_bootstrap_distribution.py"
    spec=importlib.util.spec_from_file_location("current_distribution_actual_controls",path)
    module=importlib.util.module_from_spec(spec)
    with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
        exec(compile(path.read_bytes(),str(path),"exec"),module.__dict__)
        result=unittest.TextTestRunner(stream=err,verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(module))
    report.update(tests=result.testsRun,failures=len(result.failures),errors=len(result.errors),skipped=len(result.skipped))
    report["passed"]=result.wasSuccessful() and len(result.skipped)==0
except BaseException:
    report["error"]=traceback.format_exc()
finally:
    signal.alarm(0)
    report["elapsed_ns"]=time.monotonic_ns()-started
    report["source_after"]={row["name"]:capture(source/row["name"]) for row in request["files"]}
    report["python_image_after"]=capture(image)
    try:
        child=os.waitpid(-1,os.WNOHANG)
        report["unexpected_child"]=child
        report["passed"]=False
    except ChildProcessError:
        report["observed_echild"]=True
    report["source_unchanged"]=report["source_after"]==before
    report["python_image_unchanged"]=report["python_image_after"]==image_before
    report["passed"]=bool(report["passed"] and report["source_unchanged"] and report["python_image_unchanged"])
    stdout,stderr=out.getvalue().encode(),err.getvalue().encode()
    publish(root/"stdout",stdout);publish(root/"stderr",stderr)
    report["stdout"]=capture(root/"stdout");report["stderr"]=capture(root/"stderr")
    report_raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
    publish(root/"RESULT.json",report_raw)
    print(json.dumps({"passed":report["passed"],"tests":report.get("tests"),"failures":report.get("failures"),
      "errors":report.get("errors"),"elapsed_ns":report["elapsed_ns"],"observed_echild":report.get("observed_echild"),
      "root":str(root),"result":{"bytes":len(report_raw),"sha256":hashlib.sha256(report_raw).hexdigest()}},sort_keys=True),flush=True)
sys.exit(0 if report["passed"] else 1)
