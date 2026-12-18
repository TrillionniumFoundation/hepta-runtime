from __future__ import annotations
import hashlib, io, json, os, pathlib, stat, sys, tempfile, time, types, unittest

OUT = pathlib.Path("/home/qq/hia-current-service-a205-v2/readonly-capsule-controls-r1")
OUT.mkdir(mode=0o700, exist_ok=False)
(OUT / "cases").mkdir(mode=0o700)
tempfile.tempdir = str(OUT / "cases")
EXPECTED = {
    "readonly_capsule": (
        "/home/qq/hia-current-service-a205-v2/readonly-capsule-controls-r1-source.py",
        "5f829442d0bd6f0f74096dd7f1950865bac3907a5d58d2f27bc02a369642e30b", 14120),
    "test_readonly_capsule": (
        "/home/qq/hia-current-service-a205-v2/readonly-capsule-controls-r1-tests.py",
        "94ee88e67be1b5fdf404ba8a024fc81d068f9b6c74719cbe088367a056c398f1", 14280)}
def stamp(s):
    return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def read(path):
    p=pathlib.Path(path)
    if p.resolve(strict=True)!=p:
        raise ValueError("driver source alias")
    fd=os.open(p, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1:
            raise ValueError("driver source not one regular file")
        chunks=[]
        while True:
            chunk=os.read(fd,65536)
            if not chunk: break
            chunks.append(chunk)
        raw=b"".join(chunks)
        identity=stamp(before)
        if len(raw)!=before.st_size or identity!=stamp(os.fstat(fd)) or identity!=stamp(os.lstat(p)):
            raise ValueError("driver source physical mutation")
        return raw,identity
    finally:
        os.close(fd)
def write(name,value):
    raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    with open(OUT/name,"xb") as stream: stream.write(raw)
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
captures={}
modules={}
started=time.monotonic()
for name,(path,expected,width) in EXPECTED.items():
    raw,identity=read(path)
    digest=hashlib.sha256(raw).hexdigest()
    if len(raw)!=width or digest!=expected:
        raise ValueError("captured source pin differs")
    captures[name]={"path":path,"sha256":digest,"bytes":width,"identity":identity}
    module=types.ModuleType(name)
    module.__file__=path
    module.__package__=""
    sys.modules[name]=module
    exec(compile(raw,path,"exec",dont_inherit=True),module.__dict__)
    modules[name]=module
driver_raw,driver_identity=read(__file__)
captures["driver"]={"path":__file__,"sha256":hashlib.sha256(driver_raw).hexdigest(),
                    "bytes":len(driver_raw),"identity":driver_identity}
write("SOURCE_BOUND_INPUTS.json",captures)
log=io.StringIO()
result=unittest.TextTestRunner(stream=log,verbosity=2).run(
    unittest.defaultTestLoader.loadTestsFromModule(modules["test_readonly_capsule"]))
(lograw:=log.getvalue().encode())
with open(OUT/"source-controls.log","xb") as stream: stream.write(lograw)
for value in captures.values():
    raw,identity=read(value["path"])
    if len(raw)!=value["bytes"] or hashlib.sha256(raw).hexdigest()!=value["sha256"] or identity!=value["identity"]:
        raise ValueError("source changed during finite controls")
report={
    "schema":"hepta.runtime.authority-readonly-capsule-source-controls.v1",
    "source":captures,"tests_run":result.testsRun,"failures":len(result.failures),
    "errors":len(result.errors),"skipped":len(result.skipped),
    "expected_failures":len(result.expectedFailures),
    "unexpected_successes":len(result.unexpectedSuccesses),
    "source_before_after_bytes_and_physical_identity_equal":True,
    "elapsed_seconds":time.monotonic()-started,
    "native_calls":0,"rust_calls":0,
    "original_16_semantic_mutations_executed":False,
    "original_493_business_calls_executed":False,
    "readonly_semantic_qualification_complete":False,
    "logs":{"bytes":len(lograw),"sha256":hashlib.sha256(lograw).hexdigest()}}
report["status"]="PASS" if result.wasSuccessful() and result.testsRun==24 and not any(
    (result.failures,result.errors,result.skipped,result.expectedFailures,result.unexpectedSuccesses)) else "FAIL"
write("REPORT.json",report)
print(log.getvalue(),end="")
print(json.dumps(report,sort_keys=True),flush=True)
raise SystemExit(0 if report["status"]=="PASS" else 1)
