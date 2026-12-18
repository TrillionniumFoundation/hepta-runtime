from pathlib import Path
import hashlib, importlib.util, io, json, os, sys, time, unittest
ROOT=Path("/tmp/hia-authority-recovery-20261218/successor/hia")
OUT=Path("/tmp/hia-authority-recovery-20261218/origin-consumer-controls-r3")
OUT.mkdir(mode=0o700)
os.environ["HIA_REFERENCE_CONTROL_RUNTIME"]=str(ROOT)
os.environ["HIA_REFERENCE_CONTROL_ORIGINAL"]=str(ROOT)
tests=[
ROOT/"authoring/current_authority_g3/test_reference_readback.py",
ROOT/"authoring/current_authority_g3/origin_03b2_v2/test_origin_invocations.py"]
suite=unittest.TestSuite()
captures={}
for i,path in enumerate(tests):
    raw=path.read_bytes()
    captures[str(path.relative_to(ROOT))]={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
    name="_hia_origin_source_controls_"+str(i)
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    sys.modules[name]=module
    exec(compile(raw,str(path),"exec",dont_inherit=True),module.__dict__)
    suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(module))
count=suite.countTestCases()
assert count==36,count
started=time.monotonic()
stream=io.StringIO()
result=unittest.TextTestRunner(stream=stream,verbosity=2).run(suite)
log=stream.getvalue().encode()
(OUT/"source-controls.log").write_bytes(log)
report={"schema":"hia-new-origin-authority-source-controls.v1","status":"PASS" if result.wasSuccessful() and not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses else "FAIL","test_count":count,"tests_run":result.testsRun,"failures":len(result.failures),"errors":len(result.errors),"skipped":len(result.skipped),"expected_failures":len(result.expectedFailures),"unexpected_successes":len(result.unexpectedSuccesses),"elapsed_seconds":time.monotonic()-started,"source_captures":captures,"log":{"bytes":len(log),"sha256":hashlib.sha256(log).hexdigest()},"native_calls":0,"rust_calls":0,"source_and_real_owned_process_controls_only":True,"old_historical_native_qualification_transferred":False,"full_native_qualification":False}
raw=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
(OUT/"REPORT.json").write_bytes(raw)
print(raw.decode())
print(log.decode())
assert report["status"]=="PASS" and result.testsRun==36
