from pathlib import Path
import hashlib, io, json, sys, time, types, unittest
ROOT=Path("/tmp/hia-authority-recovery-20261218/semantic-boundary")
OUT=Path("/tmp/hia-authority-recovery-20261218/semantic-boundary-controls-r1")
OUT.mkdir(mode=0o700)
names=("readonly_capsule.py","test_readonly_capsule.py","test_semantic_boundary.py")
raws={name:(ROOT/name).read_bytes() for name in names}
pin=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
assert pin(raws["readonly_capsule.py"][:14120])=={"bytes":14120,"sha256":"5f829442d0bd6f0f74096dd7f1950865bac3907a5d58d2f27bc02a369642e30b"}
suite=unittest.TestSuite()
for name in names:
    module=types.ModuleType(name.removesuffix(".py"))
    module.__file__=str(ROOT/name)
    sys.modules[module.__name__]=module
    exec(compile(raws[name],module.__file__,"exec",dont_inherit=True),module.__dict__)
    if name.startswith("test_"):
        suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(module))
assert suite.countTestCases()==38
stream=io.StringIO(); start=time.monotonic()
result=unittest.TextTestRunner(stream=stream,verbosity=2).run(suite)
assert all((ROOT/name).read_bytes()==raw for name,raw in raws.items())
log=stream.getvalue().encode()
(OUT/"source-controls.log").write_bytes(log)
report={"schema":"hia.readonly-semantic-boundary-source-controls.v1","status":"PASS" if result.wasSuccessful() and not(result.skipped or result.expectedFailures or result.unexpectedSuccesses) else "FAIL","tests_run":result.testsRun,"failures":len(result.failures),"errors":len(result.errors),"skipped":len(result.skipped),"expected_failures":len(result.expectedFailures),"unexpected_successes":len(result.unexpectedSuccesses),"elapsed_seconds":time.monotonic()-start,"sources":{name:pin(raw) for name,raw in raws.items()},"source_before_after_exact":True,"previous_14120_byte_capsule_prefix_exact":True,"original_data_controls":24,"new_boundary_controls":14,"native_calls":0,"rust_calls":0,"original_16_mutations_executed":False,"original_readonly_guard_executed":False,"semantic_fixture_cases_only":True,"native_qualification_transferred":False,"log":pin(log)}
raw=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
(OUT/"REPORT.json").write_bytes(raw)
print(raw.decode())
assert report["status"]=="PASS" and result.testsRun==38
