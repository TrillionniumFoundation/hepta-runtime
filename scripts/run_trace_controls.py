"""Run the retained ten controls plus nine new cancellation controls."""
import importlib.util,json,os,sys,time,unittest
from pathlib import Path
start=time.monotonic()
assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
root=Path(sys.argv[1]).absolute();out=Path(sys.argv[2]).absolute()
os.environ["HIA_NATIVE_EXECUTION_CONTROL_EVIDENCE"]=str(out/"original-ten")
os.environ["HIA_NATIVE_EXECUTION_CANCELLATION_EVIDENCE"]=str(out/"cancellation-nine")
path=root/"tests/test_hia_native_execution_trace.py"
spec=importlib.util.spec_from_file_location("retained_trace_controls",path)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
suite=unittest.defaultTestLoader.loadTestsFromModule(module);ids=[]
class Result(unittest.TextTestResult):
    def startTest(self,test):
        ids.append(test.id())
        super().startTest(test)
result=unittest.TextTestRunner(stream=sys.stderr,verbosity=2,resultclass=Result).run(suite)
report={"schema":"hepta.native-execution-cancellation.actual-controls.v1",
 "passed":result.wasSuccessful() and result.testsRun==19 and len(set(ids))==19 and not result.skipped,
 "tests_run":result.testsRun,"ids":ids,"failures":len(result.failures),"errors":len(result.errors),
 "skipped":len(result.skipped),"elapsed_seconds":time.monotonic()-start,"HIA_executed":False,
 "whole_native_qualified":False,"original_tests":10,"new_tests":9}
raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
path=out/"actual-controls.json"
with path.open("xb") as stream:
    os.fchmod(stream.fileno(),0o600);stream.write(raw);stream.flush();os.fsync(stream.fileno())
assert path.read_bytes()==raw
print("TRACE_CLEANUP_TESTS_COMPLETE "+json.dumps(report),flush=True)
sys.exit(0 if report["passed"] else 1)
