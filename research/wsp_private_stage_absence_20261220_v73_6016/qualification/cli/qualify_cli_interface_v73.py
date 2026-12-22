"""Seven finite CLI contracts with explicit non-provider delegation fixtures."""
from pathlib import Path
from contextlib import redirect_stdout,redirect_stderr
from types import ModuleType,SimpleNamespace
import hashlib,io,json,os,sys,time,unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parent
SOURCE=ROOT/'source'
PINS={
 'hepta_compute_base.py':'357a695eec57a5b324ead1b6e69eaed1e934c0aeb0af537670e7728d16fe84d4',
 'hepta_compute_adoption.py':'13691068deb4769b196f43ba1aa5ca2fc0f22f3c0b2db54aa43139db0ee49937'}
def sha(b):return hashlib.sha256(b).hexdigest()
before={str(p.relative_to(SOURCE)):sha(p.read_bytes())for p in SOURCE.rglob('*')if p.is_file()}
assert all(before[n]==h for n,h in PINS.items())
sys.path.insert(0,str(SOURCE))
import hepta_compute_base as base
import hepta_compute_adoption as adoption
assert Path(base.__file__).resolve()==SOURCE/'hepta_compute_base.py'
assert Path(adoption.__file__).resolve()==SOURCE/'hepta_compute_adoption.py'
REQUEST='offline-private-stage-absence'
ARGS=['retire-private-stage-absent','--request-id',REQUEST]
COUNTS={'fixture_main_retirement_calls':0,'fixture_module_delegate_calls':0,'fixture_collect_calls':0}
class FixtureRouter:
    def __init__(self):self.calls=[]
    def retire_private_stage_absent(self,request_id):
        COUNTS['fixture_main_retirement_calls']+=1;self.calls.append(request_id)
        return {'fixture_only':True,'request_id':request_id}
    def collect(self,*args,**kwargs):
        COUNTS['fixture_collect_calls']+=1
        raise AssertionError('retirement must never fall through to collect')
class Checks(unittest.TestCase):
    def parsed(self,parser):
        value=parser.parse_args(ARGS)
        self.assertEqual(value.command,ARGS[0]);self.assertEqual(value.request_id,REQUEST)
        self.assertFalse(hasattr(value,'max_bytes'))
    def missing(self,parser):
        with redirect_stderr(io.StringIO()),self.assertRaises(SystemExit)as caught:
            parser.parse_args([ARGS[0]])
        self.assertEqual(caught.exception.code,2)
    def test_01_base_parser(self):self.parsed(base.parser())
    def test_02_adoption_parser(self):self.parsed(adoption.parser())
    def test_03_base_requires_request_id(self):self.missing(base.parser())
    def test_04_adoption_requires_request_id(self):self.missing(adoption.parser())
    def test_05_base_main_dispatch(self):
        fixture=FixtureRouter();output=io.StringIO();factories=[]
        def factory(*args,**kwargs):factories.append((args,kwargs));return fixture
        with patch.object(base,'Router',factory),redirect_stdout(output):
            code=base.main(ARGS)
        self.assertEqual(code,0);self.assertEqual(fixture.calls,[REQUEST]);self.assertEqual(len(factories),1)
        self.assertEqual(json.loads(output.getvalue()),{'ok':True,'result':{'fixture_only':True,'request_id':REQUEST}})
    def test_06_adoption_main_dispatch(self):
        fixture=FixtureRouter();output=io.StringIO()
        with redirect_stdout(output):code=adoption.main(ARGS,_router=fixture)
        self.assertEqual(code,0);self.assertEqual(fixture.calls,[REQUEST])
        self.assertEqual(json.loads(output.getvalue()),{'ok':True,'result':{'fixture_only':True,'request_id':REQUEST}})
    def test_07_router_delegate_preserves_identity(self):
        module=ModuleType('stage_absence_router');router=object();answer=object();calls=[]
        def retire(owner,request_id):
            COUNTS['fixture_module_delegate_calls']+=1;calls.append((owner,request_id));return answer
        module.retire=retire
        with patch.dict(sys.modules,{'stage_absence_router':module}):
            actual=base.Router.retire_private_stage_absent(router,REQUEST)
        self.assertIs(actual,answer);self.assertEqual(calls,[(router,REQUEST)])
def main():
    os.umask(0o077);start=time.perf_counter_ns();cpu=time.process_time_ns()
    target=ROOT/'qualification_cli_v1';target.mkdir(mode=0o700)
    stream=io.StringIO()
    result=unittest.TextTestRunner(stream=stream,verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Checks))
    after={str(p.relative_to(SOURCE)):sha(p.read_bytes())for p in SOURCE.rglob('*')if p.is_file()}
    assert before==after
    assert COUNTS=={'fixture_main_retirement_calls':2,'fixture_module_delegate_calls':1,'fixture_collect_calls':0}
    report={'schema':'hepta-v73-router-cli-finite-qualification-v1','scope':'Parsers and exact command delegation; no actual absence operation or provider qualification.',
       'success':result.wasSuccessful(),'tests_run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),
       'source_sha256':PINS,'all_frozen_source_files_unchanged':True,'source_files_checked':len(before),'counts':COUNTS,
       'real_store_constructors':0,'actual_retirement_calls':0,'provider_calls':0,'scientific_calls':0,'installed_writes':0,
       'cpu_ns':time.process_time_ns()-cpu,'wall_ns':time.perf_counter_ns()-start,
       'test_source_sha256':sha(Path(__file__).read_bytes())}
    (target/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    (target/'UNITTEST_OUTPUT.txt').write_text(stream.getvalue())
    print(json.dumps(report));return 0 if result.wasSuccessful()else 2
if __name__=='__main__':raise SystemExit(main())
