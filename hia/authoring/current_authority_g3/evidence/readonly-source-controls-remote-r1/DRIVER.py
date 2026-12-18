from __future__ import annotations
import hashlib,json,os,stat,sys,time,unittest
from pathlib import Path
OUT=Path('/home/qq/hia-current-service-a205-v2/readonly-source-controls-9cab71c9-r1')
assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
os.umask(0o022)
OUT.mkdir(mode=0o700,exist_ok=False)
raw=sys.stdin.buffer.read(1048577)
assert len(raw)<=1048576
payload=json.loads(raw)
assert payload['schema']=='hia-complete-pinned-readonly-source-controls.v1' and payload['expected_tests']==150
(OUT/'INPUTS.json').write_bytes(raw)
seen=set()
for row in payload['files']:
 name=row['relative'];assert name not in seen and not name.startswith('/') and '..' not in Path(name).parts
 seen.add(name);assert name.startswith(('successor/hia/','reference/hia/'))
 body=row['raw'].encode();actual={'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()}
 if row['pin'] is not None:assert actual==row['pin'],(name,actual,row['pin'])
 if row['git_blob'] is not None:assert hashlib.sha1(b'blob '+str(len(body)).encode()+b'\0'+body).hexdigest()==row['git_blob']
 path=OUT/name;path.parent.mkdir(parents=True,exist_ok=True)
 with path.open('xb') as stream:stream.write(body)
 assert stat.S_IMODE(path.stat().st_mode)==0o644
assert len(seen)==44
def capture():
 answer={}
 for name in sorted(seen):
  path=OUT/name;st=path.lstat();body=path.read_bytes()
  answer[name]={'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest(),'identity':[st.st_dev,st.st_ino,st.st_mode,st.st_nlink,st.st_uid,st.st_gid,st.st_size,st.st_mtime_ns,st.st_ctime_ns]}
 return answer
before=capture()
for key in ('HIA_READONLY_SOURCE_ROOT','HIA_READONLY_REFERENCE_SOURCE','HIA_READONLY_READER_AUTHOR'):os.environ[key]=str(OUT/'reference/hia')
source=OUT/'successor/hia/authoring/current_authority_g3'
began=time.monotonic()
suite=unittest.defaultTestLoader.discover(str(source),pattern='test_*.py')
with (OUT/'source-controls.log').open('w') as stream:result=unittest.TextTestRunner(stream=stream,verbosity=2).run(suite)
after=capture()
ok=result.wasSuccessful() and result.testsRun==150 and not (result.skipped or result.expectedFailures or result.unexpectedSuccesses) and before==after
report={'schema':'hia-readonly-complete-pinned-source-controls.v2','status':'PASS' if ok else 'INCOMPLETE','author_commit':'9cab71c990ce22f2f408131a9ffaf962d18b2a33','runtime_commit':'fe512d82019e6b93007c01875e2d7b145153068b','reader_author_commit':'6a432dc1e4cb0d75fb3437d059d1c17e06273f23','elapsed_seconds':time.monotonic()-began,'tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skips':len(result.skipped),'expected_failures':len(result.expectedFailures),'unexpected_successes':len(result.unexpectedSuccesses),'complete_source_before_after_exact':before==after,'sources':before,'source_inputs':{'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()},'native_calls':0,'synthetic_cold_data_only':True,'actual_full_sixteen_mutations_executed':False,'independent_remote_gate':True,'prior_local_22131_result_unobserved':True}
report_raw=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode();(OUT/'REPORT.json').write_bytes(report_raw)
print(json.dumps({k:v for k,v in report.items() if k!='sources'}),flush=True)
print(json.dumps({'report':{'bytes':len(report_raw),'sha256':hashlib.sha256(report_raw).hexdigest()}}),flush=True)
if not ok:
 print((OUT/'source-controls.log').read_text()[-14000:],flush=True)
 raise SystemExit(1)
