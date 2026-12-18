from __future__ import annotations
import hashlib,json,os,stat,sys,time,unittest
from pathlib import Path
root=Path('/tmp/hia-authority-recovery-20261218')
source=root/'successor/hia/authoring/current_authority_g3'
paths=sorted([*source.glob('*.py'),*(root/'reference').rglob('*.py'),*(root/'reference').rglob('*.hepta')])
def capture():
 result={}
 for path in paths:
  raw=path.read_bytes();st=path.stat();result[str(path.relative_to(root))]={'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'identity':[st.st_dev,st.st_ino,st.st_mode,st.st_nlink,st.st_uid,st.st_gid,st.st_size,st.st_mtime_ns,st.st_ctime_ns]}
 return result
before=capture()
for key in ('HIA_READONLY_SOURCE_ROOT','HIA_READONLY_REFERENCE_SOURCE','HIA_READONLY_READER_AUTHOR'):os.environ[key]=str(root/'reference/hia')
began=time.monotonic();suite=unittest.defaultTestLoader.discover(str(source),pattern='test_*.py')
with (root/'indexed-controls-r1.log').open('w') as stream:result=unittest.TextTestRunner(stream=stream,verbosity=2).run(suite)
after=capture()
report={'schema':'hia-readonly-fixed-name-index-source-controls.v1','status':'PASS' if result.wasSuccessful() and result.testsRun==160 and not(result.skipped or result.expectedFailures or result.unexpectedSuccesses) and before==after else 'INCOMPLETE','tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),'expected_failures':len(result.expectedFailures),'unexpected_successes':len(result.unexpectedSuccesses),'elapsed_seconds':time.monotonic()-began,'python':sys.version,'complete_source_before_after_exact':before==after,'sources':before,'native_calls':0,'original_four_gates_executed':False,'existing_R2_original_180_second_failure_retained':True}
(root/'indexed-controls-r1.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:v for k,v in report.items() if k!='sources'}))
if report['status']!='PASS':print((root/'indexed-controls-r1.log').read_text()[-12000:]);raise SystemExit(1)
