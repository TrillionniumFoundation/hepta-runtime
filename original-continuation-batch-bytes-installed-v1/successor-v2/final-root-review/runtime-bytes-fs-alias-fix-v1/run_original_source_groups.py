"""Run the unchanged two source-control modules with complete adjacent implementation files."""
from pathlib import Path
import hashlib,json,os,signal,stat,subprocess,sys,time

ROOT=Path(__file__).absolute().parent
WORK=ROOT.parent
OUTPUT=ROOT/'actual-original-source-groups-v3'
OUTPUT.mkdir(mode=0o700)
FIELDS=('st_dev','st_ino','st_mode','st_nlink','st_uid','st_gid','st_size','st_mtime_ns','st_ctime_ns')
FILES=sorted([p for p in (WORK/'runtime-bytes-root-review/before').rglob('*') if p.is_file()]+
             list((ROOT/'after').glob('*.py'))+[ROOT/'test_combined_filesystem_callback.py',
             WORK/'runtime-r8-batch-continuation-v1/original/scripts/compare_hia_runtime_rust.py'])
def snapshot():
    out={}
    for p in FILES:
        a=p.lstat();assert stat.S_ISREG(a.st_mode);b=p.read_bytes();s=p.lstat()
        assert tuple(getattr(a,k) for k in FIELDS)==tuple(getattr(s,k) for k in FIELDS)
        out[str(p.relative_to(WORK))]={'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),
          'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),
          'stamp':{k:getattr(s,k) for k in FIELDS}}
    return out
before=snapshot()
(OUTPUT/'source-before.json').write_text(json.dumps(before,indent=2,sort_keys=True)+'\n')
code='''import importlib.util,sys,unittest
from pathlib import Path
root=Path.cwd()
sys.path.insert(0,str(root/'runtime-bytes-root-review/before/.github/scripts'))
spec=importlib.util.spec_from_file_location('hia_native_observer_pipeline',root/'runtime-bytes-fs-alias-fix-v1/after/hia_native_observer_pipeline.py')
module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
suite=unittest.defaultTestLoader.loadTestsFromNames(['test_hia_native_observer_pipeline','test_hia_native_view_fixture_profile'])
result=unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(not result.wasSuccessful())
'''
argv=[sys.executable,'-I','-B','-c',code]
begun=time.monotonic_ns();child=subprocess.Popen(argv,cwd=WORK,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
timeout=False
try:out,err=child.communicate(timeout=60)
except subprocess.TimeoutExpired:
    timeout=True;os.killpg(child.pid,signal.SIGTERM)
    try:out,err=child.communicate(timeout=3)
    except subprocess.TimeoutExpired:
        os.killpg(child.pid,signal.SIGKILL);out,err=child.communicate()
elapsed=time.monotonic_ns()-begun
(OUTPUT/'stdout.log').write_bytes(out);(OUTPUT/'stderr.log').write_bytes(err)
after=snapshot();(OUTPUT/'source-after.json').write_text(json.dumps(after,indent=2,sort_keys=True)+'\n')
assert before==after
assert child.poll() is not None
report={'schema':'hepta.runtime.unchanged-source-groups-layout-complete.v1',
 'status':'PASS' if child.returncode==0 and not timeout else 'FAILED',
 'source_before':before,'source_after':after,'source_files':len(before),'stamp_fields':FIELDS,
 'argv':argv,'cwd':str(WORK),'pid':child.pid,'reaped':True,'returncode':child.returncode,
 'timeout':timeout,'budget_seconds':60,'cleanup_budget_seconds':3,'elapsed_ns':elapsed,
 'stdout':{'bytes':len(out),'sha256':hashlib.sha256(out).hexdigest()},
 'stderr':{'bytes':len(err),'sha256':hashlib.sha256(err).hexdigest()},
 'previous_fixture_layout_failure_preserved':True,'original_test_bodies_modified':False,
 'native_or_rust_workload_executed':False,'original_gate_qualified':False}
(OUTPUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
assert not timeout and child.returncode==0
assert b'Ran 64 tests' in err and err.endswith(b'\nOK\n')
print(json.dumps({'status':report['status'],'source_files':len(before),'elapsed_ns':elapsed,'tests':64}),flush=True)
