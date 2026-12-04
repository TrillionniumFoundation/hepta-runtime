"""Own diagnostic source controls and retain complete streams without running native gates."""
from pathlib import Path
import hashlib, json, os, signal, stat, subprocess, sys, time

ROOT=Path(__file__).absolute().parent
WORK=ROOT.parent
SOURCE=WORK/'runtime-bytes-root-review/before'
OUTPUT=ROOT/'actual-controls-v2'
OUTPUT.mkdir(mode=0o700)
FIELDS=('st_dev','st_ino','st_mode','st_nlink','st_uid','st_gid','st_size','st_mtime_ns','st_ctime_ns')
FILES=list(SOURCE.rglob('*'))+[ROOT/'after/hia_native_observer_pipeline.py',ROOT/'test_combined_filesystem_callback.py',
    WORK/'runtime-v2-root-review/before/.github/scripts/r8_original_successor/hia_native_observer_pipeline.py',
    WORK/'runtime-r8-batch-continuation-v1/original/scripts/compare_hia_runtime_rust.py']
FILES=sorted(p for p in FILES if p.is_file())

def snapshot():
    result={}
    for path in FILES:
        before=path.lstat();assert stat.S_ISREG(before.st_mode)
        b=path.read_bytes();after=path.lstat()
        assert tuple(getattr(before,k) for k in FIELDS)==tuple(getattr(after,k) for k in FIELDS)
        result[str(path.relative_to(WORK))]={'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),
            'stamp':{k:getattr(after,k) for k in FIELDS}}
    return result

def run(name,argv,expected):
    start=time.monotonic_ns()
    child=subprocess.Popen(argv,cwd=WORK,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    timed_out=False
    try:
        out,err=child.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        timed_out=True;os.killpg(child.pid,signal.SIGTERM)
        try:out,err=child.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid,signal.SIGKILL);out,err=child.communicate()
    elapsed=time.monotonic_ns()-start
    assert child.poll() is not None
    (OUTPUT/(name+'.stdout')).write_bytes(out);(OUTPUT/(name+'.stderr')).write_bytes(err)
    row={'name':name,'argv':argv,'cwd':str(WORK),'pid':child.pid,'returncode':child.returncode,
         'timeout':timed_out,'budget_seconds':60,'cleanup_budget_seconds':3,'elapsed_ns':elapsed,
         'reaped':True,'expected_returncode':expected,
         'stdout':{'bytes':len(out),'sha256':hashlib.sha256(out).hexdigest()},
         'stderr':{'bytes':len(err),'sha256':hashlib.sha256(err).hexdigest()}}
    (OUTPUT/(name+'.json')).write_text(json.dumps(row,indent=2,sort_keys=True)+'\n')
    assert not timed_out and child.returncode==expected,(name,child.returncode,err.decode())
    return row,err

before=snapshot()
baseline=WORK/'runtime-v2-root-review/before/.github/scripts/r8_original_successor/hia_native_observer_pipeline.py'
after=ROOT/'after/hia_native_observer_pipeline.py'
test=ROOT/'test_combined_filesystem_callback.py'
rows=[]
row,err=run('baseline-original-filesystem',[sys.executable,'-I','-B',str(test),'--dispatcher',str(baseline),'--baseline'],1)
rows.append(row)
assert b'unselected filesystem record_check alias' in err and b'Ran 1 test' in err and b'FAILED (errors=1)' in err
row,err=run('new-eight-controls',[sys.executable,'-I','-B',str(test),'--dispatcher',str(after)],0)
rows.append(row)
assert b'Ran 8 tests' in err and err.endswith(b'\nOK\n')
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
row,err=run('two-unchanged-original-source-groups',[sys.executable,'-I','-B','-c',code],0)
rows.append(row)
assert err.endswith(b'\nOK\n')
after_stamps=snapshot();assert before==after_stamps
report={'schema':'hepta.runtime.filesystem-view-exact-callback-source-controls.v2',
    'status':'PASS_SOURCE_CONTROLS','source_before':before,'source_after':after_stamps,
    'stamp_fields':FIELDS,'source_files':len(before),'python':sys.version,'results':rows,
    'new_dispatcher_git':before[str(after.relative_to(WORK))]['git_blob'],
    'new_test_git':before[str(test.relative_to(WORK))]['git_blob'],
    'native_or_rust_workload_executed':False,'original_gate_qualified':False,
    'original_failure_preserved':True,'original_source_test_bodies_modified':False}
(OUTPUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({'status':report['status'],'source_files':len(before),
    'results':[{'name':r['name'],'rc':r['returncode'],'elapsed_ns':r['elapsed_ns']} for r in rows]}),flush=True)
