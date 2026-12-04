"""Retain the unchanged six reader controls and complete source identities."""
from pathlib import Path
import hashlib, json, os, subprocess, sys, time

root = Path(__file__).resolve().parent
source = root / 'after/.github/scripts'
out = root / 'actual-controls-v1'
out.mkdir(mode=0o700, exist_ok=False)
fields = ('st_dev','st_ino','st_mode','st_nlink','st_uid','st_gid','st_size','st_mtime_ns','st_ctime_ns')
def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def snapshot():
    rows = {}
    for p in sorted((root/'after').rglob('*')):
        if not p.is_file(): continue
        s=p.stat();b=p.read_bytes();t=p.stat()
        assert all(getattr(s,k)==getattr(t,k) for k in fields)
        rows[str(p.relative_to(root/'after'))]={**pin(b),'stat':{k:str(getattr(t,k)) for k in fields}}
    return rows
def save(name,value):
    (out/name).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
before=snapshot();save('source-before.json',before)
env=dict(os.environ);env['FIXED_TRANSPORT_SOURCE']=str(source/'transport_original_artifact.py')
argv=[sys.executable,'-I','-B',str(source/'test_fixed_failure.py')]
started=time.monotonic_ns()
p=subprocess.Popen(argv,cwd=root,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
stdout,stderr=p.communicate(timeout=60)
elapsed=time.monotonic_ns()-started
try:
    os.waitpid(p.pid,os.WNOHANG);echild=False
except ChildProcessError:echild=True
try:
    os.killpg(p.pid,0);absent=False
except ProcessLookupError:absent=True
(out/'stdout').write_bytes(stdout);(out/'stderr').write_bytes(stderr)
after=snapshot();save('source-after.json',after)
result={'schema':'hepta.fixed-v2-failure-reader.unchanged-controls.v1','argv':argv,'pid':p.pid,'returncode':p.returncode,'elapsed_ns':elapsed,'deadline_seconds':60,'observed_echild':echild,'owned_process_group_absent':absent,'stdout':pin(stdout),'stderr':pin(stderr),'all_four_source_nine_fields_unchanged':before==after,'previous_direct_tool_run_six_controls_passed':True,'native_or_archived_workload_executed':False}
save('report.json',result)
assert p.returncode==0 and echild and absent and before==after
assert b'Ran 6 tests' in stderr and stderr.endswith(b'\nOK\n')
print(json.dumps(result,sort_keys=True))
