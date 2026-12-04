from pathlib import Path
import ast, difflib, hashlib, json, os, signal, subprocess, sys, time
ROOT=Path('/tmp/runtime-status-candidate-ref-v1')
OUT=ROOT/'actual-controls-v1'
OUT.mkdir(exist_ok=False)
FIELDS=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def snapshot():
    paths=sorted((ROOT/'before').rglob('*.py'))+sorted((ROOT/'candidate').rglob('*.py'))
    paths+=[Path('/workspace/scratch/a0c846c577cc/status-v27-root/docs/HIA_CURRENT_STATUS_INPUT.json')]
    return {str(p):{'pin':pin(p.read_bytes()),'stamp':{k:str(getattr(p.stat(),k)) for k in FIELDS}}for p in paths}
def save(name,value):
    raw=(json.dumps(value,sort_keys=True,indent=2)+'\n').encode();(OUT/name).write_bytes(raw);return pin(raw)
before=snapshot();save('source-before.json',before)
groups=[]
for name,expected in [('test_hia_current_status.py',17),('test_hia_current_status_refs.py',13)]:
    argv=[sys.executable,'-I','-B',str(ROOT/'candidate/tests'/name),'-v']
    start=time.monotonic_ns();child=subprocess.Popen(argv,cwd=ROOT/'candidate',stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    proc=Path('/proc')/str(child.pid)/'stat'
    starttime=proc.read_text().rsplit(')',1)[1].split()[19]
    timeout=False
    try:stdout,stderr=child.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        timeout=True;os.killpg(child.pid,signal.SIGKILL);stdout,stderr=child.communicate(timeout=3)
    elapsed=time.monotonic_ns()-start
    try:os.killpg(child.pid,0);absent=False
    except ProcessLookupError:absent=True
    (OUT/(name+'.stdout')).write_bytes(stdout);(OUT/(name+'.stderr')).write_bytes(stderr)
    rows=[x for x in stderr.decode().splitlines() if x.startswith('test_') and x.endswith(' ... ok')]
    passed=child.returncode==0 and not timeout and absent and len(rows)==expected and f'Ran {expected} tests in '.encode() in stderr and stderr.endswith(b'\nOK\n')
    group={'argv':argv,'expected':expected,'actual_unique_ok':len(rows),'cases':rows,'pid':child.pid,'starttime':starttime,'process_group_absent':absent,'elapsed_ns':str(elapsed),'budget_seconds':60,'cleanup_seconds':3,'timed_out':timeout,'exit_code':child.returncode,'stdout':pin(stdout),'stderr':pin(stderr),'pass':passed}
    groups.append(group)
after=snapshot();save('source-after.json',after)
old=(ROOT/'before/scripts/hia_current_status.py').read_text();new=(ROOT/'candidate/scripts/hia_current_status.py').read_text()
def defs(text):return {n.name:ast.get_source_segment(text,n) for n in ast.parse(text).body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
a,b=defs(old),defs(new);unchanged=[name for name in a if a[name]==b[name]]
assert set(a)==set(b) and set(a)-set(unchanged)=={'refresh_github','render'}
assert all(a[name]==b[name] for name in ('validate','assess_gate','assess','github_json','main'))
lines1,lines2=old.splitlines(keepends=True),new.splitlines(keepends=True)
edits=[{'before_lines':[i,j],'after_lines':[k,l],'before':''.join(lines1[i:j]),'after':''.join(lines2[k:l])} for tag,i,j,k,l in difflib.SequenceMatcher(a=lines1,b=lines2,autojunk=False).get_opcodes() if tag!='equal']
back=lines2[:]
for row in reversed(edits):
    k,l=row['after_lines'];assert ''.join(back[k:l])==row['after'];back[k:l]=row['before'].splitlines(keepends=True)
assert ''.join(back)==old
forward=lines1[:]
for row in reversed(edits):
    i,j=row['before_lines'];assert ''.join(forward[i:j])==row['before'];forward[i:j]=row['after'].splitlines(keepends=True)
assert ''.join(forward)==new
assert (ROOT/'before/tests/test_hia_current_status.py').read_bytes()==(ROOT/'candidate/tests/test_hia_current_status.py').read_bytes()
report={'schema':'hepta.runtime.status-candidate-ref-source-controls.v1','status':'PASS' if all(g['pass'] for g in groups) and before==after else 'HOLD','groups':groups,'all_source_nine_fields_before_after_equal':before==after,'original_tests_whole_unchanged':True,'original_assess_gate_assess_and_closure_whole_unchanged':True,'unchanged_definitions':unchanged,'before':pin(old.encode()),'after':pin(new.encode()),'exact_edits':edits,'whole_forward_inverse_equal':True,'gate_or_native_execution':False,'live_api_called_by_controls':False}
result=save('report.json',report);print(json.dumps({'status':report['status'],'report':result,'groups':[{k:g[k]for k in ('expected','actual_unique_ok','elapsed_ns','exit_code','pass')}for g in groups]}),flush=True)
sys.exit(0 if report['status']=='PASS' else 1)
