"""Run all original source assertions on the newly fixed merged commit."""
from pathlib import Path
import hashlib
import json
import re
import subprocess
import sys
import time

SOURCE=Path('<audit-workspace>/runtime-convergence-39e-rtp')
EVIDENCE=Path('<audit-workspace>/audit-evidence/runtime/convergence-39e')
CANDIDATE=json.loads((EVIDENCE/'SOURCE_CANDIDATE.json').read_bytes())
COMMIT='3a017a709f8a25617926f67b849d47432bb946b3'
assert CANDIDATE['commit']==COMMIT
assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=SOURCE).decode().strip()==COMMIT
assert subprocess.check_output(['git','rev-parse','HEAD^{tree}'],cwd=SOURCE).decode().strip()==CANDIDATE['tree']
assert not subprocess.check_output(['git','status','--porcelain=v1','--untracked-files=all'],cwd=SOURCE)


def identity(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def snapshot():
    return {row['path']:identity((SOURCE/row['path']).read_bytes()) for row in CANDIDATE['changed']}


before=snapshot()
assert all(before[row['path']]=={key:row[key] for key in ('bytes','sha256')} for row in CANDIDATE['changed'])
result={'schema':'hepta.runtime.converged-source-assertion-gates.v1',
        'commit':COMMIT,'tree':CANDIDATE['tree'],'parent':CANDIDATE['parent_commit'],
        'python':sys.version,'changed_source_before':before,'commands':[],'status':'RUNNING',
        'whole_inherited_300_second_job':False,'native_campaigns_qualified':False,
        'current_product_qualified':False,'previous_assertion_results_transferred':False}
commands=[
 ('actual-main-open-cuts',[sys.executable,'-I','-B',str(EVIDENCE.parent/'reproduce_main_capture_chain.py'),
                          '--source',str(SOURCE/'hia'),'--output',str(EVIDENCE/'CHAIN_AFTER.json'),'--expect','rejected']),
 ('source-capture',[sys.executable,'-I','-B','hia/tests/test_hia_source_capture.py','-v']),
 ('main-original-source',[sys.executable,'-I','-B','hia/authoring/main_runtime_composition/test_source.py','-v']),
 ('current',[sys.executable,'-I','-B','-m','unittest','discover','-s','hia/tests','-p','test_hia_current_*.py','-v']),
 ('original-current-provider',[sys.executable,'-I','-B','hia/authoring/ssh_master_async/test_current_compiler_provider.py','-v']),
 ('original-7d-campaign',[sys.executable,'-I','-B','hia/authoring/ssh_master_async/test_7dffa867_compiler_provider.py','-v']),
 ('original-prepare',[sys.executable,'-I','-B','hia/.github/scripts/test_hia_native_prepare.py','-v']),
 ('original-transport',[sys.executable,'-I','-B','hia/.github/scripts/test_hia_native_prepare_transport.py','-v']),
]


def save():
    (EVIDENCE/'ASSERTION_GATES.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')


save()
for name,command in commands:
    started=time.monotonic();path=EVIDENCE/(name+'.log')
    with path.open('xb') as output:
        try:
            process=subprocess.run(command,cwd=SOURCE,stdout=output,stderr=subprocess.STDOUT,timeout=900)
            row={'name':name,'command':command,'returncode':process.returncode,'timed_out':False}
        except subprocess.TimeoutExpired:
            row={'name':name,'command':command,'returncode':None,'timed_out':True}
    row.update(elapsed_seconds=time.monotonic()-started,log=str(path),**identity(path.read_bytes()))
    matches=re.findall(r'^Ran (\d+) tests? in ([0-9.]+)s$',path.read_text(),re.M)
    if matches:row['tests'],row['unittest_seconds']=int(matches[-1][0]),float(matches[-1][1])
    result['commands'].append(row)
    result['changed_source_after']=snapshot();assert result['changed_source_after']==before
    save();print(json.dumps(row,sort_keys=True),flush=True)
    if row['timed_out'] or row['returncode']!=0:
        result['status']='FAIL';save();raise SystemExit(1)
assert not subprocess.check_output(['git','status','--porcelain=v1','--untracked-files=all'],cwd=SOURCE)
result['status']='PASS';result['tests']=sum(row.get('tests',0) for row in result['commands']);save()
print(json.dumps({'status':'PASS','tests':result['tests'],'whole_inherited_300_second_job':False}),flush=True)
